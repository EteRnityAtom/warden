"""Explicitly enabled, bounded delivery to the local notify CLI.

Privacy contract: credentials, query strings and fragments are dropped for
every URL-like value, but the scheme, host **and path** are kept on purpose - a
path is what makes a candidate actionable. Paths on a
sensitive host can still identify an asset, so notifications additionally need
``external_approved``. Operators sending to a shared channel should use a
private provider or disable notifications for sensitive engagements.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal
import stat
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .core import Rejected

SEND_KINDS = {"candidate", "failed", "quarantined", "monitor_diff", "pipeline_schedule_diff"}


def public_candidate(value: str) -> str:
    """Remove credentials, query values and fragments before external delivery."""
    if not isinstance(value, str):
        return ""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


class Notifier:
    def __init__(self, config: str, approved: bool, provider: str | None, event):
        if not approved:
            raise Rejected("external notification delivery requires explicit approval")
        if shutil.which("notify") is None:
            raise Rejected("notify executable is unavailable")
        path = Path(config).expanduser().resolve()
        if not path.is_file():
            raise Rejected("notify provider config is missing")
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise Rejected("notify provider config must be owned by this user and mode 0600")
        if provider is not None and not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", provider):
            raise Rejected("invalid notify provider")
        self.config = path
        self.provider = provider
        self.event = event
        self.queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1000)
        self.sent = 0
        self.failed = 0
        self.dropped = 0
        self.task = asyncio.create_task(self._worker())

    def enqueue(self, item: dict):
        if item["kind"] not in SEND_KINDS:
            return
        try:
            self.queue.put_nowait(item)
        except asyncio.QueueFull:
            self.dropped += 1

    def status(self) -> dict:
        return {"enabled": not self.task.done(), "provider": self.provider,
                "queued": self.queue.qsize(), "sent": self.sent,
                "failed": self.failed, "dropped": self.dropped}

    async def stop(self) -> dict:
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)
        return self.status()

    async def _worker(self):
        while True:
            item = await self.queue.get()
            try:
                await self._send(item)
                self.sent += 1
                self.event("notification_sent", source_seq=item["seq"])
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - notification failure is isolated
                self.failed += 1
                self.event("notification_failed", source_seq=item["seq"],
                           reason=f"{type(exc).__name__}: {exc}")
            finally:
                self.queue.task_done()

    async def _send(self, item: dict):
        if item["kind"] == "monitor_diff":
            message = (f"Warden monitor {item.get('monitor', '')}: "
                       f"+{item.get('added_count', 0)} -{item.get('removed_count', 0)}"
                       f" ~{item.get('changed_count', 0)}"
                       f" screenshots {item.get('screenshot_changed_count', 0)}; "
                       f"new: {', '.join(public_candidate(value) for value in item.get('added', [])[:5])}"
                       f"{' (incomplete snapshot)' if item.get('incomplete') else ''}")
        elif item["kind"] == "pipeline_schedule_diff":
            message = (f"Warden workflow {item.get('name', item.get('schedule', ''))}: "
                       f"+{item.get('added_count', 0)} -{item.get('removed_count', 0)}"
                       f" ~{item.get('changed_count', 0)}; "
                       f"new: {', '.join(public_candidate(value) for value in item.get('added_samples', [])[:5])}"
                       f"{' (incomplete snapshot)' if item.get('incomplete') else ''}")
        else:
            message = (f"Warden {item['kind']}: "
                       f"{public_candidate(item.get('value')) or public_candidate(item.get('reason')) or item.get('job') or ''}")
        command = ["notify", "-pc", str(self.config), "-silent", "-duc", "-rl", "1"]
        if self.provider:
            command.extend(["-p", self.provider])
        process = await asyncio.create_subprocess_exec(*command,
                                                       stdin=asyncio.subprocess.PIPE,
                                                       stdout=asyncio.subprocess.DEVNULL,
                                                       stderr=asyncio.subprocess.PIPE,
                                                       start_new_session=True)
        try:
            _stdout, stderr = await asyncio.wait_for(
                process.communicate((message[:1000] + "\n").encode("utf-8")), 20)
        except BaseException:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await process.wait()
            raise
        if process.returncode != 0:
            raise RuntimeError(stderr.decode("utf-8", "replace")[:300])
