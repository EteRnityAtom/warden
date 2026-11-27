"""Read-only integration with the existing Windows-side kit harnesses."""
from __future__ import annotations

import asyncio
import csv
import io
import os
import re
import signal
from pathlib import Path

from .core import Rejected, Scope
from .environment import kit_root as default_kit_root


class HarnessReader:
    def __init__(self, scope: Scope, kit_root: Path | None = None):
        self.scope = scope
        self.root = (kit_root or default_kit_root()).resolve()

    @staticmethod
    def _read_limited(path: Path) -> str:
        if not path.is_file() or path.stat().st_size > 20_000_000:
            raise Rejected("harness state file is missing or exceeds 20 MB")
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            content = stream.read(20_000_001)
        if len(content) > 20_000_000:
            raise Rejected("harness state file grew beyond 20 MB while reading")
        return content

    async def run(self, action: str, target_dir: str | None = None, job=None) -> dict:
        if action == "js-status":
            return await asyncio.to_thread(self._js_status, target_dir)
        if action == "vuln-report":
            return await asyncio.to_thread(self._vuln_report, target_dir)
        if action == "classes":
            script = self.root / "orchestration_harness.sh"
            args = ["classes"]
        elif action == "status":
            directory = await asyncio.to_thread(self._status_preflight, target_dir)
            script = self.root / "orchestration_harness.sh"
            args = ["status", str(directory)]
        else:
            raise Rejected("only read-only harness classes and status are available")
        if not script.is_file() or script.resolve().parent != self.root:
            raise Rejected("harness script unavailable")
        process = None
        readers = []
        captured = [bytearray(), bytearray()]

        async def drain(stream, output):
            while chunk := await stream.read(4096):
                output.extend(chunk[:max(0, 20_000 - len(output))])

        try:
            spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                'bash', str(script), *args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, start_new_session=True))
            try:
                process = await asyncio.shield(spawn)
            except asyncio.CancelledError:
                process = await spawn
                raise
            if job is not None:
                job.process = process
            readers = [asyncio.create_task(drain(process.stdout, captured[0])),
                       asyncio.create_task(drain(process.stderr, captured[1]))]
            async with asyncio.timeout(10):
                await asyncio.gather(process.wait(), *readers)
        except (OSError, TimeoutError) as exc:
            raise Rejected(f"harness read failed: {exc}") from exc
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await asyncio.wait_for(process.wait(), 5)
                if job is not None:
                    job.reaped_process = process
            for reader in readers:
                if not reader.done():
                    reader.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
        if process.returncode:
            error = captured[1].decode('utf-8', 'replace').strip()[:500]
            raise Rejected(f"harness exited {process.returncode}: {error}")
        return {"action": action, "output": captured[0].decode('utf-8', 'replace'), 'read_only': True}

    async def submit(self, controller, action, target_dir=None):
        import json
        import time
        import uuid

        from .core import Job

        if action not in {'classes', 'status', 'js-status', 'vuln-report'}:
            raise Rejected('unsupported read-only harness action')
        job = Job(uuid.uuid4().hex[:12], 'harness:' + action, target_dir or str(self.root), [])
        controller._insert_job(job)

        async def execute():
            try:
                async with asyncio.timeout(15), controller.slot(0, 'local:harness'):
                    job.state, job.started = 'running', time.time()
                    controller.event('running', job=job.id, tool=job.tool)
                    result = await self.run(action, target_dir, job)
                    controller.event('output', job=job.id, line=json.dumps(result)[:20_000])
                    job.options['harness_result'] = result
                    job.state, job.returncode = 'succeeded', 0
            except asyncio.CancelledError:
                job.state, job.reason = 'killed', 'cancelled by user'
                raise
            except Exception as exc:  # noqa: BLE001 - isolate kit script failures
                job.state, job.reason = 'failed', str(exc)[:1000]
            finally:
                job.ended = time.time()
                controller.event(job.state, job=job.id, reason=job.reason)

        job.task = asyncio.create_task(execute())
        return job.view()

    def _status_preflight(self, target_dir: str | None) -> Path:
        if not target_dir:
            raise Rejected("status requires a target directory")
        directory = Path(target_dir).expanduser().resolve()
        endpoints = directory / "orchestration_endpoints.txt"
        content = self._read_limited(endpoints)
        for endpoint in content.splitlines():
            if endpoint.strip():
                try:
                    allowed = self.scope.allows(endpoint.strip())
                except Rejected:
                    allowed = False
                if not allowed:
                    raise Rejected("harness state contains an invalid or out-of-scope endpoint")
        return directory

    def _js_status(self, slug: str | None) -> dict:
        if not isinstance(slug, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", slug):
            raise Rejected("js-status requires a short target slug")
        directory = (self.root / f"{slug}_jsrecon").resolve()
        if directory.parent != self.root or not directory.is_dir():
            raise Rejected("JS recon state directory is unavailable")
        counts = {}
        out_of_scope = 0
        for name in ("seed_hosts.txt", "visited_urls.txt", "endpoints_found.txt",
                     "requires_manual_approval.txt"):
            path = directory / name
            if not path.is_file():
                counts[name] = 0
                continue
            lines = [line.strip() for line in self._read_limited(path).splitlines()
                     if line.strip()]
            counts[name] = len(lines)
            if name in {"seed_hosts.txt", "visited_urls.txt", "endpoints_found.txt"}:
                for line in lines:
                    try:
                        if not self.scope.allows(line):
                            out_of_scope += 1
                    except Rejected:
                        out_of_scope += 1
        return {"action": "js-status", "slug": slug, "counts": counts,
                "out_of_scope_records": out_of_scope, "read_only": True}

    def _vuln_report(self, target_dir: str | None) -> dict:
        if not target_dir:
            raise Rejected("vuln-report requires a target directory")
        directory = Path(target_dir).expanduser().resolve()
        path = directory / "vuln_test_log.tsv"
        content = self._read_limited(path)
        counts: dict[str, int] = {}
        out_of_scope = 0
        total = 0
        rows = csv.DictReader(io.StringIO(content, newline=""), delimiter="\t")
        if not rows.fieldnames or not {"endpoint", "class", "result"} <= set(rows.fieldnames):
            raise Rejected("vulnerability log has an invalid header")
        for row in rows:
            total += 1
            endpoint = row.get("endpoint", "")
            try:
                allowed = self.scope.allows(endpoint)
            except Rejected:
                allowed = False
            if not allowed:
                out_of_scope += 1
                continue
            key = f"{row.get('class', '')}:{row.get('result', '')}"
            counts[key] = counts.get(key, 0) + 1
        return {"action": "vuln-report", "rows": total,
                "out_of_scope_records": out_of_scope, "in_scope_counts": counts,
                "read_only": True}
