"""The five Phase 1 proof adapters; output is still scope-gated centrally."""

from __future__ import annotations

import asyncio
import json
import re

from .base import Adapter, ParsedLine, Progress

FFUF_PROGRESS = re.compile(r"Progress:\s*\[(\d{1,12})/(\d{1,12})\]")


def _status(record: dict) -> int:
    try:
        return int(record.get("status_code") or record.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def unresolved_error(record: dict) -> bool:
    """True when httpx reported no HTTP response for a name.

    When the metered HTTP path cannot resolve or reach an upstream it answers
    with its own tiny 5xx page.  httpx reports that as the host's status, which
    used to become an endpoint candidate for names that have no DNS record at
    all. httpx also emits a record with an ``error`` for a DNS/connect failure;
    that record must not become an endpoint either, or a recipe queues a crawl
    against a name that cannot be resolved. A record without a status is still
    kept: hash and body monitors emit one for a URL they did fetch.
    """
    if record.get("a") or record.get("aaaa"):
        return False
    if record.get("webserver") or record.get("title") or record.get("tech"):
        return False
    if record.get("error"):
        return True
    return _status(record) >= 500


PROXY_SERVER_MARKERS = ("squid", "tinyproxy", "mikrotik httpproxy", "privoxy",
                        "polipo", "3proxy", "ccproxy")


def proxy_error_response(record: dict) -> bool:
    """True when a rotated HTTP probe record is proxy noise, not target evidence.

    A public proxy answers 5xx when it cannot reach the origin, and some
    proxies put their own software banner on a synthetic success page.
    """
    if not isinstance(record, dict):
        return False
    status = _status(record)
    if 500 <= status <= 599:
        return True
    banners = [str(record.get("webserver") or "")]
    tech = record.get("tech") or ()
    if isinstance(tech, (str, dict)):
        tech = [tech]
    for item in tech:
        if isinstance(item, dict):
            banners.append(str(item.get("name") or item.get("value") or ""))
        elif isinstance(item, str):
            banners.append(item)
    lowered = " ".join(banners).casefold()
    if status == 409 and "cloudflare" in lowered:
        return True
    return any(marker in lowered for marker in PROXY_SERVER_MARKERS)


class MvpAdapter(Adapter):
    def __init__(self, name: str):
        self.name = name

    def build_cmd(self, target: str, options: dict, rate_cap: int) -> list[str]:
        from warden.core import command_for

        return command_for(self.name, target, options, rate_cap)

    def parse_line(self, line: str) -> ParsedLine | None:
        if self.name == "subfinder":
            value = line.strip()
            return ParsedLine(value) if value else None
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            # Crawlers such as katana can also emit bare URLs; a plain URL line is
            # still a real candidate, while arbitrary prose stays rejected.
            stripped = line.strip()
            return ParsedLine(stripped) if stripped.startswith(("http://", "https://")) else None
        if not isinstance(record, dict):
            return None
        # Crawlers and probes emit an error record in the same JSON shape as a
        # result (katana puts the request endpoint next to an `error` field).
        # That is a failed request, not a discovered endpoint.
        if record.get("error") or record.get("failed") is True:
            return None
        if self.name == "httpx" and unresolved_error(record):
            return None
        from warden.core import Controller

        value = Controller._extract_value(record)
        return ParsedLine(value, record, str(record.get("type", "")).upper()) if value else None

    def ignored_line(self, line: str) -> bool:
        """Expected non-result lines from crawlers and HTTP probes.

        Katana emits one JSON record per failed request with the same shape as
        a result plus an ``error`` field; httpx emits unresolved-error records
        for dead hosts. Those are expected outcomes, not parser gaps. Blank
        whitespace is handled centrally for every adapter.
        """
        text = line.strip()
        if not text:
            return True
        if self.name not in {"katana", "httpx"} or not text.startswith("{"):
            return False
        try:
            record = json.loads(text)
        except (TypeError, ValueError):
            return False
        if not isinstance(record, dict):
            return False
        if record.get("error") or record.get("failed") is True:
            return True
        return self.name == "httpx" and unresolved_error(record)

    def progress(self, line: str) -> Progress | None:
        if self.name != "ffuf":
            return None
        match = FFUF_PROGRESS.search(line)
        if not match:
            return None
        current, total = int(match[1]), int(match[2])
        return Progress(current, total) if 0 <= current <= total and total > 0 else None

    async def smoke_test(self, controller, target: str,
                         options: dict, expected_kind: str) -> dict:
        """Only called by an explicit lab smoke command, never by import/setup."""
        from warden.core import Rejected

        from .registry import _fingerprint

        if controller.jobs or controller.candidates or controller.seen_candidates:
            raise Rejected("smoke test requires a fresh isolated lab controller")
        fingerprint = await asyncio.to_thread(_fingerprint, self.name)
        submitted = await controller.submit(self.name, target, options)
        job = controller.jobs[submitted["id"]]
        await job.task
        produced = any(candidate["job"] == job.id and candidate["kind"] == expected_kind
                       for candidate in controller.candidates)
        return {"tool": self.name, "job": job.id, "state": job.state,
                "execution_fingerprint": fingerprint,
                "expected_kind": expected_kind, "progress_observed": job.progress_total > 0,
                "meter_required": controller._metered(self.name, job.options), "requests_sent": job.requests_sent,
                "reason": job.reason, "dropped": job.dropped, "stderr_tail": list(job.stderr)[-5:],
                "output_tail": [event["line"] for event in controller.events
                                if event["kind"] == "output" and event.get("job") == job.id][-5:],
                "produced_expected_output": produced,
                "compatible": job.state == "succeeded" and produced and
                              (not controller._metered(self.name, job.options) or job.requests_sent > 0)}


ADAPTERS = {name: MvpAdapter(name) for name in
            ("subfinder", "httpx", "ffuf", "nuclei", "katana")}
