#!/usr/bin/env python3
"""Exercise real proxy-enabled kxss against a reflecting loopback fixture."""

import asyncio
import http.server
import json
import sys
import threading
from pathlib import Path
from typing import ClassVar
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.adapters.registry import _fingerprint, record_smoke
from warden.core import Controller, Scope
from warden.environment import configure_path


class Fixture(http.server.BaseHTTPRequestHandler):
    hits: ClassVar[list[float]] = []

    def do_GET(self):
        # Warden fetches each new endpoint once for its own enrichment; that
        # request is not the tool's traffic and must not hide a meter gap.
        Fixture.hits.append(self.headers.get("User-Agent", ""))
        body = ("<html>" + unquote(self.path) + "</html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


async def main():
    configure_path()
    fingerprint = await asyncio.to_thread(_fingerprint, "kxss")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    controller = Controller(Scope(["127.0.0.1"]), True, rate_cap=10, host_rate_cap=5)
    try:
        result = await controller.run_urls("kxss", [base + "/one?q=hello", base + "/two?name=world"],
                                           {"rate": 5, "timeout": 45})
        run = controller.runs[result["id"]]
        await run["task"]
        count = sum(job.requests_sent for job in controller.jobs.values())
        tool_hits = [agent for agent in Fixture.hits if not agent.startswith("Warden-")]
        passed = (run["state"] == "succeeded" and len(controller.candidates) == 2
                  and count == len(tool_hits) > 0)
        from warden.environment import data_root
        record_smoke(data_root() / "smoke.json", [{"tool": "kxss", "state": run["state"],
            "execution_fingerprint": fingerprint, "compatible": passed, "expected_kind": "endpoint",
            "produced_expected_output": len(controller.candidates) == 2,
            "meter_required": True, "requests_sent": count}])
        print(json.dumps({"state": run["state"], "candidates": len(controller.candidates),
                          "metered_requests": count, "tool_origin_hits": len(tool_hits),
                          "daemon_enrichment_hits": len(Fixture.hits) - len(tool_hits),
                          "passed": passed, "reasons": [job.reason for job in controller.jobs.values()]}))
        return 0 if passed else 1
    finally:
        await controller.close()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
