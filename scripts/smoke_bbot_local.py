#!/usr/bin/env python3
"""Launch stock BBOT 2.7.1 against an isolated loopback HTTP server."""

import asyncio
import hashlib
import http.server
import json
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.core import Controller, Scope
from warden.environment import configure_path


class Fixture(http.server.BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        Fixture.hits += 1
        body = b'<html><body><a href="/public">public</a></body></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


async def main():
    configure_path()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 80), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        controller = Controller(Scope(["127.0.0.1/32"]), True,
                                parallel=1, rate_cap=2, host_parallel=1)
        result = await controller.launch_bbot("http://127.0.0.1/", timeout=90,
                                              profile="active-http", rate=1)
        job = controller.jobs[result["id"]]
        genuine_output = b''
        genuine_name = ''
        while not job.task.done():
            if job.process is not None:
                try:
                    arguments = Path(f'/proc/{job.process.pid}/cmdline').read_bytes().decode().split('\0')
                    directory = Path(arguments[arguments.index('-o') + 1])
                    for filename in ('output.ndjson', 'output.json'):
                        for output in directory.glob('*/' + filename):
                            if output.stat().st_size <= 10_000_000:
                                genuine_output = output.read_bytes()
                                genuine_name = filename
                except (OSError, ValueError):
                    pass
            await asyncio.sleep(.02)
        await job.task
        with tempfile.TemporaryDirectory(prefix="warden-bbot-attach-lab-") as directory:
            output = Path(directory) / "output.ndjson"
            # Preserve the actual BBOT output bytes before its private workspace
            # is removed. Reconstructed candidate JSON is not an attach proof.
            output.write_bytes(genuine_output)
            attached = Controller(Scope(["127.0.0.1/32"]), True)
            attached_view = await attached.attach_bbot(str(output), "http://127.0.0.1/")
            attached_job = attached.jobs[attached_view["id"]]
            for _ in range(30):
                if attached_job.candidates >= len(controller.candidates):
                    break
                await asyncio.sleep(0.1)
            attached_job.task.cancel()
            await asyncio.gather(attached_job.task, return_exceptions=True)
            attached_count = attached_job.candidates
            same_candidates = ({(row['kind'], row['value']) for row in attached.candidates}
                               == {(row['kind'], row['value']) for row in controller.candidates})
            await attached.close()
        report = {"state": job.state, "reason": job.reason,
                          "lines": job.lines, "candidates": job.candidates,
                          "dropped": job.dropped,
                          "kinds": sorted({row["kind"] for row in controller.candidates}),
                          "values": [row["value"] for row in controller.candidates][:10],
                          "http_hits": Fixture.hits,
                          "metered_requests": job.requests_sent,
                          "attached_candidates": attached_count,
                          'genuine_ndjson_bytes': len(genuine_output),
                          'genuine_output_name': genuine_name,
                          'genuine_ndjson_sha256': hashlib.sha256(genuine_output).hexdigest(),
                          'same_candidates': same_candidates,
                          "httpx_logs": [line for line in job.stderr if "httpx" in line.lower()][-10:],
                          "stderr_tail": list(job.stderr)[-4:]}
        path = Path(__file__).resolve().parents[1] / 'reports' / 'bbot_live_local.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report))
        await controller.close()
        return 0 if (job.state == "succeeded" and job.candidates and Fixture.hits and job.requests_sent
                     and genuine_output and same_candidates and attached_count == job.candidates) else 1
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
