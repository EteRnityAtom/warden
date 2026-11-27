#!/usr/bin/env python3
"""Real tools -> Warden HTTPS meter -> trusted loopback TLS fixture."""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.core import Controller, Scope
from warden.environment import configure_path
from warden.meter import Authority

TEMPLATE = '''id: warden-tls-fixture
info: {name: Warden TLS fixture, author: warden, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers:
      - type: status
        status: [200]
'''


async def main():
    configure_path()
    authority = await asyncio.to_thread(Authority)
    hits = []

    async def handle(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        hits.append(1)
        body = b'<html><title>Warden TLS fixture</title><a href="/public">public</a></html>'
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " +
                     str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=authority.context("127.0.0.1"))
    try:
        target = f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        wordlist, template = authority.root / "words.txt", authority.root / "fixture.yaml"
        wordlist.write_text("public\n")
        template.write_text(TEMPLATE)
        failures = 0
        for tool in sys.argv[1:] or ("httpx", "ffuf", "nuclei", "katana"):
            controller = Controller(Scope(["127.0.0.1/32"]), True)
            options = {"rate": 2, "timeout": 45, "upstream_ca": str(authority.bundle)}
            if tool == "ffuf":
                options["wordlist"] = str(wordlist)
            if tool == "nuclei":
                options.update(templates=str(template), templates_approved=True)
            before = len(hits)
            submitted = await controller.submit(tool, target, options)
            job = controller.jobs[submitted["id"]]
            await job.task
            count = len(hits) - before
            result = {"tool": tool, "state": job.state, "candidates": job.candidates,
                      "metered_requests": job.requests_sent, "origin_hits": count,
                      "reason": job.reason, "stderr": list(job.stderr)[-2:]}
            print(json.dumps(result), flush=True)
            if not (job.state == "succeeded" and job.candidates and job.requests_sent and count):
                failures += 1
            await controller.close()
        return 1 if failures else 0
    finally:
        server.close()
        await server.wait_closed()
        authority.temporary.cleanup()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
