#!/usr/bin/env python3
"""Real Nuclei POST -> metered evidence -> operator selection -> Repeater payload -> SQLite."""

import asyncio
import json
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.core import Controller, Scope
from warden.environment import configure_path

TEMPLATE = '''id: warden-capture-proof
info: {name: Warden evidence lab, author: warden, severity: info}
http:
  - method: POST
    path: ["{{BaseURL}}/public"]
    body: "evidence=fixture"
    matchers:
      - type: word
        words: ["captured-proof"]
'''


async def main():
    configure_path()
    hits = []

    async def origin(reader, writer):
        headers = await reader.readuntil(b"\r\n\r\n")
        length = next((int(line.split(b":", 1)[1]) for line in headers.split(b"\r\n")
                       if line.lower().startswith(b"content-length:")), 0)
        body = await reader.readexactly(length)
        hits.append((headers, body))
        response = b"captured-proof"
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(response)).encode()
                     + b"\r\nConnection: close\r\n\r\n" + response)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(origin, "127.0.0.1", 0)
    controller = Controller(Scope(["127.0.0.1"]), True)
    try:
        with tempfile.TemporaryDirectory(prefix="warden-capture-lab-") as directory:
            root = Path(directory)
            template = root / "fixture.yaml"
            template.write_text(TEMPLATE)
            target = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
            submitted = await controller.submit("nuclei", target, {"templates": str(template),
                "templates_approved": True, "capture_evidence": True, "timeout": 30})
            job = controller.jobs[submitted["id"]]
            await job.task
            records = controller.evidence.summaries(job.id)
            passed = False
            stored = 0
            if records and controller.candidates:
                controller.candidate_evidence(0, records[-1]["id"])
                handoff = controller.candidate_handoff(0)
                database = root / "snapshot.sqlite"
                controller.save(str(database))
                with closing(sqlite3.connect(database)) as db:
                    stored = db.execute("SELECT COUNT(*) FROM http_evidence").fetchone()[0]
                    verified = db.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
                passed = (job.state == "succeeded" and handoff["request"].startswith("POST /public HTTP/1.1")
                          and handoff["request"].endswith("evidence=fixture") and stored > 0 and verified == 0)
            print(json.dumps({"state": job.state, "candidates": job.candidates, "evidence_records": len(records),
                              "saved_records": stored, "origin_hits": len(hits), "passed": passed, "reason": job.reason}))
            return 0 if passed else 1
    finally:
        await controller.close()
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
