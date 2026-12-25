#!/usr/bin/env python3
"""Real installed tools through daemon/CLI: source, URL-list, evidence and save."""

import hashlib
import http.server
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import unquote

from lab_check import cli, wait_for, wait_job
from smoke_http_evidence import TEMPLATE

from warden.environment import configure_path

ROOT = Path(__file__).resolve().parents[1]


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond(("<html>" + unquote(self.path) + "</html>").encode())

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.respond(b"captured-proof")

    def respond(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def main():
    configure_path()
    with tempfile.TemporaryDirectory(prefix="warden-ipc-proof-", dir="/dev/shm") as directory:
        work = Path(directory)
        socket = work / "warden.sock"
        scope = work / "scope.txt"
        scope.write_text("127.0.0.1/32\n")
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "WARDEN_AUTO_INSTALL": "0"}
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        with (work / "daemon.log").open("w+") as log:
            process = subprocess.Popen([sys.executable, "-m", "warden.cli", "--socket", str(socket),
                "daemon", "--scope", str(scope), "--authorized", "--no-auto-setup",
                "--rate-cap", "10", "--host-rate-cap", "5"],
                cwd=ROOT, env=env, stdout=log, stderr=log)

            def request(*args):
                code, reply = cli(socket, *args, env=env)
                if code or not reply.get("ok"):
                    raise AssertionError(f"CLI {args[0]} failed: {reply}")
                return reply["result"]

            try:
                assert wait_for(lambda: socket.exists() or process.poll() is not None, 60)
                assert process.poll() is None, "daemon failed before opening socket"
                request("status")
                source = work / "source"
                source.mkdir()
                token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # 36 chars, clearly fake
                fixture = source / "credentials.env"
                fixture.write_text('GITHUB_TOKEN="' + token + '"\n')
                original = hashlib.sha256(fixture.read_bytes()).hexdigest()
                source_results = []
                for tool in ("gitleaks", "trufflehog"):
                    job = request("run-source", tool, str(source), "--source-root", str(source), "--timeout", "45")
                    finished = wait_job(socket, job["id"], env, 60)
                    assert finished.get("state") == "succeeded" and finished["candidates"] > 0, finished
                    source_results.append({"tool": tool, "candidates": finished["candidates"]})
                assert hashlib.sha256(fixture.read_bytes()).hexdigest() == original

                urls = work / "urls.txt"
                urls.write_text(base + "/one?q=hello\n" + base + "/two?name=world\n")
                run = request("run-urls", "kxss", str(urls), "--rate", "5", "--timeout", "45")
                deadline = time.monotonic() + 65
                while time.monotonic() < deadline:
                    run = request("run-get", run["id"])
                    if run["state"] != "running":
                        break
                    time.sleep(0.3)
                assert run["state"] == "succeeded", run
                template = work / "fixture.yaml"
                template.write_text(TEMPLATE)
                job = request("run", "nuclei", base, "--templates", str(template),
                    "--templates-approved", "--capture-evidence", "--timeout", "30")
                finished = wait_job(socket, job["id"], env, 45)
                assert finished.get("state") == "succeeded", finished
                records = request("evidence-list", "--job", job["id"])
                candidates = request("candidates")["rows"]
                index = next(index for index, candidate in enumerate(candidates) if candidate["job"] == job["id"])
                request("candidate-evidence", str(index), records[-1]["id"])
                handoff = request("candidate-handoff", str(index))
                assert handoff["request"].startswith("POST /public HTTP/1.1")
                assert handoff["request"].endswith("evidence=fixture")
                assert token not in json.dumps(candidates) + json.dumps(request("events"))
                database = work / "snapshot.sqlite"
                request("save", str(database))
                with closing(sqlite3.connect(database)) as db:
                    assert db.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
                    assert db.execute("SELECT COUNT(*) FROM http_evidence").fetchone()[0] > 0
                status = request("status")
                print(json.dumps({"passed": True, "source_scanners": source_results,
                    "url_list_state": run["state"], "candidate_count": len(candidates),
                    "evidence_records": len(records), "metered_requests": status["request_meter"]["admitted"],
                    "snapshot_verified_findings": 0}), flush=True)
                return 0
            finally:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
