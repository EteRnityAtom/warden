#!/usr/bin/env python3
"""Loopback lab smoke check.

Starts a throwaway HTTP fixture on 127.0.0.1 and runs adapters against it with
an explicit scope of ``127.0.0.1/32`` and the authorization gate affirmed. No
third-party target is ever contacted: the only server involved is the one this
script starts, in the same process tree, and it is torn down afterwards.

    python3 scripts/smoke_lab.py [tool ...]

Each tool runs in its own fresh controller, because a smoke check refuses to
run on a controller that already holds jobs or candidates. Verdicts are written
to a temporary ``XDG_DATA_HOME`` so the operator's real Warden data directory
is never touched.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from warden.adapters.registry import ADAPTERS, SPEC_BY_NAME
from warden.core import Controller, Scope

DEFAULT_TOOLS = ("httpx", "ffuf", "katana")


class Fixture(http.server.BaseHTTPRequestHandler):
    """A tiny static site: / returns a link, /public also succeeds."""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in {"/", "/public", "/search", "/app.js"}:
            self.send_error(404)
            return
        if path == "/app.js":
            body = (b'const google_api = "AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";'
                    b' const endpoint = "/public";')
            content_type = "application/javascript"
        else:
            body = (b"<html><body><a href=\"/public\">ok</a>"
                    b"<script src=\"/app.js\"></script>"
                    b"<form action=\"/search\"></form></body></html>")
            content_type = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence the fixture
        pass


def start_fixture() -> tuple[socketserver.TCPServer, int]:
    server = socketserver.TCPServer(("127.0.0.1", 0), Fixture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def options_for(tool: str, wordlist: Path, templates: Path) -> dict:
    spec = SPEC_BY_NAME.get(tool)
    supported = spec.options if spec else ({"rate", "wordlist"} if tool == "ffuf" else
                                      {"rate"} if tool in {"subfinder", "httpx", "katana"} else
                                      {"templates"} if tool == "nuclei" else set())
    options = {"rate": 1, "timeout": 60, "stall_timeout": 30}
    if "threads" in supported:
        options["threads"] = 1
    if "wordlist" in supported:
        options["wordlist"] = str(wordlist)
    if tool == "nuclei":
        options.update(templates=str(templates), templates_approved=True)
    return options


TEMPLATE = """id: warden-lab-echo

info:
  name: Warden lab fixture reachability
  author: warden
  severity: info

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
"""


async def run(tools: tuple[str, ...]) -> int:
    from warden.environment import configure_path

    configure_path()
    server, port = start_fixture()
    target = f"http://127.0.0.1:{port}"
    failures = 0
    try:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.environ["XDG_DATA_HOME"] = str(root / "data")
            wordlist = root / "words.txt"
            wordlist.write_text("public\nsearch\n")
            templates = root / "templates"
            templates.mkdir()
            (templates / "lab.yaml").write_text(TEMPLATE, encoding="utf-8")
            print(f"fixture: {target}  scope: 127.0.0.1/32  authorization: affirmed")
            for tool in tools:
                adapter = ADAPTERS.get(tool)
                if adapter is None:
                    print(f"{tool:10s} SKIP  no adapter")
                    continue
                controller = Controller(Scope(["127.0.0.1/32"]), True,
                                        parallel=1, rate_cap=5, host_parallel=1)
                expected = {"ffuf": "endpoint", "nuclei": "finding_candidate",
                            "katana": "endpoint", "httpx": "endpoint",
                            "feroxbuster": "endpoint", "dirsearch": "endpoint",
                            "gobuster": "endpoint", "wfuzz": "endpoint",
                            "gospider": "endpoint", "hakrawler": "endpoint",
                            "linkfinder": "endpoint", "subjs": "endpoint",
                            "secretfinder": "finding_candidate",
                            "masscan": "service", "nmap": "service",
                            "rustscan": "service"}.get(tool, "asset")
                scan_target = ("127.0.0.1" if tool in {"masscan", "nmap", "rustscan"}
                               else target + "/app.js" if tool in {"linkfinder", "secretfinder"}
                               else target)
                options = options_for(tool, wordlist, templates)
                if tool in {"masscan", "nmap"}:
                    options["ports"] = str(port)
                try:
                    result = await adapter.smoke_test(
                        controller, scan_target, options, expected)
                except Exception as exc:  # noqa: BLE001 - report, do not abort the sweep
                    print(f"{tool:10s} ERROR {type(exc).__name__}: {exc}")
                    failures += 1
                    continue
                verdict = "PASS " if result["compatible"] else "FAIL "
                print(f"{tool:10s} {verdict} state={result['state']} "
                      f"expected={expected} produced={result['produced_expected_output']} "
                      f"metered_requests={result.get('requests_sent', 0)}")
                if not result["compatible"]:
                    job = controller.jobs.get(result["job"])
                    if job is not None:
                        print(f"           reason: {job.reason}  command: {job.command}")
                        if job.stderr:
                            print("           stderr: " + list(job.stderr)[-1][:300])
                        output = [event.get("line", "") for event in controller.events
                                  if event["kind"] == "output" and event.get("job") == job.id]
                        if output:
                            print("           stdout: " + repr(output[:2])[:500])
                        drops = [event.get("reason", "") for event in controller.events
                                 if event["kind"] == "candidate_dropped" and event.get("job") == job.id]
                        if drops:
                            print("           drops: " + repr(drops[:5]))
                    failures += 1
    finally:
        server.shutdown()
        server.server_close()
    print(json.dumps({"tools": list(tools), "failures": failures}))
    return 1 if failures else 0


if __name__ == "__main__":
    selected = tuple(sys.argv[1:]) or DEFAULT_TOOLS
    raise SystemExit(asyncio.run(run(selected)))
