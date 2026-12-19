#!/usr/bin/env python3
"""Adapter compatibility matrix: run every adapter that a loopback lab can
honestly exercise, record each verdict, and report the rest as blocked with a
precise reason.

Rules this script keeps:
  * only 127.0.0.1 fixtures are contacted; nothing external is probed;
  * a tool is recorded ``verified`` only when its own parser produced the
    expected candidate kind (that is what ``Controller.smoke`` records);
  * a tool that cannot be exercised locally is *not* recorded at all and is
    listed as blocked, never as a pass.

    python3 scripts/smoke_matrix.py [tool ...]
"""

from __future__ import annotations

import asyncio
import http.server
import json
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from warden.adapters.registry import ADAPTERS
from warden.core import Controller, Scope

# Tools a loopback fixture cannot satisfy honestly. The reason is reported, and
# no verdict is recorded: "blocked" is not "verified".
BLOCKED = {
    "subfinder": "needs third-party passive-DNS sources",
    "amass": "needs third-party passive-DNS sources",
    "asnmap": "queries the ASNmap API",
    "urlfinder": "queries URLScan/Common Crawl APIs",
    "waymore": "queries the Wayback Machine and other archives",
    "interactsh-client": "needs an out-of-band interaction server",
    "cloud_enum": "scope gate rejects provider-derived probes by design",
    "dnsgen": "permutation needs a real DNS zone to be meaningful",
    "alterx": "permutation needs a real DNS zone to be meaningful",
    "puredns": "needs a resolver plus a wildcard-capable zone",
    "shuffledns": "needs a resolver plus a wildcard-capable zone",
    "tlsx": "needs a real certificate on a bare host target",
    # Evidence: one-port loopback SYN scan exceeded 60 s on this image, so a verdict
    # here would measure the host's raw-socket behaviour, not the adapter.
    "masscan": "raw-socket scan hangs on this WSL image (60 s on a single port)",
    # The tool decodes its own protobuf .kite format: a text wordlist fails with
    # "failed to decode kite file ... illegal wireType" and no .kite asset ships here.
    "kiterunner": "needs a .kite routes wordlist; text wordlists are refused by the tool",
    # Measured on a loopback TLS fixture: testssl stalled past 75 s with --fast,
    # -p alone and -p -s alike, so a verdict here would measure the host.
    "testssl": "TLS sweep stalls on a loopback fixture regardless of --fast/-p",
    # A static, non-vulnerable fixture can only ever yield a negative result, so a
    # verdict here would measure the fixture instead of the adapter. These need
    # the deliberately vulnerable lab: python3 scripts/lab_matrix.py --record.
    "arjun": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "commix": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "crlfuzz": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "dalfox": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "ghauri": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "graphw00f": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "sqlmap": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
    "wafw00f": "needs the vulnerable lab (scripts/lab_matrix.py --record)",
}

HTTP_TOOLS = {
    "arjun", "commix", "crlfuzz", "dalfox", "dirsearch", "feroxbuster", "ghauri",
    "gobuster", "gospider", "graphw00f", "hakrawler", "kiterunner", "linkfinder",
    "secretfinder", "sqlmap", "subjs", "wafw00f", "wfuzz", "x8",
    "httpx", "katana", "nuclei", "ffuf", "testssl", "sslscan", "sslyze",
}
PARAM_TOOLS = {"sqlmap", "ghauri", "dalfox", "commix", "crlfuzz", "x8", "arjun"}
JS_TOOLS = {"linkfinder", "secretfinder"}
HOST_TOOLS = {"masscan", "nmap", "rustscan"}
TLS_TOOLS = {"testssl", "sslscan", "sslyze"}
SERVICE_TOOLS = {"masscan", "nmap", "rustscan"}
# Honour the tool's own working pace: full-port rustscan and sqlmap need longer
# than a fixture-sized budget, and cutting them short would fake a verdict.
TIMEOUTS = {"rustscan": 240, "masscan": 60, "nmap": 90, "sqlmap": 90,
            "commix": 60, "ghauri": 60, "wfuzz": 60, "feroxbuster": 60}

FINDING_TOOLS = {"nuclei", "secretfinder", "dalfox", "sqlmap", "ghauri", "commix", "crlfuzz"}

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

JS_BODY = (b'const google_api = "AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";'
           b' const aws = "AKIAIOSFODNN7EXAMPLE";'
           b' const endpoint = "/public";')


class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/app.js":
            body, content_type = JS_BODY, "application/javascript"
        elif path == "/":
            # Keep the root body distinct from /public and /search: dirsearch
            # drops 200 responses that match the target root as wildcard noise.
            body = b"<html><body>home</body></html>"
            content_type = "text/html"
        elif path in {"/public", "/search", "/login", "/admin"}:
            body = (b"<html><body><a href=\"/public\">ok</a>"
                    b"<script src=\"/app.js\"></script>"
                    b"<form action=\"/search\" method=\"get\">"
                    b"<input name=\"q\"></form></body></html>")
            content_type = "text/html"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class FixtureServer(socketserver.ThreadingTCPServer):
    # HTTP clients that begin with a TLS probe (httpx does) hold their connection
    # briefly; a single-threaded server would block every later request and turn a
    # working adapter into a wall-clock timeout.
    daemon_threads = True
    allow_reuse_address = True


def serve(port: int = 0, tls: Path | None = None) -> tuple[socketserver.TCPServer, int]:
    server = FixtureServer(("127.0.0.1", port), Fixture)
    if tls is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(tls / "cert.pem"), keyfile=str(tls / "key.pem"))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def make_cert(directory: Path) -> Path | None:
    if shutil.which("openssl") is None:
        return None
    cert, key = directory / "cert.pem", directory / "key.pem"
    result = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(cert)],
        capture_output=True, text=True, timeout=120, check=False)
    return directory if result.returncode == 0 and cert.is_file() else None


def plan_for(tool: str, http_url: str, param_url: str, tls_url: str | None) -> dict | None:
    """Target, expected kind and options for one adapter, or None when blocked."""
    if tool in BLOCKED:
        return None
    if tool in TLS_TOOLS:
        if tls_url is None:
            return None
        # Both TLS adapters now parse the scanned endpoint, which is a service.
        return {"target": tls_url, "expected": "service", "options": {}}
    if tool in HOST_TOOLS:
        return {"target": "127.0.0.1", "expected": "service", "options": {}}
    if tool in PARAM_TOOLS:
        return {"target": param_url, "expected": ("finding_candidate" if tool in FINDING_TOOLS
                                                  else "endpoint"), "options": {}}
    if tool in JS_TOOLS:
        return {"target": http_url + "/app.js",
                "expected": ("finding_candidate" if tool == "secretfinder" else "endpoint"),
                "options": {}}
    if tool in HTTP_TOOLS:
        return {"target": http_url, "expected": ("finding_candidate" if tool in FINDING_TOOLS
                                                 else "endpoint"), "options": {}}
    return None


async def main(tools: list[str]) -> int:
    from warden.environment import configure_path

    configure_path()
    server, port = serve()
    base = f"http://127.0.0.1:{port}"
    temporary = tempfile.TemporaryDirectory(prefix="warden-matrix-")
    work = Path(temporary.name)
    certs = make_cert(work)
    tls_server, tls_port = serve(tls=certs) if certs else (None, None)
    tls_url = f"https://127.0.0.1:{tls_port}" if tls_port else None
    # Do not redirect XDG_DATA_HOME here: Controller.smoke records each verdict in
    # <data_root>/smoke.json, and this sweep exists to refresh those verdicts for
    # `warden adapters`. Pointing the data root at the scratch dir would discard
    # every pass as soon as the run ended.
    wordlist = work / "words.txt"
    # No sensitive paths here: the framework rejects wordlists containing them
    # unless the operator approves, and that guard is not what is under test.
    wordlist.write_text("public\nsearch\nabout\ncontact\n", encoding="utf-8")
    templates = work / "templates"
    templates.mkdir()
    (templates / "lab.yaml").write_text(TEMPLATE, encoding="utf-8")

    rows: dict[str, dict] = {}
    selected = tools or sorted(ADAPTERS)
    print(f"fixture: {base}  tls: {tls_url or 'none'}  scope: 127.0.0.1/32")
    try:
        for tool in selected:
            adapter = ADAPTERS.get(tool)
            if adapter is None:
                rows[tool] = {"verdict": "no-adapter"}
                continue
            spec = getattr(adapter, "spec", None)
            if spec is not None and spec.blocked_reason:
                rows[tool] = {"verdict": "blocked", "reason": spec.blocked_reason}
                print(f"{tool:18s} BLOCKED {spec.blocked_reason}")
                continue
            supported = set(spec.options) if spec else set()
            plan = plan_for(tool, base, base + "/search?q=1", tls_url)
            if plan is None:
                rows[tool] = {"verdict": "blocked", "reason": BLOCKED.get(tool, "no loopback plan")}
                print(f"{tool:18s} BLOCKED {rows[tool]['reason']}")
                continue
            budget = TIMEOUTS.get(tool, 45)
            options: dict = {"timeout": budget, "rate": 1}
            if "threads" in supported:
                options["threads"] = 1
            if "wordlist" in supported:
                options["wordlist"] = str(wordlist)
            if "ports" in supported:
                options["ports"] = str(port)
            if tool == "ffuf":
                options["wordlist"] = str(wordlist)
            if tool == "nuclei":
                options.update(templates=str(templates), templates_approved=True)
            controller = Controller(Scope(["127.0.0.1/32"]), True)
            try:
                result = await asyncio.wait_for(
                    controller.smoke(tool, plan["target"], options, plan["expected"]),
                    budget + 60)
            except Exception as exc:  # noqa: BLE001 - one tool never stops the sweep
                rows[tool] = {"verdict": "error", "detail": f"{type(exc).__name__}: {exc}"}
                print(f"{tool:18s} ERROR  {rows[tool]['detail'][:160]}")
                continue
            finally:
                await controller.close()
            job = controller.jobs.get(result.get("job"))
            detail = {"state": result.get("state"), "expected": plan["expected"],
                      "produced": result.get("produced_expected_output")}
            if job is not None and not result.get("compatible"):
                detail.update(reason=job.reason, command=" ".join(job.command)[:200])
                if job.stderr:
                    detail["stderr"] = list(job.stderr)[-1][:200]
            rows[tool] = {"verdict": "verified" if result.get("compatible") else "failed",
                          **detail}
            print(f"{tool:18s} {rows[tool]['verdict'].upper():9s} "
                  f"state={detail['state']} produced={detail['produced']}"
                  + ("" if result.get("compatible") else f"  reason={detail.get('reason')}"))
    finally:
        server.shutdown()
        server.server_close()
        if tls_server is not None:
            tls_server.shutdown()
            tls_server.server_close()
        # Controller.smoke already recorded every verdict in smoke.json; the file
        # below is the human-readable matrix for this run.
        summary = {verdict: sorted(t for t, r in rows.items() if r["verdict"] == verdict)
                   for verdict in ("verified", "failed", "blocked", "error", "no-adapter")}
        report = {"fixture": base, "tls": tls_url, "summary": summary, "rows": rows}
        (ROOT / "reports").mkdir(exist_ok=True)
        (ROOT / "reports" / "adapter_matrix.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({k: len(v) for k, v in summary.items()}))
        print("verified:", ", ".join(summary["verified"]) or "-")
        print("failed:  ", ", ".join(summary["failed"]) or "-")
        temporary.cleanup()
    return 1 if any(row["verdict"] in {"failed", "error", "no-adapter"} for row in rows.values()) else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main(sys.argv[1:])))
