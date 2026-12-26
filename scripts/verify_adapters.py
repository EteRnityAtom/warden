#!/usr/bin/env python3
"""P0 adapter verification sweep.

Runs every adapter's smoke test against a throwaway loopback fixture and records
the verdicts, so ``warden adapters`` flips each loopback-checkable tool from
``unverified`` to ``verified`` on real evidence (binary + parser fingerprint),
never on "it has an adapter".

    python3 scripts/verify_adapters.py                 # sweep + record to smoke.json
    python3 scripts/verify_adapters.py --dry-run       # sweep, do not record
    python3 scripts/verify_adapters.py --targets t.json --scope scope.txt --authorized

No third-party host is ever contacted by the built-in plan: the only servers are
a plain-HTTP and a self-signed-HTTPS fixture this process starts on 127.0.0.1 and
tears down afterwards, scoped to ``127.0.0.1/32`` with the gate affirmed. The
permutation generators (dnsgen, alterx) only read a seed host on stdin, so their
fixture is a private name and no server or resolver is needed. One page answers
403 with Cloudflare headers, so httpx-waf and wafw00f have a WAF to fingerprint;
another page changes shape for a known parameter, so arjun and x8 find one; a
third reflects an injected ``Set-Cookie`` line, so crlfuzz confirms a CRLF hit.

Tools that need a target a loopback fixture cannot be (a real DNS domain with
subdomains, a dangling CNAME, an archive-indexed host, a genuinely 403-protected
path, an injectable parameter) are reported ``needs-target`` - never failed -
unless the operator supplies one in a ``--targets`` JSON map::

    {"subfinder": {"target": "lab.example.com", "expected": "asset"},
     "subzy":     {"target": "takeover.lab.example.com", "expected": "finding_candidate"}}

Only the operator's own authorized lab targets belong in that file.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import http.server
import json
import socketserver
import ssl
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.environment import configure_path, data_root

# Loopback plan: tool -> (where, options, expected_kind). "where" picks the
# fixture target. Everything not listed here needs a real authorized target.
HTTP, HTTPS, JS, PORT, NAME, WAF = "http", "https", "js", "port", "name", "waf"
PARAM, CRLF = "param", "crlf"
PLAN: dict[str, tuple[str, dict, str]] = {
    "httpx": (HTTP, {}, "endpoint"),
    "katana": (HTTP, {}, "endpoint"),
    "whatweb": (HTTP, {}, "endpoint"),
    "ffuf": (HTTP, {"wordlist": True}, "endpoint"),
    "feroxbuster": (HTTP, {"wordlist": True, "threads": 1}, "endpoint"),
    "dirsearch": (HTTP, {"wordlist": True, "threads": 1}, "endpoint"),
    "gobuster": (HTTP, {"wordlist": True, "threads": 1}, "endpoint"),
    "wfuzz": (HTTP, {"wordlist": True, "threads": 1}, "endpoint"),
    # Parameter discovery needs a page that changes only for a real parameter.
    "arjun": (PARAM, {"wordlist": True}, "endpoint"),
    "x8": (PARAM, {"wordlist": True, "threads": 1}, "endpoint"),
    # A page that echoes an injected Set-Cookie line confirms a CRLF hit.
    "crlfuzz": (CRLF, {}, "finding_candidate"),
    "wafw00f": (WAF, {}, "endpoint"),
    "gospider": (HTTP, {"threads": 1}, "endpoint"),
    "deep-crawler": (HTTP, {}, "endpoint"),
    # Generators print permutations of the seed host; they contact nothing.
    "dnsgen": (NAME, {}, "asset"),
    "alterx": (NAME, {}, "asset"),
    # A 403 page with Cloudflare headers is what httpx-waf fingerprints.
    "httpx-waf": (WAF, {}, "endpoint"),
    "tracking-relations": (HTTP, {}, "endpoint"),
    "hakrawler": (HTTP, {}, "endpoint"),
    "subjs": (HTTP, {}, "endpoint"),
    "linkfinder": (JS, {}, "endpoint"),
    "secretfinder": (JS, {}, "finding_candidate"),
    "nuclei": (HTTP, {"templates": True}, "finding_candidate"),
    "tlsx": (HTTPS, {}, "asset"),
    "sslyze": (HTTPS, {}, "service"),
    "sslscan": (HTTPS, {}, "service"),
    "testssl": (HTTPS, {}, "service"),
    "naabu": (PORT, {"ports": True}, "service"),
    "nmap": (PORT, {"ports": True}, "service"),
    "rustscan": (PORT, {"ports": True}, "service"),
}

# Why a tool is not in the loopback plan, shown in the report so the gap is legible.
NEEDS_TARGET_REASON = {
    "subfinder": "passive source API; needs a real domain",
    "kxss": "URL-list positive fixture is in scripts/smoke_url_jobs.py",
    "assetfinder": "passive source API; needs a real domain",
    "amass": "DNS enumeration; needs a real domain",
    "dnsx": "DNS resolution; needs a resolvable domain",
    "puredns": "DNS brute force; needs a real domain and resolvers",
    "shuffledns": "DNS brute force; needs a real domain and resolvers",
    "asnmap": "ASN lookup; needs a real domain or ASN",
    "gau": "archive query; the loopback archive in scripts/smoke_gau_loopback.py records its card",
    "waybackurls": "archive query; needs an archive-indexed host",
    "waymore": "archive query; needs an archive-indexed host",
    "urlfinder": "archive query; needs an archive-indexed host",
    "cloud_enum": "cloud asset discovery; needs a real keyword",
    "subzy": "proxy-required HTTP/TLS and redirect checks: scripts/smoke_subzy.py; takeover needs a reviewed lab host",
    "sqlmap": "injection; needs an injectable lab parameter",
    "ghauri": "injection; needs an injectable lab parameter",
    "commix": "command injection; needs an injectable lab parameter",
    "dalfox": "reflected XSS; needs a reflecting lab parameter",
    "paramspider": "archive param mining; needs an indexed host",
    "graphw00f": "GraphQL fingerprint; needs a GraphQL endpoint",
    "kiterunner": "API route brute; needs a .kite wordlist and API host",
    "interactsh-client": "OOB collector; registers a callback, nothing to assert on loopback",
    "nomore403": "403 bypass; needs a genuinely 403-protected lab path (a 200 fixture yields no bypass)",
    "smuggler": "HTTP request smuggling; needs a desync-vulnerable lab endpoint",
    "masscan": "SYN scanner finds nothing on the WSL loopback interface; needs a real target (nmap covers loopback ports)",
    "testssl": "too slow for a loopback smoke budget; tlsx/sslyze/sslscan already verify TLS on loopback",
    "cero": "TLS SAN scrape; needs a host whose cert carries domain SANs (the loopback cert has only an IP SAN, which -d strips)",
    "ctfr": "passive CT-log query; needs a real domain with Certificate Transparency entries",
}


class _Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/waf":
            self._blocked()
            return
        if path.startswith("/crlf"):
            # crlfuzz appends its payload to the path, so this is a prefix match.
            self._crlf()
            return
        if path == "/param":
            self._param()
            return
        if path not in {"/", "/public", "/search", "/app.js"}:
            self.send_error(404)
            return
        if path == "/app.js":
            body = (b'const google_api="AIzaSyA0000000000000000000000000000000000";'
                    b'const endpoint="/public";')
            ctype = "application/javascript"
        elif path == "/":
            # Keep the root body distinct from /public and /search so dirsearch
            # does not treat those pages as wildcard copies of the root.
            # The tracking IDs give tracking-relations real values to extract.
            body = (b'<html><body><a href="/public">ok</a>'
                    b'<script src="/app.js"></script>'
                    b'<script>var ua="UA-123456-1",gtm="GTM-LAB123";'
                    b"fbq('init','123456789012345');</script>"
                    b'<form action="/search"></form></body></html>')
            ctype = "text/html"
        else:
            body = (b'<html><body><a href="/public">ok</a>'
                    b'<form action="/search"></form></body></html>')
            ctype = "text/html"
        self._reply(body, ctype=ctype)

    def _reply(self, body: bytes, status: int = 200, ctype: str = "text/html",
               headers: tuple[tuple[str, str], ...] = ()) -> None:
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _param(self):
        """Change shape for a real parameter only, as arjun and x8 expect."""
        names = {part.split("=", 1)[0] for part in self.path.partition("?")[2].split("&")}
        body = (b"<html><body>" + b"<p>accepted parameter block</p>" * 80 + b"</body></html>"
                if names & {"public", "search"} else b"<html><body>plain page</body></html>")
        self._reply(body)

    def _crlf(self):
        """Echo an injected Set-Cookie line, so crlfuzz sees a confirmed hit."""
        echoed = (("Set-Cookie", "param=crlfuzz"),) if "set-cookie:param=crlfuzz" in self.path.lower() else ()
        self._reply(b"<html>crlf</html>", headers=echoed)

    def _blocked(self):
        """A 403 page shaped like a Cloudflare block, for the WAF probes."""
        self._reply(b"<html><head><title>Blocked</title></head><body>denied</body></html>",
                    status=403, headers=(("Server", "cloudflare"), ("cf-ray", "8a1b2c3d4e5f6a7b-LHR")))

    def log_message(self, *args):
        pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # TLS probes deliberately abort connections while checking protocols.
        if not isinstance(sys.exception(), (ConnectionResetError, BrokenPipeError, ssl.SSLError)):
            super().handle_error(request, client_address)


def _self_signed(directory: Path) -> Path | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    pem = directory / "fixture.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()) +
                    cert.public_bytes(serialization.Encoding.PEM))
    return pem


def _start(handler, pem: Path | None):
    server = _Server(("127.0.0.1", 0), handler)
    if pem is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(pem))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def _options(tool: str, extra: dict, lab: Path, slow: bool) -> dict:
    # The plan declares what a tool needs; apply it directly so MVP adapters
    # (ffuf/nuclei) that carry no ToolSpec still receive their wordlist/templates.
    options = {"rate": 1, "timeout": 240 if slow else 90,
               "stall_timeout": 120 if slow else 45}
    if extra.get("threads"):
        options["threads"] = 1
    if extra.get("wordlist"):
        options["wordlist"] = str(lab / "words.txt")
    if tool == "nuclei":
        options.update(templates=str(lab / "templates"), templates_approved=True)
    if tool == "deep-crawler":
        # The bridge stays silent until the crawler exits, so the job budget
        # must exceed the one-minute crawl. The stall default follows
        # max_runtime (core.py), so it needs no override. Skip the crawler's
        # 146-name parameter phase: it is bounded only by rate, not max_runtime.
        options.update(timeout=240, max_runtime=1, max_urls=200,
                       no_passive=True, no_subdomains=True, no_params=True, threads=1)
    if tool == "whatweb":
        # Heavy aggression 4 adds many requests; at the smoke sweep's 1 req/s
        # meter, stealthy aggression 1 with one worker fits the loopback budget.
        options.update(aggression="1", threads=1)
    return options


_TEMPLATE = ("id: warden-lab-echo\ninfo:\n  name: lab\n  author: warden\n  severity: info\n"
             "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n"
             "      - type: status\n        status:\n          - 200\n")


async def run(record: bool, targets: dict, external_scope: Scope | None = None, *, native_mode=False) -> int:
    configure_path()
    from warden.core import Rejected
    for name, supplied in targets.items():
        if (name not in registry.names() or not isinstance(supplied, dict) or
                set(supplied) - {"target", "expected", "options"} or "target" not in supplied or
                not isinstance(supplied.get("options", {}), dict) or
                supplied.get("expected", "asset") not in {"asset", "endpoint", "service", "finding_candidate"}):
            raise Rejected("invalid external adapter target binding")
        if external_scope is None or not external_scope.allows(supplied["target"]):
            raise Rejected("external adapter target is outside the explicitly authorized scope")
    rows, results = [], []
    with tempfile.TemporaryDirectory() as directory:
        lab = Path(directory)
        (lab / "words.txt").write_text("public\nsearch\n")
        (lab / "templates").mkdir()
        (lab / "templates" / "lab.yaml").write_text(_TEMPLATE, encoding="utf-8")
        pem = _self_signed(lab)
        http_server, http_port = _start(_Fixture, None)
        tls = _start(_Fixture, pem) if pem is not None else (None, None)
        tls_server, tls_port = tls
        base = {HTTP: f"http://127.0.0.1:{http_port}",
                PARAM: f"http://127.0.0.1:{http_port}/param",
                CRLF: f"http://127.0.0.1:{http_port}/crlf",
                JS: f"http://127.0.0.1:{http_port}/app.js",
                HTTPS: f"https://127.0.0.1:{tls_port}" if tls_port else None,
                PORT: "127.0.0.1",
                NAME: "lab.test",
                WAF: f"http://127.0.0.1:{http_port}/waf"}
        try:
            for name in registry.names():
                adapter = registry.get(name)
                blocked = getattr(getattr(adapter, "spec", None), "blocked_reason", "")
                if blocked and not native_mode:
                    rows.append((name, "BLOCKED", blocked))
                    continue
                plan = PLAN.get(name)
                supplied = targets.get(name)
                if supplied is None and plan is None:
                    rows.append((name, "NEEDS-TARGET",
                                 NEEDS_TARGET_REASON.get(name, "no loopback fixture fits")))
                    continue
                if supplied is not None:
                    target = supplied["target"]
                    expected = supplied.get("expected", "asset")
                    options = {"rate": 1, "timeout": 90, "stall_timeout": 45,
                               **supplied.get("options", {})}
                else:
                    where, extra, expected = plan
                    target = base.get(where)
                    if target is None:
                        rows.append((name, "SKIP", "TLS fixture unavailable (cryptography missing)"))
                        continue
                    options = _options(name, extra, lab, slow=where in (HTTPS, PORT))
                    if where == PORT and extra.get("ports"):
                        options["ports"] = str(http_port)
                if supplied is not None and external_scope is None:
                    raise ValueError("external smoke targets require explicit scope and authorization")
                rules = ["127.0.0.1/32"]
                if supplied is None and where == NAME:
                    # The generators write permutations of the seed, so the
                    # wildcard keeps their subdomains in scope. No lookup runs.
                    rules = ["lab.test", "*.lab.test"]
                scope = Scope(rules) if supplied is None else external_scope
                controller = Controller(scope, True, parallel=1, rate_cap=5, host_parallel=1, native_mode=native_mode)
                try:
                    result = await adapter.smoke_test(controller, target, options, expected)
                except Exception as exc:  # noqa: BLE001 - report, never abort the sweep
                    rows.append((name, "ERROR", f"{type(exc).__name__}: {exc}"))
                    continue
                finally:
                    await controller.close()
                result["expected_kind"] = expected
                result['scenario'] = 'native-loopback' if native_mode else 'metered-loopback'
                results.append(result)
                verdict = "PASS" if result["compatible"] else "FAIL"
                detail = (f"state={result['state']} produced={result['produced_expected_output']}"
                          f" metered={result.get('requests_sent', 0)}")
                if verdict == "FAIL":
                    job = controller.jobs.get(result["job"])
                    if job is not None and job.reason:
                        detail += f" reason={job.reason[:80]}"
                rows.append((name, verdict, detail))
        finally:
            http_server.shutdown(); http_server.server_close()
            if tls_server is not None:
                tls_server.shutdown(); tls_server.server_close()

    recorded = False
    if record and results:
        registry.record_smoke(data_root() / "smoke.json", results)
        recorded = True

    width = max(len(name) for name, _v, _d in rows) if rows else 10
    counts: dict[str, int] = {}
    for name, verdict, detail in rows:
        counts[verdict] = counts.get(verdict, 0) + 1
        print(f"{name:<{width}}  {verdict:<12} {detail}")
    report = ROOT / "reports" / ("native_loopback_adapter_matrix.json" if native_mode else "loopback_adapter_matrix.json")
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({"counts": counts, "rows": rows, "results": results,
                                  "recorded": recorded}, indent=2) + "\n", encoding="utf-8")
    print("-" * (width + 20))
    print("summary: " + "  ".join(f"{verdict}={count}" for verdict, count in sorted(counts.items())))
    print(f"recorded to {data_root() / 'smoke.json'}" if recorded else
          "not recorded (dry run or nothing to record)")
    return 1 if counts.get("FAIL") or counts.get("ERROR") else 0


def _scope_rule(target: str) -> str:
    from warden.core import host_of
    return host_of(target)


def main() -> int:
    parser = argparse.ArgumentParser(description="Smoke-verify every Warden adapter.")
    parser.add_argument("--dry-run", action="store_true", help="do not record verdicts")
    parser.add_argument('--native', action='store_true', help='verify the public native execution mode without a forced HTTP meter')
    parser.add_argument("--targets", type=Path, help="JSON map of real authorized lab targets")
    parser.add_argument("--scope", type=Path, help="explicit authorized scope for external targets")
    parser.add_argument("--authorized", action="store_true")
    args = parser.parse_args()
    targets = {}
    if args.targets is not None:
        if args.scope is None or not args.authorized:
            raise SystemExit("--targets requires --scope and --authorized; scope is never inferred")
        if args.targets.stat().st_size > 1_000_000:
            raise SystemExit("target map exceeds 1 MB")
        with args.targets.open("r", encoding="utf-8") as stream:
            content = stream.read(1_000_001)
        if len(content) > 1_000_000:
            raise SystemExit("target map grew beyond 1 MB")
        targets = json.loads(content)
        if not isinstance(targets, dict):
            raise SystemExit("--targets must be a JSON object of {tool: {target, expected, options}}")
    from warden.daemon import load_scope_file
    scope = load_scope_file(args.scope) if args.targets is not None else None
    return asyncio.run(run(record=not args.dry_run, targets=targets, external_scope=scope, native_mode=args.native))


if __name__ == "__main__":
    raise SystemExit(main())
