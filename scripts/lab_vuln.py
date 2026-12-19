#!/usr/bin/env python3
"""Deliberately vulnerable loopback lab.

Exists for one purpose: give the injection, parameter-discovery, XSS, CRLF,
GraphQL and TLS adapters a target that actually responds like a vulnerable app,
so "compatible" means the tool ran and its parser recognised a real hit rather
than merely starting up.

It binds 127.0.0.1 only. Nothing here is safe to expose; it concatenates SQL,
reflects input, echoes command markers and honours CRLF payloads on purpose.

    python3 scripts/lab_vuln.py --serve            # leave the lab running
    python3 scripts/lab_vuln.py --capture [tool]   # raw output for parser work
"""

from __future__ import annotations

import argparse
import http.server
import json
import re
import shutil
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

SEED = ("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);"
        "INSERT INTO items (name) VALUES ('laptop'), ('phone'), ('router');")

INDEX = b"""<html><body>
<a href="/search?q=laptop">search</a> <a href="/echo?q=hi">echo</a>
<a href="/render?q=hello">render</a>
<form action="/search" method="get"><input name="q"></form>
<form action="/cmd" method="get"><input name="ip"></form>
</body></html>"""

# A deliberately unescaped template tag, like a renderer that evaluates what a
# user types. Only integer arithmetic is evaluated: "{{7*7}}" renders 49, the
# same signal an SSTI scanner looks for. Nothing is executed by the host.
TEMPLATE_TAG = re.compile(r"\{\{\s*([^{}]{1,200}?)\s*\}\}")


def template_result(expression: str) -> str | None:
    """Evaluate a small integer expression, or None when it is not one."""
    import ast
    import operator

    operations = {ast.Add: operator.add, ast.Sub: operator.sub,
                  ast.Mult: operator.mul, ast.Div: operator.truediv,
                  ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -evaluate(node.operand)
        if isinstance(node, ast.BinOp) and type(node.op) in operations:
            right = evaluate(node.right)
            if right == 0 and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                raise ZeroDivisionError
            return operations[type(node.op)](evaluate(node.left), right)
        raise ValueError("not an integer expression")

    try:
        value = evaluate(ast.parse(expression.strip(), mode="eval"))
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError):
        return None
    return str(value)


def render_template(value: str) -> str:
    def replace(match: re.Match) -> str:
        result = template_result(match.group(1))
        return match.group(0) if result is None else result

    return TEMPLATE_TAG.sub(replace, value)


def shell_echo(argument: str) -> str:
    """Expand the harmless substitutions a command-injection detector sends.

    Arithmetic and nested ``$(echo ...)`` are evaluated with Python; no host
    command is ever executed by this fixture.
    """
    def arithmetic(match):
        left, operator, right = int(match[1]), match[2], int(match[3])
        return str({"+": left + right, "-": left - right, "*": left * right,
                    "/": left // right if right else 0}[operator])

    argument = re.sub(r"\$\(\((\d{1,9})\s*([+\-*/])\s*(\d{1,9})\)\)", arithmetic, argument)
    return re.sub(r"\$\(echo\s+([^()]*)\)", r"\1", argument)


class Lab(http.server.BaseHTTPRequestHandler):
    server_version = "WardenLab/1.0"
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            pass

    def _send(self, status: int, body: bytes, content_type="text/html",
              extra: dict[str, str] | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value.encode("latin-1", "replace").decode("latin-1"))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.body = self.rfile.read(length).decode("utf-8", "replace")
        self.do_GET()

    def do_GET(self):
        from urllib.parse import parse_qs, unquote, urlsplit

        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        value = (query.get("q") or query.get("ip") or query.get("url") or
                 query.get("next") or query.get("id") or [""])[0]
        path = parts.path

        if path == "/":
            return self._send(200, INDEX)
        if path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /admin\n", "text/plain")
        if path == "/403":
            return self._send(403, b"forbidden", "text/plain")
        if path in {"/admin", "/login", "/public", "/about", "/contact"}:
            return self._send(200, (INDEX + b"<!-- " + path.encode() + b" -->"))
        if path == "/echo":
            # Reflected XSS: the value is written back verbatim.
            return self._send(200, f"<html><body>you said: {value}</body></html>".encode())
        if path == "/crlf":
            # CRLF injection: the decoded value lands in a response header.
            injected = unquote(value)
            return self._send(200, b"ok", "text/plain", {"X-Next": injected})
        if path == "/cmd":
            # Command injection: emulate a shell that runs the appended command.
            # Only the harmless echo/printf forms a detector sends are answered;
            # nothing here is executed by the host.
            if any(token in value for token in (";", "|", "`", "$(")):
                output = ["uid=0(root) gid=0(root) groups=0(root)"]
                # Only real command separators split here; "$((...))" and
                # "$(echo ...)" are expanded by shell_echo instead.
                for segment in re.split(r"[;|`&]", value):
                    command = segment.strip()
                    if command.startswith(("echo ", "printf ")):
                        argument = command.split(" ", 1)[1].strip().strip("'\"")
                        output.append(shell_echo(argument))
                return self._send(200, ("\n".join(output) + "\n").encode())
            return self._send(200, b"ping: usage error\n")
        if path == "/graphql":
            payload = (query.get("query") or [""])[0]
            if "introspection" in payload.lower() or "__schema" in payload:
                return self._send(200, json.dumps({"data": {"__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "Query"}, {"name": "User"}]}}}).encode(),
                    "application/json", {"X-Powered-By": "Graphene"})
            # A Graphene-flavoured error is what graphw00f fingerprints.
            return self._send(400, json.dumps({"errors": [{
                "message": "Cannot query field 'x' on type 'Query'.",
                "locations": [{"line": 1, "column": 2}]}]}).encode(),
                "application/json", {"X-Powered-By": "Graphene"})
        if path == "/render":
            # Template injection: the tag is evaluated server-side, unescaped.
            body = ("<html><body><h1>render</h1><p>Hello, "
                    + render_template(value) + "</p></body></html>")
            return self._send(200, body.encode())
        if path == "/parameters":
            body = "<html><body>parameter lab"
            if "q" in query:
                body += "<div>result: " + query["q"][0] + "</div>"
            return self._send(200, (body + "</body></html>").encode())
        if path == "/sql":
            connection = sqlite3.connect(":memory:")
            try:
                connection.executescript(SEED)
                try:
                    rows = connection.execute(f"SELECT id, name FROM items WHERE id={value or '1'}").fetchall()
                except sqlite3.Error:
                    # Real MySQL deployments leak this banner on a broken statement;
                    # tools fingerprint the DBMS from it, so the mock must not look
                    # like SQLite if it is to exercise MySQL-oriented scanners.
                    return self._send(500, b"You have an error in your SQL syntax; check the manual "
                                           b"that corresponds to your MySQL server version for the "
                                           b"right syntax to use near ''' at line 1")
                return self._send(200, ("<html>" + "".join(f"<div>{row[1]}</div>" for row in rows)
                                       + "</html>").encode())
            finally:
                connection.close()
        if path == "/search":
            # Real, unparameterised SQL: a quote breaks the statement.
            connection = sqlite3.connect(":memory:")
            try:
                connection.executescript(SEED)
                try:
                    rows = connection.execute(
                        f"SELECT id, name FROM items WHERE name LIKE '%{value}%'").fetchall()
                except sqlite3.Error:
                    # A broken statement is normal while a scanner probes; answer
                    # with an empty page so the boolean differential is the signal.
                    return self._send(200, b"<html><body></body></html>")
                # Reflecting the query string is what parameter-discovery tools
                # detect: the same URL with and without a parameter differs.
                body = ("<html><body>" + "".join(f"<div>{row[1]}</div>" for row in rows)
                        + f"<footer>{parts.query}</footer></body></html>")
                return self._send(200, body.encode())
            finally:
                connection.close()
        return self._send(404, b"not found", "text/plain")

    def log_message(self, *args):
        pass


class LabWaf(Lab):
    """The same lab behind a Cloudflare-looking banner, so WAF detection has a hit."""

    server_version = "cloudflare"


class Threaded(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(tls_dir: Path | None = None, waf: bool = False,
          port: int = 0) -> tuple[Threaded, int]:
    server = Threaded(("127.0.0.1", port), LabWaf if waf else Lab)
    if tls_dir is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(tls_dir / "cert.pem"), str(tls_dir / "key.pem"))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def make_cert(directory: Path, sans: tuple[str, ...] = ()) -> Path | None:
    """Self-signed certificate for 127.0.0.1, with optional DNS SAN names."""
    if shutil.which("openssl") is None:
        return None
    cert, key = directory / "cert.pem", directory / "key.pem"
    command = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
               "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(cert)]
    if sans:
        command += ["-addext", "subjectAltName=" + ",".join("DNS:" + name for name in sans)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
    return directory if done.returncode == 0 and cert.is_file() else None


# Target per tool and a raw argv that is known to work; used only to capture
# real output for parser design. The adapters under test build their own argv.
CAPTURES = {
    "sqlmap": ("{base}/search?q=laptop", ["sqlmap", "-u", "{target}", "--batch", "--level", "1",
                                          "--risk", "1", "--smart", "--flush-session"]),
    "ghauri": ("{base}/search?q=laptop", ["ghauri", "-u", "{target}", "--batch", "--level", "1"]),
    "commix": ("{base}/cmd?ip=127.0.0.1", ["commix", "--url={target}", "--batch", "--level=1",
                                            "--ignore-stdin", "--technique=C", "--os-cmd=id"]),
    "dalfox": ("{base}/echo?q=hi", ["dalfox", "url", "{target}", "--silence", "--no-spinner"]),
    "crlfuzz": ("{base}/crlf?next=1", ["crlfuzz", "-u", "{target}", "-s"]),
    "arjun": ("{base}/search", ["arjun", "-u", "{target}", "-m", "GET"]),
    "wafw00f": ("{base}/", ["wafw00f", "{target}"]),
    "graphw00f": ("{base}/graphql", ["graphw00f", "-d", "-t", "{target}"]),
    "testssl": ("127.0.0.1:{tlsport}", ["testssl", "--quiet", "--color", "0", "-p", "-s",
                                        "{target}"]),
    "x8": ("{base}/search", ["x8", "-u", "{target}", "-w", "{wordlist}"]),
    "rustscan": ("127.0.0.1", ["rustscan", "-a", "127.0.0.1", "-p", "{port}",
                               "--greppable", "-b", "100"]),
}


def capture(base: str, port: int, tls: str | None, work: Path, name: str) -> dict:
    target, argv = CAPTURES[name]
    wordlist = work / "params.txt"
    wordlist.write_text("q\nid\nurl\nnext\n", encoding="utf-8")
    tlsport = (tls or "").rsplit(":", 1)[-1]
    resolved = [part.format(base=base, port=port, wordlist=str(wordlist),
                            tls=tls or base, tlsport=tlsport,
                            target=target.format(base=base, port=port, tlsport=tlsport,
                                                 tls=tls or base))
                for part in argv]
    try:
        done = subprocess.run(resolved, capture_output=True, text=True, timeout=180,
                              check=False)
        stdout, stderr, code = done.stdout, done.stderr, done.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        stdout, stderr, code = "", f"{type(exc).__name__}: {exc}", -1
    (work / f"{name}.out").write_text(stdout + "\n--stderr--\n" + stderr, encoding="utf-8")
    return {"tool": name, "rc": code, "stdout_lines": len(stdout.splitlines()),
            "stderr_lines": len(stderr.splitlines())}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--capture", nargs="*", default=None)
    args = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="warden-lab-"))
    certs = make_cert(work)
    server, port = serve()
    tls_server, tls_port = (serve(tls_dir=certs) if certs else (None, None))
    base = f"http://127.0.0.1:{port}"
    tls = f"https://127.0.0.1:{tls_port}" if tls_port else None
    print(f"lab: {base}  tls: {tls or 'none'}  work: {work}", flush=True)
    try:
        if args.serve:
            print("serving until interrupted", flush=True)
            threading.Event().wait()
        names = args.capture if args.capture is not None else []
        rows = [capture(base, port, tls, work, name) for name in names]
        print(json.dumps({"work": str(work), "rows": rows}, indent=2))
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        if tls_server is not None:
            tls_server.shutdown()
            tls_server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
