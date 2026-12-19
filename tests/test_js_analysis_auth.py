"""Optional logged-in JS capture headers never leak into reports."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import threading

from warden.js_analysis_bridge import main as bridge_main


def test_optional_session_headers_are_sent_and_redacted(tmp_path, monkeypatch):
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.setenv("WARDEN_JS_COOKIE", "session=topsecret-cookie")
    monkeypatch.setenv("WARDEN_JS_AUTHORIZATION", "Bearer topsecret-token")
    seen: list[dict] = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append({key.lower(): value for key, value in self.headers.items()})
            body = (b"<html><body><script>var ready = '/api/v1/logged-in';</script>"
                    b"</body></html>") if self.path == "/" else b""
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", "text/html" if body else "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    stdout, stderr = io.StringIO(), io.StringIO()
    output_dir = tmp_path / "js"
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = bridge_main(["--target", f"http://127.0.0.1:{port}/",
                                "--allow-domain", "127.0.0.1", "--no-subdomains",
                                "--output-dir", str(output_dir), "--request-timeout", "5"])
        assert code == 0, stderr.getvalue()
    finally:
        server.shutdown()
        server.server_close()
    assert seen and seen[0].get("cookie") == "session=topsecret-cookie"
    assert seen[0].get("authorization") == "Bearer topsecret-token"
    report = next(output_dir.rglob("report.json")).read_text()
    assert "topsecret-cookie" not in stdout.getvalue() + stderr.getvalue() + report
    assert "topsecret-token" not in stdout.getvalue() + stderr.getvalue() + report
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert any(row.get("url", "").endswith("/api/v1/logged-in") for row in records)
