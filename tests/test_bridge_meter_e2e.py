"""End-to-end scope and request-meter checks for built-in bridge adapters."""

from __future__ import annotations

import asyncio
import http.server
import threading

from warden.core import Controller, Scope


def test_framework_git_and_js_bridges_are_scope_pinned_and_metered(tmp_path):
    hits: list[tuple[str, str, str]] = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.path, self.headers.get("Host", ""), self.headers.get("User-Agent", "")))
            path = self.path.split("?", 1)[0]
            routes = {
                "/": ("text/html; charset=utf-8",
                      f"<html><head><title>Laravel App</title>"
                      f"<meta name='csrf-token' content='x'></head>"
                      f"<body><script src='/app.js'></script></body></html>"),
                "/app.js": ("application/javascript",
                            f"fetch('/api/v1/inside?x=1');"
                            f"fetch('http://localhost:{port}/outside.js');"),
                "/.env": ("text/plain", "APP_KEY=base64:FIXTURE_ONLY_VALUE\nAPP_ENV=production\n"),
                "/telescope": ("text/html", "<title>Laravel Telescope</title>"),
                "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
            }
            item = routes.get(path)
            if item is None:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            content_type, body = item
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{port}/"

    async def scenario():
        controller = Controller(Scope(["127.0.0.1/32"]), True)
        try:
            results = {}
            for tool, options in (
                ("framework-playbooks", {"framework": "laravel", "max_paths": 3,
                                         "request_timeout": 5}),
                ("git-dumper", {"request_timeout": 5}),
                ("js-analyze", {"no_sourcemaps": True, "no_beautify": True,
                                "request_timeout": 5}),
            ):
                hits.clear()
                submitted = await controller.submit(tool, target, options)
                job = controller.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
                assert job.state == "succeeded", (tool, job.reason)
                assert len(hits) > 0, tool
                assert not any("localhost" in " ".join(row) for row in hits), (tool, hits)
                assert not any("Warden-OSINT" in row[2] for row in hits), (tool, hits)
                assert job.requests_sent == len(hits), (tool, job.requests_sent, hits)
                assert controller.osint.stats["queued_total"] == 0, tool
                assert any(event["kind"] == "candidate" and event.get("tool") == tool
                           for event in controller.events)
                results[tool] = (job.requests_sent, [row[0] for row in hits])
            framework_paths = results["framework-playbooks"][1]
            assert "/.env" in framework_paths
            assert "/.git/HEAD" in results["git-dumper"][1]
            js_paths = results["js-analyze"][1]
            assert "/app.js" in js_paths and "/api/v1/inside?x=1" not in js_paths
            endpoints = {row["value"] for row in controller.candidates
                         if row["kind"] == "endpoint"}
            assert f"{target}api/v1/inside?x=1" in endpoints
            assert not any("outside.js" in value for value in endpoints)
        finally:
            await controller.close()

    try:
        asyncio.run(scenario())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
