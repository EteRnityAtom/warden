"""Fresh-review regression checks and optional browser capture for js-analyze."""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import importlib.util
import io
import json
import threading
from pathlib import Path

import pytest

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.js_analysis_bridge import (
    Scanner,
    _high_entropy_ok,
    analyze_javascript,
    main as bridge_main,
)

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def test_review_false_positives_and_duplicate_secrets_are_suppressed(tmp_path):
    assert _high_entropy_ok("123e4567-E89B-12d3-A456-426614174000") is False
    text = (
        f"var api_key='{AWS_KEY}'; var aws='{AWS_KEY}';"
        "var flags={featured:true, flagrant:false, feature_flag:true,"
        " featureNewDashboard:false, isFeatureEnabled:true};"
        "window.open(x); _.merge({}, y); Object.assign({}, z);"
        "el.innerHTML=location.hash;"
        "fetch('/api/v1/users/'+id+'?limit=10'); var prefix='/api/v1/users/';"
    )
    result = analyze_javascript(text, "https://lab.test/app.js")
    secret_kinds = [(row["kind"], row["sha256"]) for row in result["secrets"]]
    assert len(secret_kinds) == 1 and secret_kinds[0][0] == "aws_access_key_id"
    flag_names = {row["name"] for row in result["feature_flags"]}
    assert {"feature_flag", "featureNewDashboard", "isFeatureEnabled"} <= flag_names
    assert "featured" not in flag_names and "flagrant" not in flag_names
    sink_kinds = {row["kind"]: row["severity"] for row in result["sinks"]}
    assert sink_kinds["prototype_merge"] == "low"
    assert sink_kinds["window_open"] == "low"
    assert not any(row["kind"] == "prototype_merge" for row in analyze_javascript(
        "Object.assign({}, z); $.extend({}, z);", "https://lab.test/b.js")["sinks"])
    urls = {row["url"] for row in result["endpoints"]}
    assert "https://lab.test/api/v1/users/" not in urls  # prefix pruned
    assert any("/api/v1/users/" in url and "limit=10" in url for url in urls)

    low = analyze_javascript("_.merge({}, y); window.open(x);", "https://lab.test/a.js")
    assert any(row["kind"] == "prototype_merge" and row["severity"] == "low"
               for row in low["sinks"])
    scanner = Scanner("https://lab.test/", ["lab.test"], False, tmp_path)
    scanner._setup_store()
    scanner._merge(low, "https://lab.test/a.js")
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        scanner._emit(scanner._build_report())
    findings = [json.loads(line) for line in output.getvalue().splitlines() if line.strip()]
    names = [row["name"] for row in findings if row.get("type") == "FINDING"]
    assert not any("prototype_merge" in name or "window_open" in name for name in names)


def test_browser_options_are_adapter_visible_and_always_metered():
    adapter = registry.get("js-analyze")
    assert adapter is not None
    assert {"browser", "browser_wait", "no_browser_scroll"} <= set(adapter.spec.options)
    argv = adapter.build_cmd("https://lab.test/", {
        "allow_domains": "lab.test", "browser": True, "browser_wait": 5,
        "no_browser_scroll": True}, 5)
    assert "--browser" in argv
    assert argv[argv.index("--browser-wait") + 1] == "5"
    assert "--no-browser-scroll" in argv
    default_argv = adapter.build_cmd("https://lab.test/", {"allow_domains": "lab.test"}, 5)
    assert "--browser" not in default_argv
    assert "--browser-wait" not in default_argv

    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        options, command = controller._prepare(
            "js-analyze", "https://lab.test/", {"browser": True, "browser_wait": 0})
    finally:
        asyncio.run(controller.close())
    assert options["browser"] is True and options["no_subdomains"] is True
    assert "--browser" in command and "--browser-wait" in command
    assert controller._metered("js-analyze", {"browser": True})


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None,
                    reason="Playwright is not installed")
def test_optional_browser_mode_captures_scroll_loaded_chunk_and_blocks_scope(tmp_path, monkeypatch):
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)

    requested: list[str] = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]
    chars = ",".join(str(ord(character)) for character in "/lazy-runtime.js")
    html = f"""<!doctype html><html><body>
<script src="/bootstrap.js"></script>
<script>var inlineValue = "/api/v1/inline/browser-seen";</script>
</body></html>"""
    bootstrap = f"""
window.addEventListener('scroll', function () {{
  if (window.__wardenLoaded) return;
  window.__wardenLoaded = true;
  var script = document.createElement('script');
  script.src = String.fromCharCode({chars});
  document.head.appendChild(script);
  var image = new Image();
  image.src = 'http://localhost:{port}/out-of-scope.png';
  document.body.appendChild(image);
}});
document.body.style.minHeight = '3000px';
fetch('/api/v2/browser-seen?x=1');
"""
    lazy = ("function lazyRender(el){el.innerHTML=location.hash;}"
            "fetch('/api/v4/admin/browser-lazy?flag=1');")
    routes = {
        "/": ("text/html; charset=utf-8", html),
        "/bootstrap.js": ("application/javascript", bootstrap),
        "/lazy-runtime.js": ("application/javascript", lazy),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requested.append(self.path)
            item = routes.get(self.path)
            if item is None:
                self.send_response(404)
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
    output_dir = tmp_path / "js-analysis"
    stdout = io.StringIO()
    stderr = io.StringIO()
    target = f"http://127.0.0.1:{port}/"
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = bridge_main([
                "--target", target, "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--output-dir", str(output_dir), "--request-timeout", "15",
                "--no-beautify", "--no-sourcemaps", "--browser", "--browser-wait", "0",
            ])
        assert code == 0, stderr.getvalue()
    finally:
        server.shutdown()
        server.server_close()

    assert "/out-of-scope.png" not in requested
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    endpoints = {row["url"] for row in records if row.get("type") == "ENDPOINT"}
    assert f"{target}lazy-runtime.js" in endpoints
    assert f"{target}api/v4/admin/browser-lazy?flag=1" in endpoints
    assert f"{target}api/v1/inline/browser-seen" in endpoints
    assert not any("localhost" in url for url in endpoints)
    findings = [row for row in records if row.get("type") == "FINDING"]
    assert any("dangerous sink: inner_html" in row["name"] for row in findings)
    report_path = next(output_dir.rglob("report.json"))
    report = json.loads(report_path.read_text())
    assert report["capture"]["mode"] == "browser"
    assert report["capture"]["engine"] == "chromium"
    assert report["capture"]["requests"] >= 3
    assert any(asset["kind"] == "page" for asset in report["assets"])
    assert any(asset["url"] == f"{target}lazy-runtime.js" for asset in report["assets"])
    assert any("localhost" in row["url"] for row in report["skipped_out_of_scope"])
