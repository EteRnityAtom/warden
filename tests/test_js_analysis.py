"""End-to-end checks for the scope-gated js-analyze adapter and workflow stages."""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import io
import json
import shutil
import threading
from pathlib import Path

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.js_analysis_bridge import analyze_javascript, main as bridge_main
from warden.pipelines import validate
from warden.workflow_archetypes import list_archetypes

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
STRIPE_KEY = "sk_live_1234567890abcdefghij"
HIGH_ENTROPY = "Qm9ndXNBUEZuZ2h0U2VjcmV0S2V5MTIzNDU2Nzg5MA=="


def _fixture(port: int) -> dict[str, tuple[str, str]]:
    html = f"""<!doctype html><html><head>
<script src="/static/app.js"></script>
<script src="http://localhost:{port}/out-of-scope.js"></script>
</head><body>
<script>
// TODO: remove admin debug endpoint before release
const inline = fetch('/api/v2/internal/admin/stats?debug=1');
</script>
</body></html>"""
    app_js = (
        "/*! jQuery v3.4.1 | (c) jQuery Foundation */"
        "window.__NEXT_DATA__={};"
        "var flag={feature_new_dashboard:true};"
        "function render(el){el.innerHTML=location.hash;eval(userInput);}"
        f"fetch('/api/v1/users/'+userId+'?limit=10',{{method:'POST'}});"
        f"var token='{AWS_KEY}';"
        f"var stripe='{STRIPE_KEY}';"
        f"var entropy='{HIGH_ENTROPY}';"
        "import('./lazy.chunk.js');"
        "//# sourceMappingURL=app.js.map"
    )
    lazy_js = "fetch('/api/v3/admin/secret-admin?token=abc&page=2');"
    source_map = json.dumps({
        "version": 3,
        "sources": ["src/app.js"],
        "sourcesContent": [
            "// FIXME internal admin debug\n"
            "var cfg={admin_feature:true};\n"
            "fetch('/api/v1/legacy?key=1');\n"
        ],
    })
    return {
        "/": ("text/html; charset=utf-8", html),
        "/static/app.js": ("application/javascript", app_js),
        "/static/app.js.map": ("application/json", source_map),
        "/static/lazy.chunk.js": ("application/javascript", lazy_js),
    }


def _serve(fixture, requested: list[str]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    routes = fixture(server.server_address[1])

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
    return server


def test_analyze_javascript_classifies_known_regex_and_high_entropy_without_values():
    text = (
        f"var key='{AWS_KEY}'; var stripe='{STRIPE_KEY}'; var random='{HIGH_ENTROPY}';"
        "// TODO admin debug\n"
        "el.innerHTML=location.hash; eval(x);"
        "fetch('/api/v1/users/'+id+'?limit=10');"
        "var flag={feature_beta:true};"
    )
    result = analyze_javascript(text, "https://lab.test/static/app.js")
    classes = {(row["kind"], row["secret_class"]) for row in result["secrets"]}
    assert ("aws_access_key_id", "known_regex") in classes
    assert ("stripe_secret_key", "known_regex") in classes
    assert ("high_entropy_string", "high_entropy") in classes
    assert all(len(row["sha256"]) == 64 for row in result["secrets"])
    assert any(row["kind"] == "inner_html" for row in result["sinks"])
    assert any(row["kind"] == "eval" for row in result["sinks"])
    assert result["feature_flags"]
    assert result["comments"]
    dump = json.dumps(result)
    for secret in (AWS_KEY, STRIPE_KEY, HIGH_ENTROPY):
        assert secret not in dump


def test_bridge_downloads_stores_beautifies_analyzes_and_redacts_secrets(tmp_path):
    requested: list[str] = []
    server = _serve(_fixture, requested)
    output_dir = tmp_path / "js-analysis"
    stdout = io.StringIO()
    stderr = io.StringIO()
    target = f"http://127.0.0.1:{server.server_address[1]}/"
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = bridge_main([
                "--target", target, "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--output-dir", str(output_dir), "--request-timeout", "5",
            ])
        assert code == 0, stderr.getvalue()
    finally:
        server.shutdown()
        server.server_close()

    assert "/out-of-scope.js" not in requested
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    endpoints = {row["url"] for row in records if row.get("type") == "ENDPOINT"}
    assert f"{target}static/app.js" in endpoints
    assert f"{target}static/app.js.map" in endpoints
    assert f"{target}static/lazy.chunk.js" in endpoints
    assert any("/api/v1/users/" in url and "limit=10" in url for url in endpoints)
    assert f"{target}api/v2/internal/admin/stats?debug=1" in endpoints
    assert f"{target}api/v3/admin/secret-admin?token=abc&page=2" in endpoints
    assert f"{target}api/v1/legacy?key=1" in endpoints
    assert not any("localhost" in url for url in endpoints)

    findings = [row for row in records if row.get("type") == "FINDING"]
    names = [row["name"] for row in findings]
    assert any("Secret: aws_access_key_id" == name for name in names)
    assert any("Secret: stripe_secret_key" == name for name in names)
    assert any(name.startswith("High-entropy string") for name in names)
    assert any("Exposed JavaScript source map" == name for name in names)
    assert any("dangerous sink: inner_html" in name for name in names)
    assert any("dangerous sink: eval" in name for name in names)
    assert any("JS library jQuery 3.4.1" in name and "CVE-2020-11022" in name for name in names)
    assert any("Older API version referenced: v1" in name for name in names)
    assert any("feature flag: feature_new_dashboard" in name for name in names)
    assert any("Interesting JavaScript comment" in name for name in names)
    throughput = "\n".join(json.dumps(row) for row in records)
    for secret in (AWS_KEY, STRIPE_KEY, HIGH_ENTROPY):
        assert secret not in throughput

    tech = [row for row in records if row.get("type") == "TECHNOLOGY"]
    assert tech and "Next.js" in tech[0]["technologies"]
    assert any(item.startswith("jQuery 3.4.1") for item in tech[0]["technologies"])

    reports = list(output_dir.rglob("report.json"))
    assert len(reports) == 1
    report_text = reports[0].read_text(encoding="utf-8")
    for secret in (AWS_KEY, STRIPE_KEY, HIGH_ENTROPY):
        assert secret not in report_text
    report = json.loads(report_text)
    assert "Next.js" in {row["name"] for row in report["frameworks"]}
    assert {"feature_new_dashboard", "admin_feature"} <= {
        row["name"] for row in report["feature_flags"]}
    assert {"debug", "limit", "page", "token", "key"} <= set(report["params"])
    assert "v1" in report["api"]["older_versions"]
    assert report["api"]["groups"]["users"]
    assert report["feature_map"]
    assert report["gadgets"]
    assert any(row["kind"] == "sourcemap_source" for row in report["assets"])
    assert any(row["secret_class"] == "high_entropy" for row in report["secrets"])
    assert any("localhost" in row["url"] for row in report["skipped_out_of_scope"])
    stored = [row for row in report["assets"] if row.get("stored_as")]
    assert stored and all((reports[0].parent / row["stored_as"]).is_file() for row in stored)
    if shutil.which("js-beautify"):
        assert any(row.get("beautified_as") for row in report["assets"])
        assert all((reports[0].parent / row["beautified_as"]).is_file()
                   for row in report["assets"] if row.get("beautified_as"))


def test_adapter_is_always_metered_scope_pinned_and_parses_json_records():
    adapter = registry.get("js-analyze")
    assert adapter is not None and adapter.http is True
    assert Controller._uses_meter("js-analyze")
    argv = adapter.build_cmd("https://lab.test/", {"allow_domains": "lab.test"}, 5)
    assert "warden.js_analysis_bridge" in argv
    assert argv[argv.index("--allow-domain") + 1] == "lab.test"
    assert Path(argv[argv.index("--output-dir") + 1]).name == "js-analysis"
    finding = adapter.parse_line(json.dumps({
        "type": "FINDING", "url": "https://lab.test/app.js", "name": "Secret: aws_access_key_id",
        "severity": "high", "rule": "js-analyze:secret:aws_access_key_id:abcdef123456",
        "secret_class": "known_regex"}))
    assert finding.value == "https://lab.test/app.js"
    assert finding.event_type == "FINDING"
    endpoint = adapter.parse_line(json.dumps({
        "type": "ENDPOINT", "url": "https://lab.test/api/users", "source": "js-analyze"}))
    assert endpoint.value == "https://lab.test/api/users"

    exact = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        options, command = exact._prepare("js-analyze", "https://lab.test/", {})
    finally:
        asyncio.run(exact.close())
    assert options["no_subdomains"] is True and options["allow_domains"] == "lab.test"
    assert "--no-subdomains" in command and command.count("--allow-domain") == 1
    assert exact._metered("js-analyze", {})

    wildcard = Controller(Scope(["lab.test", "*.lab.test"]), True, native_mode=True)
    try:
        options, command = wildcard._prepare("js-analyze", "https://www.lab.test/", {})
    finally:
        asyncio.run(wildcard.close())
    assert options["no_subdomains"] is False and "--no-subdomains" not in command
    assert options["allow_domains"] == "lab.test"

    mixed = Controller(Scope(["127.0.0.1", "lab.test", "*.lab.test"]), True, native_mode=True)
    try:
        options, command = mixed._prepare("js-analyze", "http://127.0.0.1:8080/", {})
    finally:
        asyncio.run(mixed.close())
    assert options["no_subdomains"] is True
    assert "127.0.0.1" in options["allow_domains"].split(",")
    assert command.count("--allow-domain") == len(options["allow_domains"].split(","))


def test_every_archetype_wires_js_analysis_nodes_and_phases():
    for archetype in list_archetypes():
        spec = dict(archetype["pipeline"])
        spec["target"] = "https://lab.invalid/"
        controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
        try:
            checked = validate(controller, spec, check_tools=False)
        finally:
            asyncio.run(controller.close())
        nodes = {node["id"]: node for node in checked["nodes"]}
        analysis = {node["id"] for node in nodes.values() if node["tool"] == "js-analyze"}
        if archetype["id"] == "exploitation-only":
            assert analysis == set()
        elif archetype["id"] == "quick-urls-inject":
            assert analysis == {"jsbundles"}
        else:
            assert {"jsmap", "jsbundles"} <= analysis
        for identity in analysis:
            options = nodes[identity]["options"]
            assert options["timeout"] == 0 and options["stall_timeout"] == 0
            assert options["max_files"] == 0
            assert options["max_file_bytes"] == 0
            assert "stage_concurrency" not in options
            assert "max_targets" not in nodes[identity]
        phase_ids = [node_id for phase in archetype["phases"] for node_id in phase["nodes"]]
        assert set(phase_ids) == set(nodes), archetype["id"]
        assert len(phase_ids) == len(set(phase_ids)), archetype["id"]
    research = next(item for item in list_archetypes() if item["id"] == "deep-recon-2026")
    checked = validate(Controller(Scope(["lab.invalid"]), True, native_mode=True),
                       {**research["pipeline"], "target": "https://lab.invalid/"}, check_tools=False)
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["jsmap"]["input"] == {"from": ["probe"], "kind": "endpoint", "transform": "url"}
    assert nodes["jsbundles"]["input"]["transform"] == "javascript"
    assert {"passive", "gau", "waybackurls", "crawl", "deepjs", "jslinks"} <= set(
        nodes["jsbundles"]["input"]["from"])
    assert {"jsmap", "jsbundles"} <= set(nodes["triage"]["input"]["from"])
    assert {"jsmap", "jsbundles"} <= set(nodes["endpoints2"]["input"]["from"])
