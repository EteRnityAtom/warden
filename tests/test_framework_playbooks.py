"""Framework playbook selection, scope-gated probing and workflow wiring."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import http.server
import io
import json
import threading

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.framework_playbooks import PLAYBOOKS, playbook_details, playbook_names, select_playbooks
from warden.framework_playbooks_bridge import main as playbook_main
from warden.pipelines import validate
from warden.workflow_archetypes import list_archetypes


def test_playbooks_cover_requested_framework_and_check_families():
    expected = ("spring", "laravel", "nextjs", "django", "symfony", "fastapi",
                "graphql", "go-pprof", "jwt", "ssti", "deserialization")
    assert set(expected) <= set(playbook_names()) == set(PLAYBOOKS)
    for technology, key in (
        ("Spring Boot", "spring"), ("Laravel", "laravel"), ("Next.js", "nextjs"),
        ("Django", "django"), ("Symfony", "symfony"), ("FastAPI", "fastapi"),
        ("GraphQL", "graphql"), ("Go pprof", "go-pprof"), ("JWT", "jwt"),
        ("Jinja2", "ssti"), ("ysoserial", "deserialization"),
    ):
        assert key in select_playbooks(technologies=[technology]), (technology, key)
    details = {row["id"]: row for row in playbook_details(expected)}
    check_ids = {key: {check["id"] for check in row["checks"]}
                 for key, row in details.items()}
    assert "actuator-enumeration" in check_ids["spring"]
    assert {"debug-mode", "telescope-requests"} <= check_ids["laravel"]
    assert "next-data-build" in check_ids["nextjs"]
    assert "django-debug" in check_ids["django"]
    assert "profiler-review" in check_ids["symfony"]
    assert "openapi-review" in check_ids["fastapi"]
    assert {"graphql-introspection", "graphql-abuse", "graphql-websocket"} <= check_ids["graphql"]
    assert "pprof-secrets" in check_ids["go-pprof"]
    assert {"jwt-alg", "jwt-kid", "jwt-claims"} <= check_ids["jwt"]
    assert "ssti-polyglots" in check_ids["ssti"]
    assert "deserialization-markers" in check_ids["deserialization"]
    ssti = next(row for row in details["ssti"]["checks"] if row["id"] == "ssti-polyglots")
    assert "{{7*7}}" in ssti["payloads"]
    spring_paths = {row["path"] for row in details["spring"]["paths"]}
    assert {"/actuator", "/actuator/env", "/actuator/heapdump"} <= spring_paths
    laravel_paths = {row["path"] for row in details["laravel"]["paths"]}
    assert {"/.env", "/telescope"} <= laravel_paths
    assert any(row["path"] == "/openapi.json" for row in details["fastapi"]["paths"])
    assert any(row["path"] == "/debug/pprof/" for row in details["go-pprof"]["paths"])
    # Text and header signatures select without a technology hint.
    assert "django" in select_playbooks(text="csrfmiddlewaretoken")
    assert "laravel" in select_playbooks(headers={"Set-Cookie": "laravel_session=abc"})
    assert "jwt" in select_playbooks(text="header eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop")


def test_bridge_probes_in_scope_framework_paths_without_leaking_bodies(tmp_path):
    requested: list[str] = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz123456"
    routes = {
        "/": ("text/html; charset=utf-8",
              f"<html><head><title>Laravel App</title>"
              f"<meta name='csrf-token' content='x'></head><body>"
              f"<script>const token='{token}';</script></body></html>",
              {"Set-Cookie": "laravel_session=abc; Path=/"}),
        "/.env": ("text/plain", "APP_KEY=base64:SOOPER_SECRET_VALUE\nAPP_ENV=production\n", {}),
        "/telescope": ("text/html", "<html><title>Laravel Telescope</title></html>", {}),
        "/horizon": ("text/html", "", {"Location": f"http://localhost:{port}/outside"}),
        "/storage/logs/laravel.log": ("text/plain",
                                      "[2026-12-19 10:00:00] production.ERROR: test\n", {}),
        "/robots.txt": ("text/plain", "User-agent: *\n", {}),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requested.append(self.path)
            item = routes.get(self.path)
            if item is None:
                self.send_response(404)
                self.end_headers()
                return
            content_type, body, headers = item
            status = 302 if "Location" in headers else 200
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    output_dir = tmp_path / "framework-playbooks"
    stdout = io.StringIO()
    stderr = io.StringIO()
    target = f"http://127.0.0.1:{port}/"
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = playbook_main([
                "--target", target, "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--output-dir", str(output_dir), "--max-paths", "10",
                "--request-timeout", "5",
            ])
        assert code == 0, stderr.getvalue()
    finally:
        server.shutdown()
        server.server_close()
    assert "/outside" not in requested
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    endpoints = {row["url"] for row in records if row.get("type") == "ENDPOINT"}
    assert f"{target}.env" in endpoints
    assert f"{target}telescope" in endpoints
    assert f"{target}storage/logs/laravel.log" in endpoints
    assert not any("robots.txt" in url for url in endpoints)
    findings = [row for row in records if row.get("type") == "FINDING"]
    by_name = {row["name"]: row for row in findings}
    env = by_name["Laravel: Laravel .env file exposed"]
    assert env["severity"] == "high" and len(env["sha256"]) == 16
    assert "HTTP 200" in env["proof"]
    assert any("Telescope debug console" in name for name in by_name)
    assert any("Laravel log file exposed" in name for name in by_name)
    assert any(name.startswith("Framework playbook selected: Laravel") for name in by_name)
    assert any(name.startswith("Framework playbook selected: JWT") for name in by_name)
    assert any(row.get("type") == "TECHNOLOGY" and "Laravel" in row.get("technologies", [])
               for row in records)
    report = json.loads(next(output_dir.rglob("report.json")).read_text())
    assert {"laravel", "jwt"} <= set(report["detected"])
    assert len(report["probes"]) <= 10
    assert any("redirect outside scope" in str(row.get("error"))
               for row in report["errors"])
    everything = stdout.getvalue() + json.dumps(report)
    assert "SOOPER_SECRET_VALUE" not in everything
    assert "APP_KEY=" not in everything


def test_framework_adapter_is_always_metered_scope_pinned_and_in_workflow():
    adapter = registry.get("framework-playbooks")
    assert adapter is not None and adapter.http is True and adapter.spec.proxy_env is True
    assert Controller._uses_meter("framework-playbooks")
    exact = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        options, command = exact._prepare("framework-playbooks", "https://lab.test/",
                                          {"framework": "spring", "max_paths": 5})
    finally:
        asyncio.run(exact.close())
    assert options["no_subdomains"] is True and options["allow_domains"] == "lab.test"
    assert options["framework"] == "spring" and options["max_paths"] == 5
    assert "--no-subdomains" in command and command.count("--allow-domain") == 1
    assert command[command.index("--framework") + 1] == "spring"
    assert exact._metered("framework-playbooks", {})
    wildcard = Controller(Scope(["lab.test", "*.lab.test"]), True, native_mode=True)
    try:
        options, command = wildcard._prepare("framework-playbooks", "https://www.lab.test/", {})
    finally:
        asyncio.run(wildcard.close())
    assert options["no_subdomains"] is False and "--no-subdomains" not in command
    archetype = next(item for item in list_archetypes() if item["id"] == "deep-recon-2026")
    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    try:
        checked = validate(controller, {**archetype["pipeline"], "target": "https://lab.invalid/"},
                           check_tools=False)
    finally:
        asyncio.run(controller.close())
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["playbooks"]["tool"] == "framework-playbooks"
    assert set(nodes["playbooks"]["input"]["from"]) == {"probe", "tech"}
    assert nodes["playbooks"]["options"]["max_paths"] == 25
    phase_ids = [node_id for phase in archetype["phases"] for node_id in phase["nodes"]]
    assert "playbooks" in phase_ids
    assert len(phase_ids) == len(set(phase_ids)) == len(nodes)
