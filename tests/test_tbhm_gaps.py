"""TBHM gap adapters: github-subdomains, git exposure and optional workflow stages."""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import io
import json
import threading

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.git_exposure_bridge import main as git_main
from warden.planning import readiness
from warden.workflow_archetypes import list_archetypes


def test_github_subdomains_adapter_parses_and_keeps_token_out_of_argv(monkeypatch):
    adapter = registry.get("github-subdomains")
    assert adapter is not None and adapter.http is False
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_example")
    argv = adapter.build_cmd("Lab.Example", {}, 10)
    assert argv == ["github-subdomains", "-d", "lab.example"]
    monkeypatch.setenv("GH_TOKEN", "gho_other")
    assert adapter.build_cmd("lab.example", {}, 10) == ["github-subdomains", "-d", "lab.example"]
    parsed = adapter.parse_line("found.lab.example")
    assert parsed.value == "found.lab.example"


def test_github_subdomains_readiness_and_launch_require_a_token(monkeypatch):
    import pytest
    from unittest.mock import patch

    from warden.core import Controller, Rejected, Scope

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    with patch("warden.secrets._keyring", return_value=None):
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
    state = readiness(controller, "github-subdomains")
    assert state["ready"] is False
    assert state["missing_keys"] == ["GITHUB_TOKEN"]
    with pytest.raises(Rejected, match="GitHub token"):
        controller._prepare("github-subdomains", "example.com", {})
    monkeypatch.setenv("GH_TOKEN", "gho_example")
    assert readiness(controller, "github-subdomains")["missing_keys"] == []
    monkeypatch.delenv("GH_TOKEN")
    with patch("warden.secrets._keyring", return_value=None):
        controller.secrets.set("GITHUB_TOKEN", "ghp_stored")
    assert readiness(controller, "github-subdomains")["missing_keys"] == []
    _options, command = controller._prepare("github-subdomains", "example.com", {})
    assert command == ["github-subdomains", "-d", "example.com"]
    assert "ghp_stored" not in " ".join(command)


def test_masscan_readiness_requires_raw_socket_privileges(monkeypatch):
    from unittest.mock import patch

    from warden.core import Controller, Scope
    import warden.planning as planning

    with patch("warden.secrets._keyring", return_value=None):
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
    monkeypatch.setattr(planning, "_raw_socket_available", lambda: False)
    state = planning.readiness(controller, "masscan")
    assert state["ready"] is False
    assert any("raw socket" in reason for reason in state["reasons"])


def test_masscan_launch_is_rejected_without_raw_socket_privileges(monkeypatch):
    import pytest
    from unittest.mock import patch

    from warden.core import Controller, Rejected, Scope
    import warden.planning as planning

    monkeypatch.setattr(planning, "_raw_socket_available", lambda: False)
    with patch("warden.secrets._keyring", return_value=None):
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
    with pytest.raises(Rejected, match="raw socket privileges"):
        controller._prepare("masscan", "example.com", {})
    with pytest.raises(Rejected, match="raw socket privileges"):
        controller._prepare("masscan", "example.com", {
            "exact_args": ["masscan", "-p80", "example.com"]})


def test_stored_github_token_reaches_the_child_environment(tmp_path, monkeypatch):
    from unittest.mock import patch

    from warden.core import Controller, Scope

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    binary = tmp_path / "github-subdomains"
    argv_file = tmp_path / "argv.txt"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        f"open({str(argv_file)!r}, 'w').write(' '.join(sys.argv))\n"
        "if os.environ.get('GITHUB_TOKEN') != 'ghp_from_store':\n"
        "    print('token not found', file=sys.stderr)\n"
        "    raise SystemExit(255)\n"
        "print('child.example.com')\n"
    )
    binary.chmod(0o700)

    async def scenario():
        with patch("warden.secrets._keyring", return_value=None):
            controller = Controller(Scope(["example.com", "*.example.com"]), True,
                                    native_mode=True)
        try:
            with patch("warden.secrets._keyring", return_value=None):
                controller.secrets.set("GITHUB_TOKEN", "ghp_from_store")
            with patch("warden.core.shutil.which", return_value=str(binary)):
                submitted = await controller.submit("github-subdomains", "example.com", {})
                job = controller.jobs[submitted["id"]]
                await job.task
            return job.state, [row["value"] for row in controller.candidates]
        finally:
            await controller.close()

    state, values = asyncio.run(scenario())
    assert state == "succeeded"
    assert "child.example.com" in values
    argv = argv_file.read_text()
    assert "-d" in argv and "ghp_from_store" not in argv


def test_git_exposure_bridge_detects_git_files_and_keeps_bodies_out(tmp_path):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
    port = server.server_address[1]
    routes = {
        "/.git/HEAD": ("text/plain", b"ref: refs/heads/main\n"),
        "/.git/config": ("text/plain", b"[core]\n\trepositoryformatversion = 0\n"),
        "/.git/index": ("text/plain", b""),
    }

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            item = routes.get(self.path)
            if item is None:
                self.send_response(404)
                self.end_headers()
                return
            content_type, body = item
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    server.RequestHandlerClass = Handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{port}/"
    output_dir = tmp_path / "git"
    stdout = io.StringIO()
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = git_main(["--target", target, "--allow-domain", "127.0.0.1",
                             "--no-subdomains", "--mode", "dumper",
                             "--output-dir", str(output_dir), "--request-timeout", "5"])
        assert code == 0, stderr.getvalue()
    finally:
        server.shutdown()
        server.server_close()
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    findings = {row["name"]: row for row in records if row.get("type") == "FINDING"}
    assert "Exposed .git directory (HEAD reference)" in findings
    assert "Exposed .git config" in findings
    assert findings["Exposed .git directory (HEAD reference)"]["severity"] == "high"
    endpoints = {row["url"] for row in records if row.get("type") == "ENDPOINT"}
    assert f"{target}.git/HEAD" in endpoints and f"{target}.git/config" in endpoints
    report = json.loads(next(output_dir.rglob("report.json")).read_text())
    assert report["matched"] == 2
    everything = stdout.getvalue() + json.dumps(report)
    assert "refs/heads/main" not in everything and "repositoryformatversion" not in everything
    githack = registry.get("githack")
    argv = githack.build_cmd("https://lab.example/", {}, 5)
    assert "--mode" in argv and argv[argv.index("--mode") + 1] == "hack"
    assert registry.get("git-dumper").spec.http is True


def test_dmarc_openintel_httpx_waf_cloud_and_git_are_deep_recon_stages():
    archetype = next(item for item in list_archetypes() if item["id"] == "deep-recon-2026")
    nodes = {node["id"]: node for node in archetype["pipeline"]["nodes"]}
    expected = {"github": "github-subdomains", "openintel": "openintel-subs",
                "dmarc": "dmarc-recon", "waf-probe": "httpx-waf",
                "cloud": "cloud_enum", "git": "git-dumper"}
    for node_id, tool in expected.items():
        assert node_id in nodes, node_id
        assert nodes[node_id]["tool"] == tool
        assert nodes[node_id]["on_upstream_failure"] == "skip"
    assert "github" in nodes["dns"]["input"]["from"]
    assert "openintel" in nodes["dns"]["input"]["from"]
    assert "dmarc" in nodes["dns"]["input"]["from"]
    phase_ids = {node_id for phase in archetype["phases"] for node_id in phase["nodes"]}
    assert set(expected) <= phase_ids
    assert {"dmarc", "openintel", "github", "waf-probe", "cloud", "git", "playbooks"} <= phase_ids
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        for tool in ("dmarc-recon", "openintel-subs"):
            state = readiness(controller, tool, {})
            assert state["ready"] is False
            assert any("runtime input required" in reason for reason in state["reasons"])
        workflow = validate_spec(controller, archetype)
        validated_nodes = {node["id"]: node for node in workflow["nodes"]}
        assert validated_nodes["waf-probe"]["options"]["threads"] == 100
    finally:
        asyncio.run(controller.close())


def validate_spec(controller, archetype):
    from warden.pipelines import validate

    return validate(controller, {**archetype["pipeline"], "target": "https://lab.test/"},
                    check_tools=False)
