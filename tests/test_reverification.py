"""Regression checks for operator input and smoke scheduler integration."""

import asyncio
import json
import os
from functools import wraps
from pathlib import Path
from unittest.mock import patch

import pytest

from warden.cli import parser
from warden.config.inputs import read_json, read_text
from warden.config.url_inputs import read_urls
from warden.core import Controller, Job, Rejected, Scope, host_of
from warden.daemon import load_scope_file, request


def run_async(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))
    return wrapped


def test_windows_bom_inputs_and_relative_workflow_paths(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.invalid\r\n*.lab.invalid\r\n", encoding="utf-8-sig")
    assert load_scope_file(scope).allows("https://child.lab.invalid/")
    urls = tmp_path / "urls.txt"
    urls.write_text("https://lab.invalid/\r\n", encoding="utf-8-sig")
    assert read_urls(str(urls)) == ["https://lab.invalid/"]
    spec = tmp_path / "dag.json"
    spec.write_text(json.dumps([{"options": {"wordlist": "words.txt"}}]), encoding="utf-8-sig")
    assert read_json(spec)[0]["options"]["wordlist"] == "words.txt"


@pytest.mark.parametrize("content", [b"\xff", b"x" * 1_000_001])
def test_input_rejects_invalid_encoding_or_oversize(tmp_path, content):
    path = tmp_path / "input"
    path.write_bytes(content)
    with pytest.raises(Rejected):
        read_text(path)


def test_input_rejects_fifo_without_waiting_for_a_writer(tmp_path):
    path = tmp_path / "pipe"
    os.mkfifo(path)
    with pytest.raises(Rejected, match="regular file"):
        read_text(path)


def test_json_input_rejects_excessive_nesting(tmp_path):
    path = tmp_path / "input"
    path.write_text("[" * 2000 + "0" + "]" * 2000)
    with pytest.raises(Rejected, match="valid JSON"):
        read_json(path)


def test_scope_and_candidate_normalize_one_dns_root_dot():
    scope = Scope(["lab.invalid.", "*.lab.invalid."])
    assert scope.allows("https://LAB.invalid./")
    controller = Controller(scope, True)
    job = Job("dedup", "subfinder", "lab.invalid", [])
    controller._candidate(job, "LAB.invalid.")
    controller._candidate(job, "lab.invalid")
    assert len(controller.candidates) == 1
    assert controller.candidates[0]["value"] == "lab.invalid"
    for target in ("lab.invalid..", "https://lab.invalid../", "http://[invalid/"):
        with pytest.raises(Rejected):
            host_of(target)


def test_endpoint_root_dot_alias_does_not_bypass_dedup():
    controller = Controller(Scope(["lab.invalid"]), True)
    job = Job("dedup", "httpx", "lab.invalid", [])
    for url in ("http://lab.invalid./public", "http://lab.invalid/public"):
        controller._candidate(job, json.dumps({"url": url}))
    assert len(controller.candidates) == 1


def test_duplicate_scope_rules_still_allow_snapshot_save(tmp_path):
    controller = Controller(Scope(["lab.invalid", "LAB.invalid.", "127.0.0.1", "127.0.0.1/32"]), True)
    assert len(controller.scope.rules) == 2
    assert controller.save(str(tmp_path / "saved.sqlite"))["jobs"] == 0


def test_replacing_selected_evidence_releases_only_unused_pins():
    controller = Controller(Scope(["lab.invalid"]), True)
    controller.candidates = [{"job": "job", "verified": False, "evidence": {}} for _ in range(2)]
    for identity in ("first", "second"):
        controller.evidence.records[identity] = {"id": identity, "job": "job", "url": "http://lab.invalid/"}
    controller.candidate_evidence(0, "first")
    controller.candidate_evidence(1, "first")
    controller.candidate_evidence(0, "second")
    assert controller.evidence.pinned == {"first", "second"}
    controller.candidate_evidence(1, "second")
    assert controller.evidence.pinned == {"second"}


def test_smoke_cli_exposes_dns_trust_and_upstream_ca():
    args = parser().parse_args(["smoke", "puredns", "lab.invalid", "--trusted-resolvers",
                                "/trusted", "--trusted-only", "--upstream-ca", "/ca.pem"])
    assert args.trusted_only and args.trusted_resolvers == "/trusted"
    assert args.upstream_ca == "/ca.pem"


def test_tui_smoke_accepts_expected_kind_and_reviewed_inputs(tmp_path):
    pytest.importorskip("textual")
    from warden.tui import WardenApp

    command = WardenApp._parse_command("smoke nuclei https://lab.invalid expected=finding_candidate "
                                       "templates=checks.yaml templates_approved=true upstream_ca=ca.pem")
    assert command["expected"] == "finding_candidate"
    assert 'templates_approved' not in command['options']
    assert Path(command["options"]["upstream_ca"]).is_absolute()
    assert 'templates_approved' not in WardenApp._parse_command("smoke nuclei lab.invalid templates_approved=false")['options']


def test_tui_workflow_uses_bounded_bom_reader(tmp_path):
    pytest.importorskip("textual")
    from warden.tui import WardenApp

    spec = tmp_path / "dag.json"
    spec.write_text('[{"options":{"wordlist":"words"}}]', encoding="utf-8-sig")
    command = WardenApp._parse_command(f"run-dag '{spec}'")
    assert command["nodes"][0]["options"]["wordlist"] == str(tmp_path / "words")
    spec.write_bytes(b" " * 1_000_001)
    with pytest.raises(Rejected):
        WardenApp._parse_command(f"run-dag '{spec}'")


@run_async
async def test_smoke_shares_parent_admission_and_is_killable():
    controller = Controller(Scope(["lab.invalid"]), True, parallel=1, rate_cap=1)
    ran = False

    async def run_once(isolated, job, timeout):
        nonlocal ran
        ran = True
        assert isolated.request_governor is controller.request_governor
        assert isolated.secrets is controller.secrets
        job.returncode = 0

    with (patch.object(Controller, "_run_once", run_once), patch("warden.adapters.registry.record_smoke"),
          patch("warden.adapters.registry._fingerprint", return_value={})):
        try:
            async with controller.slot(1, "lab.invalid"):
                smoke = asyncio.create_task(controller.smoke("subfinder", "lab.invalid", {"timeout": 1}))
                for _ in range(100):
                    if controller.jobs:
                        break
                    await asyncio.sleep(0.01)
                assert len(controller.jobs) == 1
                job = next(iter(controller.jobs.values()))
                assert job.state == "queued" and not ran
                await controller.kill(job.id)
            result = await asyncio.wait_for(smoke, 5)
            assert result["state"] == "killed" and not result["compatible"]
            assert controller.running_jobs == controller.reserved_rate == 0
        finally:
            await controller.close()


@run_async
async def test_smoke_uses_shared_governor_after_admission():
    controller = Controller(Scope(["lab.invalid"]), True, rate_cap=1)

    async def run_once(isolated, job, timeout):
        assert controller.running_jobs == 1
        assert isolated.request_governor is controller.request_governor
        assert isolated.profiles is controller.profiles
        job.returncode = 0
        isolated._candidate(job, "lab.invalid")

    with (patch.object(Controller, "_run_once", run_once), patch("warden.adapters.registry.record_smoke"),
          patch("warden.adapters.registry._fingerprint", return_value={})):
        try:
            result = await controller.smoke("subfinder", "lab.invalid", {"timeout": 1})
            assert result["produced_expected_output"] and result["state"] == "succeeded"
            assert controller.running_jobs == controller.reserved_rate == 0
        finally:
            await controller.close()


@run_async
async def test_smoke_inherits_parent_native_mode_and_metering():
    from warden.adapters.registry import get

    controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
    seen = {}

    async def smoke(isolated, _target, _options, expected):
        seen["native_mode"] = isolated.native_mode
        seen["meter_http"] = isolated.default_meter_http
        return {"tool": "httpx", "compatible": False, "state": "failed",
                "expected_kind": expected, "produced_expected_output": False}

    with patch.object(get("httpx"), "smoke_test", side_effect=smoke), patch(
            "warden.adapters.registry.record_smoke", return_value={}):
        await controller.smoke("httpx", "http://lab.invalid/", {}, "endpoint")
    assert seen == {"native_mode": True, "meter_http": False}
    await controller.close()


@run_async
async def test_smoke_rejects_bad_options_kind_and_continuous_collectors():
    controller = Controller(Scope(["lab.invalid"]), True)
    for options, expected in (([], "asset"), ({}, "bogus")):
        with pytest.raises(Rejected):
            await controller.smoke("subfinder", "lab.invalid", options, expected)
    with pytest.raises(Rejected, match="continuous"):
        await controller.smoke("interactsh-client", "lab.invalid", {})
    assert not controller.jobs


@run_async
async def test_smoke_rpc_has_no_short_deadline_and_validates_reply(tmp_path):
    deadlines = []
    wait_for = asyncio.wait_for

    async def observe(awaitable, timeout):
        deadlines.append(timeout)
        return await wait_for(awaitable, timeout)

    async def handle(reader, writer):
        await reader.readline()
        writer.write(b'{"ok":true,"result":{}}\n')
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    socket = tmp_path / "test.sock"
    server = await asyncio.start_unix_server(handle, path=str(socket))
    async with server:
        with patch("warden.daemon.asyncio.wait_for", observe):
            assert (await request(socket, {"cmd": "smoke"}))["ok"]
            assert (await request(socket, {"cmd": "trickest-inspect"}))["ok"]
    assert deadlines == [None, 90]


@run_async
async def test_plain_mcp_transport_reads_fragmented_chunked_response():
    from warden.integrations.burp import Endpoint, inspect

    async def handle(reader, writer):
        headers = await reader.readuntil(b"\r\n\r\n")
        length = next(int(line.partition(b":")[2]) for line in headers.split(b"\r\n")
                      if line.lower().startswith(b"content-length:"))
        await reader.readexactly(length)
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        await writer.drain()
        body = b'{"result":{"tools":[{"name":"create_repeater_tab"}]}}'
        for chunk in (body[:12], body[12:]):
            await asyncio.sleep(0.01)
            writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            await writer.drain()
        writer.write(b"0\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        port = server.sockets[0].getsockname()[1]
        result = await inspect(Endpoint(f"http://127.0.0.1:{port}/rpc"))
    assert result["configured_tool_available"] is True


def test_launcher_backend_changes_invalidate_fingerprint(tmp_path):
    from warden.adapters import registry

    script = tmp_path / "backend.py"
    script.write_text("print('one')\n")
    launcher = tmp_path / "tool"
    launcher.write_text(f'#!/bin/sh\nexec /usr/bin/python3 {script} "$@"\n')
    with patch("warden.adapters.registry.shutil.which", return_value=str(launcher)):
        first = registry._fingerprint("secretfinder")
        script.write_text("print('two')\n")
        second = registry._fingerprint("secretfinder")
    assert first is not None and second is not None
    assert first != second


def test_plugin_fifo_is_rejected_before_import(tmp_path):
    from warden.adapters import plugins

    os.mkfifo(tmp_path / "blocked.py")
    with pytest.warns(RuntimeWarning):
        specs, loaded, problems = plugins.load([tmp_path])
    assert not specs and not loaded and len(problems) == 1


def test_runtime_registered_http_tool_uses_meter():
    from warden.adapters import registry
    from warden.adapters.spec import ToolSpec, plain_line
    from warden.core import HTTP_TOOLS, TOOLS

    spec = ToolSpec("regression_http", "regression_http", lambda t, o, r: ["regression_http", t],
                    plain_line, http=True, proxy_env=True)
    try:
        registry.register(spec)
        assert Controller._uses_meter(spec.name)
    finally:
        registry.ADAPTERS.pop(spec.name, None)
        registry.SPEC_BY_NAME.pop(spec.name, None)
        HTTP_TOOLS.discard(spec.name)
        TOOLS.discard(spec.name)


@run_async
async def test_tool_default_files_stay_in_private_workspace_and_are_removed(tmp_path):
    binary = tmp_path / "subfinder"
    marker = tmp_path / "workspace.txt"
    binary.write_text('#!/bin/sh\nprintf "%s" "$PWD" > ' + str(marker) +
                      '\nprintf report > report.txt\nprintf cache > "$HOME/cache.txt"\necho lab.invalid\n')
    binary.chmod(0o700)
    controller = Controller(Scope(["lab.invalid"]), True)
    try:
        with patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
            result = await controller.submit("subfinder", "lab.invalid", {"timeout": 5})
            job = controller.jobs[result["id"]]
            await job.task
        workspace = Path(marker.read_text())
        assert workspace.parent == Path("/dev/shm") and not workspace.exists()
        assert job.state == "succeeded" and job.candidates == 1
        assert job.tool_workspace is None
        assert not (tmp_path / "report.txt").exists()
    finally:
        await controller.close()


@run_async
async def test_disappearing_launch_executable_fails_without_fallback(tmp_path):
    controller = Controller(Scope(["lab.invalid"]), True)
    try:
        with patch("warden.core.shutil.which", side_effect=[str(tmp_path / "present-at-preflight"), None]):
            result = await controller.submit("subfinder", "lab.invalid", {"timeout": 5})
            job = controller.jobs[result["id"]]
            await job.task
        assert job.state == "failed" and job.cause == "missing"
        assert job.process is None and job.tool_workspace is None
    finally:
        await controller.close()


@run_async
async def test_plain_mcp_tool_error_is_not_reported_as_successful_handoff():
    import httpx

    from warden.integrations import burp

    client = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, json={"result": {"isError": True, "content": []}})))
    with (patch("warden.integrations.burp.httpx.AsyncClient", return_value=client),
          pytest.raises(Rejected, match="tool reported an error")):
        await burp.push(burp.Endpoint("http://127.0.0.1/rpc"), "http://lab.invalid/", "GET / HTTP/1.1\r\n\r\n")
