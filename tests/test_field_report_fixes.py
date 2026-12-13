"""Regressions for the issues reported against the 0.2.6 install.

Each test pins one behaviour a field report observed: scope enforcement,
scriptable setup --check, kxss probing, BBOT dependency repair, session
labelling, archived job history, nuclei's default templates, ended-job age,
retained workspace data and delete confirmation stability.
"""

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from warden import bootstrap, cli, environment
from warden.adapters.mvp import MvpAdapter, unresolved_error
from warden.config.templates import stage_http_templates
from warden.core import Job, Rejected, command_for
from warden.daemon import request, serve
from warden.install import _probe as probe_tool
from warden.sessions import archived_jobs, list_sessions
from warden.store.model import SCHEMA
from warden.web_sessions import retained_data, workspace_revision


def _stale_deep_recon_spec():
    from warden.workflow_archetypes import list_archetypes

    spec = list_archetypes()[0]["pipeline"]
    spec["target"] = "https://lab.test/"
    # A preset saved before the waybackurls stage was retired still carries it.
    spec["nodes"].append({"id": "wayback", "tool": "waybackurls", "output": "endpoint",
                          "input": {"from": ["subdomains", "amass", "assetfinder",
                                             "permutations"],
                                    "kind": "asset", "transform": "host"}})
    for node in spec["nodes"]:
        # The pre-0.2.9 wiring: archive providers read the raw seed nodes.
        if node["id"] in {"passive", "wayback", "urlfinder"}:
            node["input"] = {"from": ["subdomains", "amass", "assetfinder", "permutations"],
                             "kind": "asset", "transform": "host"}
    return spec


def test_stale_preset_archive_stages_are_rewired_onto_the_live_probe():
    from warden.pipelines import repair_archive_inputs

    spec, repaired, warnings = repair_archive_inputs(_stale_deep_recon_spec())
    nodes = {node["id"]: node for node in spec["nodes"]}
    for identity in ("passive", "wayback", "urlfinder"):
        assert nodes[identity]["input"] == {"from": ["probe"], "kind": "endpoint",
                                           "transform": "host"}
    assert {row["node"] for row in repaired} == {"passive", "wayback", "urlfinder"}
    assert warnings == []
    # A second pass has nothing left to change.
    again, repaired_again, warnings_again = repair_archive_inputs(spec)
    assert repaired_again == [] and warnings_again == []


def test_archive_stage_without_a_usable_probe_is_left_alone_and_warned():
    from warden.pipelines import repair_archive_inputs

    spec = {"version": 1, "target": "https://lab.test/", "nodes": [
        {"id": "seeds", "tool": "subfinder", "input": "target", "output": "asset"},
        {"id": "passive", "tool": "gau",
         "input": {"from": ["seeds"], "kind": "asset", "transform": "host"},
         "output": "endpoint"},
    ]}
    checked, repaired, warnings = repair_archive_inputs(spec)
    assert repaired == [] and warnings and warnings[0]["node"] == "passive"
    assert checked["nodes"][1]["input"]["from"] == ["seeds"]

    cyclic = {"version": 1, "target": "https://lab.test/", "nodes": [
        {"id": "seeds", "tool": "subfinder", "input": "target", "output": "asset"},
        {"id": "passive", "tool": "gau",
         "input": {"from": ["seeds"], "kind": "asset", "transform": "host"},
         "output": "endpoint"},
        {"id": "probe", "tool": "httpx",
         "input": {"from": ["passive"], "kind": "endpoint"}, "output": "endpoint"},
    ]}
    checked, repaired, warnings = repair_archive_inputs(cyclic)
    assert repaired == [] and warnings and "no HTTP probe" in warnings[0]["reason"]
    assert checked["nodes"][1]["input"]["from"] == ["seeds"]


def _stale_small_spec():
    # Same stale binding as a stored preset, without the archetype's tools so the
    # test does not depend on what this machine has installed.
    return {"version": 1, "name": "stale", "target": "https://lab.test/", "nodes": [
        {"id": "seeds", "tool": "subfinder", "input": "target", "output": "asset"},
        {"id": "probe", "tool": "httpx",
         "input": {"from": ["seeds"], "kind": "asset"}, "output": "endpoint"},
        {"id": "passive", "tool": "gau",
         "input": {"from": ["seeds"], "kind": "asset", "transform": "host"},
         "output": "endpoint"},
    ]}


def test_stale_preset_preview_and_run_show_the_repaired_graph():
    import warden.pipelines as pipelines
    import warden.planning as planning
    from warden import pipeline_inspect
    from warden.core import Controller, Scope

    seen = {}

    async def fake_prepare(controller, tool, target, options):
        return {"valid": True, "tool": tool, "target": target}

    async def fake_target(self, tool, target, options):
        return options, [], frozenset()

    async def fake_wordlist(self, tool, options):
        return None

    async def capture(controller, run, spec, *, resume=None):
        seen["spec"] = spec
        run["state"] = "succeeded"

    async def scenario():
        controller = Controller(Scope(["lab.test"]), True, native_mode=True)
        try:
            with patch.object(planning, "prepare", fake_prepare):
                preview = await pipeline_inspect.preview(controller, _stale_small_spec())
            with (patch.object(pipelines, "execute", capture),
                  patch.object(Controller, "_prepare_target", fake_target),
                  patch.object(Controller, "_check_wordlist", fake_wordlist)):
                view = await pipelines.start(controller, _stale_small_spec())
                await controller.runs[view["id"]]["task"]
            return preview, view
        finally:
            await controller.close()

    preview, view = asyncio.run(scenario())
    rows = {row["id"]: row for row in preview["nodes"]}
    assert rows["passive"]["dependencies"] == ["probe"]
    assert [row["node"] for row in preview["repairs"]] == ["passive"]
    assert [row["node"] for row in view["repairs"]] == ["passive"]
    ran = {node["id"]: node for node in seen["spec"]["nodes"]}
    assert ran["passive"]["input"] == {"from": ["probe"], "kind": "endpoint",
                                      "transform": "host"}


def test_authorizing_a_scope_file_implies_enforcement():
    # The README flow: --scope FILE --authorized must not report authorized
    # while leaving enforcement off.
    assert cli.scope_enforcement(Path("scope.txt"), False, authorized=True) is True
    assert cli.scope_enforcement(Path("scope.txt"), True) is True
    # A managed workspace passes --scope for an empty file and stays opt-in.
    assert cli.scope_enforcement(Path("scope.txt"), False) is False
    assert cli.scope_enforcement(None, False) is False
    with pytest.raises(ValueError, match="requires --scope"):
        cli.scope_enforcement(None, True, authorized=True)


def test_setup_check_prints_json_only_and_exits_zero(capsys):
    inventory = {"tools": {}, "total": 65, "ready": [], "unready": ["ghauri"],
                 "missing": ["ghauri"]}
    with patch.object(sys, "argv", ["warden", "setup", "--check"]), \
            patch("warden.install.inspect_tools", return_value=inventory):
        cli.main()
    captured = capsys.readouterr()
    assert json.loads(captured.out)["unready"] == ["ghauri"]
    assert "launch-ready" not in captured.out and "launch-ready" not in captured.err


def test_kxss_is_probed_as_a_stdin_tool(tmp_path):
    binary = tmp_path / "warden-kxss"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    completed = subprocess.CompletedProcess([str(binary)], 0)
    with patch("warden.install._binary_path", return_value=str(binary)), \
            patch("warden.install.subprocess.run", return_value=completed) as run:
        assert probe_tool("kxss", "warden-kxss")["state"] == "ready"
    # Never `--help`: that exits non-zero on a working kxss build.
    assert run.call_args.args[0] == [str(binary)]


def test_bbot_repair_installs_the_distribution_not_the_import_name(monkeypatch):
    installed = []

    def fake_install(interpreter, package, progress=None):
        installed.append(package)

    results = iter([(False, "x cannot be imported: ModuleNotFoundError: "
                            "No module named 'dns'"), (True, "")])
    monkeypatch.setattr(bootstrap, "_bbot_interpreter", lambda binary: "/venv/bin/python")
    monkeypatch.setattr(bootstrap, "_bbot_module_importable", lambda interpreter, module: True)
    monkeypatch.setattr(bootstrap, "_bbot_install_module", fake_install)
    monkeypatch.setattr(bootstrap, "_bbot_modules_ready", lambda binary: next(results))
    monkeypatch.setattr(bootstrap.shutil, "which", lambda name: None)
    bootstrap.ensure_bbot_dependencies()
    assert installed == ["dnspython"]


def test_bbot_repair_prefers_the_venv_pip_over_uv(tmp_path):
    calls = []

    def record(command, **kwargs):
        calls.append(command)

    interpreter = str(tmp_path / "python")
    Path(interpreter).write_text("")
    with patch.object(bootstrap, "_bbot_has_pip", return_value=True), \
            patch.object(bootstrap, "_uv_binary", return_value=None), \
            patch.object(bootstrap, "_command", side_effect=record):
        bootstrap._bbot_install_module(interpreter, "asyncpg")
    assert calls == [[interpreter, "-m", "pip", "install", "--disable-pip-version-check",
                      "asyncpg"]]


def test_bbot_alias_map_covers_the_import_names_that_uv_misresolves():
    assert bootstrap.BBOT_MODULE_PACKAGES["dns"] == "dnspython"
    assert bootstrap.BBOT_MODULE_PACKAGES["yaml"] == "PyYAML"
    assert bootstrap.BBOT_MODULE_PACKAGES["bs4"] == "beautifulsoup4"
    assert bootstrap.BBOT_MODULE_PACKAGES["jwt"] == "PyJWT"
    assert bootstrap.BBOT_MODULE_PACKAGES["Crypto"] == "pycryptodome"
    assert "asyncpg" in bootstrap.BBOT_REQUIRED_MODULES


def _archive(path: Path, jobs: int = 2) -> None:
    database = sqlite3.connect(path)
    database.executescript(SCHEMA)
    for index in range(jobs):
        database.execute("INSERT INTO jobs(id,tool,target,state,started) "
                         "VALUES (?,?,?,?,?)",
                         (f"j{index}", "subfinder", "lab.invalid", "succeeded", 100 + index))
    database.commit()
    database.close()


def test_newest_standalone_archive_is_marked_current(tmp_path):
    older = tmp_path / "warden-20260101-000000-aaaaaa.sqlite"
    newer = tmp_path / "warden-20260102-000000-bbbbbb.sqlite"
    _archive(older)
    _archive(newer)
    os.utime(older, (1_000_000, 1_000_000))
    os.utime(newer, (2_000_000, 2_000_000))
    sessions = list_sessions(tmp_path)["sessions"]
    assert sessions[0]["name"] == newer.name and sessions[0]["current"] is True
    assert sessions[1]["current"] is False
    assert sessions[0]["current_reason"].startswith("newest archive")


def test_archived_jobs_reads_history_after_a_restart(tmp_path):
    archive = tmp_path / "warden-20260101-000000-aaaaaa.sqlite"
    _archive(archive, jobs=3)
    result = archived_jobs(archive, limit=2)
    assert result["total"] == 3
    assert len(result["jobs"]) == 2 and result["jobs"][0]["archived"] is True
    assert archived_jobs(archive, state="failed")["total"] == 0


def test_nuclei_uses_the_provisioned_template_directory(tmp_path):
    templates = tmp_path / "templates" / "nuclei"
    (templates / "http").mkdir(parents=True)
    with patch("warden.environment.nuclei_templates_dir", return_value=templates):
        command = command_for("nuclei", "https://lab.invalid", {}, 5)
    assert command[command.index("-t") + 1] == str(templates)


def test_nuclei_defaults_to_the_curated_subset(tmp_path):
    templates = tmp_path / "nuclei"
    for name in environment.NUCLEI_DEFAULT_TEMPLATE_DIRS:
        (templates / name).mkdir(parents=True)
    # The whole checkout exists but is never the default: it is ~14.5k
    # templates, far longer than a job timeout at the default meter.
    (templates / "http" / "cves").mkdir(parents=True)
    with patch("warden.environment.nuclei_templates_dir", return_value=templates):
        command = command_for("nuclei", "https://lab.invalid", {}, 5)
    selection = command[command.index("-t") + 1]
    chosen = selection.split(",")
    assert len(chosen) == len(environment.NUCLEI_DEFAULT_TEMPLATE_DIRS)
    assert all(Path(item).is_dir() for item in chosen)
    assert "cves" not in selection


def test_template_bundle_accepts_a_curated_selection(tmp_path):
    first = tmp_path / "takeovers"
    second = tmp_path / "exposures"
    payload = ("id: local\ninfo: {name: local, severity: info}\nhttp:\n  - method: GET\n"
               "    path: [\"{{BaseURL}}/public\"]\n")
    for directory in (first, second):
        directory.mkdir()
        (directory / "local.yaml").write_text(payload)
    temporary, staged = stage_http_templates(f"{first},{second}")
    destination = Path(staged)
    try:
        assert (destination / "takeovers" / "local.yaml").is_file()
        assert (destination / "exposures" / "local.yaml").is_file()
    finally:
        temporary.cleanup()


def test_over_cap_rate_says_how_to_raise_the_ceiling():
    with pytest.raises(Rejected, match="--rate-cap"):
        command_for("httpx", "https://lab.invalid", {"rate": 10}, 5)


def test_httpx_dns_failure_never_becomes_a_crawled_endpoint():
    failure = {"url": "https://onboarding-dev2.internal.coderabbit.ai",
               "error": "dial tcp: lookup onboarding-dev2.internal.coderabbit.ai: no such host"}
    assert unresolved_error(failure) is True
    assert MvpAdapter("httpx").parse_line(json.dumps(failure)) is None
    # The meter's own tiny 5xx page for an unreachable upstream is not a host.
    assert unresolved_error({"url": "https://lab.invalid", "status_code": 502}) is True
    live = {"url": "https://lab.invalid", "status_code": 200, "webserver": "nginx"}
    assert MvpAdapter("httpx").parse_line(json.dumps(live)) is not None


def test_crawl_stage_skips_a_wildcard_error_host():
    from types import SimpleNamespace

    from warden.pipelines import crawlable_urls

    probe = SimpleNamespace(
        observed={"https://good.lab.invalid", "https://wild.lab.invalid",
                  "https://unknown.lab.invalid"},
        observed_status={"https://good.lab.invalid": 200,
                         "https://wild.lab.invalid": 403})
    # A known 4xx (wildcard/CDN error page) is skipped; a URL with no reported
    # status keeps the pre-existing crawl behaviour.
    assert crawlable_urls([probe]) == {"https://good.lab.invalid",
                                       "https://unknown.lab.invalid"}


def test_import_session_cli_sends_the_implemented_command(monkeypatch, tmp_path):
    captured = {}

    async def fake_request(socket, data):
        captured.update(data)
        return {"ok": True, "result": {}}

    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(sys, "argv", ["warden", "import-session",
                                       str(tmp_path / "session.sqlite")])
    cli.main()
    assert captured["cmd"] == "session-import"
    assert captured["path"].endswith("session.sqlite")


def test_web_handler_ignores_a_client_abort(monkeypatch):
    from warden import web

    def abort(self):
        raise ConnectionResetError(10054, "An existing connection was forcibly closed")

    monkeypatch.setattr("http.server.BaseHTTPRequestHandler.handle_one_request", abort)
    handler = object.__new__(web.Handler)
    handler.close_connection = False
    web.Handler.handle_one_request(handler)
    assert handler.close_connection is True


def test_follow_run_reports_changing_progress(monkeypatch, tmp_path):
    snapshots = iter([
        {"ok": True, "result": {"id": "r1", "state": "running",
                                 "summary": {"hosts": 2, "live": 1, "final_jobs": 0}}},
        {"ok": True, "result": {"id": "r1", "state": "running",
                                 "summary": {"hosts": 2, "live": 2, "final_jobs": 1}}},
        {"ok": True, "result": {"id": "r1", "state": "completed",
                                 "summary": {"hosts": 2, "live": 2, "final_jobs": 2}}},
    ])

    async def fake_request(socket, data):
        return next(snapshots)

    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    import io

    stream = io.StringIO()
    submitted = {"ok": True, "result": {"id": "r1", "state": "running", "summary": {}}}
    result = cli.follow_run(tmp_path / "s.sock", submitted, 60, poll=0,
                            report_interval=10 ** 9, stream=stream)
    lines = stream.getvalue().splitlines()
    assert result["result"]["state"] == "completed"
    assert len(lines) == 3
    assert "final_jobs=2" in lines[-1] and "live=1" in lines[0]


def test_follow_job_waits_for_the_final_state(monkeypatch, tmp_path):
    snapshots = iter([
        {"ok": True, "result": [{"id": "j1", "state": "running", "requests_sent": 1,
                                  "elapsed_seconds": 2}]},
        {"ok": True, "result": [{"id": "j1", "state": "succeeded", "requests_sent": 3,
                                  "elapsed_seconds": 4}]},
    ])

    async def fake_request(socket, data):
        return next(snapshots)

    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    import io

    stream = io.StringIO()
    result = cli.follow_job(tmp_path / "s.sock", "j1", 60, poll=0,
                            report_interval=10 ** 9, stream=stream)
    assert result["state"] == "succeeded"
    assert "requests=1" in stream.getvalue()


def test_follow_run_repeats_progress_on_a_long_stage(monkeypatch, tmp_path):
    same = {"ok": True, "result": {"id": "r1", "state": "running",
                                     "summary": {"hosts": 2, "live": 0, "final_jobs": 0}}}
    snapshots = iter([same, same, same])

    async def fake_request(socket, data):
        return next(snapshots, {"ok": True, "result": {"id": "r1", "state": "completed",
                                                          "summary": {}}})

    clock = iter([0.0, 1.0, 100.0, 200.0, 300.0])
    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(clock, 1e6))
    import io

    stream = io.StringIO()
    submitted = {"ok": True, "result": {"id": "r1", "state": "running", "summary": {}}}
    # A large timeout keeps the loop deadline well ahead of the injected clock.
    cli.follow_run(tmp_path / "s.sock", submitted, 10 ** 6, poll=0,
                   report_interval=30, stream=stream)
    assert len(stream.getvalue().splitlines()) >= 2


def test_xss_command_waits_and_prints_confirmed_findings(monkeypatch, capsys):
    record = {"parameter": "q", "method": "POST", "proof": "dialog:alert(WX1)",
              "confidence": "confirmed", "payload": "<script>alert('WX1')</script>"}
    replies = iter([
        {"ok": True, "result": {"id": "j1", "state": "running"}},
        {"ok": True, "result": [{"id": "j1", "state": "succeeded", "requests_sent": 3}]},
        {"ok": True, "result": {"rows": [{"raw": json.dumps(record)}]}},
    ])
    calls = []

    async def fake_request(socket, data):
        calls.append(data)
        return next(replies)

    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(cli.time, "sleep", lambda _: None)
    monkeypatch.setattr(cli.sys, "argv", ["warden", "xss", "http://127.0.0.1/post"])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    lines = [line for line in captured.out.splitlines() if line.startswith("{")]
    assert len(lines) == 1
    assert json.loads(lines[0])["proof"] == "dialog:alert(WX1)"
    assert "1 confirmed finding(s)" in captured.err
    assert calls[0]["cmd"] == "run" and calls[-1]["cmd"] == "candidates"


def test_archived_jobs_can_read_a_rotated_archive(tmp_path, monkeypatch):
    async def scenario():
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n")
        root = tmp_path / "results"
        (root / "archive").mkdir(parents=True)
        older = root / "archive" / "warden-20260101-000000-aaaaaa.sqlite"
        _archive(older, jobs=3)
        live = root / "warden-20260102-000000-bbbbbb.sqlite"
        _archive(live, jobs=1)
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))
        service = asyncio.create_task(serve(socket, scope, True, 1, 1, results_db=live))
        try:
            for _ in range(300):
                if socket.exists():
                    break
                await asyncio.sleep(0.01)
            current = await request(socket, {"cmd": "jobs", "archived": True})
            assert current["ok"], current
            assert current["result"]["total"] == 1
            earlier = await request(socket, {"cmd": "jobs", "archived": True,
                                             "file": "archive/" + older.name})
            assert earlier["ok"], earlier
            assert earlier["result"]["total"] == 3
            assert earlier["result"]["jobs"][0]["archived"] is True
            escape = await request(socket, {"cmd": "jobs", "archived": True,
                                            "file": "../scope.txt"})
            assert not escape["ok"]
        finally:
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)

    asyncio.run(scenario())


def test_nuclei_without_templates_says_how_to_provision_them(tmp_path):
    with patch("warden.environment.nuclei_templates_dir",
               return_value=tmp_path / "missing"):
        with pytest.raises(Rejected, match="warden setup"):
            command_for("nuclei", "https://lab.invalid", {}, 5)


def test_ended_job_has_no_growing_last_event_age():
    job = Job("j1", "nuclei", "https://lab.invalid", [])
    job.started = 100.0
    job.last_output = 110.0
    job.state = "succeeded"
    job.ended = 120.0
    assert job.view()["last_event_age_seconds"] is None


def test_stopped_workspace_reports_retained_candidate_and_job_counts(tmp_path):
    data = tmp_path / "data"
    run = data / "run"
    run.mkdir(parents=True)
    candidates = run / "candidates.sqlite"
    database = sqlite3.connect(candidates)
    database.execute("CREATE TABLE candidates(job TEXT, tool TEXT, profile TEXT, kind TEXT, value TEXT)")
    for index in range(4):
        database.execute("INSERT INTO candidates VALUES ('j1','subfinder','unauth','asset',?)",
                         (f"h{index}.lab.invalid",))
    database.commit()
    database.close()
    results = data / "warden" / "results"
    results.mkdir(parents=True)
    _archive(results / "warden-20260101-000000-aaaaaa.sqlite", jobs=2)
    record = {"socket": str(run / "warden.sock"), "data": str(data)}
    retained = retained_data(record)
    assert retained["candidates"] == 4
    assert retained["jobs"] == 2
    assert retained["results_archives"] == 1


def test_delete_confirmation_token_survives_process_state_changes():
    base = {"name": "one", "identity": "abc", "directory": "/w/one",
            "state": "running", "pid": 10, "error": ""}
    stopped = {**base, "state": "stopped", "pid": None, "error": "interrupted"}
    assert workspace_revision(base) == workspace_revision(stopped)
    # A restart is a new session and must still invalidate the confirmation.
    assert workspace_revision(base) != workspace_revision({**base, "identity": "other"})

def test_uncapped_expansion_and_dns_stages_get_a_run_time_budget():
    # A preset saved before these defaults carries no cap on alterx/dnsx, so the
    # repair is what bounds the run, exactly as the archive repair does.
    from warden.pipelines import repair_stage_budgets

    spec = {"version": 1, "target": "https://lab.test/", "max_targets": 0, "nodes": [
        {"id": "permutations", "tool": "alterx", "input": "target", "output": "asset"},
        {"id": "dns", "tool": "dnsx", "input": "target", "output": "asset"},
        {"id": "dns-bounded", "tool": "dnsx", "input": "target", "output": "asset",
         "max_targets": 5},
    ]}
    checked, repairs = repair_stage_budgets(spec)
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["permutations"]["max_targets"] == 10
    assert nodes["permutations"]["options"]["result_limit"] == 100
    assert nodes["dns"]["max_targets"] == 1000
    assert nodes["dns-bounded"]["max_targets"] == 5
    assert {row["node"] for row in repairs} == {"permutations", "dns"}
    # Running the repaired graph again finds nothing to change.
    _again, second = repair_stage_budgets(checked)
    assert second == []


def test_crawl_fed_and_validation_stages_get_a_run_time_budget():
    # A crawl of a large site emits thousands of endpoints; without a cap on
    # the stages that consume them the whole job budget went to JavaScript
    # preparation and no validator ever launched.
    from warden.pipelines import repair_stage_budgets

    spec = {"version": 1, "target": "https://lab.test/", "max_targets": 0, "nodes": [
        {"id": "scripts", "tool": "subjs", "input": "target", "output": "endpoint"},
        {"id": "jslinks", "tool": "linkfinder", "input": "target", "output": "endpoint"},
        {"id": "tech", "tool": "whatweb", "input": "target", "output": "endpoint"},
        {"id": "xss", "tool": "dalfox", "input": "target", "output": "finding_candidate"},
    ]}
    checked, repairs = repair_stage_budgets(spec)
    nodes = {node["id"]: node for node in checked["nodes"]}
    assert nodes["scripts"]["max_targets"] == 300
    assert nodes["jslinks"]["max_targets"] == 100
    assert nodes["tech"]["max_targets"] == 100
    assert nodes["xss"]["max_targets"] == 20
    assert {row["node"] for row in repairs} == {"scripts", "jslinks", "tech", "xss"}
    assert all("candidate budget" in row["reason"] for row in repairs)


def test_pipeline_wide_target_cap_leaves_stage_budgets_alone():
    from warden.pipelines import repair_stage_budgets

    spec = {"version": 1, "target": "https://lab.test/", "max_targets": 50,
            "nodes": [{"id": "dns", "tool": "dnsx", "input": "target",
                       "output": "asset"}]}
    _checked, repairs = repair_stage_budgets(spec)
    assert repairs == []
    assert "max_targets" not in spec["nodes"][0]


def test_naabu_scans_in_connect_mode_and_honours_the_scan_type_control():
    # SYN mode is blind under WSL mirrored networking; connect mode is not.
    command = command_for("naabu", "127.0.0.1", {"ports": "80,443"}, 100)
    assert command[command.index("-s") + 1] == "connect"
    syn = command_for("naabu", "127.0.0.1", {"ports": "80", "scan_type": "syn"}, 100)
    assert syn[syn.index("-s") + 1] == "syn"


def test_metered_httpx_drops_probe_all_ips():
    # httpx -pa dials every address itself, so a metered probe with it produced
    # zero admitted requests and no endpoints at all.
    from warden.core import Controller, Scope

    metered = Controller(Scope(["example.com"]), True, native_mode=True, meter_http=True)
    _options, command = metered._prepare(
        "httpx", "example.com", {"haddix_preset": True, "body_hash": True},
        meter_proxy="http://127.0.0.1:9")
    assert "-pa" not in command
    direct = Controller(Scope(["example.com"]), True, native_mode=True)
    _options, command = direct._prepare("httpx", "example.com", {"haddix_preset": True})
    assert "-pa" in command


def test_deep_recon_runs_javascript_and_secrets_on_partial_upstream_stages():
    from warden.workflow_archetypes import get_archetype

    for identity in ('haddix-deep-recon', 'haddix-app-deep-dive'):
        nodes = {node['id']: node for node in get_archetype(identity)['pipeline']['nodes']}
        # A crawl that stalled a few jobs still produced thousands of
        # endpoints; the JavaScript and secret stages must run on them.
        for stage in ('scripts', 'jslinks', 'secrets'):
            assert nodes[stage]['on_upstream_failure'] == 'continue', (identity, stage)


def test_deep_recon_bounds_expansion_and_marks_asn_optional():
    from warden.workflow_archetypes import list_archetypes

    nodes = {node["id"]: node for node in list_archetypes()[0]["pipeline"]["nodes"]}
    assert nodes["permutations"]["max_targets"] == 10
    assert nodes["dns"]["max_targets"] == 1000
    # An unreachable ASNmap API must not fail the whole run.
    assert nodes["asn"]["on_upstream_failure"] == "skip"
    assert nodes["ports"]["options"]["scan_type"] == "connect"
