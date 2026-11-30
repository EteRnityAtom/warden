"""Regressions for the issues reported against the 0.2.6 install.

Each test pins one behaviour a field report observed: scope enforcement,
scriptable setup --check, kxss probing, BBOT dependency repair, session
labelling, archived job history, nuclei's default templates, ended-job age,
retained workspace data and delete confirmation stability.
"""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from warden import bootstrap, cli
from warden.core import Job, Rejected, command_for
from warden.install import _probe as probe_tool
from warden.sessions import archived_jobs, list_sessions
from warden.store.model import SCHEMA
from warden.web_sessions import retained_data, workspace_revision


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
