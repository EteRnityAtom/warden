"""Semgrep/OpenGrep and npm/yarn audit source scanning."""

from __future__ import annotations

import asyncio
import json
import os
from unittest.mock import patch

import pytest

from warden import audit_bridge, cli
from warden.core import Controller, Job, Scope
from warden.source_jobs import TOOLS, command, ingest_record, snapshot_source


def test_semgrep_and_npm_audit_source_commands_are_bounded(tmp_path, monkeypatch):
    from warden.core import Rejected
    from warden.source_jobs import _source_env

    assert {"semgrep", "opengrep", "npm-audit", "yarn-audit"} <= TOOLS
    source = tmp_path / "code.py"
    source.write_text("print('hello')\n")
    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n")
    snapshot = snapshot_source(str(source), str(tmp_path))
    monkeypatch.delenv("WARDEN_SEMGREP_CONFIG", raising=False)
    monkeypatch.delenv("WARDEN_SOURCE_ALLOW_NETWORK", raising=False)
    try:
        report = tmp_path / "report.json"
        with pytest.raises(Rejected, match="WARDEN_SEMGREP_CONFIG"):
            command("semgrep", snapshot, report, 60)
        monkeypatch.setenv("WARDEN_SEMGREP_CONFIG", "auto")
        with pytest.raises(Rejected, match="WARDEN_SOURCE_ALLOW_NETWORK"):
            command("semgrep", snapshot, report, 60)
        monkeypatch.setenv("WARDEN_SOURCE_ALLOW_NETWORK", "1")
        argv = command("semgrep", snapshot, report, 60)
        assert argv[:2] == ["semgrep", "scan"]
        assert "--metrics=off" in argv and argv[argv.index("--config") + 1] == "auto"
        assert argv[argv.index("--output") + 1] == str(report)
        monkeypatch.delenv("WARDEN_SOURCE_ALLOW_NETWORK")
        monkeypatch.setenv("WARDEN_SEMGREP_CONFIG", str(rules))
        argv = command("opengrep", snapshot, report, 60)
        assert argv[0] == "opengrep"
        assert "--metrics=off" not in argv
        assert argv[argv.index("--config") + 1] == str(rules.resolve())
        assert argv[argv.index("--output") + 1] == str(report)
        with pytest.raises(Rejected, match="WARDEN_SOURCE_ALLOW_NETWORK"):
            command("npm-audit", snapshot, report, 60)
        monkeypatch.setenv("WARDEN_SOURCE_ALLOW_NETWORK", "1")
        argv = command("npm-audit", snapshot, report, 60)
        assert argv[1:4] == ["-u", "-m", "warden.audit_bridge"]
        assert argv[argv.index("--tool") + 1] == "npm-audit"
        assert command("yarn-audit", snapshot, report, 60)[argv.index("--tool") + 1] == "yarn-audit"
        monkeypatch.setenv("NPM_TOKEN", "fixture-npm-token")
        monkeypatch.setenv("GITLEAKS_CONFIG", "/secret/path")
        monkeypatch.setenv("SEMGREP_APP_TOKEN", "fixture-semgrep-token")
        env = _source_env(snapshot)
        assert "fixture-npm-token" not in json.dumps(env)
        assert "fixture-semgrep-token" not in json.dumps(env)
        assert env["SEMGREP_SEND_METRICS"] == "off"
        assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        assert "GITLEAKS_CONFIG" not in env and "SEMGREP_APP_TOKEN" not in env
        parsed = cli.parser().parse_args(["run-source", "semgrep", str(source),
                                          "--source-root", str(tmp_path)])
        assert parsed.tool == "semgrep"
    finally:
        snapshot.cleanup()


def test_semgrep_and_audit_findings_keep_attribution_without_raw_code(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("dangerous_call(user_input)\n")
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}\n')
    snapshot = snapshot_source(str(tmp_path), str(tmp_path))
    try:
        controller = Controller(Scope(["127.0.0.1"]), True)
        semgrep_job = Job("s", "semgrep", str(tmp_path), [])
        record = {"path": str(snapshot.root / "app.py"), "start": {"line": 1},
                  "check_id": "python.lang.security.fixture"}
        ingest_record(controller, semgrep_job, record, snapshot)
        assert semgrep_job.candidates == 1
        candidate = controller.candidates[0]
        assert candidate["evidence"]["file"] == "app.py"
        assert candidate["evidence"]["rule"] == "python.lang.security.fixture"
        assert "dangerous_call" not in json.dumps(list(controller.candidates))
        record["start"]["line"] = 2
        record["path"] = str(snapshot.root / "app.py")
        (snapshot.root / "app.py").write_text("line1\nline2\nline3\n")
        ingest_record(controller, semgrep_job, record, snapshot)
        assert semgrep_job.candidates == 2
        npm_job = Job("n", "npm-audit", str(tmp_path), [])
        ingest_record(controller, npm_job, {
            "File": "package-lock.json", "StartLine": 1,
            "RuleID": "lodash:1234", "Package": "lodash", "Severity": "high"}, snapshot)
        assert npm_job.candidates == 1
        assert controller.candidates[-1]["evidence"]["package"] == "lodash"
        ingest_record(controller, npm_job, {
            "File": "/etc/passwd", "StartLine": 1,
            "RuleID": "lodash:1234", "Package": "lodash"}, snapshot)
        assert npm_job.dropped == 1
        cli.parser().parse_args(["run-source", "npm-audit", str(tmp_path),
                                 "--source-root", str(tmp_path)])
    finally:
        snapshot.cleanup()


def test_audit_bridge_parses_npm_and_yarn_formats(tmp_path, monkeypatch, capsys):
    npm = audit_bridge.parse_npm({"vulnerabilities": {"lodash": {
        "severity": "high",
        "via": [{"source": 1234, "title": "Prototype Pollution"}, "other-advisory"]}}})
    assert ("high", "lodash", "lodash:1234") in npm
    assert ("high", "lodash", "lodash:other-advisory") in npm
    yarn = audit_bridge.parse_yarn("\n".join([
        "not json",
        json.dumps({"type": "auditAdvisory", "data": {"advisory": {
            "id": 99, "module_name": "minimist", "severity": "moderate"}}}),
        json.dumps({"type": "auditSummary", "data": {}}),
    ]))
    assert yarn == [("moderate", "minimist", "minimist:99")]
    berry = audit_bridge.parse_yarn(json.dumps({"value": "lodash", "children": {
        "ID": 1106913, "Issue": "Command Injection in lodash", "Severity": "high"}}))
    assert berry == [("high", "lodash", "lodash:1106913")]
    root = tmp_path / "snapshot"
    root.mkdir()
    (root / "package-lock.json").write_text("{}\n")
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    monkeypatch.delenv("WARDEN_SOURCE_ALLOW_NETWORK", raising=False)
    assert audit_bridge.main(["--tool", "npm-audit", "--root", str(root)]) == 2
    monkeypatch.setenv("WARDEN_SOURCE_ALLOW_NETWORK", "1")
    assert audit_bridge.main(["--tool", "npm-audit", "--root", str(root)]) == 127
    capsys.readouterr()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    npm_bin = bin_dir / "npm"
    npm_bin.write_text(
        "#!/bin/sh\n"
        "printf '%s' '{\"vulnerabilities\":{\"left-pad\":{\"severity\":\"high\","
        "\"via\":[{\"source\":100,\"title\":\"fixture\"}]}}}'\n")
    npm_bin.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("NPM_TOKEN", "fixture-secret-token")
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(tmp_path / "user.npmrc"))
    assert audit_bridge.main(["--tool", "npm-audit", "--root", str(root)]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert rows == [{"File": "package-lock.json", "StartLine": 1,
                     "RuleID": "left-pad:100", "Package": "left-pad", "Severity": "high"}]
    child_env = audit_bridge._child_env()
    assert "NPM_TOKEN" not in child_env
    assert child_env["npm_config_ignore_scripts"] == "true"
    assert child_env["NPM_CONFIG_USERCONFIG"] == os.devnull
    assert child_env["YARN_ENABLE_SCRIPTS"] == "false"
    assert child_env["npm_config_registry"] == "https://registry.npmjs.org"
    assert child_env["YARN_NPM_REGISTRY_SERVER"] == "https://registry.npmjs.org"
    assert audit_bridge._emit(
        [("high", "pkg", "pkg:https://user:pass@example.test/advisory"),
         ("high", "pkg", "pkg:https://user:pass@example.test/advisory")],
        "package-lock.json") == 1
    emitted = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert emitted[0]["RuleID"] == "pkg:advisory" and "user:pass" not in json.dumps(emitted)


def test_audit_bridge_uses_yarn_berry_npm_audit(tmp_path, monkeypatch, capsys):
    root = tmp_path / "snapshot"
    root.mkdir()
    (root / "yarn.lock").write_text("")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    yarn_bin = bin_dir / "yarn"
    yarn_bin.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' \"$*\" >> yarn-args.txt\n"
        'if [ "$1" = "--version" ]; then echo 4.1.0; exit 0; fi\n'
        "printf '%s\\n' '{\"value\":\"lodash\",\"children\":{\"ID\":1106913,"
        "\"Issue\":\"Command Injection\",\"Severity\":\"high\"}}'\n"
        "exit 1\n")
    yarn_bin.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("WARDEN_SOURCE_ALLOW_NETWORK", "1")
    assert audit_bridge.main(["--tool", "yarn-audit", "--root", str(root)]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert rows == [{"File": "yarn.lock", "StartLine": 1,
                     "RuleID": "lodash:1106913", "Package": "lodash", "Severity": "high"}]
    calls = (root / "yarn-args.txt").read_text().splitlines()
    assert "npm audit --json --all --recursive --no-deprecations" in calls


@pytest.mark.parametrize(("tool", "lockfile", "binary"), [
    ("npm-audit", "package-lock.json", "npm"),
    ("yarn-audit", "yarn.lock", "yarn"),
])
def test_audit_bridge_fails_on_exit_one_with_no_advisories(
        tmp_path, monkeypatch, capsys, tool, lockfile, binary):
    root = tmp_path / "snapshot"
    root.mkdir()
    (root / lockfile).write_text("{}\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable = bin_dir / binary
    executable.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo 4.1.0; exit 0; fi\n'
        'printf \'%s\\n\' \'{"error":{"summary":"registry error"}}\'\n'
        "exit 1\n")
    executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("WARDEN_SOURCE_ALLOW_NETWORK", "1")
    assert audit_bridge.main(["--tool", tool, "--root", str(root)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"audit-bridge: {binary} exited with code 1" in captured.err
    executable.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo 4.1.0; exit 0; fi\n'
        'echo "{}"\n'
        "exit 0\n")
    assert audit_bridge.main(["--tool", tool, "--root", str(root)]) == 0


def test_semgrep_source_job_end_to_end_reads_report_file(tmp_path):
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    semgrep = binary_dir / "semgrep"
    semgrep.write_text(
        "#!/bin/sh\n"
        "out=''\nlast=''\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = '--output' ]; then out=\"$2\"; shift 2; continue; fi\n"
        "  last=\"$1\"; shift\n"
        "done\n"
        "printf '{\"results\":[{\"path\":\"%s/app.py\",\"start\":{\"line\":1},"
        "\"check_id\":\"fixture.eval\"}]}' \"$last\" > \"$out\"\n"
        "exit 0\n")
    semgrep.chmod(0o755)
    source = tmp_path / "app.py"
    source.write_text("eval(user_input)\n")

    rules = tmp_path / "rules.yml"
    rules.write_text("rules: []\n")

    async def scenario():
        controller = Controller(Scope(["127.0.0.1"]), True)
        with patch.dict(os.environ, {"PATH": str(binary_dir) + os.pathsep + os.environ["PATH"],
                                    "WARDEN_SEMGREP_CONFIG": str(rules)}):
            submitted = await controller.submit_source("semgrep", str(source), str(tmp_path),
                                                       timeout=60)
            job = controller.jobs[submitted["id"]]
            await asyncio.wait_for(job.task, 15)
        assert job.state == "succeeded", job.reason
        assert job.candidates == 1
        assert controller.candidates[0]["evidence"]["rule"] == "fixture.eval"
        return

    asyncio.run(scenario())
