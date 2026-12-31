import asyncio
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from warden.cli import parser
from warden.core import Rejected
from warden.daemon import request
from warden.daemon_config import (
    DEFAULTS,
    config_path,
    explicit_daemon_options,
    load_settings,
    resolve_settings,
    save_settings,
)
from warden.workspaces import WorkspaceManager

PROJECT = Path(__file__).resolve().parents[1]


def _args(**overrides):
    values = dict(DEFAULTS)
    values.update(meter_http=None, host_rate_cap=None, max_candidates=None,
                  max_output_lines=None)
    values.update(overrides)
    return SimpleNamespace(**values)


def _environment(home: Path) -> dict:
    env = {key: value for key, value in os.environ.items()
           if key not in {"WARDEN_HOME", "PYTHONPATH"}}
    env["WARDEN_HOME"] = str(home)
    env["PYTHONPATH"] = str(PROJECT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def test_daemon_config_roundtrip_precedence_and_permissions(tmp_path):
    socket = tmp_path / "run" / "warden.sock"
    explicit = {"meter_http", "parallel", "rate_cap", "host_rate_cap",
                "host_parallel", "max_candidates", "max_output_lines",
                "max_attempts", "backoff_base"}
    chosen = resolve_settings(socket, _args(
        meter_http=True, parallel=7, rate_cap=12, host_rate_cap=4,
        host_parallel=3, max_candidates=500, max_output_lines=900,
        max_attempts=5, backoff_base=0.25), explicit)
    assert chosen["meter_http"] is True and chosen["parallel"] == 7
    path = save_settings(socket, chosen)
    assert path == config_path(socket) == tmp_path / "run" / "daemon.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_settings(socket) == chosen

    # A restart without flags restores the persisted meter and limits.
    restarted = resolve_settings(socket, _args(), set())
    assert restarted == chosen
    assert restarted["meter_http"] is True and restarted["rate_cap"] == 12

    # An explicit flag overrides only that setting; the rest stays persisted.
    changed = resolve_settings(socket, _args(meter_http=False, parallel=0),
                               {"meter_http"})
    assert changed["meter_http"] is False
    assert changed["parallel"] == 7 and changed["rate_cap"] == 12
    save_settings(socket, changed)
    assert load_settings(socket)["meter_http"] is False

    # The argv scanner recognizes both boolean spellings and value flags.
    argv = ["--socket", "/tmp/x", "daemon", "--no-meter-http",
            "--parallel", "9", "--rate-cap=22", "--host-rate-cap", "5"]
    assert explicit_daemon_options(argv) == {
        "meter_http", "parallel", "rate_cap", "host_rate_cap"}
    parsed = parser().parse_args(argv)
    assert parsed.meter_http is False and parsed.parallel == 9

    no_flags = parser().parse_args(["daemon"])
    assert no_flags.meter_http is None
    restored = resolve_settings(socket, no_flags, explicit_daemon_options(["daemon"]))
    assert restored["meter_http"] is False and restored["parallel"] == 7


def test_daemon_config_rejects_bad_permissions_symlinks_and_values(tmp_path):
    socket = tmp_path / "run" / "warden.sock"
    values = resolve_settings(socket, _args(), set())
    path = save_settings(socket, values)
    assert load_settings(socket)["meter_http"] is False

    path.chmod(0o644)
    with pytest.raises(Rejected, match="private"):
        load_settings(socket)
    path.chmod(0o600)

    original = path.read_text(encoding="utf-8")
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(Rejected, match="invalid JSON"):
        load_settings(socket)
    path.write_text(json.dumps({**values, "meter_http": "yes"}), encoding="utf-8")
    with pytest.raises(Rejected, match="meter_http"):
        load_settings(socket)
    path.write_text(json.dumps({**values, "unknown": 1}), encoding="utf-8")
    with pytest.raises(Rejected, match="unknown fields"):
        load_settings(socket)
    path.write_text(original, encoding="utf-8")

    victim = tmp_path / "victim.json"
    victim.write_text(original, encoding="utf-8")
    link_socket = tmp_path / "linked" / "warden.sock"
    link_socket.parent.mkdir(mode=0o700)
    (link_socket.parent / "daemon.json").symlink_to(victim)
    with pytest.raises(Rejected, match="regular file"):
        load_settings(link_socket)
    assert victim.read_text(encoding="utf-8") == original


def _wait_daemon(socket: Path, process: subprocess.Popen, log: Path, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"daemon exited early: {log.read_text()[-2000:]}")
        if socket.exists():
            try:
                reply = asyncio.run(request(socket, {"cmd": "status"}))
                if reply.get("ok"):
                    return reply["result"]
            except Exception as exc:  # noqa: BLE001 - socket may be mid-startup
                last_error = exc
        time.sleep(0.1)
    raise AssertionError(f"daemon did not become ready: {last_error}; {log.read_text()[-2000:]}")


def _stop_daemon(process: subprocess.Popen):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=15)


def test_standalone_daemon_cli_persists_meter_and_limits_across_restart(tmp_path):
    home = tmp_path / "home"
    socket = tmp_path / "run" / "warden.sock"
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.invalid\n", encoding="utf-8")
    log = tmp_path / "daemon.log"
    base = [sys.executable, "-m", "warden", "--socket", str(socket), "daemon",
            "--scope", str(scope), "--authorized", "--no-auto-setup",
            "--no-results-db", "--no-checkpoints"]
    env = _environment(home)

    with log.open("w", encoding="utf-8") as stream:
        first = subprocess.Popen(base + [
            "--meter-http", "--parallel", "2", "--rate-cap", "5",
            "--host-rate-cap", "3", "--host-parallel", "1",
            "--max-attempts", "4", "--backoff-base", "0.5",
        ], env=env, stdout=stream, stderr=stream)
    try:
        status = _wait_daemon(socket, first, log)
        assert status["meter_http"] is True
        assert status["meter_mode"] == "shared-meter"
        assert status["request_meter"]["enabled"] is True
        assert status["request_meter"]["rate_cap"] == 5
        assert status["parallel"] == 2 and status["host_parallel"] == 1
        configured = load_settings(socket)
        assert configured["meter_http"] is True
        assert configured["rate_cap"] == 5 and configured["host_rate_cap"] == 3
        assert configured["max_attempts"] == 4 and configured["backoff_base"] == 0.5
        assert config_path(socket).stat().st_mode & 0o777 == 0o600
        text = log.read_text(encoding="utf-8")
        assert "request meter active" in text and "rate cap=5/s" in text
        assert "shared HTTP request metering" not in text or "warning" not in text
    finally:
        _stop_daemon(first)

    # Restart with no meter or limit flags: the persisted configuration returns.
    with log.open("a", encoding="utf-8") as stream:
        second = subprocess.Popen(base, env=env, stdout=stream, stderr=stream)
    try:
        status = _wait_daemon(socket, second, log)
        assert status["meter_http"] is True
        assert status["meter_mode"] == "shared-meter"
        assert status["request_meter"]["rate_cap"] == 5
        assert status["request_meter"]["host_rate_cap"] == 3
        assert status["parallel"] == 2 and status["host_parallel"] == 1
        assert load_settings(socket)["max_attempts"] == 4
    finally:
        _stop_daemon(second)

    # An explicit --no-meter-http persists the disabled state for the next boot.
    with log.open("a", encoding="utf-8") as stream:
        third = subprocess.Popen(base + ["--no-meter-http"], env=env,
                                 stdout=stream, stderr=stream)
    try:
        status = _wait_daemon(socket, third, log)
        assert status["meter_http"] is False
        assert status["meter_mode"] == "native-direct"
        assert status["request_meter"]["enabled"] is False
        assert load_settings(socket)["meter_http"] is False
        assert "warning: request meter is OFF" in log.read_text(encoding="utf-8")
    finally:
        _stop_daemon(third)


def test_workspace_start_passes_explicit_meter_flag_and_meter_status(tmp_path):
    async def scenario():
        manager = WorkspaceManager(tmp_path / "workspaces")
        record = await manager.create(
            "metered", ["lab.invalid"], True, False, 30,
            enforce_scope=True, meter_http=True)
        try:
            assert record["meter_http"] is True
            assert "--meter-http" in record["command"]
            assert "--no-meter-http" not in record["command"]
            details = await manager.status("metered")
            assert details["state"] == "running", details
            status = details["status"]
            assert status["meter_http"] is True
            assert status["meter_mode"] == "shared-meter"
            assert status["request_meter"]["enabled"] is True
            config = Path(record["directory"]) / "run" / "daemon.json"
            assert load_settings(Path(record["socket"]))["meter_http"] is True
            assert config.stat().st_mode & 0o777 == 0o600
            await manager.stop("metered")
            restarted = await manager.start("metered", 30)
            assert restarted["meter_http"] is True
            assert "--meter-http" in restarted["command"]
            assert "--no-meter-http" not in restarted["command"]
            assert (await manager.status("metered"))["status"]["meter_http"] is True
        finally:
            details = await manager.status("metered")
            if details["state"] in {"running", "closed"}:
                await manager.stop("metered")

    asyncio.run(scenario())


def test_target_ensure_preserves_and_applies_meter_setting_across_restarts(tmp_path):
    from warden.targets import TargetManager

    async def scenario():
        manager = TargetManager(tmp_path / "targets")
        record = await manager.ensure(
            "lab.test", authorized=True, auto_setup=False, startup_timeout=30,
            meter_http=True)
        try:
            assert record["meter_http"] is True
            assert "--meter-http" in record["command"]
            assert "--no-meter-http" not in record["command"]
            # Reopening without the flag preserves the stored setting and does
            # not restart an already running daemon.
            opened = await manager.ensure(
                "lab.test", authorized=True, auto_setup=False, startup_timeout=30)
            assert opened["meter_http"] is True
            assert opened["pid"] == record["pid"]
            assert opened["command"] == record["command"]
            await manager.stop("lab.test")
            restarted = await manager.ensure(
                "lab.test", authorized=True, auto_setup=False, startup_timeout=30)
            assert restarted["meter_http"] is True
            assert "--meter-http" in restarted["command"]
            assert manager.records()["lab.test"]["meter_http"] is True
            # An explicit change while running restarts the live daemon and
            # persists the new choice.
            changed = await manager.ensure(
                "lab.test", authorized=True, auto_setup=False, startup_timeout=30,
                meter_http=False)
            assert changed["meter_http"] is False
            assert changed["pid"] != restarted["pid"]
            assert "--no-meter-http" in changed["command"]
            assert "--meter-http" not in changed["command"]
            details = await manager.status("lab.test")
            assert details["status"]["meter_http"] is False
            assert load_settings(Path(changed["socket"]))["meter_http"] is False
        finally:
            details = await manager.status("lab.test")
            if details["state"] in {"running", "closed"}:
                await manager.stop("lab.test")

    asyncio.run(scenario())
