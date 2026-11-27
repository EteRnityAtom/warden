#!/usr/bin/env python3
"""Dynamic acceptance check on a loopback fixture.

Starts a local HTTP server and a Warden daemon scoped to 127.0.0.1/32, then
proves the two runtime rules that matter for a bug-bounty framework:

1. a tool that is missing fails only its own job, and the daemon keeps serving;
2. the next job with an installed tool still succeeds.

No third-party target is contacted. Run from the project root::

    PYTHONPATH=src python3 scripts/lab_check.py
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def cli(socket_path: Path, *args: str, env: dict, timeout: int = 180) -> tuple[int, dict]:
    command = [sys.executable, "-m", "warden.cli", "--socket", str(socket_path), *args]
    result = subprocess.run(command, check=False, capture_output=True, text=True,
                            timeout=timeout, env=env)
    try:
        return result.returncode, json.loads(result.stdout)
    except json.JSONDecodeError:
        return result.returncode, {"stdout": result.stdout[-2000:], "stderr": result.stderr[-2000:]}


def wait_for(predicate, seconds: float, interval: float = 0.3):
    deadline = time.time() + seconds
    while time.time() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


def jobs(socket_path: Path, env: dict) -> list[dict]:
    code, reply = cli(socket_path, "jobs", "--limit", "50", env=env)
    return reply.get("result", []) if code == 0 else []


def wait_job(socket_path: Path, job_id: str, env: dict, seconds: float = 120) -> dict:
    """Poll until the job reaches a terminal state; {} if it never does."""
    finished = {"succeeded", "failed", "killed", "quarantined"}
    deadline = time.time() + seconds
    while time.time() < deadline:
        for job in jobs(socket_path, env):
            if job.get("id") == job_id and job.get("state") in finished:
                return job
        time.sleep(0.3)
    return {}


def main() -> int:
    report: dict = {"fixture": None, "checks": {}, "failures": []}

    def check(name: str, passed: bool, detail=None):
        report["checks"][name] = {"passed": bool(passed), "detail": detail}
        if not passed:
            report["failures"].append(name)

    work = Path(tempfile.mkdtemp(prefix="warden-lab-"))
    site = work / "site"
    site.mkdir()
    (site / "index.html").write_text("<!doctype html><title>lab</title><h1>lab</h1>", encoding="utf-8")
    port = free_port()
    report["fixture"] = f"http://127.0.0.1:{port}/"

    server = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                              cwd=site, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    scope = work / "scope.txt"
    scope.write_text("127.0.0.1/32\n", encoding="utf-8")
    socket_path = work / "warden.sock"
    # A tool that crashes on launch must fail only its own job.
    shim = work / "shim"
    shim.mkdir()
    crashing = shim / "katana"
    crashing.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    crashing.chmod(0o755)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "XDG_DATA_HOME": str(work / "data")}
    env["PATH"] = str(shim) + os.pathsep + env.get("PATH", "")
    daemon = subprocess.Popen(
        [sys.executable, "-m", "warden.cli", "--socket", str(socket_path), "daemon",
         "--scope", str(scope), "--authorized", "--no-auto-setup"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    try:
        readable = wait_for(lambda: socket_path.exists(), 30)
        check("daemon_starts_without_tools", bool(readable))
        if not readable:
            return 1

        code, reply = cli(socket_path, "status", env=env, timeout=30)
        environment = (reply.get("result") or {}).get("environment") or {}
        check("status_reports_environment", code == 0 and bool(environment),
              {"exit": code, "degraded": environment.get("degraded")})

        code, reply = cli(socket_path, "run", "katana", report["fixture"],
                          "--timeout", "60", env=env)
        job_id = (reply.get("result") or {}).get("id")
        check("crashing_tool_job_accepted", code == 0 and bool(job_id), reply.get("error"))
        failed = wait_job(socket_path, job_id, env, 120) if job_id else {}
        check("crashing_tool_fails_its_own_job", failed.get("state") == "failed",
              {"state": failed.get("state"), "cause": failed.get("cause"),
               "reason": failed.get("reason")})
        check("daemon_survives_tool_failure", daemon.poll() is None)

        code, reply = cli(socket_path, "run", "httpx", report["fixture"],
                          "--timeout", "60", "--rate", "2", env=env)
        job_id = (reply.get("result") or {}).get("id")
        check("followup_job_accepted", code == 0 and bool(job_id), reply.get("error"))
        done = wait_job(socket_path, job_id, env, 180) if job_id else {}
        check("followup_job_succeeded", done.get("state") == "succeeded",
              {"state": done.get("state"), "reason": done.get("reason")})

        code, _ = cli(socket_path, "candidates", env=env, timeout=30)
        check("candidates_queryable_after_failure", code == 0)

        # Exercise the default startup inventory without installing all missing
        # third-party tools into this throwaway XDG directory. A clean Kali
        # installation check belongs to a dedicated, explicitly requested run.
        auto_socket = work / "auto.sock"
        check_env = {**env, "WARDEN_AUTO_INSTALL": "0"}
        auto = subprocess.Popen(
            [sys.executable, "-m", "warden.cli", "--socket", str(auto_socket), "daemon",
             "--scope", str(scope), "--authorized"],
            env=check_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            ready = wait_for(lambda: auto_socket.exists(), 120)
            code, reply = cli(auto_socket, "status", env=check_env, timeout=60) if ready else (1, {})
            started = (reply.get("result") or {}).get("environment") or {}
            check("daemon_inventories_tools_on_start",
                  code == 0 and len(started.get("tools") or {}) >= 40
                  and started.get("install_enabled") is False,
                  {"tools": len(started.get("tools") or {}),
                   "install_enabled": started.get("install_enabled"),
                   "degraded": started.get("degraded")})
        finally:
            auto.terminate()
            try:
                auto.wait(timeout=30)
            except subprocess.TimeoutExpired:
                auto.kill()
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=10)
        except subprocess.TimeoutExpired:
            daemon.kill()
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()

    report["ok"] = not report["failures"]
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
