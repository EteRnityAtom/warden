import json
import os
import subprocess
import sys
import time
from pathlib import Path


def _project_env():
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    return env


def test_waymore_bridge_bounds_a_slow_provider_and_keeps_urls(tmp_path):
    fake = tmp_path / "fake_waymore.py"
    fake.write_text(
        "import subprocess, sys, time\n"
        "target = sys.stdin.readline().strip()\n"
        "provider = sys.argv[sys.argv.index('--providers') + 1]\n"
        "if provider == 'wayback':\n"
        "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "    print('Wayback - [ ERR ] Connection error for page', file=sys.stderr, flush=True)\n"
        "    time.sleep(30)\n"
        "else:\n"
        "    print('URLScan - [ ERR ] fixture', file=sys.stderr, flush=True)\n"
        "    print(f'https://{target}/{provider}', flush=True)\n",
        encoding="utf-8",
    )
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test",
         "--providers", "wayback,urlscan",
         "--concurrency", "2",
         "--provider-timeout", "1",
         "--command-json", json.dumps([sys.executable, str(fake)])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert "https://lab.test/urlscan" in result.stdout
    assert "wayback" not in result.stdout
    assert "Wayback - [ ERR ] Connection error for page" in result.stderr
    assert "wayback: timed out" in result.stderr
    assert elapsed < 5


def test_waymore_bridge_keeps_silent_timeout_as_failure(tmp_path):
    fake = tmp_path / "fake_waymore.py"
    fake.write_text(
        "import sys, time\n"
        "sys.stdin.readline()\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1",
         "--command-json", json.dumps([sys.executable, str(fake)])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 1
    assert "no provider succeeded" in result.stderr


def test_waymore_bridge_rejects_a_provider_flag_in_the_base_command(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1",
         "--command-json", json.dumps([sys.executable, "-c", "pass",
                                       "--providers", "otx"])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 2
    assert "must not include --providers" in result.stderr
