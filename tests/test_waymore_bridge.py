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
        "if '--help' in sys.argv:\n"
        "    print('usage: waymore [--providers {wayback}] [--stream]')\n"
        "    sys.exit(0)\n"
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


def test_waymore_bridge_adapts_to_a_legacy_cli(tmp_path):
    fake = tmp_path / "legacy_waymore.py"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if '--help' in args:\n"
        "    print('usage: waymore [-h]\\n  -xwm\\n  -xcc\\n  -xav\\n  -xus\\n  -xvt\\n  -wrlr\\n  -urlr\\n  -oU FILE')\n"
        "    sys.exit(0)\n"
        "if '--providers' in args or '--stream' in args:\n"
        "    print('unrecognized arguments: ' + ' '.join(args), file=sys.stderr)\n"
        "    sys.exit(2)\n"
        "target = sys.stdin.readline().strip()\n"
        "provider = next((name for flag, name in (('-xwm', 'wayback'), ('-xcc', 'commoncrawl'),\n"
        "                 ('-xav', 'otx'), ('-xus', 'urlscan'), ('-xvt', 'virustotal'))\n"
        "                 if flag not in args), 'unknown')\n"
        "out = args[args.index('-oU') + 1]\n"
        "with open(out, 'w', encoding='utf-8') as stream:\n"
        "    stream.write(f'https://{target}/legacy-{provider}\\n')\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test", "--providers", "wayback,commoncrawl,intelx",
         "--concurrency", "3", "--provider-timeout", "0",
         "--command-json", json.dumps([str(fake), "-i", "lab.test", "-mode", "U"])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "https://lab.test/legacy-wayback" in result.stdout
    assert "https://lab.test/legacy-commoncrawl" in result.stdout
    assert "intelx: not supported by this build; skipped" in result.stderr


def test_waymore_version_uses_package_metadata_when_version_output_is_empty(tmp_path):
    from unittest.mock import patch

    from warden.waymore_bridge import _VERSION_CACHE, waymore_version_ready

    binary = tmp_path / "waymore"
    binary.write_text(f"#!{sys.executable} -E\n", encoding="utf-8")
    binary.chmod(0o755)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if "importlib.metadata" in " ".join(command):
            return subprocess.CompletedProcess(command, 0, "8.9\n", "")
        return subprocess.CompletedProcess(command, 0, "", "")

    _VERSION_CACHE.clear()
    try:
        with patch.object(subprocess, "run", side_effect=fake_run):
            assert waymore_version_ready(str(binary)) is True
    finally:
        _VERSION_CACHE.clear()
    assert any("importlib.metadata" in " ".join(command) for command in calls)


def test_waymore_adapter_omits_modern_flags_for_a_legacy_build(monkeypatch, tmp_path):
    from warden.adapters.recon import waymore_command
    from warden.waymore_bridge import _CAPABILITY_CACHE

    legacy = tmp_path / "waymore"
    legacy.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--help\" ]; then\n"
        "  echo 'usage: waymore'\n"
        "  echo '  -xwm -xcc -xav -xus -xvt -wrlr -urlr -oU'\n"
        "  exit 0\n"
        "fi\n",
        encoding="utf-8",
    )
    legacy.chmod(0o755)
    _CAPABILITY_CACHE.clear()
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    command = waymore_command("lab.test", {}, 100)
    assert "--stream" not in command and "--providers" not in command
    assert command[command.index("-wrlr") + 1] == "0"
    assert command[command.index("-urlr") + 1] == "0"

    modern = tmp_path / "modern"
    modern.mkdir()
    binary = modern / "waymore"
    binary.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--help\" ]; then\n"
        "  echo 'usage: waymore'\n"
        "  echo '  --stream --providers {wayback,commoncrawl,otx,urlscan,virustotal,intelx,ghostarchive}'\n"
        "  exit 0\n"
        "fi\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    _CAPABILITY_CACHE.clear()
    monkeypatch.setenv("PATH", str(modern) + os.pathsep + os.environ["PATH"])
    command = waymore_command("lab.test", {}, 100)
    assert "--stream" in command and "--providers" in command


def test_waymore_capabilities_probe_python_launcher_script(tmp_path):
    from warden import waymore_bridge

    fake = tmp_path / "fake_waymore.py"
    fake.write_text(
        "import sys\n"
        "if '--help' in sys.argv:\n"
        "    print('usage: waymore [-h] [--providers {wayback,commoncrawl}] [--stream]')\n"
        "    sys.exit(0)\n",
        encoding="utf-8",
    )
    prefix = [sys.executable, "-u", "-E", str(fake), "-i", "lab.test", "-mode", "U"]
    waymore_bridge._CAPABILITY_CACHE.clear()
    try:
        capabilities = waymore_bridge.waymore_capabilities(prefix)
    finally:
        waymore_bridge._CAPABILITY_CACHE.clear()
    assert capabilities["providers"] is True
    assert capabilities["stream"] is True
    assert capabilities["supported"] == {"wayback", "commoncrawl"}
    assert "--providers" in waymore_bridge._help_text(prefix)


def test_waymore_capabilities_fall_back_to_modern_when_help_probe_is_empty():
    from unittest.mock import patch

    from warden import waymore_bridge

    with patch.object(waymore_bridge, "_help_text", return_value=""):
        capabilities = waymore_bridge.waymore_capabilities("waymore")
    assert capabilities["providers"] is True
    assert capabilities["stream"] is True
    assert capabilities.get("probe_failed") is True
    assert "wayback" in capabilities["supported"]


def test_waymore_bridge_uses_modern_argv_when_help_probe_fails(tmp_path):
    fake = tmp_path / "waymore"
    fake.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--help\" ]; then\n"
        "  exit 1\n"
        "fi\n"
        "target=$(cat)\n"
        "provider=\"\"\n"
        "while [ $# -gt 0 ]; do\n"
        "  if [ \"$1\" = \"--providers\" ]; then\n"
        "    provider=\"$2\"\n"
        "    shift\n"
        "  fi\n"
        "  shift\n"
        "done\n"
        "printf 'https://%s/%s\\n' \"$target\" \"$provider\"\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test", "--providers", "wayback",
         "--provider-timeout", "0",
         "--command-json", json.dumps([str(fake), "-i", "lab.test", "-mode", "U"])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "https://lab.test/wayback" in result.stdout
    assert "capability probe failed; using modern provider arguments" in result.stderr
    assert "not supported by this build" not in result.stderr


def test_waymore_bridge_uses_distinct_exit_for_unsupported_build(tmp_path):
    fake = tmp_path / "legacy_waymore"
    fake.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--help\" ]; then\n"
        "  echo 'usage: waymore'\n"
        "  echo '  -xwm -oU FILE'\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test", "--providers", "intelx",
         "--provider-timeout", "0",
         "--command-json", json.dumps([str(fake)])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 125
    assert "no provider started" in result.stderr
    assert "not supported by this build" in result.stderr


def test_waymore_bridge_keeps_127_for_a_missing_executable(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "warden.waymore_bridge",
         "--target", "lab.test", "--providers", "wayback",
         "--command-json", json.dumps([str(tmp_path / "not-installed")])],
        capture_output=True, text=True, env=_project_env(), timeout=10,
    )
    assert result.returncode == 127
    assert "executable not found" in result.stderr
