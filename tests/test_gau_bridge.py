import json
import os
import subprocess
import sys
import time
from pathlib import Path


def test_gau_bridge_bounds_a_slow_provider_and_keeps_fast_provider_output(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys, time\n"
        "provider = sys.argv[sys.argv.index('--providers') + 1]\n"
        "if provider == 'wayback':\n"
        "    time.sleep(30)\n"
        "print(json.dumps({'url': 'https://lab.test/' + provider}))\n",
        encoding="utf-8",
    )
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "wayback,commoncrawl,otx,urlscan",
         "--concurrency", "4",
         "--provider-timeout", "1",
         "--base-json", json.dumps(["--json", "--threads", "1", "--timeout", "1"])],
        capture_output=True, text=True, env=env, timeout=10,
    )
    elapsed = time.monotonic() - started
    assert result.returncode == 0
    assert "https://lab.test/otx" in result.stdout
    assert "https://lab.test/commoncrawl" in result.stdout
    assert "https://lab.test/urlscan" in result.stdout
    assert "https://lab.test/wayback" not in result.stdout
    assert "wayback: timed out" in result.stderr
    assert elapsed < 5


def test_gau_bridge_fails_when_no_provider_can_start(tmp_path):
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path)
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "otx",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode != 0
    assert "no provider started" in result.stderr


def test_gau_bridge_fails_when_no_provider_succeeds(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n", encoding="utf-8")
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path)
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "otx",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode != 0
    assert "no provider succeeded" in result.stderr


def test_gau_bridge_counts_timed_out_output_as_partial_success(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text(
        "#!/usr/bin/env python3\n"
        "import json, time\n"
        "print(json.dumps({'url': 'https://lab.test/wayback'}), flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 0
    assert "https://lab.test/wayback" in result.stdout
    assert "timed out" in result.stderr
    assert "partial success" in result.stderr


def test_gau_bridge_keeps_silent_timeout_as_failure(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
                        encoding="utf-8")
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 1
    assert "no provider succeeded" in result.stderr


def test_gau_bridge_does_not_count_malformed_output_as_partial_success(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text(
        "#!/usr/bin/env python3\n"
        "import time\n"
        "print('not-json', flush=True)\n"
        "print('{\"not_url\": \"https://lab.test/missing-url-field\"}', flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 1
    assert "no provider succeeded" in result.stderr
    assert "0 useful output lines kept" in result.stderr


def test_gau_bridge_does_not_count_invalid_url_value_as_partial_success(tmp_path):
    fake_gau = tmp_path / "gau"
    fake_gau.write_text(
        "#!/usr/bin/env python3\n"
        "import time\n"
        "print('{\"url\": \"not-a-url\"}', flush=True)\n"
        "print('{\"url\": \"https://\"}', flush=True)\n"
        "print('{\"url\": \"//lab.test/no-scheme\"}', flush=True)\n"
        "print('{\"url\": \"https://exa mple.com\"}', flush=True)\n"
        "print('{\"url\": \"https://lab.test:bad\"}', flush=True)\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )
    fake_gau.chmod(0o755)
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PATH"] = str(tmp_path) + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "warden.gau_bridge",
         "--target", "lab.test",
         "--providers", "wayback",
         "--provider-timeout", "1"],
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 1
    assert "no provider succeeded" in result.stderr
    assert "0 useful output lines kept" in result.stderr
