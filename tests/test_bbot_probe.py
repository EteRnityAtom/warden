"""Readiness must not call a half-built BBOT venv ready.

An interrupted pipx install leaves the console script and ``--version`` working
while a scan module's import fails, so the reviewed passive profile dies at
startup. The probe imports that profile's modules in BBOT's own interpreter.
"""

import json
import subprocess

from warden import bootstrap

SPEC = next(spec for spec in bootstrap.MVP_REQUIRED if spec.name == "bbot")


def _launcher(tmp_path, shebang="#!/usr/bin/python3\n"):
    path = tmp_path / "bbot"
    path.write_text(shebang)
    path.chmod(0o755)
    return path


class FakeRun:
    """Answer --version and the import check the way a real install would."""

    def __init__(self, import_result, version="bbot 2.7.1", version_code=0):
        self.import_result = import_result
        self.version = version
        self.version_code = version_code
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, self.version_code, self.version, "")
        payload = json.dumps(self.import_result) + "\n"
        return subprocess.CompletedProcess(argv, 0, payload, "")


def _patched_probe(monkeypatch, launcher, fake):
    monkeypatch.setattr(bootstrap.shutil, "which", lambda name: str(launcher))
    monkeypatch.setattr(bootstrap, "check_tool", lambda *args, **kwargs: {"flags": "ok", "launch": "ok"})
    monkeypatch.setattr(bootstrap.subprocess, "run", fake)


def test_missing_module_makes_bbot_incompatible(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path)
    fake = FakeRun([["crt_db", "ModuleNotFoundError", "No module named 'asyncpg'"]])
    _patched_probe(monkeypatch, launcher, fake)

    probed = bootstrap._probe(SPEC)

    assert probed["state"] == "incompatible"
    assert "crt_db" in probed["detail"]
    assert "asyncpg" in probed["detail"]
    # pipx venvs have no pip, so BBOT cannot repair itself; the hint names the
    # interpreter that can install the missing package.
    assert "uv pip install --python /usr/bin/python3 asyncpg" in probed["detail"]


def test_intact_bbot_stays_ready(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path)
    fake = FakeRun([])
    _patched_probe(monkeypatch, launcher, fake)

    probed = bootstrap._probe(SPEC)

    assert probed["state"] == "ready"
    assert "detail" not in probed


def test_the_import_check_runs_in_bbots_own_interpreter(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path)
    fake = FakeRun([])
    _patched_probe(monkeypatch, launcher, fake)

    bootstrap._probe(SPEC)

    import_calls = [argv for argv in fake.calls if "-c" in argv]
    assert len(import_calls) == 1
    assert import_calls[0][0] == "/usr/bin/python3"
    assert "crt_db" in import_calls[0]


def test_version_drift_is_still_incompatible(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path)
    fake = FakeRun([], version="bbot 3.0.0")
    _patched_probe(monkeypatch, launcher, fake)

    assert bootstrap._probe(SPEC)["state"] == "incompatible"


def test_a_launcher_without_a_shebang_keeps_the_weaker_answer(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path, shebang="")
    fake = FakeRun([["crt_db", "ModuleNotFoundError", "No module named 'asyncpg'"]])
    _patched_probe(monkeypatch, launcher, fake)

    assert bootstrap._probe(SPEC)["state"] == "ready"
    assert all("-c" not in argv for argv in fake.calls)


def test_a_non_json_answer_is_not_read_as_healthy(monkeypatch, tmp_path):
    launcher = _launcher(tmp_path)

    def run(argv, **kwargs):
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, "bbot 2.7.1", "")
        return subprocess.CompletedProcess(argv, 1, "", "Traceback: something went wrong")

    monkeypatch.setattr(bootstrap.shutil, "which", lambda name: str(launcher))
    monkeypatch.setattr(bootstrap, "check_tool", lambda *args, **kwargs: {"flags": "ok", "launch": "ok"})
    monkeypatch.setattr(bootstrap.subprocess, "run", run)

    probed = bootstrap._probe(SPEC)

    assert probed["state"] == "incompatible"
    assert "did not report" in probed["detail"]


def test_the_pinned_module_list_matches_the_reviewed_profile_size():
    assert len(bootstrap.BBOT_PASSIVE_MODULES) == 43
    assert "crt_db" in bootstrap.BBOT_PASSIVE_MODULES
