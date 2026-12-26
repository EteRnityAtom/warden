"""Only the pinned amass 4.1 collector may launch."""

from pathlib import Path

from warden.adapters import recon


def _binary(directory: Path, version: str) -> Path:
    path = directory / "amass"
    path.write_text(f"#!/bin/sh\necho {version}\n")
    path.chmod(0o755)
    return path


def test_amass_5_is_refused_with_install_guidance(tmp_path, monkeypatch):
    _binary(tmp_path, "v5.1.1")
    monkeypatch.setenv("PATH", str(tmp_path))
    problem = recon.amass_preflight()
    assert problem is not None
    assert "v5.1.1" in problem
    assert "tool-install amass" in problem
    assert "engine" in problem
    assert "v4.1.0" in problem


def test_amass_4_1_is_accepted(tmp_path, monkeypatch):
    _binary(tmp_path, "v4.1.0")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert recon.amass_preflight() is None


def test_amass_4_2_is_refused_with_install_guidance(tmp_path, monkeypatch):
    _binary(tmp_path, "v4.2.0")
    monkeypatch.setenv("PATH", str(tmp_path))
    problem = recon.amass_preflight()
    assert problem is not None
    assert "v4.2.0" in problem
    assert "-passive" in problem
    assert "tool-install amass" in problem


def test_missing_amass_is_left_to_readiness(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert recon.amass_preflight() is None


def test_the_amass_spec_carries_the_gate():
    spec = next(spec for spec in recon.SPECS if spec.name == "amass")
    assert spec.preflight is recon.amass_preflight
