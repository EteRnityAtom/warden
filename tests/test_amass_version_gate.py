"""Only the pinned amass 4.1 collector may launch."""

import asyncio
from pathlib import Path

from warden import planning
from warden.adapters import recon
from warden.core import Controller, Scope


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


def test_readiness_reports_amass_preflight_refusal(tmp_path, monkeypatch):
    _binary(tmp_path, "v4.2.0")
    monkeypatch.setenv("PATH", str(tmp_path))
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    card = planning.readiness(controller, "amass")
    assert card["installed"] is True
    assert card["ready"] is False
    assert any("v4.2.0" in reason and "tool-install amass" in reason
               for reason in card["reasons"])


def test_prepare_amass_matches_readiness_and_checks_scope_first(tmp_path, monkeypatch):
    _binary(tmp_path, "v4.2.0")
    monkeypatch.setenv("PATH", str(tmp_path))

    async def scenario():
        controller = Controller(Scope(["lab.test"]), True, native_mode=True)
        try:
            inside = await planning.prepare(controller, "amass", "lab.test", {})
            outside = await planning.prepare(controller, "amass", "outside.invalid", {})
        finally:
            await controller.close()
        return inside, outside

    inside, outside = asyncio.run(scenario())
    assert inside["valid"] is False
    assert any("v4.2.0" in error and "tool-install amass" in error
               for error in inside["errors"])
    assert outside["valid"] is False
    assert any("out of scope" in error for error in outside["errors"])
    assert not any("v4.2.0" in error for error in outside["errors"])
