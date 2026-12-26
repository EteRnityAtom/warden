"""tool-install must work for built-in tools, not only custom definitions.

The amass gate tells an operator to run ``warden tool-install amass``; that
advice is only honest if the built-in adapter reaches the declared source in
install.py instead of being answered with "unknown custom tool".
"""

import json
from types import SimpleNamespace

from warden import custom_tool_setup, install
from warden.adapters import recon, registry


def _args(name):
    return SimpleNamespace(cmd="tool-install", name=name)


def test_builtin_tool_install_reaches_the_declared_source(monkeypatch, capsys):
    seen = {}

    def fake_ensure_tools(names, install_enabled=True, progress=None):
        seen["names"] = names
        return {
            "tools": {"amass": {"state": "ready", "method": "go", "path": "/managed/amass"}},
            "installed": ["amass"],
            "install_enabled": True,
            "notes": [],
        }

    adapter = registry.get("amass")
    assert adapter is not None and not hasattr(adapter, "definition")
    monkeypatch.setattr(install, "ensure_tools", fake_ensure_tools)
    monkeypatch.setattr(registry, "get", lambda name: adapter)

    custom_tool_setup.handle_cli(_args("amass"))

    assert seen["names"] == ["amass"]
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "amass"
    assert report["state"] == "ready"
    assert report["installed"] is True


def test_a_fresh_install_succeeds(monkeypatch, capsys):
    def fake_ensure_tools(names, install_enabled=True, progress=None):
        return {
            "tools": {"amass": {"state": "installed", "method": "go", "path": "/managed/amass"}},
            "installed": ["amass"],
            "install_enabled": True,
            "notes": [],
        }

    adapter = registry.get("amass")
    monkeypatch.setattr(install, "ensure_tools", fake_ensure_tools)
    monkeypatch.setattr(registry, "get", lambda name: adapter)

    custom_tool_setup.handle_cli(_args("amass"))  # must not exit nonzero

    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "installed"


def test_uninstalled_builtin_exits_nonzero(monkeypatch, capsys):
    def fake_ensure_tools(names, install_enabled=True, progress=None):
        return {
            "tools": {"amass": {"state": "skipped", "method": "go", "detail": "go is missing"}},
            "installed": [],
            "install_enabled": False,
            "notes": ["installation disabled: platform not supported"],
        }

    adapter = registry.get("amass")
    monkeypatch.setattr(install, "ensure_tools", fake_ensure_tools)
    monkeypatch.setattr(registry, "get", lambda name: adapter)

    try:
        custom_tool_setup.handle_cli(_args("amass"))
    except SystemExit as exit_code:
        assert exit_code.code == 1
    else:  # pragma: no cover - the assertion below is the failure
        raise AssertionError("a tool that is still unusable must exit nonzero")
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "skipped"
    assert report["notes"]


def test_unknown_name_still_raises(monkeypatch):
    monkeypatch.setattr(registry, "get", lambda name: None)
    try:
        custom_tool_setup.handle_cli(_args("nope"))
    except ValueError as error:
        assert "unknown tool" in str(error)
    else:  # pragma: no cover
        raise AssertionError("an unknown name must raise")


def test_recon_is_imported_for_the_real_amass_adapter():
    names = [spec.name for spec in recon.SPECS]
    assert "amass" in names
