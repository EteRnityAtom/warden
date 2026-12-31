"""Focused regressions for /api/tools readiness startup latency."""

import asyncio
import os

import pytest

from warden import planning
from warden.core import Controller, Scope

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX PATH lookup optimization")


def test_tool_lookup_resolves_roster_without_per_tool_which(tmp_path, monkeypatch):
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    binary = binary_dir / "ffuf"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setenv("PATH", str(binary_dir))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    calls = []
    monkeypatch.setattr(planning.shutil, "which",
                        lambda name, *args, **kwargs: calls.append(name))
    lookup = planning.build_tool_lookup()
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)

    found = planning.readiness(controller, "ffuf", tool_lookup=lookup)
    missing = planning.readiness(controller, "cero", tool_lookup=lookup)

    assert found["installed"] is True
    assert found["path"] == str(binary)
    assert missing["installed"] is False
    assert calls == [], "full readiness must not run shutil.which once per tool"


def test_daemon_full_readiness_uses_one_shared_tool_lookup(tmp_path, monkeypatch):
    from warden.daemon import request, serve

    built = []
    resolved = []

    def fake_lookup():
        def lookup(name):
            resolved.append(name)
            return None
        built.append(lookup)
        return lookup

    monkeypatch.setattr(planning, "build_tool_lookup", fake_lookup)
    monkeypatch.setattr(planning, "readiness_tools", lambda: ("ffuf", "cero"))

    async def scenario():
        socket = tmp_path / "daemon.sock"
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.test\n")
        server = asyncio.create_task(serve(socket, scope, True, 2, 5, native_mode=True))
        try:
            for _ in range(200):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            assert socket.exists(), "daemon socket did not appear"
            return await request(socket, {"cmd": "readiness"})
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    reply = asyncio.run(scenario())
    assert reply["ok"] is True
    assert len(built) == 1
    assert resolved == ["ffuf", "cero"]
