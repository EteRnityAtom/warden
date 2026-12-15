"""Pipeline finalizer OSINT auto-feed regression test."""

import asyncio
import sys
from unittest.mock import patch

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.custom_tools import CustomAdapter, validate as validate_custom
from warden.planning import schema_id


def _seed(tmp_path):
    script = tmp_path / "seed_fixture.py"
    script.write_text(
        "print('http://example.com/a\\nhttp://example.com/b\\n"
        "http://example.com/c\\nhttp://example.com/d', flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate_custom({
        "name": "seed-fixture",
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def test_pipeline_finalizer_stops_osint_without_disabling_auto_feed(tmp_path):
    async def scenario():
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
        calls = []

        async def fake_stop(*, keep_auto=False):
            calls.append(keep_auto)
            controller.osint.state = "stopped"
            return {"auto": controller.osint.auto}

        try:
            with patch.dict(registry.ADAPTERS, {"seed-fixture": _seed(tmp_path)}), \
                    patch.object(controller.osint, "feed_job", return_value=0), \
                    patch.object(controller.osint, "stop", fake_stop):
                controller.osint.state = "running"
                schema_id.cache_clear()
                run = await controller.run_pipeline({
                    "version": 1, "name": "finalizer-fixture",
                    "target": "http://example.com/", "timeout": 20,
                    "nodes": [{"id": "seed", "tool": "seed-fixture",
                               "input": "target"}]})
                await controller.runs[run["id"]]["task"]
            assert calls == [True]
            assert controller.osint.auto is True
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())
