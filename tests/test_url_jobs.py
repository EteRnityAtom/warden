import asyncio

import pytest

from warden.adapters.registry import get
from warden.core import Controller, Rejected, Scope


def test_url_list_preflights_every_entry_before_starting_any_job():
    async def run():
        controller = Controller(Scope(["127.0.0.1"]), True)
        with pytest.raises(Rejected, match="out of scope"):
            await controller.run_urls("kxss", ["http://127.0.0.1/public?q=1", "http://localhost/other?q=1"])
        assert controller.jobs == {} and controller.runs == {}
        with pytest.raises(Rejected, match="1 to 100"):
            await controller.run_urls("kxss", ["http://127.0.0.1/"] * 101)
    asyncio.run(run())


def test_pipeline_adapter_uses_the_mandatory_proxy_build_and_full_url_input():
    adapter = get("kxss")
    assert adapter.stdin and adapter.stdin_kind == "url" and adapter.http
    assert adapter.build_cmd("http://127.0.0.1/echo?q=test", {}, 5) == ["warden-kxss"]
    parsed = adapter.parse_line('URL: http://127.0.0.1/echo?q=test Param: q Unfiltered: [< >]')
    assert parsed.value == "http://127.0.0.1/echo?q=test"
    assert parsed.event_type == ""
