"""Staged stdin batching and the budget accounting that depends on it.

One DNS job per name spent a whole run's job budget before the probe stage
could run. These tests pin the chunking, the option strip that keeps the
stage knob out of the adapter, and the budget message that names its consumer.
"""

import asyncio
import os
import sys
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.core import Controller, Rejected, Scope
from warden.custom_tools import CustomAdapter
from warden.custom_tools import validate as validate_custom
from warden.planning import schema_id
from warden.pipelines import launch_options, stage_batch_size
from warden.pipelines import validate as validate_pipeline

TARGET = "example.com"


def _seed_script(tmp_path):
    script = tmp_path / "seeds.py"
    script.write_text(
        "print('\\n'.join(name + '.example.com' for name in 'abcde'), flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate_custom({
        "name": "seed-fixture",
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "host"},
        "output": {"format": "lines", "kind": "asset"},
    }))


def _dnsx(tmp_path):
    binary = tmp_path / "dnsx"
    binary.write_text(
        "#!/bin/sh\n"
        "while IFS= read -r name; do\n"
        "  [ -n \"$name\" ] || continue\n"
        "  printf '{\"host\":\"%s\",\"status_code\":\"NOERROR\",\"a\":[\"192.0.2.1\"]}\\n' \"$name\"\n"
        "done\n",
        encoding="utf-8")
    binary.chmod(0o700)
    return binary


def _spec(**overrides):
    spec = {
        "version": 1,
        "name": "batching-fixture",
        "target": TARGET,
        "timeout": 30,
        "nodes": [
            {"id": "seeds", "tool": "seed-fixture", "input": "target", "output": "asset"},
            {"id": "dns", "tool": "dnsx",
             "input": {"from": ["seeds"], "kind": "asset"},
             "output": "asset", "options": {"batch_size": 2}},
        ],
    }
    spec.update(overrides)
    return spec


async def _run(tmp_path, **overrides):
    controller = Controller(Scope(["example.com", "*.example.com"]), True,
                            native_mode=True)
    _dnsx(tmp_path)
    try:
        with patch.dict(registry.ADAPTERS, {"seed-fixture": _seed_script(tmp_path)}), \
                patch.dict(os.environ, {
                    "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
            schema_id.cache_clear()
            run = await controller.run_pipeline(_spec(**overrides))
            await controller.runs[run["id"]]["task"]
            state = controller.runs[run["id"]]
            jobs = [controller.jobs[job_id] for job_id in state["nodes"]["dns"]["jobs"]]
            return state, [(job.stdin_data, dict(job.options)) for job in jobs]
    finally:
        await controller.close()


def test_batch_size_is_a_stage_knob_not_a_tool_option():
    assert stage_batch_size("dnsx", {}) == 100
    assert stage_batch_size("dnsx", {"batch_size": 40}) == 40
    # A JavaScript stage fetched one page per job; batching keeps its job count
    # and its metered page fetches per batch small.
    assert stage_batch_size("subjs", {}) == 10
    assert stage_batch_size("subjs", {"batch_size": 3}) == 3
    assert launch_options({"batch_size": 40, "threads": 3}) == {"threads": 3}
    with pytest.raises(Rejected, match="batch_size"):
        stage_batch_size("httpx", {"batch_size": 4})
    with pytest.raises(Rejected, match="batch_size"):
        stage_batch_size("dnsx", {"batch_size": 0})


def test_validate_rejects_batch_size_on_an_unbatched_tool():
    controller = Controller(Scope(["example.com"]), True)
    spec = {"version": 1, "target": TARGET, "nodes": [
        {"id": "probe", "tool": "httpx", "input": "target",
         "options": {"batch_size": 4}}]}
    with pytest.raises(Rejected, match="batch_size"):
        validate_pipeline(controller, spec)


def test_a_pipeline_without_a_target_names_the_missing_field():
    controller = Controller(Scope(["example.com"]), True)
    with pytest.raises(Rejected, match="pipeline target is required"):
        validate_pipeline(controller, {"version": 1, "nodes": [
            {"id": "dns", "tool": "dnsx", "input": "target"}]})


def test_dns_names_are_grouped_into_jobs_and_the_stage_knob_never_launches(tmp_path):
    state, jobs = asyncio.run(_run(tmp_path))

    assert state["state"] == "succeeded"
    # Five names at batch_size 2 are three jobs, not five.
    assert len(jobs) == 3
    payloads = [payload for payload, _options in jobs]
    assert sum(len(payload.splitlines()) for payload in payloads) == 5
    assert max(len(payload.splitlines()) for payload in payloads) == 2
    # The real output count is read from the batches' candidates.
    assert state["nodes"]["dns"]["output_count"] == 5
    # batch_size configures the stage; the adapter never sees it.
    assert all("batch_size" not in options for _payload, options in jobs)


def test_preview_strips_the_stage_knob_before_preparing_a_node(tmp_path):
    from warden.pipeline_inspect import preview

    async def scenario():
        controller = Controller(Scope(["example.com", "*.example.com"]), True,
                                native_mode=True)
        _dnsx(tmp_path)
        try:
            with patch.dict(registry.ADAPTERS, {"seed-fixture": _seed_script(tmp_path)}), \
                    patch.dict(os.environ, {
                        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
                schema_id.cache_clear()
                return await preview(controller, _spec())
        finally:
            await controller.close()

    result = asyncio.run(scenario())

    assert result["valid"] is True, result["errors"]
    dns = next(row for row in result["nodes"] if row["tool"] == "dnsx")
    assert dns["example_plan"]["valid"] is True
    assert "batch_size" not in dns["example_plan"]["options"]


def test_a_batch_can_spend_one_job_of_budget_and_the_reason_names_the_consumer(tmp_path):
    state, jobs = asyncio.run(_run(tmp_path, max_jobs=2))

    # The seed stage spends one job and the first DNS batch the other; the three
    # names behind the remaining batches are reported as unlaunched inputs.
    assert state["state"] == "partial"
    assert state["summary"]["capped"] == 3
    assert state["nodes"]["dns"]["reason"] == "job budget reached: 3 input(s) not launched"
    assert "jobs were spent by" in state["reason"]
    assert "dnsx" in state["reason"]
    assert len(jobs) == 1
