import asyncio
import sys
import threading
import time
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.cli import parser
from warden.core import Controller, Rejected, Scope
from warden.custom_tools import CustomAdapter, validate
from warden.planning import schema_id
from warden.resume import scope_fingerprint
from warden.store.checkpoints import CheckpointStore


TARGET = "http://example.com/"


def _fixture(tmp_path, name, output, marker):
    script = tmp_path / f"{name}.py"
    script.write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        f"print({output!r}, flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate({
        "name": name,
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def _slow_fixture(tmp_path, name, marker):
    script = tmp_path / f"{name}-slow.py"
    script.write_text(
        "import time\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        "time.sleep(60)\n"
        "print('http://example.com/slow', flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate({
        "name": name,
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def _spec():
    return {
        "version": 1,
        "name": "resume-fixture",
        "target": TARGET,
        "nodes": [
            {"id": "seed", "tool": "seed-fixture", "input": "target"},
            {"id": "probe", "tool": "probe-fixture",
             "input": {"from": ["seed"], "kind": "endpoint", "transform": "url"}},
            {"id": "final", "tool": "final-fixture",
             "input": {"from": ["probe"], "kind": "endpoint", "transform": "url"}},
        ],
        "timeout": 20,
    }


def _store(tmp_path, scope):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="resume",
                            pid=1)
    store.open()
    store.claim_owner()
    store.create_run(
        run_id="old", kind="pipeline", target=TARGET, spec=_spec(),
        scope_sha256=scope_fingerprint(scope), deadline_at=time.time() - 60,
        nodes=[
            {"node_id": "seed", "tool": "seed-fixture", "target": TARGET,
             "dependencies": [], "state": "succeeded", "resume_mode": "restart"},
            {"node_id": "probe", "tool": "probe-fixture", "target": TARGET,
             "dependencies": ["seed"], "state": "failed", "resume_mode": "restart"},
            {"node_id": "final", "tool": "final-fixture", "target": TARGET,
             "dependencies": ["probe"], "state": "blocked", "resume_mode": "restart"},
        ])
    store.add_node_output(run_id="old", node_id="seed", kind="endpoint",
                          value="http://example.com/seed", producer_job="old-seed")
    store.mark_run_state("old", "failed", reason="pipeline total deadline exceeded")
    return store


def _adapters(tmp_path):
    return {
        "seed-fixture": _fixture(tmp_path, "seed_fixture", "http://example.com/seed",
                                  tmp_path / "seed.marker"),
        "probe-fixture": _fixture(tmp_path, "probe_fixture", "http://example.com/probe",
                                   tmp_path / "probe.marker"),
        "final-fixture": _fixture(tmp_path, "final_fixture", "http://example.com/final",
                                   tmp_path / "final.marker"),
    }


def _node_states(loaded):
    return {node["node_id"]: node["state"] for node in loaded["nodes"]}


def test_job_budget_is_reported_as_a_limit_not_a_stage_error(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        controller = Controller(scope, True, native_mode=True)
        try:
            with patch.dict(registry.ADAPTERS, _adapters(tmp_path)):
                schema_id.cache_clear()
                run = await controller.run_pipeline({**_spec(), "max_jobs": 1})
                await controller.runs[run["id"]]["task"]
                state = controller.runs[run["id"]]
                assert state["state"] == "partial"
                assert state["summary"]["capped"] == 1
                assert "job budget reached" in state["reason"]
                assert "stage error" not in state["reason"]
                assert state["nodes"]["probe"]["state"] == "partial"
                assert "job budget reached" in state["nodes"]["probe"]["reason"]
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_resume_run_preserves_success_and_reruns_failed_and_blocked(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with patch.dict(registry.ADAPTERS, _adapters(tmp_path)):
                schema_id.cache_clear()
                with pytest.raises(Rejected, match="fresh budget"):
                    await controller.resume_run("old")
                result = await controller.resume_run("old", fresh_budget=True)
                assert result["resume_of"] == "old"
                await controller.runs[result["id"]]["task"]

            live = controller.runs[result["id"]]
            assert live["state"] == "succeeded"
            assert live["nodes"]["seed"]["state"] == "succeeded"
            assert live["nodes"]["probe"]["state"] == "succeeded"
            assert live["nodes"]["final"]["state"] == "succeeded"

            launched = {job.tool for job in controller.jobs.values()}
            assert launched == {"probe-fixture", "final-fixture"}
            assert not (tmp_path / "seed.marker").exists()
            assert (tmp_path / "probe.marker").exists()
            assert (tmp_path / "final.marker").exists()

            resumed = store.load_run(result["id"])
            assert _node_states(resumed) == {
                "seed": "succeeded", "probe": "succeeded", "final": "succeeded"}
            assert resumed["run"]["resume_of"] == "old"
            seed_values = {row["value"] for row in resumed["outputs"]
                           if row["node_id"] == "seed"}
            assert "http://example.com/seed" in seed_values
            assert {row["value"] for row in resumed["outputs"]
                    if row["node_id"] == "final"} == {"http://example.com/final"}

            original = store.load_run("old")
            assert original["run"]["state"] == "failed"
            assert _node_states(original) == {
                "seed": "succeeded", "probe": "failed", "final": "blocked"}
        finally:
            await controller.close()
            store.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_resume_run_reuses_a_successful_prefix_and_reruns_only_the_tail(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        store.set_node_state("old", "probe", "succeeded")
        store.add_node_output(run_id="old", node_id="probe", kind="endpoint",
                              value="http://example.com/probe", producer_job="old-probe")
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with patch.dict(registry.ADAPTERS, _adapters(tmp_path)):
                schema_id.cache_clear()
                result = await controller.resume_run("old", fresh_budget=True)
                await controller.runs[result["id"]]["task"]

            assert controller.runs[result["id"]]["state"] == "succeeded"
            assert {job.tool for job in controller.jobs.values()} == {"final-fixture"}
            assert not (tmp_path / "seed.marker").exists()
            assert not (tmp_path / "probe.marker").exists()
            assert (tmp_path / "final.marker").exists()
        finally:
            await controller.close()
            store.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_resume_run_builds_its_context_off_the_event_loop(tmp_path):
    async def scenario():
        store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="resume", pid=1)
        store.open()
        controller = Controller(Scope([], enforce=False), True, native_mode=True,
                                checkpoint_store=store)
        seen = []

        class Stop(Exception):
            pass

        def fake_build(_store, run_id, **kwargs):
            seen.append(threading.current_thread() is threading.main_thread())
            raise Stop()

        try:
            with patch("warden.resume.build_resume_execution", fake_build):
                with pytest.raises(Stop):
                    await controller.resume_run("any-run")
        finally:
            await controller.close()
            store.close()
        assert seen == [False], "resume-run read its durable rows on the loop thread"

    asyncio.run(scenario())


def test_resume_plan_only_offers_failed_runs_with_explicit_retry(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        store.add_inputs("old", "probe", ["http://example.com/seed"])
        input_id = store.inputs_for_node("old", "probe")[0]["input_id"]
        store.start_job(job_id="old-probe", run_id="old", node_id="probe",
                        tool="probe-fixture", target=TARGET, options={}, command=[],
                        profile="unauth", input_id=input_id)
        store.finish_job("old-probe", "succeeded")
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            default = controller.resume_plan("old")
            assert default["resumable"] is False
            assert {node["node_id"]: node["action"] for node in default["nodes"]}["probe"] == "blocked"
            plan = controller.resume_plan("old", fresh_budget=True, retry_failed=True)
            assert plan["resumable"] is True
            assert plan["retry_failed"] is True
            assert plan["launch_count"] == 2
            assert {node["node_id"]: node["action"] for node in plan["nodes"]} == {
                "seed": "skip", "probe": "restart", "final": "restart"}
        finally:
            await controller.close()
            store.close()

    asyncio.run(scenario())


def test_deadline_failed_pipeline_resumes_with_a_fresh_budget(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="deadline",
                                pid=1)
        store.open()
        store.claim_owner()
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        adapters = _adapters(tmp_path)
        fast_probe = adapters["probe-fixture"]
        adapters["probe-fixture"] = _slow_fixture(tmp_path, "probe-fixture",
                                                  tmp_path / "probe.marker")
        try:
            with patch.dict(registry.ADAPTERS, adapters):
                schema_id.cache_clear()
                # Let the pipeline deadline, rather than a per-job cap, abort the run.
                with patch("warden.pipelines.bounded_job_options",
                           lambda options, deadline: dict(options)):
                    failed = await controller.run_pipeline({**_spec(), "timeout": 8})
                    await controller.runs[failed["id"]]["task"]
                assert controller.runs[failed["id"]]["state"] == "failed"
                assert _node_states(store.load_run(failed["id"])) == {
                    "seed": "succeeded", "probe": "killed", "final": "blocked"}

                registry.ADAPTERS["probe-fixture"] = fast_probe
                schema_id.cache_clear()
                (tmp_path / "seed.marker").unlink(missing_ok=True)
                (tmp_path / "probe.marker").unlink(missing_ok=True)
                resumed = await controller.resume_run(failed["id"], fresh_budget=True)
                await controller.runs[resumed["id"]]["task"]

            assert resumed["resume_of"] == failed["id"]
            assert controller.runs[resumed["id"]]["state"] == "succeeded"
            assert {controller.jobs[job_id].tool for job_id in resumed["job_ids"]} == {
                "probe-fixture", "final-fixture"}
            assert not (tmp_path / "seed.marker").exists()
            assert (tmp_path / "probe.marker").exists()
            assert (tmp_path / "final.marker").exists()
        finally:
            await controller.close()
            store.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_resume_run_refuses_a_durable_unsafe_option(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        store.set_node_state("old", "seed", "blocked",
                             reason="unsafe option(s): exact_args")
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with pytest.raises(Rejected, match="unsafe option"):
                await controller.resume_run("old", fresh_budget=True)
        finally:
            await controller.close()
            store.close()

    asyncio.run(scenario())


def test_resume_run_rejects_a_run_with_nothing_to_retry(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        for node_id in ("probe", "final"):
            store.set_node_state("old", node_id, "succeeded")
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with pytest.raises(Rejected, match="no unfinished stages"):
                await controller.resume_run("old", fresh_budget=True)
        finally:
            await controller.close()
            store.close()

    asyncio.run(scenario())


def test_resume_run_applies_an_explicit_budget_override(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with patch.dict(registry.ADAPTERS, _adapters(tmp_path)):
                schema_id.cache_clear()
                result = await controller.resume_run("old", fresh_budget=True, timeout=45)
                await controller.runs[result["id"]]["task"]
            stored = store.get_run(result["id"])
            assert stored["spec"]["timeout"] == 45
            assert stored["deadline_at"] - stored["started_at"] == pytest.approx(45, abs=1)
        finally:
            await controller.close()
            store.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_resume_run_rejects_an_out_of_range_budget(tmp_path):
    async def scenario():
        scope = Scope(["example.com"])
        store = _store(tmp_path, scope)
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        try:
            with pytest.raises(Rejected, match="resume timeout"):
                await controller.resume_run("old", fresh_budget=True, timeout=-1)
        finally:
            await controller.close()
            store.close()

    asyncio.run(scenario())


def test_resume_run_is_an_explicit_cli_command():
    args = parser().parse_args(["resume-run", "run-1", "--fresh-budget"])
    assert args.cmd == "resume-run"
    assert args.run == "run-1"
    assert args.fresh_budget is True
    assert args.timeout is None

    larger = parser().parse_args(["resume-run", "run-1", "--fresh-budget", "--timeout", "120"])
    assert larger.timeout == 120
    plan = parser().parse_args(["resume-plan", "run-1", "--timeout", "120"])
    assert plan.timeout == 120
