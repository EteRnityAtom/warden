import asyncio
import sqlite3
import sys
import threading
import time
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.cli import parser
from warden.core import Controller, Scope
from warden.custom_tools import CustomAdapter, validate
from warden.daemon import request, serve
from warden.planning import schema_id
from warden.resume import scope_fingerprint
from warden.store.checkpoints import CheckpointStore


def _adapter(tmp_path):
    script = tmp_path / "seed_fixture.py"
    script.write_text(
        "import sys\n"
        "print(sys.argv[1] + '/seed-fixture', flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate({
        "name": "seed-fixture",
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def _spec():
    return {
        "version": 1,
        "target": "http://127.0.0.1:9999",
        "nodes": [{"id": "seed", "tool": "seed-fixture", "input": "target"}],
        "timeout": 20,
    }


def _custom_adapter(tmp_path, name, *, output=None, marker=None, sleep=0,
                    input_kind="host"):
    script = tmp_path / f"{name}.py"
    lines = ["import time"]
    if marker is not None:
        lines.append(f"from pathlib import Path\nPath({str(marker)!r}).write_text('ready')")
    if output is not None:
        lines.append(f"print({output!r}, flush=True)")
    if sleep:
        lines.append(f"time.sleep({sleep})")
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return CustomAdapter(validate({
        "name": name,
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": input_kind},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


async def _wait_until(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("timed out waiting for the durable checkpoint state")


def _copy_database(source, destination):
    with sqlite3.connect(source) as source_db, sqlite3.connect(destination) as target_db:
        source_db.backup(target_db)


def _simulate_crash(store, run_id):
    """Reopen a copied database the way startup reconciliation would."""
    for job in store.jobs_for_run(run_id):
        if job["state"] in {"queued", "running"}:
            store.interrupt_job(job["job_id"], "simulated crash")
    for node in store.load_run(run_id)["nodes"]:
        if node["state"] == "running":
            store.set_node_state(run_id, node["node_id"], "interrupted",
                                 reason="simulated crash")
    store.mark_run_state(run_id, "interrupted", reason="simulated crash")


def _seed_expired_run(database, run_id, state, *, expired=True):
    store = CheckpointStore(database, owner_id=f"seed-{run_id}", pid=1,
                            clock=(lambda: 1000.0) if expired else time.time)
    store.open()
    try:
        scope = Scope([], enforce=False)
        store.create_run(
            run_id=run_id, kind="pipeline", target="example.com",
            spec={"target": "example.com"},
            scope_sha256=scope_fingerprint(scope),
            nodes=[{"node_id": "recon", "tool": "subfinder",
                    "target": "example.com", "resume_mode": "restart"}])
        store.add_inputs(run_id, "recon", ["example.com"])
        if state == "interrupted":
            store.mark_run_state(run_id, "interrupted", reason="old interruption")
        else:
            store.finish_run(run_id, state)
    finally:
        store.close()


def test_pipeline_persists_durable_run_and_exposes_a_plan(tmp_path):
    async def scenario():
        store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="controller",
                                pid=1)
        store.open()
        store.claim_owner()
        controller = Controller(Scope([], enforce=False), True, native_mode=True,
                                checkpoint_store=store)
        adapter = _adapter(tmp_path)
        try:
            with patch.dict(registry.ADAPTERS, {"seed-fixture": adapter}):
                schema_id.cache_clear()
                result = await controller.run_pipeline(_spec())
                await controller.runs[result["id"]]["task"]

            loaded = store.load_run(result["id"])
            assert loaded is not None
            assert loaded["run"]["state"] == "succeeded"
            assert loaded["nodes"][0]["state"] == "succeeded"
            assert loaded["inputs"][0]["status"] == "succeeded"
            assert loaded["jobs"][0]["state"] == "succeeded"
            assert loaded["jobs"][0]["pid"] is not None
            assert loaded["outputs"][0]["kind"] == "endpoint"

            plan = controller.resume_plan(result["id"])
            assert plan["auto_resume"] is False
            assert plan["requires_confirmation"] is True
            assert plan["state"] == "succeeded"
            assert plan["resumable"] is False
        finally:
            await controller.close()
            store.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_daemon_resume_plan_reads_an_interrupted_run(tmp_path):
    async def scenario():
        tmp_path.chmod(0o700)
        database = tmp_path / "checkpoints.sqlite"
        store = CheckpointStore(database, owner_id="seed", pid=1)
        store.open()
        store.claim_owner()
        scope = Scope([], enforce=False)
        store.create_run(
            run_id="interrupted-run", kind="pipeline", target="example.com",
            spec={"target": "example.com"},
            scope_sha256=scope_fingerprint(scope),
            nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                    "resume_mode": "restart", "state": "interrupted"}])
        store.add_inputs("interrupted-run", "recon", ["example.com"])
        store.mark_run_state("interrupted-run", "interrupted", reason="simulated crash")
        store.close()

        socket = tmp_path / "daemon.sock"
        server = asyncio.create_task(serve(
            socket, None, True, 3, 5, native_mode=True, enforce_scope=False,
            checkpoints=database))
        try:
            for _ in range(150):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(0.02)
            assert not server.done(), "daemon failed before opening its socket"
            response = await request(socket, {"cmd": "resume-plan", "run": "interrupted-run"})
            assert response["ok"] is True
            plan = response["result"]
            assert plan["run_id"] == "interrupted-run"
            assert plan["state"] == "interrupted"
            assert plan["auto_resume"] is False
            assert plan["requires_confirmation"] is True
            assert plan["resumable"] is True
            assert plan["launch_count"] == 1
            assert plan["nodes"][0]["action"] == "restart"
            listing = await request(socket, {"cmd": "checkpoint-runs", "limit": 25})
            assert listing["ok"] is True
            assert [run["run_id"] for run in listing["result"]] == ["interrupted-run"]
            assert listing["result"][0]["state"] == "interrupted"
            assert listing["result"][0]["spec"]["target"] == "example.com"

            deleted = await request(socket, {"cmd": "checkpoint-run-delete",
                                             "run": "interrupted-run"})
            assert deleted["ok"] is True
            assert deleted["result"]["checkpoint"] is True
            listing = await request(socket, {"cmd": "checkpoint-runs", "limit": 25})
            assert listing["result"] == []
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    asyncio.run(scenario())


def test_daemon_prunes_expired_checkpoints_at_startup_and_periodically(tmp_path):
    async def scenario():
        tmp_path.chmod(0o700)
        database = tmp_path / "checkpoints.sqlite"
        _seed_expired_run(database, "startup-terminal", "succeeded")
        _seed_expired_run(database, "startup-interrupted", "interrupted")
        _seed_expired_run(database, "startup-partial", "partial")
        _seed_expired_run(database, "recent-partial", "partial", expired=False)

        socket = tmp_path / "daemon.sock"
        with patch("warden.daemon.CHECKPOINT_PRUNE_INTERVAL_SECONDS", 0.05):
            server = asyncio.create_task(serve(
                socket, None, True, 3, 5, native_mode=True, enforce_scope=False,
                checkpoints=database))
            try:
                for _ in range(150):
                    if socket.exists() or server.done():
                        break
                    await asyncio.sleep(0.02)
                assert not server.done(), "daemon failed before opening its socket"

                listing = await request(socket, {"cmd": "checkpoint-runs", "limit": 25})
                assert listing["ok"] is True
                ids = {run["run_id"] for run in listing["result"]}
                assert ids.isdisjoint({"startup-terminal", "startup-interrupted", "startup-partial"})
                assert "recent-partial" in ids

                # Insert after startup so only the periodic sweep can remove it.
                _seed_expired_run(database, "periodic-terminal", "succeeded")
                _seed_expired_run(database, "periodic-interrupted", "interrupted")
                _seed_expired_run(database, "periodic-partial", "partial")
                for _ in range(200):
                    listing = await request(socket, {"cmd": "checkpoint-runs", "limit": 25})
                    assert listing["ok"] is True
                    ids = {run["run_id"] for run in listing["result"]}
                    if ids.isdisjoint({"periodic-terminal", "periodic-interrupted",
                                       "periodic-partial"}):
                        break
                    await asyncio.sleep(0.05)
                else:
                    raise AssertionError("periodic checkpoint pruning did not run")
                assert "recent-partial" in ids
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)

    asyncio.run(scenario())


def test_dag_crash_snapshot_exposes_a_read_only_restart_plan(tmp_path):
    async def scenario():
        database = tmp_path / "checkpoints.sqlite"
        crash_copy = tmp_path / "crash.sqlite"
        store = CheckpointStore(database, owner_id="controller", pid=1)
        store.open()
        store.claim_owner()
        marker = tmp_path / "hold.ready"
        adapters = {
            "dag-seed": _custom_adapter(tmp_path, "dag_seed", output="http://example.com/"),
            "dag-hold": _custom_adapter(tmp_path, "dag_hold", marker=marker, sleep=30),
        }
        scope = Scope(["example.com"])
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        run_id = None
        try:
            with patch.dict(registry.ADAPTERS, adapters):
                schema_id.cache_clear()
                result = await controller.run_dag([
                    {"id": "seed", "tool": "dag-seed", "target": "example.com",
                     "options": {}, "after": []},
                    {"id": "hold", "tool": "dag-hold", "target": "example.com",
                     "options": {}, "after": ["seed"]},
                ])
                run_id = result["id"]
                await _wait_until(marker.exists)
                await _wait_until(lambda: any(
                    job["node_id"] == "hold" and job["state"] == "running"
                    for job in store.jobs_for_run(run_id)))
                await asyncio.to_thread(_copy_database, database, crash_copy)

            loaded = store.load_run(run_id)
            assert loaded["run"]["kind"] == "dag"
            assert loaded["outputs"] == []
            assert {node["node_id"] for node in loaded["nodes"]} == {"seed", "hold"}
            assert next(node for node in loaded["nodes"] if node["node_id"] == "seed")["state"] == "succeeded"
            assert next(node for node in loaded["nodes"] if node["node_id"] == "hold")["state"] == "running"
            assert any(row["node_id"] == "hold" and row["status"] == "running"
                       for row in loaded["inputs"])
        finally:
            if run_id is not None:
                await controller.stop_run(run_id)
            await controller.close()
            store.close()

        recovered = CheckpointStore(crash_copy, owner_id="controller", pid=2)
        recovered.open()
        recovered.claim_owner()
        try:
            _simulate_crash(recovered, run_id)
            recovered_controller = Controller(scope, True, native_mode=True,
                                              checkpoint_store=recovered)
            try:
                plan = recovered_controller.resume_plan(run_id)
            finally:
                await recovered_controller.close()
        finally:
            recovered.close()

        assert plan["kind"] == "dag"
        assert plan["state"] == "interrupted"
        assert plan["auto_resume"] is False
        assert plan["requires_confirmation"] is True
        assert plan["resumable"] is True
        by_id = {node["node_id"]: node for node in plan["nodes"]}
        assert by_id["seed"]["action"] == "skip"
        assert by_id["hold"]["action"] == "restart"
        assert by_id["hold"]["inputs"][0]["mode"] == "restart"

    asyncio.run(scenario())


def test_url_list_crash_snapshot_exposes_a_read_only_restart_plan(tmp_path):
    async def scenario():
        database = tmp_path / "checkpoints.sqlite"
        crash_copy = tmp_path / "crash.sqlite"
        store = CheckpointStore(database, owner_id="controller", pid=1)
        store.open()
        store.claim_owner()
        marker = tmp_path / "url-hold.ready"
        adapter = _custom_adapter(tmp_path, "url_hold", marker=marker, sleep=30,
                                  input_kind="url")
        scope = Scope(["example.com"])
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        run_id = None
        try:
            with patch.dict(registry.ADAPTERS, {"url-hold": adapter}):
                schema_id.cache_clear()
                result = await controller.run_urls(
                    "url-hold", ["https://example.com/a"])
                run_id = result["id"]
                await _wait_until(marker.exists)
                await _wait_until(lambda: any(
                    job["node_id"] == "url_0" and job["state"] == "running"
                    for job in store.jobs_for_run(run_id)))
                await asyncio.to_thread(_copy_database, database, crash_copy)

            loaded = store.load_run(run_id)
            assert loaded["run"]["kind"] == "url-list"
            assert loaded["outputs"] == []
            assert loaded["run"]["target"] == "https://example.com/a"
            assert [node["node_id"] for node in loaded["nodes"]] == ["url_0"]
            assert loaded["nodes"][0]["state"] == "running"
            assert loaded["inputs"][0]["status"] == "running"
        finally:
            if run_id is not None:
                await controller.stop_run(run_id)
            await controller.close()
            store.close()

        recovered = CheckpointStore(crash_copy, owner_id="controller", pid=2)
        recovered.open()
        recovered.claim_owner()
        try:
            _simulate_crash(recovered, run_id)
            recovered_controller = Controller(scope, True, native_mode=True,
                                              checkpoint_store=recovered)
            try:
                plan = recovered_controller.resume_plan(run_id)
            finally:
                await recovered_controller.close()
        finally:
            recovered.close()

        assert plan["kind"] == "url-list"
        assert plan["state"] == "interrupted"
        assert plan["auto_resume"] is False
        assert plan["requires_confirmation"] is True
        assert plan["resumable"] is True
        assert plan["nodes"][0]["action"] == "restart"
        assert plan["nodes"][0]["inputs"][0]["value"] == "https://example.com/a"

    asyncio.run(scenario())


def test_recipe_crash_snapshot_exposes_a_read_only_restart_plan(tmp_path):
    async def scenario():
        database = tmp_path / "checkpoints.sqlite"
        crash_copy = tmp_path / "crash.sqlite"
        store = CheckpointStore(database, owner_id="controller", pid=1)
        store.open()
        store.claim_owner()
        marker = tmp_path / "final.ready"
        adapters = {
            "subfinder": _custom_adapter(tmp_path, "recipe_seed", output="www.example.com"),
            "httpx": _custom_adapter(tmp_path, "recipe_probe",
                                      output="https://www.example.com/live"),
            "katana": _custom_adapter(tmp_path, "recipe_final", marker=marker,
                                       sleep=30, input_kind="url"),
        }
        scope = Scope(["example.com", "*.example.com"])
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        run_id = None
        try:
            with patch.dict(registry.ADAPTERS, adapters):
                schema_id.cache_clear()
                result = await controller.run_recipe("subdomain-web", "example.com", {})
                run_id = result["id"]
                await _wait_until(marker.exists)
                await _wait_until(lambda: any(
                    job["node_id"] == "final" and job["state"] == "running"
                    for job in store.jobs_for_run(run_id)))
                await asyncio.to_thread(_copy_database, database, crash_copy)

            loaded = store.load_run(run_id)
            assert loaded["run"]["kind"] == "recipe"
            assert loaded["outputs"] == []
            assert {node["node_id"] for node in loaded["nodes"]} == {"seed", "probe", "final"}
            state_by_node = {node["node_id"]: node["state"] for node in loaded["nodes"]}
            assert state_by_node["seed"] == "succeeded"
            assert state_by_node["probe"] == "succeeded"
            assert state_by_node["final"] == "running"
            assert any(row["node_id"] == "final" and row["status"] == "running"
                       for row in loaded["inputs"])
        finally:
            if run_id is not None:
                await controller.stop_run(run_id)
            await controller.close()
            store.close()

        recovered = CheckpointStore(crash_copy, owner_id="controller", pid=2)
        recovered.open()
        recovered.claim_owner()
        try:
            _simulate_crash(recovered, run_id)
            recovered_controller = Controller(scope, True, native_mode=True,
                                              checkpoint_store=recovered)
            try:
                plan = recovered_controller.resume_plan(run_id)
            finally:
                await recovered_controller.close()
        finally:
            recovered.close()

        assert plan["kind"] == "recipe"
        assert plan["state"] == "interrupted"
        assert plan["auto_resume"] is False
        assert plan["requires_confirmation"] is True
        assert plan["resumable"] is True
        by_id = {node["node_id"]: node for node in plan["nodes"]}
        assert by_id["seed"]["action"] == "skip"
        assert by_id["probe"]["action"] == "skip"
        assert by_id["final"]["action"] == "restart"

    asyncio.run(scenario())


def test_resume_plan_is_an_explicit_cli_command():
    args = parser().parse_args(["resume-plan", "run-1", "--fresh-budget"])
    assert args.cmd == "resume-plan"
    assert args.run == "run-1"
    assert args.fresh_budget is True


def test_resume_plan_requires_an_enabled_checkpoint_store():
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    with pytest.raises(Exception, match="checkpoint store is not enabled"):
        controller.resume_plan("run-1")


def test_large_node_output_write_keeps_the_event_loop_responsive(tmp_path):
    async def scenario():
        store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="loop", pid=1)
        store.open()
        store.claim_owner()
        scope = Scope([], enforce=False)
        store.create_run(
            run_id="loop-run", kind="pipeline", target="example.com",
            spec={"target": "example.com"}, scope_sha256=scope_fingerprint(scope),
            nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                    "resume_mode": "restart"}])
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                ticks += 1
                await asyncio.sleep(0.001)

        task = asyncio.create_task(ticker())
        try:
            outputs = {("asset", f"h{index}.example.com") for index in range(3000)}
            await controller._checkpoint_node_finished_async(
                "loop-run", "recon", "succeeded", outputs, producer_job="job-1")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            loaded = store.load_run("loop-run")
            await controller.close()
            store.close()
        assert len(loaded["outputs"]) == 3000
        assert loaded["nodes"][0]["state"] == "succeeded"
        # The ticker can only advance if the output write yielded the loop
        # between batches; the removed synchronous loop returned zero here.
        assert ticks > 0

    asyncio.run(scenario())


def test_large_input_materialization_keeps_the_event_loop_responsive(tmp_path):
    async def scenario():
        store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="inputs", pid=1)
        store.open()
        store.claim_owner()
        scope = Scope([], enforce=False)
        store.create_run(
            run_id="input-run", kind="pipeline", target="example.com",
            spec={"target": "example.com"}, scope_sha256=scope_fingerprint(scope),
            nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                    "resume_mode": "restart"}])
        controller = Controller(scope, True, native_mode=True, checkpoint_store=store)
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                ticks += 1
                await asyncio.sleep(0.001)

        task = asyncio.create_task(ticker())
        values = [f"h{index}.example.com" for index in range(3000)]
        try:
            mapping = await controller._checkpoint_inputs_async(
                "input-run", "recon", values, kind="asset")
            # A second call must reuse the materialized rows, not re-insert them.
            again = await controller._checkpoint_inputs_async(
                "input-run", "recon", values, kind="asset")
            rows = store.inputs_for_node("input-run", "recon")
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await controller.close()
            store.close()
        assert len(mapping) == 3000 and mapping == again
        assert [row["ordinal"] for row in rows] == list(range(3000))
        assert {row["value"] for row in rows} == set(values)
        # Input materialization used to run on the loop thread; the ticker could
        # not advance at all while 3000 rows were written and re-read.
        assert ticks > 0

    asyncio.run(scenario())


def test_daemon_resume_plan_runs_off_the_event_loop(tmp_path):
    async def scenario():
        tmp_path.chmod(0o700)
        database = tmp_path / "checkpoints.sqlite"
        store = CheckpointStore(database, owner_id="seed", pid=1)
        store.open()
        store.claim_owner()
        scope = Scope([], enforce=False)
        store.create_run(
            run_id="plan-run", kind="pipeline", target="example.com",
            spec={"target": "example.com"}, scope_sha256=scope_fingerprint(scope),
            nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                    "resume_mode": "restart"}])
        store.add_inputs("plan-run", "recon", ["example.com"])
        store.mark_run_state("plan-run", "interrupted", reason="simulated crash")
        store.close()

        socket = tmp_path / "daemon.sock"
        server = asyncio.create_task(serve(
            socket, None, True, 3, 5, native_mode=True, enforce_scope=False,
            checkpoints=database))
        seen = []
        original = Controller.resume_plan

        def spy(self, run_id, **kwargs):
            # Reading a large durable run must not occupy the loop thread.
            seen.append(threading.current_thread() is threading.main_thread())
            return original(self, run_id, **kwargs)

        try:
            for _ in range(150):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(0.02)
            assert not server.done(), "daemon failed before opening its socket"
            with patch.object(Controller, "resume_plan", spy):
                response = await request(socket, {"cmd": "resume-plan", "run": "plan-run"})
            assert response["ok"] is True, response
            assert response["result"]["launch_count"] == 1
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)
        assert seen == [False], "resume plan was built on the event-loop thread"

    asyncio.run(scenario())


def test_daemon_surface_view_runs_off_the_event_loop(tmp_path):
    async def scenario():
        tmp_path.chmod(0o700)
        socket = tmp_path / "surface-daemon.sock"
        server = asyncio.create_task(serve(
            socket, None, True, 3, 5, native_mode=True, enforce_scope=False))
        seen = []
        original = Controller.surface_snapshot

        def spy(self, limit=1000, search="", **kwargs):
            # A full surface walk must not occupy the loop thread: status and
            # heartbeat commands still need to answer while it builds.
            seen.append(threading.current_thread() is threading.main_thread())
            return original(self, limit, search, **kwargs)

        try:
            for _ in range(150):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(0.02)
            assert not server.done(), "daemon failed before opening its socket"
            with patch.object(Controller, "surface_snapshot", spy):
                response = await request(socket, {"cmd": "surface", "limit": 5})
            assert response["ok"] is True, response
            assert "subdomains" in response["result"]
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)
        assert seen == [False], "surface view was built on the event-loop thread"

    asyncio.run(scenario())
