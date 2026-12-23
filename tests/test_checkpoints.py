import hashlib
import json
import os

import pytest

from warden.store.checkpoints import (
    CheckpointError,
    CheckpointStore,
    RETENTION_INTERRUPTED_SECONDS,
    RETENTION_TERMINAL_SECONDS,
)


def _sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _store(tmp_path, clock, owner="owner-a", pid=10):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id=owner,
                            pid=pid, clock=lambda: clock[0])
    store.open()
    store.claim_owner()
    return store


def _run(store, *, run_id="run-1", deadline=None, nodes=None):
    return store.create_run(
        run_id=run_id, kind="pipeline", target="example.com",
        spec={"target": "example.com", "stages": ["subfinder", "httpx"]},
        scope_sha256=_sha("example.com"), deadline_at=deadline,
        nodes=nodes or [
            {"node_id": "recon", "tool": "subfinder", "target": "example.com",
             "resume_mode": "restart"},
            {"node_id": "probe", "tool": "httpx", "target": "example.com",
             "resume_mode": "restart"},
        ])


def test_store_persists_run_inputs_job_checkpoint_and_outputs(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        store.add_inputs("run-1", "recon", ["example.com", "www.example.com"])
        inputs = store.inputs_for_node("run-1", "recon")
        job = store.start_job(
            run_id="run-1", node_id="recon", tool="subfinder",
            target=inputs[0]["value"], input_id=inputs[0]["input_id"],
            options={"rate": 20}, command=["subfinder", "-d", "example.com"])
        assert job["state"] == "queued"
        assert json.loads(job["options_json"]) == {"rate": 20}
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "running"

        clock[0] = 1001.0
        store.mark_job_running(job["job_id"], pid=123, pid_start_ticks=456, pgid=123)
        checkpoint = store.record_checkpoint(
            job["job_id"], state={"line": 12}, input_cursor={"offset": 12},
            partial_outputs=["www.example.com"])
        assert checkpoint["generation"] == 1
        assert store.checkpoint_count(job["job_id"]) == 1

        store.finish_job(job["job_id"], "succeeded", returncode=0)
        store.add_node_output(run_id="run-1", node_id="recon", kind="asset",
                              value="www.example.com", producer_job=job["job_id"])
        store.set_node_state("run-1", "recon", "succeeded")
        store.finish_run("run-1", "succeeded")

        loaded = store.load_run("run-1")
        assert loaded["run"]["state"] == "succeeded"
        assert loaded["jobs"][0]["state"] == "succeeded"
        assert loaded["outputs"][0]["value"] == "www.example.com"
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "succeeded"
    finally:
        store.close()


def test_unsafe_options_are_blocked_and_never_persisted(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        store.add_inputs("run-1", "recon", ["example.com"])
        input_row = store.inputs_for_node("run-1", "recon")[0]
        job = store.start_job(
            run_id="run-1", node_id="recon", tool="nuclei", target="example.com",
            input_id=input_row["input_id"],
            options={"exact_args": ["-H", "Authorization: secret"],
                     "auth_headers": {"Authorization": "secret"}, "rate": 10},
            command=["nuclei", "-u", "example.com"])
        assert job["state"] == "blocked"
        assert json.loads(job["options_json"]) == {"rate": 10}
        assert "secret" not in job["options_json"]
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "blocked"
        assert store.running_jobs() == []
    finally:
        store.close()


def test_credential_bearing_request_options_never_reach_sqlite(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        secret_options = {
            "headers": ["Authorization: Bearer checkpoint-secret"],
            "request_body": "username=alice&password=hunter2",
            "fuzz_url": "https://alice:swordfish@example.com/FUZZ",
            "cookies": ["session=checkpoint-cookie"],
            "rate": 10,
        }
        store.create_run(
            run_id="secret-run", kind="pipeline", target="example.com",
            spec={"target": "example.com", "nodes": [
                {"id": "fuzz", "tool": "ffuf", "options": secret_options}]},
            scope_sha256=_sha("example.com"),
            nodes=[{"node_id": "fuzz", "tool": "ffuf", "target": "example.com",
                    "options": secret_options}])
        store.add_inputs("secret-run", "fuzz", ["example.com"])
        input_row = store.inputs_for_node("secret-run", "fuzz")[0]
        job = store.start_job(
            run_id="secret-run", node_id="fuzz", tool="ffuf", target="example.com",
            input_id=input_row["input_id"], options=secret_options,
            command=["ffuf", "-u", "https://example.com/FUZZ"])
        store.record_checkpoint(
            job["job_id"],
            state={"request_headers": ["Authorization: Bearer checkpoint-secret"],
                   "line": 4},
            input_cursor={"http_proxy": "http://alice:swordfish@proxy.example",
                          "offset": 12},
            partial_outputs=[{"request_body": "password=hunter2"}, "safe-output"])

        assert job["state"] == "blocked"
        assert json.loads(job["options_json"]) == {"rate": 10}
        raw = "\n".join(
            row[0] for row in store._db.execute(
                "SELECT spec_json FROM resume_runs WHERE run_id='secret-run' "
                "UNION ALL SELECT options_json FROM resume_nodes WHERE run_id='secret-run' "
                "UNION ALL SELECT options_json FROM resume_jobs WHERE run_id='secret-run' "
                "UNION ALL SELECT state_json FROM resume_checkpoints "
                "WHERE job_id=? "
                "UNION ALL SELECT input_cursor_json FROM resume_checkpoints "
                "WHERE job_id=? "
                "UNION ALL SELECT partial_outputs_json FROM resume_checkpoints "
                "WHERE job_id=?", (job["job_id"],) * 3))
        for marker in ("checkpoint-secret", "hunter2", "swordfish", "checkpoint-cookie"):
            assert marker not in raw
        assert '"headers"' not in raw and '"request_body"' not in raw
        assert '"fuzz_url"' not in raw and '"cookies"' not in raw
        assert '"request_headers"' not in raw and '"http_proxy"' not in raw
    finally:
        store.close()


def test_owner_lease_rejects_a_second_daemon_and_heartbeat_requires_ownership(tmp_path):
    clock = [1000.0]
    # A live PID is what makes the other lease a running daemon; a lease whose
    # owner process is gone is stolen, which is how a hard-killed workspace is
    # restored (see test_workspace_recovery).
    first = _store(tmp_path, clock, owner="owner-a", pid=os.getpid())
    second = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="owner-b",
                             pid=os.getpid(), clock=lambda: clock[0])
    second.open()
    try:
        with pytest.raises(CheckpointError, match="another daemon"):
            second.claim_owner()
        first.heartbeat()
        with pytest.raises(CheckpointError, match="lease"):
            second.heartbeat()
    finally:
        second.close()
        first.close()


def test_failed_job_updates_only_its_own_input(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        store.add_inputs("run-1", "recon", ["a.example", "b.example"])
        first, second = store.inputs_for_node("run-1", "recon")
        job = store.start_job(run_id="run-1", node_id="recon", tool="subfinder",
                              target=first["value"], input_id=first["input_id"])
        store.mark_job_running(job["job_id"], pid=99, pid_start_ticks=1, pgid=99)
        store.finish_job(job["job_id"], "failed", returncode=1, reason="boom")
        rows = store.inputs_for_node("run-1", "recon")
        assert rows[0]["status"] == "failed"
        assert rows[1]["status"] == "pending"
    finally:
        store.close()


def test_prune_removes_old_terminal_and_interrupted_runs(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store, run_id="terminal")
        store.finish_run("terminal", "succeeded")
        _run(store, run_id="interrupted")
        store.mark_run_state("interrupted", "interrupted")
        _run(store, run_id="active")

        clock[0] = 1000.0 + RETENTION_TERMINAL_SECONDS + 1
        store.prune()
        states = {run["run_id"]: run["state"] for run in store.list_runs()}
        assert states == {"interrupted": "interrupted", "active": "running"}

        clock[0] = 1000.0 + RETENTION_INTERRUPTED_SECONDS + 1
        store.prune()
        states = {run["run_id"]: run["state"] for run in store.list_runs()}
        assert states == {"active": "running"}
    finally:
        store.close()


def test_node_outputs_are_written_in_one_indexed_batch(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        items = [("asset", f"h{index}.example.com") for index in range(1200)]
        assert store.add_node_outputs(run_id="run-1", node_id="recon", items=items,
                                      producer_job="job-1") == 1200
        outputs = store.load_run("run-1")["outputs"]
        assert len(outputs) == 1200
        assert [row["ordinal"] for row in outputs] == list(range(1200))
        indexes = {row["name"] for row in store.db.execute(
            "PRAGMA index_list('resume_node_outputs')")}
        assert "resume_node_outputs_node" in indexes

        # A repeated value is ignored, and the next value still gets a fresh
        # ordinal from the batch's single MAX() probe.
        store.add_node_outputs(run_id="run-1", node_id="recon",
                               items=[("asset", "h0.example.com"),
                                      ("asset", "new.example.com")],
                               producer_job="job-1")
        outputs = store.load_run("run-1")["outputs"]
        assert len(outputs) == 1201
        assert [row["value"] for row in outputs if row["ordinal"] == 1201] == [
            "new.example.com"]
    finally:
        store.close()


def test_add_inputs_is_atomic_and_rejects_invalid_values(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        values = [f"h{index}.example.com" for index in range(1200)]
        assert store.add_inputs("run-1", "recon", values) == 1200
        rows = store.inputs_for_node("run-1", "recon")
        assert [row["ordinal"] for row in rows] == list(range(1200))
        assert [row["value"] for row in rows] == values
        assert {row["status"] for row in rows} == {"pending"}
        assert len({row["input_id"] for row in rows}) == 1200
        with pytest.raises(CheckpointError, match="already materialized"):
            store.add_inputs("run-1", "recon", ["more.example.com"])
        # One invalid value rejects the whole batch: nothing is written.
        with pytest.raises(CheckpointError, match="input value"):
            store.add_inputs("run-1", "probe", ["probe.example.com", "x" * 9000])
        assert store.inputs_for_node("run-1", "probe") == []
    finally:
        store.close()


def test_materialize_inputs_returns_the_mapping_without_a_second_read(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        values = [f"h{index}.example.com" for index in range(50)]
        fresh = store.materialize_inputs("run-1", "recon", values, kind="asset")
        assert len(fresh) == 50
        assert set(fresh) == set(values)
        assert fresh[values[0]] != fresh[values[1]]
        rows = store.inputs_for_node("run-1", "recon")
        assert [row["input_id"] for row in rows] == [fresh[row["value"]] for row in rows]
        # A resumed node reuses its rows instead of materializing them again.
        assert store.materialize_inputs("run-1", "recon", values, kind="asset") == fresh
        assert len(store.inputs_for_node("run-1", "recon")) == 50
    finally:
        store.close()


def test_delete_run_removes_child_rows_and_leaves_other_runs(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store, run_id="delete-me")
        inputs = store.materialize_inputs("delete-me", "recon", ["example.com"])
        job = store.start_job(run_id="delete-me", node_id="recon", tool="subfinder",
                              target="example.com", input_id=inputs["example.com"])
        store.record_checkpoint(job["job_id"], state={"line": 1})
        store.add_node_output(run_id="delete-me", node_id="recon", kind="asset",
                              value="www.example.com", producer_job=job["job_id"])
        _run(store, run_id="keep-me")

        assert store.delete_run("delete-me") is True
        assert store.get_run("delete-me") is None
        assert store.get_job(job["job_id"]) is None
        assert store.inputs_for_node("delete-me", "recon") == []
        assert {run["run_id"] for run in store.list_runs()} == {"keep-me"}
        assert store.delete_run("delete-me") is False
    finally:
        store.close()


def test_retry_can_mark_a_running_job_running_again(tmp_path):
    clock = [1000.0]
    store = _store(tmp_path, clock)
    try:
        _run(store)
        inputs = store.materialize_inputs("run-1", "recon", ["example.com"])
        job = store.start_job(
            run_id="run-1", node_id="recon", tool="subfinder",
            target="example.com", input_id=inputs["example.com"])
        clock[0] = 1001.0
        first = store.mark_job_running(job["job_id"], pid=100, pgid=100)
        assert first["state"] == "running"
        # A retry resets the in-memory job to queued while the durable row stays
        # running; the second mark must update the process identity, not fail.
        clock[0] = 1002.0
        again = store.mark_job_running(job["job_id"], pid=200, pgid=200)
        assert again["state"] == "running"
        assert again["pid"] == 200 and again["pgid"] == 200
        assert again["started_at"] == first["started_at"]
    finally:
        store.close()
