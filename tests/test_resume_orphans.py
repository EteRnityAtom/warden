import hashlib

import pytest

from warden.resume import build_resume_plan, reconcile_orphans, scope_fingerprint
from warden.store.checkpoints import CheckpointError, CheckpointStore


class Scope:
    rules = ["example.com"]

    def allows(self, value):
        return True


def _sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _running_store(tmp_path, *, with_pid=True):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="owner",
                            pid=30, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope()
    store.create_run(
        run_id="run-1", kind="pipeline", target="example.com",
        spec={"target": "example.com"}, scope_sha256=scope_fingerprint(scope),
        nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                "resume_mode": "restart", "state": "running"}])
    store.add_inputs("run-1", "recon", ["example.com"])
    input_row = store.inputs_for_node("run-1", "recon")[0]
    job = store.start_job(run_id="run-1", node_id="recon", tool="subfinder",
                          target="example.com", input_id=input_row["input_id"])
    if with_pid:
        store.mark_job_running(job["job_id"], pid=42, pid_start_ticks=7, pgid=42)
    return store, scope, job["job_id"]


def test_matching_stale_process_group_is_terminated_then_resumable(tmp_path):
    store, scope, job_id = _running_store(tmp_path)
    terminated = []
    try:
        result = reconcile_orphans(
            store, process_identity=lambda pid: 7,
            terminate=lambda target: terminated.append(target) or True,
            find_by_token=lambda token: [])
        assert terminated == [42]
        assert result["actions"] == [{"job_id": job_id, "action": "terminated",
                                      "detail": "stale process group terminated"}]
        assert store.get_job(job_id)["state"] == "interrupted"
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "interrupted"
        assert store.get_run("run-1")["state"] == "interrupted"
        assert build_resume_plan(store, "run-1", scope=scope)["resumable"] is True
    finally:
        store.close()


def test_missing_pid_identity_is_not_signalled(tmp_path):
    store, _scope, job_id = _running_store(tmp_path, with_pid=False)
    store._db.execute("UPDATE resume_jobs SET state='running',pid=42,pgid=42 "
                      "WHERE job_id=?", (job_id,))
    store._db.commit()
    terminated = []
    try:
        result = reconcile_orphans(
            store, now=1000.0, process_identity=lambda pid: 7,
            terminate=lambda target: terminated.append(target) or True,
            find_by_token=lambda token: [])
        assert terminated == []
        assert result["actions"][0]["action"] == "blocked"
        assert store.get_job(job_id)["state"] == "blocked"
        assert store.get_run("run-1")["state"] == "blocked"
    finally:
        store.close()


def test_pid_reuse_is_not_signalled(tmp_path):
    store, _scope, job_id = _running_store(tmp_path)
    terminated = []
    try:
        reconcile_orphans(store, process_identity=lambda pid: 8,
                          terminate=lambda target: terminated.append(target) or True,
                          find_by_token=lambda token: [])
        assert terminated == []
        assert store.get_job(job_id)["state"] == "interrupted"
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "interrupted"
    finally:
        store.close()


def test_unknown_process_without_pid_is_interrupted_without_launch(tmp_path):
    store, _scope, job_id = _running_store(tmp_path, with_pid=False)
    try:
        result = reconcile_orphans(
            store, process_identity=lambda pid: None,
            terminate=lambda target: True, find_by_token=lambda token: [])
        assert result["actions"][0]["action"] == "interrupted"
        assert store.get_job(job_id)["state"] == "interrupted"
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "interrupted"
    finally:
        store.close()


def test_token_discovered_process_is_terminated(tmp_path):
    store, _scope, job_id = _running_store(tmp_path, with_pid=False)
    terminated = []
    try:
        result = reconcile_orphans(
            store, process_identity=lambda pid: None,
            terminate=lambda target: terminated.append(target) or True,
            find_by_token=lambda token: [55])
        assert terminated == [55]
        assert result["actions"][0]["action"] == "terminated"
        assert store.get_job(job_id)["state"] == "interrupted"
    finally:
        store.close()


def test_multiple_token_matches_are_ambiguous_and_blocked(tmp_path):
    store, _scope, job_id = _running_store(tmp_path, with_pid=False)
    terminated = []
    try:
        result = reconcile_orphans(
            store, now=1000.0, process_identity=lambda pid: None,
            terminate=lambda target: terminated.append(target) or True,
            find_by_token=lambda token: [55, 56])
        assert terminated == []
        assert result["actions"][0]["action"] == "blocked"
        assert store.get_job(job_id)["state"] == "blocked"
        assert store.get_run("run-1")["state"] == "blocked"
    finally:
        store.close()


def test_termination_failure_blocks_the_run(tmp_path):
    store, _scope, job_id = _running_store(tmp_path)
    try:
        result = reconcile_orphans(
            store, process_identity=lambda pid: 7,
            terminate=lambda target: (_ for _ in ()).throw(OSError("denied")),
            find_by_token=lambda token: [])
        assert result["actions"][0]["action"] == "blocked"
        assert store.get_job(job_id)["state"] == "blocked"
        assert store.get_run("run-1")["state"] == "blocked"
        assert store.inputs_for_node("run-1", "recon")[0]["status"] == "blocked"
    finally:
        store.close()


def test_reconciliation_refuses_a_foreign_live_owner(tmp_path):
    store, _scope, _job_id = _running_store(tmp_path)
    try:
        store._db.execute("UPDATE resume_owner SET owner_id='other', lease_until=2000")
        store._db.commit()
        with pytest.raises(CheckpointError, match="another owner"):
            reconcile_orphans(store, now=1000.0, process_identity=lambda pid: 7,
                              terminate=lambda target: True,
                              find_by_token=lambda token: [])
    finally:
        store.close()
