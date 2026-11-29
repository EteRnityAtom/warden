import hashlib

import pytest

from warden.resume import (AUTO_RESUME, build_resume_execution, build_resume_plan,
                           scope_fingerprint)
from warden.store.checkpoints import CheckpointError, CheckpointStore


class Scope:
    def __init__(self, *rules):
        self.rules = list(rules)

    def allows(self, value):
        return any(rule in value for rule in self.rules)


def _sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _setup(tmp_path, *, deadline=None, node_options=None):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="planner",
                            pid=20, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    store.create_run(
        run_id="run-1", kind="pipeline", target="example.com",
        spec={"target": "example.com"}, scope_sha256=scope_fingerprint(scope),
        deadline_at=deadline,
        nodes=[
            {"node_id": "recon", "tool": "subfinder", "target": "example.com",
             "resume_mode": "restart", "state": "interrupted",
             "options": node_options or {}},
            {"node_id": "probe", "tool": "httpx", "target": "example.com",
             "resume_mode": "restart", "state": "succeeded"},
        ])
    store.add_inputs("run-1", "recon", ["a.example.com", "www.example.com"])
    store.add_inputs("run-1", "probe", ["example.com"])
    first = store.inputs_for_node("run-1", "recon")[0]
    probe_input = store.inputs_for_node("run-1", "probe")[0]
    job = store.start_job(run_id="run-1", node_id="recon", tool="subfinder",
                          target=first["value"], input_id=first["input_id"])
    store.finish_job(job["job_id"], "succeeded", returncode=0)
    probe_job = store.start_job(run_id="run-1", node_id="probe", tool="httpx",
                                target=probe_input["value"], input_id=probe_input["input_id"])
    store.finish_job(probe_job["job_id"], "succeeded", returncode=0)
    store.mark_run_state("run-1", "interrupted")
    return store, scope


def _node(node_id, tool, *, state="failed", dependencies=()):
    return {"node_id": node_id, "tool": tool, "target": "example.com",
            "dependencies": list(dependencies), "state": state,
            "resume_mode": "restart"}


def _estimate_store(tmp_path, *, timeout=60, extra_nodes=()):
    clock = [1000.0]
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="estimator",
                            pid=22, clock=lambda: clock[0])
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    for index, (state, duration) in enumerate((
            ("succeeded", 40.0), ("succeeded", 100.0), ("failed", 5.0))):
        run_id = f"history-{index}"
        store.create_run(
            run_id=run_id, kind="pipeline", target="example.com",
            spec={"target": "example.com", "timeout": 100},
            scope_sha256=scope_fingerprint(scope),
            nodes=[_node("stage", "crawler", state="queued")])
        store.set_node_state(run_id, "stage", "running")
        clock[0] += duration
        store.set_node_state(run_id, "stage", state)
        store.finish_run(run_id, "succeeded" if state in {"succeeded", "empty"}
                         else "failed")
    nodes = [_node("left", "crawler"), _node("right", "crawler")]
    nodes.extend(_node(tool, tool) for tool in extra_nodes)
    store.create_run(
        run_id="target", kind="pipeline", target="example.com",
        spec={"target": "example.com", "timeout": timeout,
              "nodes": [{"id": node["node_id"], "tool": node["tool"],
                          "input": "target"} for node in nodes]},
        scope_sha256=scope_fingerprint(scope), deadline_at=999.0, nodes=nodes)
    store.mark_run_state("target", "failed")
    return store, scope


def _estimate_plan(store, scope, **kwargs):
    return build_resume_plan(store, "target", scope=scope, fresh_budget=True,
                             retry_failed=True, **kwargs)


def test_resume_drops_retired_job_and_deadline_caps(tmp_path):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="planner",
                            pid=20, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    store.create_run(
        run_id="legacy", kind="pipeline", target="example.com",
        spec={"target": "example.com", "max_jobs": 50, "timeout": 1800,
              "nodes": [{"id": "recon", "tool": "subfinder", "input": "target"}]},
        scope_sha256=scope_fingerprint(scope),
        nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                "resume_mode": "restart", "state": "interrupted", "options": {}}])
    store.add_inputs("legacy", "recon", ["a.example.com"])
    store.mark_run_state("legacy", "interrupted")
    try:
        plan = build_resume_plan(store, "legacy", scope=scope, fresh_budget=True)
        assert plan["budget_seconds"] == 0
        execution = build_resume_execution(store, "legacy", scope=scope,
                                           fresh_budget=True)
        assert execution["spec"]["max_jobs"] == 0
        assert execution["spec"]["timeout"] == 0
    finally:
        store.close()


def test_resume_accepts_a_new_job_budget(tmp_path):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="planner",
                            pid=20, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    store.create_run(
        run_id="capped", kind="pipeline", target="example.com",
        spec={"target": "example.com", "max_jobs": 1000, "timeout": 60,
              "nodes": [{"id": "recon", "tool": "subfinder", "input": "target"}]},
        scope_sha256=scope_fingerprint(scope),
        nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                "resume_mode": "restart", "state": "interrupted", "options": {}}])
    store.add_inputs("capped", "recon", ["a.example.com"])
    store.mark_run_state("capped", "interrupted")
    try:
        stored = build_resume_plan(store, "capped", scope=scope, fresh_budget=True)
        assert stored["max_jobs"] == 1000
        assert stored["max_jobs_source"] == "spec"
        plan = build_resume_plan(store, "capped", scope=scope, fresh_budget=True,
                                 max_jobs=0)
        assert plan["max_jobs"] == 0
        assert plan["max_jobs_source"] == "override"
        execution = build_resume_execution(store, "capped", scope=scope,
                                           fresh_budget=True, max_jobs=4000)
        assert execution["spec"]["max_jobs"] == 4000
        assert execution["max_jobs"] == 4000
        with pytest.raises(CheckpointError, match="max_jobs"):
            build_resume_plan(store, "capped", scope=scope, fresh_budget=True,
                              max_jobs=-1)
    finally:
        store.close()


def test_plan_estimates_restart_cost_from_successful_history(tmp_path):
    store, scope = _estimate_store(tmp_path)
    try:
        plan = _estimate_plan(store, scope)
        assert plan["budget_seconds"] == 60
        assert plan["budget_source"] == "spec"
        assert plan["estimated_seconds"] == 140.0
        assert plan["critical_path_seconds"] == 70.0
        assert plan["estimate_samples"] == 2
        assert plan["unestimated_nodes"] == []
        assert plan["fits_budget"] is False
        nodes = {node["node_id"]: node for node in plan["nodes"]}
        assert nodes["left"]["tool"] == "crawler"
        assert nodes["left"]["estimated_seconds"] == 70.0
        assert nodes["left"]["estimate_samples"] == 2
    finally:
        store.close()


def test_plan_zero_budget_means_no_deadline(tmp_path):
    store, scope = _estimate_store(tmp_path)
    try:
        plan = _estimate_plan(store, scope, timeout=0)
        assert plan["budget_seconds"] == 0
        assert plan["budget_source"] == "override"
        assert plan["fits_budget"] is True
    finally:
        store.close()


def test_plan_budget_override_can_make_the_rerun_fit(tmp_path):
    store, scope = _estimate_store(tmp_path)
    try:
        plan = _estimate_plan(store, scope, timeout=200)
        assert plan["budget_seconds"] == 200
        assert plan["budget_source"] == "override"
        assert plan["fits_budget"] is True
        tight = _estimate_plan(store, scope, timeout=100)
        assert tight["budget_seconds"] == 100
        assert tight["fits_budget"] is None
    finally:
        store.close()


def test_plan_reports_unknown_history_instead_of_guessing(tmp_path):
    store, scope = _estimate_store(tmp_path, extra_nodes=("mystery",))
    try:
        plan = _estimate_plan(store, scope, timeout=3600)
        assert plan["unestimated_nodes"] == ["mystery"]
        assert plan["fits_budget"] is None
        mystery = next(node for node in plan["nodes"] if node["node_id"] == "mystery")
        assert mystery["estimated_seconds"] is None
        assert mystery["estimate_samples"] == 0
    finally:
        store.close()


def test_plan_rejects_an_out_of_range_budget(tmp_path):
    store, scope = _estimate_store(tmp_path)
    try:
        with pytest.raises(CheckpointError, match="resume timeout"):
            _estimate_plan(store, scope, timeout=-1)
        with pytest.raises(CheckpointError, match="resume timeout"):
            _estimate_plan(store, scope, timeout=86401)
    finally:
        store.close()


def test_plan_skips_completed_node_and_restarts_only_pending_inputs(tmp_path):
    store, scope = _setup(tmp_path)
    try:
        plan = build_resume_plan(store, "run-1", scope=scope)
        assert plan["auto_resume"] is AUTO_RESUME is False
        assert plan["requires_confirmation"] is True
        assert plan["resumable"] is True
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        probe = next(node for node in plan["nodes"] if node["node_id"] == "probe")
        assert recon["action"] == "restart"
        assert [item["action"] for item in recon["inputs"]] == ["skip", "restart"]
        assert probe["action"] == "skip"
        assert plan["launch_count"] == 1
        assert plan["skip_count"] == 1
    finally:
        store.close()


def test_narrowed_scope_blocks_out_of_scope_input_and_never_launches(tmp_path):
    store, _scope = _setup(tmp_path)
    try:
        plan = build_resume_plan(store, "run-1", scope=Scope("other.example"))
        assert plan["scope_changed"] is True
        assert plan["resumable"] is False
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        assert recon["action"] == "blocked"
        assert all(item["action"] == "blocked" for item in recon["inputs"])
        assert plan["launch_count"] == 0
        assert any("outside the current scope" in reason for reason in plan["blockers"])
    finally:
        store.close()


def test_closed_authorization_and_expired_deadline_block_until_explicit_budget(tmp_path):
    store, scope = _setup(tmp_path, deadline=900.0)
    try:
        plan = build_resume_plan(store, "run-1", scope=scope, authorized=False)
        assert plan["resumable"] is False
        assert any("authorization" in reason for reason in plan["blockers"])
        assert any("deadline" in reason for reason in plan["blockers"])

        fresh = build_resume_plan(store, "run-1", scope=scope, fresh_budget=True)
        assert fresh["deadline_expired"] is True
        assert fresh["resumable"] is True
    finally:
        store.close()


def test_missing_profile_blocks_only_the_pending_job(tmp_path):
    store, scope = _setup(tmp_path)
    try:
        pending = store.inputs_for_node("run-1", "recon")[1]
        job = store.start_job(run_id="run-1", node_id="recon", tool="subfinder",
                              target=pending["value"], input_id=pending["input_id"],
                              profile="private")
        plan = build_resume_plan(store, "run-1", scope=scope,
                                 profile_exists=lambda name: False)
        assert plan["resumable"] is False
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        assert recon["action"] == "blocked"
        assert any("auth profile" in reason for reason in plan["blockers"])
        assert job["state"] == "queued"
    finally:
        store.close()


def test_unsafe_node_options_are_a_durable_blocker(tmp_path):
    store, scope = _setup(tmp_path, node_options={"exact_args": ["--secret"]})
    try:
        plan = build_resume_plan(store, "run-1", scope=scope)
        assert plan["resumable"] is False
        assert any("unsafe option" in reason for reason in plan["blockers"])
    finally:
        store.close()


def test_plan_counts_sql_rows_and_only_samples_them(tmp_path):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="planner",
                            pid=20, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    store.create_run(
        run_id="big", kind="pipeline", target="example.com",
        spec={"target": "example.com", "nodes": [
            {"id": "recon", "tool": "subfinder", "input": "target"}]},
        scope_sha256=scope_fingerprint(scope),
        nodes=[{"node_id": "recon", "tool": "subfinder", "target": "example.com",
                "resume_mode": "restart", "state": "interrupted"}])
    store.add_inputs("big", "recon", [f"h{index}.example.com" for index in range(520)])
    store.mark_run_state("big", "interrupted", reason="test")
    seen = {}
    original = store.load_run

    def spy(run_id, **kwargs):
        seen.update(kwargs)
        return original(run_id, **kwargs)

    store.load_run = spy
    try:
        plan = build_resume_plan(store, "big", scope=scope)
        recon = plan["nodes"][0]
        assert seen == {"include_inputs": False, "include_jobs": False,
                        "include_outputs": False}
        assert recon["input_count"] == 520
        assert recon["inputs_truncated"] is True
        assert len(recon["inputs"]) == 200
        assert plan["launch_count"] == 520
        assert recon["action"] == "restart"
    finally:
        store.close()


def test_out_of_scope_rows_are_subtracted_from_their_own_buckets(tmp_path):
    store, _scope = _setup(tmp_path)
    try:
        plan = build_resume_plan(store, "run-1", scope=Scope("a.example.com"))
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        assert recon["input_count"] == 2
        # The completed row stays a skip; the pending row outside the scope is
        # blocked, so the node never relaunches.
        assert [item["action"] for item in recon["inputs"]] == ["skip", "blocked"]
        assert recon["action"] == "blocked"
        assert plan["launch_count"] == 0
        assert any("outside the current scope" in reason for reason in plan["blockers"])
    finally:
        store.close()


def test_plan_bounds_rows_but_keeps_exact_counts(tmp_path, monkeypatch):
    store, scope = _setup(tmp_path)
    try:
        monkeypatch.setattr("warden.resume.MAX_PLAN_ROWS", 1)
        plan = build_resume_plan(store, "run-1", scope=scope)
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        assert recon["input_count"] == 2
        assert recon["inputs_truncated"] is True
        assert len(recon["inputs"]) == 1
        assert recon["job_count"] == 1 and recon["jobs_truncated"] is False
        # Counts come from every durable row, not the bounded sample.
        assert plan["launch_count"] == 1
        probe = next(node for node in plan["nodes"] if node["node_id"] == "probe")
        assert probe["input_count"] == 1 and probe["inputs_truncated"] is False
    finally:
        store.close()


def test_resume_execution_loads_only_the_rows_it_uses(tmp_path):
    store = CheckpointStore(tmp_path / "checkpoints.sqlite", owner_id="planner",
                            pid=20, clock=lambda: 1000.0)
    store.open()
    store.claim_owner()
    scope = Scope("example.com")
    store.create_run(
        run_id="exec", kind="pipeline", target="example.com",
        spec={"target": "example.com", "nodes": [
            {"id": "seed", "tool": "subfinder", "input": "target"},
            {"id": "probe", "tool": "httpx", "input": "seed"}]},
        scope_sha256=scope_fingerprint(scope),
        nodes=[{"node_id": "seed", "tool": "subfinder", "target": "example.com",
                "resume_mode": "restart", "state": "succeeded"},
               {"node_id": "probe", "tool": "httpx", "target": "example.com",
                "resume_mode": "restart", "state": "failed"}])
    store.mark_run_state("exec", "failed")
    try:
        store.add_node_outputs(run_id="exec", node_id="seed", producer_job="job-seed",
                               items=[("asset", "a.example.com")])
        store.add_node_outputs(run_id="exec", node_id="probe", producer_job="job-probe",
                               items=[("endpoint", "http://a.example.com/")])
        seen = {}
        original = store.load_run

        def spy(run_id, **kwargs):
            seen.update(kwargs)
            result = original(run_id, **kwargs)
            seen["inputs"] = len(result["inputs"])
            seen["outputs"] = len(result["outputs"])
            return result

        store.load_run = spy
        execution = build_resume_execution(store, "exec", scope=scope)
        assert seen == {"include_inputs": False, "include_outputs": False,
                        "inputs": 0, "outputs": 0}
        assert execution["preserved"] == {
            "seed": {"state": "succeeded", "outputs": [("asset", "a.example.com")]}}
    finally:
        store.close()


def test_plan_matches_each_input_to_its_own_indexed_job(tmp_path):
    store, scope = _setup(tmp_path)
    try:
        second = store.inputs_for_node("run-1", "recon")[1]
        job = store.start_job(run_id="run-1", node_id="recon", tool="subfinder",
                              target=second["value"], input_id=second["input_id"])
        store.finish_job(job["job_id"], "failed", returncode=2)
        plan = build_resume_plan(store, "run-1", scope=scope)
        recon = next(node for node in plan["nodes"] if node["node_id"] == "recon")
        actions = {item["value"]: item["action"] for item in recon["inputs"]}
        assert actions == {"a.example.com": "skip", "www.example.com": "blocked"}
        assert "job failed" in recon["reason"]
    finally:
        store.close()
