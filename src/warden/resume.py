"""Resume planning, resume preparation, and stale-process reconciliation.

``build_resume_plan`` is read-only.  ``build_resume_execution`` validates an
explicitly requested resume and returns the successful stage subtree to
preserve; the pipeline layer creates the replacement run.  Automatic resume is
not implemented, and ``reconcile_orphans`` only kills processes that can be
identified as belonging to a checkpoint job.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import time

from .store.checkpoints import (
    CheckpointError,
    CheckpointStore,
    RESUMABLE_RUN_STATES,
    sanitize_options,
    unsafe_option_keys,
)

AUTO_RESUME = False
PLAN_VERSION = 2
MAX_RESUME_BUDGET = 86400
# One stage can hold six figures of inputs and jobs.  The plan carries a
# bounded sample of rows per node plus exact counts, so a 130k-input run stays
# a small JSON document instead of a hundred-megabyte one.
MAX_PLAN_ROWS = 200
# Jobs are scanned in bounded pages when the plan needs their options.
JOB_SCAN_PAGE = 2000
SUCCESS_NODE_STATES = frozenset({"succeeded", "empty", "skipped"})
RESUMABLE_EXECUTION_STATES = RESUMABLE_RUN_STATES | {"failed", "killed"}
# Older built-in workflows shipped with these caps. A resumed run must use the
# unlimited semantics now in force instead of replaying the legacy budget.
LEGACY_LIMITS = {"max_jobs": 50, "timeout": 1800}


def scope_fingerprint(scope) -> str:
    """Stable digest of the current scope's canonical rules."""
    rules = getattr(scope, "rules", None)
    if rules is None:
        values = [str(scope)] if scope is not None else []
    else:
        values = sorted(str(rule) for rule in rules)
    return hashlib.sha256("\0".join(values).encode("utf-8")).hexdigest()


def _scope_allows(scope, value: str) -> bool:
    if scope is None:
        return True
    allows = getattr(scope, "allows", None)
    if callable(allows):
        try:
            return bool(allows(value))
        except (TypeError, ValueError):
            return False
    return True


def _json(value, default):
    if value in (None, ""):
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _preserved_node_ids(nodes) -> set[str]:
    """Successful stages whose complete upstream subtree also succeeded."""
    states = {node["node_id"]: node["state"] for node in nodes}
    dependencies = {node["node_id"]: _json(node.get("dependencies_json"), [])
                    for node in nodes}
    preserved = {node_id for node_id, state in states.items()
                 if state in SUCCESS_NODE_STATES}
    changed = True
    while changed:
        changed = False
        for node_id in tuple(preserved):
            if any(dependency not in preserved for dependency in dependencies.get(node_id, ())):
                preserved.discard(node_id)
                changed = True
    return preserved


def drop_legacy_limits(spec):
    """Copy a checkpoint spec with the retired 50-job/1800s caps removed."""
    if not isinstance(spec, dict):
        return spec
    value = dict(spec)
    for key, legacy in LEGACY_LIMITS.items():
        if value.get(key) == legacy:
            value[key] = 0
    return value


def _resume_budget(spec, timeout: int | None) -> int:
    if timeout is not None:
        if type(timeout) is not int or not 0 <= timeout <= MAX_RESUME_BUDGET:
            raise CheckpointError(
                f"resume timeout must be from 0 to {MAX_RESUME_BUDGET} seconds (0 = no deadline)")
        return timeout
    value = spec.get("timeout", 3600) if isinstance(spec, dict) else 3600
    if type(value) is not int or not 0 <= value <= MAX_RESUME_BUDGET:
        return 3600
    return value


def _resume_job_budget(spec, max_jobs: int | None) -> int:
    """The job budget a resumed run will use: an explicit override or the spec."""
    if max_jobs is not None:
        if type(max_jobs) is not int or not 0 <= max_jobs <= 10**9:
            raise CheckpointError(
                "resume max_jobs must be from 0 to 1000000000 (0 = no limit)")
        return max_jobs
    value = spec.get("max_jobs", 0) if isinstance(spec, dict) else 0
    if type(value) is not int or not 0 <= value <= 10**9:
        return 0
    return value


def _estimate_projection(store: CheckpointStore, plan_nodes, nodes, budget: int) -> dict:
    """Project the restart set from recent successful stage durations.

    Stage estimates are per-tool medians.  ``estimated_seconds`` is the serial
    total, while ``critical_path_seconds`` is the longest dependency chain and
    therefore the optimistic minimum.  ``fits_budget`` is only true when every
    restart stage has history and even the serial total fits.
    """
    restart = {node["node_id"]: node for node in plan_nodes if node["action"] == "restart"}
    by_tool = {}
    for node in restart.values():
        tool = node["tool"]
        if tool not in by_tool:
            durations = store.stage_durations(tool, limit=10)
            by_tool[tool] = (round(statistics.median(durations), 1) if durations else None,
                             len(durations))
        seconds, count = by_tool[tool]
        node["estimated_seconds"] = seconds
        node["estimate_samples"] = count
    dependencies = {node["node_id"]: _json(node.get("dependencies_json"), [])
                    for node in nodes}
    estimates = {node_id: node["estimated_seconds"] for node_id, node in restart.items()}
    memo = {}

    def finish(node_id, seen=()):
        if node_id in memo:
            return memo[node_id]
        if node_id in seen:
            return 0.0
        upstream = max((finish(dependency, seen + (node_id,))
                        for dependency in dependencies.get(node_id, ())
                        if dependency in estimates), default=0.0)
        memo[node_id] = (estimates.get(node_id) or 0.0) + upstream
        return memo[node_id]

    critical = max((finish(node_id) for node_id in estimates), default=0.0)
    serial = sum(value for value in estimates.values() if value is not None)
    unestimated = sorted(node_id for node_id, value in estimates.items() if value is None)
    if not estimates:
        fits = None
    elif budget == 0:
        # 0 is an unlimited budget override/spec value.
        fits = True
    elif critical > budget:
        fits = False
    elif not unestimated and serial <= budget:
        fits = True
    else:
        fits = None
    return {
        "budget_seconds": budget,
        "estimated_seconds": round(serial, 1),
        "critical_path_seconds": round(critical, 1),
        "estimate_samples": sum(count for _seconds, count in by_tool.values()),
        "unestimated_nodes": unestimated,
        "fits_budget": fits,
    }


def _input_action(status: str, job_state, job_profile, *, retry_failed: bool,
                  profile_exists, blocked_reason: str = "job is blocked"):
    """Classify one durable input as skip, restart or blocked, with reasons."""
    reasons = []
    if job_state == "blocked":
        reasons.append(blocked_reason or "job is blocked")
    if job_state == "failed" and not retry_failed:
        reasons.append("job failed; retry requires explicit retry_failed")
    profile = job_profile or "unauth"
    if profile != "unauth" and not profile_exists(profile):
        reasons.append(f"auth profile {profile!r} is unavailable")
    if status in {"succeeded", "skipped"}:
        action = "skip"
    elif status in {"pending", "running", "interrupted"}:
        action = "restart"
    elif status == "failed" and retry_failed:
        action = "restart"
    else:
        action = "blocked"
        if status == "failed":
            reasons.append("input failed; retry requires explicit retry_failed")
        elif status == "blocked":
            reasons.append("input is blocked")
        else:
            reasons.append(f"unknown input state {status!r}")
    if reasons:
        action = "blocked"
    return action, reasons


def _job_hazard(job) -> str:
    """Return why a durable job's options cannot be replayed, else ''."""
    blocked = str(job.get("reason") or "")
    if blocked.startswith("resume-blocked options"):
        return f"job {job['job_id']}: {blocked}"
    for key in unsafe_option_keys(_json(job.get("options_json"), {})):
        return (f"job {job['job_id']} has unsafe option {key!r}; remove the "
                "proxy/header override or delete this checkpoint run to re-run")
    return ""


def _blocked_reason_for_node(node, jobs):
    durable = str(node.get("reason") or "")
    if durable.startswith("unsafe option"):
        return f"node {node['node_id']}: {durable}"
    for key in unsafe_option_keys(_json(node.get("options_json"), {})):
        return (f"node has unsafe option {key!r}; remove the proxy/header "
                "override or delete this checkpoint run to re-run")
    for job in jobs:
        reason = _job_hazard(job)
        if reason:
            return reason
    return ""


def _job_hazards(store: CheckpointStore, run_id: str) -> dict[str, list[dict]]:
    """Scan a run's jobs in bounded pages, keeping unsafe-option candidates."""
    hazards = {}
    after = None
    while True:
        page = store.resume_job_page(run_id, after, JOB_SCAN_PAGE)
        if not page:
            return hazards
        for job in page:
            if _job_hazard(job):
                hazards.setdefault(job["node_id"], []).append(job)
        after = page[-1]["job_id"]


def build_resume_plan(store: CheckpointStore, run_id: str, *, scope,
                      authorized: bool = True, profile_exists=None,
                      now: float | None = None, fresh_budget: bool = False,
                      retry_failed: bool = False,
                      timeout: int | None = None,
                      max_jobs: int | None = None) -> dict:
    """Build a deterministic, side-effect-free resume plan.

    ``profile_exists`` is a callable taking a profile name.  Tests and the
    daemon use it to refuse missing auth profiles rather than falling back to
    an unauthenticated launch.
    """
    if profile_exists is None:
        profile_exists = lambda _name: True
    current = time.time() if now is None else float(now)
    loaded = store.load_run(run_id, include_inputs=False, include_jobs=False,
                            include_outputs=False)
    if loaded is None:
        raise CheckpointError("unknown checkpoint run")
    run = loaded["run"]
    nodes = loaded["nodes"]
    budget = _resume_budget(drop_legacy_limits(run.get("spec")), timeout)
    job_budget = _resume_job_budget(run.get("spec"), max_jobs)
    current_scope_sha256 = scope_fingerprint(scope)

    # A stage can hold six figures of inputs and jobs.  The counts come from
    # SQL, and only the sampled rows are materialized.
    buckets_by_node = store.resume_input_buckets(run_id)
    samples_by_node, outside_scope = store.resume_input_summary(
        run_id, MAX_PLAN_ROWS, lambda value: _scope_allows(scope, value))
    job_counts, job_samples = store.resume_job_summary(run_id, MAX_PLAN_ROWS)
    blocked_reasons = store.resume_blocked_job_reasons(run_id)
    hazards_by_node = _job_hazards(store, run_id)

    allowed_states = RESUMABLE_RUN_STATES | ({"failed", "killed"} if retry_failed else set())
    blockers = []
    if run["state"] not in allowed_states:
        blockers.append(f"run state {run['state']!r} is not resumable")
    if not authorized:
        blockers.append("authorization is not open")
    if run.get("deadline_at") is not None and current >= run["deadline_at"] and not fresh_budget:
        blockers.append("run deadline has expired; pass --fresh-budget to continue")

    # Unsafe node options and unsafe job options are durable blockers.  The
    # store already strips them from job manifests, but a node plan may have
    # been written by an older or buggy caller.
    for node in nodes:
        reason = _blocked_reason_for_node(node, hazards_by_node.get(node["node_id"], []))
        if reason:
            blockers.append(reason)

    plan_nodes = []
    launch_count = 0
    skip_count = 0
    blocked_count = 0
    for node in nodes:
        node_id = node["node_id"]
        buckets = buckets_by_node.get(node_id, [])
        input_count = sum(bucket[3] for bucket in buckets)
        terminal_node = node["state"] in {"succeeded", "empty", "skipped"}
        node_blockers = []
        restart_inputs = 0
        for status, job_state, job_profile, count in buckets:
            action, reasons = _input_action(
                status, job_state, job_profile, retry_failed=retry_failed,
                profile_exists=profile_exists)
            node_blockers.extend(reasons)
            outside = outside_scope.get((node_id, status, job_state, job_profile), 0)
            if action == "restart":
                # Only restart rows feed the launch count; a row outside the
                # scope can never restart, so it is subtracted here.
                restart_inputs += count - outside
            if outside:
                node_blockers.append("input is outside the current scope")
        # Blocked jobs block the node even if their input row already finished;
        # the reasons are aggregated so each distinct one is read once.
        node_blockers.extend(blocked_reasons.get(node_id, ()))

        actions = []
        for row in samples_by_node.get(node_id, []):
            action, reasons = _input_action(
                row["status"], row["job_state"], row["job_profile"],
                retry_failed=retry_failed, profile_exists=profile_exists,
                blocked_reason=row["job_reason"] or "job is blocked")
            if not _scope_allows(scope, row["value"]):
                action = "blocked"
                reasons.insert(0, "input is outside the current scope")
            actions.append({
                "input_id": row["input_id"],
                "value": row["value"],
                "status": row["status"],
                "action": action,
                "mode": "restart" if action == "restart" else None,
                "job_id": row["job_id"],
                "reason": "; ".join(reasons),
            })

        if terminal_node:
            # A terminal node is never relaunched even if its input rows are
            # inconsistent after a crash; the durable node state wins.
            for item in actions:
                item["action"] = "skip"
                item["mode"] = None
            action = "skip"
            reason = "node already terminal"
        elif node_blockers:
            action = "blocked"
            reason = "; ".join(dict.fromkeys(node_blockers))
        elif node["resume_mode"] == "blocked":
            action = "blocked"
            reason = "node is marked blocked for resume"
        elif (node["state"] in {"failed", "blocked", "killed"}
              and not retry_failed):
            action = "blocked"
            reason = (node.get("reason") or
                      f"node state {node['state']!r}; retry requires explicit retry_failed")
        elif retry_failed and node["state"] in {"failed", "blocked", "killed"}:
            action = "restart"
            reason = "node will restart with a fresh budget"
        elif restart_inputs:
            action = "restart"
            reason = "unfinished durable inputs remain"
        elif input_count:
            action = "skip"
            reason = "all durable inputs are complete"
        else:
            action = "blocked"
            reason = "node has no durable inputs to resume"

        if action == "restart":
            # Count every durable input row, not just the bounded sample.
            launch_count += restart_inputs or 1
        elif action == "skip":
            skip_count += 1
        elif action == "blocked":
            blocked_count += 1

        job_count = job_counts.get(node_id, 0)
        node_jobs = job_samples.get(node_id, [])
        plan_nodes.append({
            "node_id": node_id,
            "tool": node["tool"],
            "state": node["state"],
            "resume_mode": node["resume_mode"],
            "action": action,
            "reason": reason,
            "inputs": actions,
            "input_count": input_count,
            "inputs_truncated": input_count > len(actions),
            "jobs": node_jobs,
            "job_count": job_count,
            "jobs_truncated": job_count > len(node_jobs),
        })

    # A node-level blocker is a run blocker, but completed sibling nodes remain
    # visible as skips so the operator can see the useful work that is retained.
    for node in plan_nodes:
        if node["action"] == "blocked":
            blockers.append(f"node {node['node_id']}: {node['reason']}")

    resumable = bool(launch_count and not blockers and run["state"] in allowed_states)
    if not blockers and not launch_count:
        blockers.append("no pending durable inputs")
        resumable = False
    projection = _estimate_projection(store, plan_nodes, nodes, budget)

    return {
        "plan_version": PLAN_VERSION,
        "run_id": run_id,
        "kind": run["kind"],
        "state": run["state"],
        "scope_sha256": run["scope_sha256"],
        "current_scope_sha256": current_scope_sha256,
        "scope_changed": run["scope_sha256"] != current_scope_sha256,
        "authorized": bool(authorized),
        "deadline_at": run.get("deadline_at"),
        "deadline_expired": bool(
            run.get("deadline_at") is not None and current >= run["deadline_at"]),
        "fresh_budget": bool(fresh_budget),
        "retry_failed": bool(retry_failed),
        "budget_source": "override" if timeout is not None else "spec",
        "max_jobs": job_budget,
        "max_jobs_source": "override" if max_jobs is not None else "spec",
        "auto_resume": AUTO_RESUME,
        "requires_confirmation": True,
        "resumable": resumable,
        "nodes": plan_nodes,
        "launch_count": launch_count,
        "skip_count": skip_count,
        "blocked_count": blocked_count,
        "blockers": list(dict.fromkeys(blockers)),
        **projection,
    }


def build_resume_execution(store: CheckpointStore, run_id: str, *, scope,
                           authorized: bool = True, fresh_budget: bool = False,
                           timeout: int | None = None,
                           max_jobs: int | None = None) -> dict:
    """Validate a resume and return the success subtree to preserve.

    A stage is preserved only when it succeeded and every upstream stage is also
    preserved. Downstream stages of a rerun are therefore rerun rather than
    reusing outputs computed from a failed or partial parent.

    Input rows are never read here, and only the preserved subtree's outputs
    are: the rest of a large run's rows are never loaded.
    """
    loaded = store.load_run(run_id, include_inputs=False, include_outputs=False)
    if loaded is None:
        raise CheckpointError("unknown checkpoint run")
    run, nodes, jobs = loaded["run"], loaded["nodes"], loaded["jobs"]
    if run["state"] not in RESUMABLE_EXECUTION_STATES:
        raise CheckpointError(f"run state {run['state']!r} is not resumable")
    if not authorized:
        raise CheckpointError("authorization is not open")
    if (run.get("deadline_at") is not None and time.time() >= run["deadline_at"]
            and not fresh_budget):
        raise CheckpointError("run deadline has expired; pass fresh budget to resume")
    spec = drop_legacy_limits(run.get("spec"))
    if (not isinstance(spec, dict) or not isinstance(spec.get("nodes"), list)
            or not spec["nodes"]):
        raise CheckpointError("checkpoint run has no resumable pipeline specification")
    if not _scope_allows(scope, str(spec.get("target", ""))):
        raise CheckpointError("run target is outside the current scope")
    budget = _resume_budget(spec, timeout)
    # A run that spent its job budget cannot make progress by resuming with the
    # same cap, so an explicit override replaces it.
    spec["max_jobs"] = _resume_job_budget(spec, max_jobs)

    jobs_by_node = {}
    for job in jobs:
        jobs_by_node.setdefault(job["node_id"], []).append(job)
    for node in nodes:
        reason = _blocked_reason_for_node(node, jobs_by_node.get(node["node_id"], []))
        if reason:
            raise CheckpointError(reason)

    states = {node["node_id"]: node["state"] for node in nodes}
    preserved = _preserved_node_ids(nodes) & {node["id"] for node in spec["nodes"]}
    if len(preserved) == len(spec["nodes"]):
        raise CheckpointError("run has no unfinished stages to resume")

    outputs = {}
    for row in store.outputs_for_nodes(run_id, preserved):
        outputs.setdefault(row["node_id"], set()).add((row["kind"], row["value"]))
    return {
        "spec": spec,
        "timeout": budget,
        "max_jobs": spec["max_jobs"],
        "preserved": {
            node_id: {"state": states[node_id],
                      "outputs": sorted(outputs.get(node_id, ()))}
            for node_id in preserved
        },
    }


def _default_process_identity(pid: int):
    from .health.processes import process_identity
    return process_identity(pid)


def _default_terminate(pid_or_pgid: int):
    from .health.processes import terminate_group
    return terminate_group(pid_or_pgid)


def _default_find_token(token: str):
    from .health.processes import find_resume_processes
    return find_resume_processes(token)


def reconcile_orphans(store: CheckpointStore, *, process_identity=None,
                      terminate=None, find_by_token=None,
                      now: float | None = None) -> dict:
    """Kill known stale jobs and mark them resumable; never adopt a process.

    If process identity or termination is uncertain, the job is blocked rather
    than relaunching it.  This is the fail-closed side of the orphan policy.
    """
    current = time.time() if now is None else float(now)
    identity = process_identity or _default_process_identity
    terminate = terminate or _default_terminate
    find_by_token = find_by_token or _default_find_token
    actions = []
    affected_runs = set()
    blocked_runs = set()

    owner = store.owner()
    if owner is not None and owner["owner_id"] != store.owner_id and owner["lease_until"] > current:
        raise CheckpointError("cannot reconcile while another owner lease is active")

    for job in store.running_jobs():
        job_id = job["job_id"]
        run_id = job["run_id"]
        pid = job.get("pid")
        try:
            if pid is not None:
                actual = identity(pid)
                expected = job.get("pid_start_ticks")
                if actual is None:
                    store.interrupt_job(job_id, "process no longer exists")
                    action, detail = "interrupted", "process exited"
                elif expected is None:
                    store.block_job(job_id, "process identity is missing")
                    action, detail = "blocked", "no recorded PID start identity"
                    blocked_runs.add(run_id)
                elif actual != expected:
                    store.interrupt_job(job_id, "PID identity changed")
                    action, detail = "interrupted", "PID was reused; not signalled"
                else:
                    target = job.get("pgid") or pid
                    try:
                        terminate(int(target))
                    except OSError as exc:
                        store.block_job(job_id, f"could not terminate orphan: {exc}")
                        action, detail = "blocked", "termination failed"
                        blocked_runs.add(run_id)
                    else:
                        store.interrupt_job(job_id, "orphan process terminated")
                        action, detail = "terminated", "stale process group terminated"
            else:
                found = list(find_by_token(job["launch_token"]) or [])
                if len(found) > 1:
                    store.block_job(job_id, "multiple processes carry the launch token")
                    action, detail = "blocked", "ambiguous launch-token match"
                    blocked_runs.add(run_id)
                elif found:
                    try:
                        terminate(int(found[0]))
                    except OSError as exc:
                        store.block_job(job_id, f"could not terminate orphan: {exc}")
                        action, detail = "blocked", "token-discovered process could not be terminated"
                        blocked_runs.add(run_id)
                    else:
                        store.interrupt_job(job_id, "token-discovered orphan terminated")
                        action, detail = "terminated", "token-discovered orphan terminated"
                else:
                    store.interrupt_job(job_id, "no process found for launch token")
                    action, detail = "interrupted", "no process found"
            affected_runs.add(run_id)
        except CheckpointError as exc:
            actions.append({"job_id": job_id, "action": "failed", "detail": str(exc)})
            blocked_runs.add(run_id)
            continue
        actions.append({"job_id": job_id, "action": action, "detail": detail})

    for run_id in sorted(affected_runs):
        run = store.get_run(run_id)
        if run is None:
            continue
        if run_id in blocked_runs:
            store.mark_run_state(run_id, "blocked", reason="orphan cleanup failed")
        elif run["state"] == "running":
            store.mark_run_state(run_id, "interrupted", reason="stale owner reconciled")

    return {"actions": actions, "runs": sorted(affected_runs),
            "blocked_runs": sorted(blocked_runs)}


def parse_launch_options(job: dict) -> dict:
    """Read a stored job manifest without ever returning unsafe keys."""
    return sanitize_options(_json(job.get("options_json"), {}))
