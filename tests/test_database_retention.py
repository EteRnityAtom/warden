"""Retention: a purge never deletes findings, and delete-all needs a quiet log."""

import asyncio

import pytest

from warden.core import Controller, Job, Rejected, Scope
from warden.store.candidates import CandidateStore


def test_prune_drops_dead_inventory_but_keeps_every_finding(tmp_path):
    """Findings are evidence, not inventory: a dead host keeps its finding row.

    A validation stage only writes findings for targets that answered, so a
    live engagement has no finding on a dead host. The exemption exists so a
    purge can never destroy evidence that still has to be triaged.
    """
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(["lab.invalid"], enforce=False), True,
                            candidate_store=store)
    controller.candidates = [
        {"job": "j", "tool": "subfinder", "kind": "asset", "value": "dead.lab.invalid"},
        {"job": "j", "tool": "naabu", "kind": "service",
         "value": "dead.lab.invalid:8080"},
        {"job": "j", "tool": "sqlmap", "kind": "finding_candidate",
         "value": "https://dead.lab.invalid/search?id=1", "finding_id": "f-dead",
         "verified": False},
        {"job": "j", "tool": "httpx", "kind": "endpoint",
         "value": "https://live.lab.invalid/x",
         "evidence": {"record": {"status_code": 200}}},
        {"job": "j", "tool": "dalfox", "kind": "finding_candidate",
         "value": "https://live.lab.invalid/x?q=1", "finding_id": "f-live",
         "verified": True},
    ]
    pruned = controller.prune_dead_candidates()
    values = {row["value"] for row in controller.candidates}
    assert pruned["removed"] == 2
    assert "dead.lab.invalid" not in values
    assert "dead.lab.invalid:8080" not in values
    assert "https://dead.lab.invalid/search?id=1" in values
    assert "https://live.lab.invalid/x" in values
    assert "https://live.lab.invalid/x?q=1" in values
    assert {row["finding_id"] for row in controller.candidates
            if row["kind"] == "finding_candidate"} == {"f-dead", "f-live"}
    assert pruned["candidates"] == 3


def test_delete_all_is_refused_while_a_job_is_active_and_stop_jobs_clears_it():
    controller = Controller(Scope(["example.com"]), True)
    queued = Job(id="j1", tool="subfinder", target="example.com", command=["true"])
    controller.jobs[queued.id] = queued
    try:
        with pytest.raises(Rejected, match="queued or running"):
            controller.clear_database()
        result = asyncio.run(controller.stop_jobs())
        assert result == {"stopped": 1, "remaining": 0, "jobs": ["j1"]}
        assert queued.state == "killed"
        assert controller.clear_database()["removed"] == 0
    finally:
        asyncio.run(controller.close())
