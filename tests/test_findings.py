import json

import pytest

from warden.adapters.base import ParsedLine
from warden.cli import parser
from warden.core import Controller, Job, Rejected, Scope
from warden.daemon import COMMANDS
from warden.store.candidates import CandidateStore


def _finding(tool, value, record):
    job = Job(f"{tool}-job", tool, "https://example.com", [])
    return job, ParsedLine(value, record, "FINDING")


def _controller():
    return Controller(Scope(["example.com"]), True)


def test_cross_tool_findings_share_one_canonical_group():
    controller = _controller()
    record = {"template-id": "exposed-panel", "severity": "high", "parameter": "id"}
    first, parsed = _finding("nuclei", "https://example.com/app?id=1", record)
    second, duplicate = _finding("dalfox", "https://example.com/app?id=2", record)
    controller._candidate(first, json.dumps(record), parsed)
    controller._candidate(second, json.dumps(record), duplicate)

    assert len(controller.candidates) == 1
    candidate = controller.candidates[0]
    assert candidate["tool"] == "nuclei" and candidate["finding_id"]
    assert candidate["observations"][0]["tool"] == "dalfox"
    assert candidate["severity"] == "high"
    assert second.candidates == 0 and second.observations == 1
    groups = controller.finding_groups_view()
    assert groups["total"] == 1 and groups["groups"][0]["sightings"] == 2
    assert groups["groups"][0]["tools"] == ["dalfox", "nuclei"]


def test_same_title_with_different_description_stays_distinct():
    controller = _controller()
    job = Job("n1", "nuclei", "https://example.com", [])
    for description in ("alpha", "omega"):
        controller._candidate(job, "", ParsedLine(
            "https://example.com/next",
            {"name": "same", "description": description}, "FINDING"))

    assert len(controller.candidates) == 2
    assert controller.finding_groups_view()["total"] == 2


def test_triage_is_group_level_and_does_not_verify():
    controller = _controller()
    job, parsed = _finding("nuclei", "https://example.com/app", {
        "template-id": "xss", "severity": "medium"})
    controller._candidate(job, "", parsed)

    result = controller.candidate_triage(0, "accepted", "reviewed in the report")
    assert result["verified"] is False and result["manual_verification_required"] is True
    assert controller.candidates[0]["verified"] is False
    assert controller.candidates[0]["triage"]["state"] == "accepted"

    second, duplicate = _finding("dalfox", "https://example.com/app", {
        "template-id": "xss", "severity": "medium"})
    controller._candidate(second, "", duplicate)
    assert len(controller.candidates) == 1
    assert controller.candidates[0]["triage"]["state"] == "accepted"

    with pytest.raises(Rejected, match="verification requires"):
        controller.candidate_verify(0, "x")
    controller.candidate_verify(0, "manual reproduction from an owned fixture")
    assert controller.candidates[0]["verified"] is True


def test_triage_requires_a_note_for_closed_states_and_rejects_non_findings():
    controller = _controller()
    job, parsed = _finding("nuclei", "https://example.com/app", {"template-id": "xss"})
    controller._candidate(job, "", parsed)
    with pytest.raises(Rejected, match="requires a note"):
        controller.candidate_triage(0, "accepted", "x")

    endpoint = Job("h1", "httpx", "https://example.com", [])
    controller._candidate(endpoint, "https://example.com", ParsedLine("https://example.com"))
    with pytest.raises(Rejected, match="only finding"):
        controller.candidate_triage(1, "triaged", "not a finding")


def test_triage_and_group_commands_are_exposed():
    args = parser().parse_args(["candidate-triage", "0", "--state", "accepted",
                                "--note", "reviewed"])
    assert args.cmd == "candidate-triage" and args.state == "accepted"
    args = parser().parse_args(["finding-groups", "--state", "new"])
    assert args.cmd == "finding-groups" and args.state == "new"
    assert {"candidate-triage", "finding-groups"} <= COMMANDS


def test_canonical_id_ignores_query_values_but_not_parameter_names():
    controller = _controller()
    first, one = _finding("nuclei", "https://example.com/app?id=1", {"template-id": "xss"})
    second, two = _finding("nuclei", "https://example.com/app?id=2", {"template-id": "xss"})
    third, three = _finding("nuclei", "https://example.com/app?next=1", {"template-id": "xss"})
    for job, parsed in ((first, one), (second, two), (third, three)):
        controller._candidate(job, "", parsed)

    assert len(controller.candidates) == 2
    assert controller.candidates[0]["finding_id"] != controller.candidates[1]["finding_id"]


def test_unnamed_records_do_not_merge_across_tools():
    controller = _controller()
    for tool in ("nuclei", "dalfox"):
        job, parsed = _finding(tool, "https://example.com/report", {"note": "unstructured"})
        controller._candidate(job, "", parsed)

    assert len(controller.candidates) == 2
    assert controller.finding_groups_view()["total"] == 2


def _stored_finding(index, finding_id=None, value=None):
    finding_id = finding_id or f"finding-{index:04d}"
    return {
        "job": "job-1", "tool": "nuclei", "profile": "unauth",
        "kind": "finding_candidate", "value": value or f"https://example.com/{index}",
        "finding_id": finding_id, "signature": f"sig-{index:04d}",
        "severity": "info", "verified": False, "proof": None,
        "anomalies": [], "evidence": {},
    }


def test_finding_groups_stream_large_result_set(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(["example.com"]), True, candidate_store=store)
    try:
        for index in range(2_500):
            controller.candidates.append(_stored_finding(index))
        page = controller.finding_groups_view(limit=7)
        assert page["total"] == 2_500
        assert page["matched"] == 2_500
        assert page["states"]["new"] == 2_500
        assert len(page["groups"]) == 7 and page["truncated"] is True
        assert [group["signature"] for group in page["groups"]] == [
            f"sig-{index:04d}" for index in range(7)]
    finally:
        store.close()


def test_large_finding_group_triage_updates_every_streamed_row(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(["example.com"]), True, candidate_store=store)
    try:
        from warden.findings import canonical_finding_id

        shared_id = canonical_finding_id("nuclei", "https://example.com/shared", None, {})
        for index in range(400):
            controller.candidates.append(_stored_finding(
                index, finding_id=shared_id, value="https://example.com/shared"))
        result = controller.candidate_triage(0, "accepted", "reviewed")
        assert result["verified"] is False
        group = controller.finding_groups_view()["groups"][0]
        assert group["candidates"] == 400
        assert group["sightings"] == 400
        assert group["triage"]["state"] == "accepted"
        assert all(row["triage"]["state"] == "accepted"
                   for row in controller.candidates)
    finally:
        store.close()


def test_tracking_parameters_do_not_split_a_canonical_group():
    controller = _controller()
    record = {"template-id": "open-redirect"}
    for tool, value in (("nuclei", "https://example.com/app?utm_source=mail&id=1"),
                        ("dalfox", "https://example.com/app?id=2")):
        job, parsed = _finding(tool, value, record)
        controller._candidate(job, "", parsed)

    assert len(controller.candidates) == 1
    assert controller.finding_groups_view()["groups"][0]["sightings"] == 2