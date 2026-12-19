import asyncio
import hashlib
import json
import os
import sqlite3

import pytest

from warden.cli import parser
from warden.adapters.base import ParsedLine
from warden.core import Controller, Job, Rejected, Scope


def _seed(tmp_path):
    controller = Controller(Scope(["example.com"]), True)
    job = Job("job-1", "subfinder", "example.com", [], state="succeeded",
              started=10.0, ended=20.0, returncode=0, lines=1, candidates=0)
    controller.jobs[job.id] = job
    for tool, kind, value in (
            ("subfinder", "asset", "example.com"),
            ("katana", "endpoint", "https://example.com/page?q=1"),
            ("secretfinder", "finding_candidate", "https://example.com/app.js")):
        controller.candidates.append({
            "job": job.id, "tool": tool, "profile": "unauth", "kind": kind,
            "value": value, "raw": value, "anomalies": [], "verified": False,
            "proof": None, "evidence": {},
        })
        job.candidates += 1
    controller.assets.add("example.com")
    controller.endpoints.add("https://example.com/page?q=1")
    controller.parameters.add(("https://example.com/page?q=1", "q"))
    controller.services.add("example.com:443")
    path = tmp_path / "saved.sqlite"
    saved = controller.save(str(path))
    return controller, path, saved


def test_restore_merges_verified_snapshot_without_importing_its_scope(tmp_path):
    _source, path, saved = _seed(tmp_path)
    assert saved["candidates"] == 3

    fresh = Controller(Scope(["example.com"]), True)
    result = asyncio.run(fresh.restore_async(str(path)))

    assert result["restored"] == {"jobs": 1, "candidates": 3, "assets": 1,
                                  "endpoints": 1, "parameters": 1, "services": 1}
    assert {candidate["value"] for candidate in fresh.candidates} == {
        "example.com", "https://example.com/page?q=1", "https://example.com/app.js"}
    assert fresh.jobs["job-1"].state == "succeeded"
    assert fresh.jobs["job-1"].candidates == 3
    assert "restored from snapshot" in fresh.jobs["job-1"].reason
    assert {"https://example.com/page?q=1", "https://example.com/app.js"} <= fresh.endpoints
    assert fresh.parameters == {("https://example.com/page?q=1", "q")}
    assert fresh.services == {"example.com:443"}
    assert fresh.scope.rules == ["example.com"]


def test_restore_dry_run_and_repeat_are_non_destructive(tmp_path):
    _source, path, _saved = _seed(tmp_path)
    fresh = Controller(Scope(["example.com"]), True)

    preview = asyncio.run(fresh.restore_async(str(path), dry_run=True))
    assert preview["dry_run"] is True
    assert preview["restored"]["candidates"] == 3 and preview["restored"]["jobs"] == 1
    assert preview["candidates_total"] == 3 and preview["jobs_total"] == 1
    assert not fresh.candidates and not fresh.jobs and not fresh.endpoints

    asyncio.run(fresh.restore_async(str(path)))
    again = asyncio.run(fresh.restore_async(str(path)))
    assert again["restored"] == {"jobs": 0, "candidates": 0, "assets": 0,
                                 "endpoints": 0, "parameters": 0, "services": 0}
    assert again["skipped"]["duplicate"] == 3
    assert len(fresh.candidates) == 3 and len(fresh.jobs) == 1


def test_restore_filters_rows_outside_the_live_scope(tmp_path):
    _source, path, _saved = _seed(tmp_path)
    other = Controller(Scope(["other.example"]), True)

    result = asyncio.run(other.restore_async(str(path)))

    assert result["restored"]["candidates"] == 0 and result["restored"]["jobs"] == 0
    assert result["skipped"]["out_of_scope"] >= 8
    assert not other.candidates and not other.jobs and not other.endpoints
    assert other.scope.rules == ["other.example"]


def test_restore_counts_each_capacity_slot_once(tmp_path):
    source, path, _saved = _seed(tmp_path)
    source.jobs["job-2"] = Job("job-2", "subfinder", "example.com", [],
                               state="failed", started=21.0, ended=22.0)
    source.save(str(path), force=True)

    fresh = Controller(Scope(["example.com"]), True, max_candidates=2)
    fresh.state_limits["jobs"] = 2
    result = asyncio.run(fresh.restore_async(str(path)))

    assert result["restored"]["jobs"] == 2
    assert result["restored"]["candidates"] == 2
    assert result["skipped"]["capacity"] == 1
    assert len(fresh.jobs) == 2 and len(fresh.candidates) == 2


def test_restore_attaches_snapshot_provenance(tmp_path):
    _source, path, _saved = _seed(tmp_path)
    fresh = Controller(Scope(["example.com"]), True)

    asyncio.run(fresh.restore_async(str(path)))

    candidate = next(row for row in fresh.candidates
                     if row["kind"] == "finding_candidate")
    expected = hashlib.sha256(path.read_bytes()).hexdigest()
    assert candidate["provenance"]["origin"] == "restored"
    assert candidate["provenance"]["snapshot_sha256"] == expected
    assert candidate["evidence"]["provenance"] == candidate["provenance"]
    assert candidate["triage"]["state"] == "new"


def test_restore_preserves_triage_and_joins_a_live_canonical_group(tmp_path):
    record = {"template-id": "exposed-panel", "severity": "high"}
    source = Controller(Scope(["example.com"]), True)
    job = Job("source-job", "nuclei", "https://example.com", [], state="succeeded")
    source.jobs[job.id] = job
    source._candidate(job, json.dumps(record), ParsedLine(
        "https://example.com/app", record, "FINDING"))
    source.candidate_triage(0, "accepted", "reviewed in the saved report")
    path = tmp_path / "triage.sqlite"
    source.save(str(path))

    fresh = Controller(Scope(["example.com"]), True)
    asyncio.run(fresh.restore_async(str(path)))
    assert len(fresh.candidates) == 1
    restored = fresh.candidates[0]
    assert restored["triage"]["state"] == "accepted"
    assert restored["verified"] is False
    assert restored["provenance"]["origin"] == "restored"

    again = asyncio.run(fresh.restore_async(str(path)))
    assert again["restored"]["candidates"] == 0
    assert again["skipped"]["duplicate"] == 1

    live = Job("live-job", "dalfox", "https://example.com", [])
    fresh._candidate(live, json.dumps(record), ParsedLine(
        "https://example.com/app", record, "FINDING"))
    assert len(fresh.candidates) == 1
    assert any(row["tool"] == "dalfox" for row in fresh.candidates[0]["observations"])
    assert fresh.candidates[0]["triage"]["state"] == "accepted"
    group = fresh.finding_groups_view()["groups"][0]
    assert group["sightings"] == 2 and "dalfox" in group["tools"]


def test_restore_rejects_missing_symlink_corrupt_and_modified_snapshots(tmp_path):
    controller = Controller(Scope(["example.com"]), True)
    missing = tmp_path / "missing.sqlite"
    with pytest.raises(Rejected, match="not found"):
        asyncio.run(controller.restore_async(str(missing)))

    _source, path, _saved = _seed(tmp_path)
    link = tmp_path / "linked.sqlite"
    try:
        os.symlink(path, link)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    with pytest.raises(Rejected, match="symlink"):
        asyncio.run(controller.restore_async(str(link)))

    corrupt = tmp_path / "corrupt.sqlite"
    corrupt.write_bytes(b"not a database")
    with pytest.raises(Rejected, match="verification"):
        asyncio.run(controller.restore_async(str(corrupt)))

    modified = tmp_path / "modified.sqlite"
    Controller(Scope(["example.com"]), True).save(str(modified))
    with sqlite3.connect(modified) as db:
        db.execute("DROP VIEW findings")
        db.execute("CREATE VIEW findings AS SELECT * FROM candidates")
        db.commit()
    with pytest.raises(Rejected, match="verification"):
        asyncio.run(controller.restore_async(str(modified)))


def test_restore_replaces_non_finite_numbers_with_safe_defaults(tmp_path):
    _source, path, _saved = _seed(tmp_path)
    with sqlite3.connect(path) as db:
        db.execute(
            "INSERT OR REPLACE INTO job_metrics(job,requests_sent,progress_current,"
            "progress_total,proxy_route,declared_rate) VALUES (?,?,?,?,?,?)",
            ("job-1", float("inf"), 0, 0, "", float("nan")))
        db.execute(
            "UPDATE jobs SET started=?, ended=?, last_output=?, returncode=?, lines=?,"
            " dropped=?, attempts=?, rss_bytes=?, cpu_seconds=? WHERE id='job-1'",
            (float("inf"), float("nan"), float("-inf"), float("nan"),
             float("inf"), float("nan"), float("inf"), float("nan"), float("inf")))
        db.commit()

    fresh = Controller(Scope(["example.com"]), True)
    result = asyncio.run(fresh.restore_async(str(path)))
    assert result["restored"]["jobs"] == 1
    job = fresh.jobs["job-1"]
    assert job.started is None and job.ended is None and job.last_output is None
    assert job.returncode is None
    assert job.lines == 0 and job.dropped == 0 and job.attempts == 0
    assert job.rss_bytes == 0 and job.cpu_seconds == 0.0
    assert job.requests_sent == 0 and job.rate == 1


def test_restore_dedups_legacy_duplicate_endpoints(tmp_path):
    source = Controller(Scope(["example.com"]), True)
    job = Job("multi", "gospider", "example.com", [], state="succeeded")
    source.jobs[job.id] = job
    for tool in ("gospider", "ffuf"):
        source.candidates.append({
            "job": job.id, "tool": tool, "profile": "unauth", "kind": "endpoint",
            "value": "https://example.com/admin/", "raw": tool, "anomalies": [],
            "verified": False, "proof": None, "evidence": {},
        })
        job.candidates += 1
    path = tmp_path / "dupes.sqlite"
    source.save(str(path))

    fresh = Controller(Scope(["example.com"]), True)
    result = asyncio.run(fresh.restore_async(str(path)))
    assert result["restored"]["candidates"] == 1
    assert result["skipped"]["duplicate"] == 1
    assert len(fresh.candidates) == 1
    assert fresh.candidates[0]["value"] == "https://example.com/admin/"


def test_restore_drops_legacy_ffuf_wildcard_leftovers(tmp_path):
    source = Controller(Scope(["example.com"]), True)
    job = Job("legacy-ffuf", "ffuf", "https://example.com", [], state="succeeded")
    source.jobs[job.id] = job
    for index in range(25):
        source.candidates.append({
            "job": job.id, "tool": "ffuf", "profile": "unauth", "kind": "endpoint",
            "value": f"https://example.com/wild-{index}", "raw": "{}",
            "anomalies": [], "verified": False, "proof": None,
            "evidence": {"record": {"status": 403, "length": 4576,
                                   "words": 656, "lines": 90}},
        })
    source.candidates.append({
        "job": job.id, "tool": "ffuf", "profile": "unauth", "kind": "endpoint",
        "value": "https://example.com/real", "raw": "{}",
        "anomalies": [], "verified": False, "proof": None,
        "evidence": {"record": {"status": 200, "length": 120,
                               "words": 10, "lines": 2}},
    })
    job.candidates = 26
    path = tmp_path / "legacy-wildcards.sqlite"
    source.save(str(path))

    fresh = Controller(Scope(["example.com"]), True)
    result = asyncio.run(fresh.restore_async(str(path)))
    assert result["restored"]["candidates"] == 1
    assert result["skipped"]["legacy_wildcard"] == 25
    assert [row["value"] for row in fresh.candidates] == ["https://example.com/real"]
    assert "https://example.com/real" in fresh.endpoints
    assert "https://example.com/wild-0" not in fresh.endpoints


def test_restore_command_is_exposed_by_the_cli_and_daemon():
    from warden.daemon import COMMANDS

    args = parser().parse_args(["restore", "saved.sqlite", "--dry-run"])
    assert args.cmd == "restore" and args.dry_run is True
    assert args.path.name == "saved.sqlite"
    assert "restore" in COMMANDS
