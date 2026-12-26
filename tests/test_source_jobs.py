import asyncio
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from warden.core import Controller, Job, Rejected, Scope
from warden.source_jobs import ingest_record, snapshot_source


def test_snapshot_is_bounded_authorized_and_rejects_symlink_escapes(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("outside")
    with pytest.raises(Rejected, match="authorized source root"):
        snapshot_source(str(outside), str(allowed))
    (allowed / "escape").symlink_to(outside)
    with pytest.raises(Rejected, match="symlinks"):
        snapshot_source(str(allowed), str(allowed))


def test_source_findings_keep_attribution_and_hashes_without_raw_secrets(tmp_path):
    source = tmp_path / "code.py"
    source.write_text("test data\n")
    snapshot = snapshot_source(str(source), str(tmp_path))
    try:
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("source", "trufflehog", str(source), [])
        record = {"DetectorName": "test-rule", "Raw": "fixture-secret-value",
                  "Verified": True, "SourceMetadata": {"Data": {"Filesystem": {
                      "file": str(snapshot.root / source.name), "line": 1}}}}
        ingest_record(controller, job, record, snapshot)
        assert job.candidates == 1
        assert not controller.candidates[0]["verified"]
        assert "fixture-secret-value" not in json.dumps(list(controller.candidates))
        assert controller.candidates[0]["evidence"]["file"] == source.name
        record["SourceMetadata"]["Data"]["Filesystem"]["file"] = "/etc/passwd"
        ingest_record(controller, job, record, snapshot)
        assert job.dropped == 1
    finally:
        root = Path(snapshot.temporary.name)
        snapshot.cleanup()
    assert not root.exists()


def test_gitleaks_distinct_matches_on_one_line_are_not_silently_deduplicated(tmp_path):
    source = tmp_path / "code.py"
    source.write_text("first=placeholder; second=placeholder\n")
    snapshot = snapshot_source(str(source), str(tmp_path))
    try:
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("source", "gitleaks", str(source), [])
        record = {"File": str(snapshot.root / source.name), "StartLine": 1, "RuleID": "fixture-rule",
                  "Fingerprint": "code.py:fixture-rule:1", "StartColumn": 1, "EndColumn": 17}
        ingest_record(controller, job, record, snapshot)
        record.update(StartColumn=20, EndColumn=36)
        ingest_record(controller, job, record, snapshot)
        ingest_record(controller, job, record, snapshot)
        assert job.candidates == 2
        assert all("secret_sha256" not in candidate["evidence"] for candidate in controller.candidates)
        assert len({candidate["evidence"]["match_sha256"] for candidate in controller.candidates}) == 2
    finally:
        snapshot.cleanup()


def test_a_source_job_records_tool_coverage_against_the_source_root(tmp_path):
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    binary = binary_dir / "trufflehog"
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    source = tmp_path / "code.py"
    source.write_text("test data\n")

    async def scenario():
        controller = Controller(Scope(["127.0.0.1"]), True)
        with patch.dict(os.environ, {"PATH": str(binary_dir) + os.pathsep + os.environ["PATH"]}):
            submitted = await controller.submit_source("trufflehog", str(source), str(tmp_path),
                                                       timeout=60)
            job = controller.jobs[submitted["id"]]
            await asyncio.wait_for(job.task, 10)
        assert job.state == "succeeded"
        records = [record for record in controller.tool_coverage.values()
                   if record["tool"] == "trufflehog"]
        assert records, "a source scan must appear in tool coverage"
        assert records[0]["target"] == str(tmp_path)
        assert records[0]["status"] == "succeeded"

    asyncio.run(scenario())


def test_trufflehog_output_line_cap_stops_the_scanner_and_succeeds(tmp_path):
    """Source scanners must stop at the total cap and keep the accepted rows."""
    binary_dir = tmp_path / "bin"
    binary_dir.mkdir()
    binary = binary_dir / "trufflehog"
    binary.write_text(
        "#!/bin/sh\n"
        'root="$2"\n'
        "i=0\n"
        "while [ $i -lt 500 ]; do "
        "printf '{\"DetectorName\":\"fixture\",\"Raw\":\"secret-%s\",\"SourceMetadata\":{\"Data\":{\"Filesystem\":{\"file\":\"%s/code.py\",\"line\":1}}}}\\n' \"$i\" \"$root\"; "
        "i=$((i+1)); done\n"
        "sleep 30\n")
    binary.chmod(0o755)
    source = tmp_path / "code.py"
    source.write_text("test data\n")

    async def scenario():
        controller = Controller(Scope(["127.0.0.1"]), True,
                                max_candidates=5, max_output_lines=25)
        with patch.dict(os.environ, {"PATH": str(binary_dir) + os.pathsep + os.environ["PATH"]}):
            submitted = await controller.submit_source("trufflehog", str(source), str(tmp_path),
                                                       timeout=300)
            job = controller.jobs[submitted["id"]]
            await asyncio.wait_for(job.task, 10)
        assert job.output_capped is True
        assert job.view()["output_capped"] is True
        assert job.lines == 25
        assert job.state == "succeeded"
        assert "output cap" in job.reason
        assert job.candidates == 5
        assert len(controller.candidates) == 5

    asyncio.run(scenario())
