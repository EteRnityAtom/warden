import sqlite3
from contextlib import closing

from warden.core import Controller, Job, Scope
from warden.store.model import verify


def test_snapshot_persists_actual_meter_progress_and_handles_uri_characters(tmp_path):
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("measured", "httpx", "http://127.0.0.1/", [], state="succeeded", rate=2)
    job.requests_sent, job.progress_current, job.progress_total = 3, 4, 5
    job.proxy_route = "metered/native"
    controller.jobs[job.id] = job
    path = tmp_path / "snapshot ? # &.sqlite"
    controller.save(str(path))
    result = verify(str(path))
    assert result["ok"] and result["findings_boundary"] and result["schema_version"] == 3
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT * FROM job_metrics").fetchone() == (
            "measured", 3, 4, 5, "metered/native", 2)


def test_snapshot_verification_checks_columns_and_candidate_boundary(tmp_path):
    path = tmp_path / "modified.sqlite"
    Controller(Scope(["127.0.0.1"]), True).save(str(path))
    with closing(sqlite3.connect(path)) as db:
        db.execute("DROP VIEW findings")
        db.execute("CREATE VIEW findings AS SELECT * FROM candidates")
        db.execute("ALTER TABLE jobs RENAME COLUMN tool TO wrong_column")
        db.commit()
    result = verify(str(path))
    assert not result["ok"]
    assert "jobs" in result["wrong_columns"]
    assert result["findings_boundary"] is False


def test_verifying_missing_or_corrupt_snapshot_does_not_create_a_database(tmp_path):
    missing = tmp_path / "missing.sqlite"
    assert not verify(str(missing))["ok"]
    assert not missing.exists()
    invalid = tmp_path / "invalid.sqlite"
    invalid.write_bytes(b"not a database")
    assert not verify(str(invalid))["ok"]
