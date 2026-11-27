import asyncio
import sqlite3
import stat

from warden.core import Controller, Job, Scope
from warden.store.model import verify


def test_live_results_archive_writes_a_private_verifiable_snapshot(tmp_path):
    async def scenario():
        controller = Controller(Scope(["example.com"]), True)
        path = tmp_path / "archive" / "results.sqlite"
        controller.start_results_archive(path, interval=0.02)
        job = Job("archive-job", "subfinder", "example.com", [])
        controller._insert_job(job)
        controller.candidates.append({
            "job": job.id, "tool": job.tool, "profile": "unauth", "kind": "asset",
            "value": "a.example.com", "raw": "a.example.com", "anomalies": [],
            "verified": False, "proof": None, "evidence": {},
        })
        job.candidates = 1
        controller.osint.records[("email", "ops@example.com")] = {
            "kind": "email", "value": "ops@example.com", "host": "example.com",
            "first_seen": 1.0, "last_seen": 2.0, "count": 1,
            "sources": [{"url": "https://example.com/", "context": "contact"}],
            "hosts": ["example.com"],
        }
        controller.osint.host_status["example.com"] = 200
        controller.osint.host_pages["example.com"] = 1
        controller.event("candidate", job=job.id, tool=job.tool, category="asset",
                         value="a.example.com")
        for _ in range(200):
            if path.exists() and controller.results_db_status["saves"] >= 1:
                break
            await asyncio.sleep(0.02)
        await controller.close()
        return path, dict(controller.results_db_status)

    path, status = asyncio.run(scenario())

    assert status["enabled"] and status["state"] == "ready" and status["saves"] >= 1
    assert status["jobs"] == 1 and status["candidates"] == 1 and status["osint"] == 1
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert verify(str(path))["ok"]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1
        assert db.execute("SELECT value FROM candidates").fetchone()[0] == "a.example.com"
        assert db.execute("SELECT COUNT(*) FROM events WHERE kind='candidate'").fetchone()[0] >= 1
        assert db.execute("SELECT value FROM osint_records").fetchone()[0] == "ops@example.com"
        assert db.execute("SELECT host, status, pages FROM osint_hosts").fetchone() == (
            "example.com", 200, 1)
