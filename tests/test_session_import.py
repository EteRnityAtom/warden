import asyncio
import json
import math
import sqlite3

import pytest

from warden.core import Controller, Scope
from warden.daemon import request, serve


async def archived_session(path):
    """Write a small results archive with two in-scope candidates and OSINT."""
    source = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True)
    source.candidates = [
        {"job": "j", "tool": "subfinder", "kind": "asset", "value": "api.lab.invalid",
         "raw": "api.lab.invalid", "verified": False},
        {"job": "j", "tool": "httpx", "kind": "endpoint",
         "value": "https://api.lab.invalid/login?q=1", "raw": "200", "verified": False},
        {"job": "j", "tool": "t", "kind": "asset", "value": "outside.invalid",
         "raw": "outside.invalid", "verified": False},
    ]
    source.osint.records[("email", "ops@lab.invalid")] = {
        "kind": "email", "value": "ops@lab.invalid", "host": "lab.invalid",
        "first_seen": 10.0, "last_seen": 20.0, "count": 3,
        "sources": [{"url": "https://lab.invalid/team", "context": "team"}],
        "hosts": ["lab.invalid"],
    }
    source.osint.host_status["api.lab.invalid"] = 200
    source.osint.host_pages["api.lab.invalid"] = 2
    await source.save_async(str(path))
    Controller._archive_osint(
        path, [dict(row) for row in source.osint.records.values()],
        hosts=[{"host": "api.lab.invalid", "status": 200, "pages": 2}])
    await source.close()
    return path


async def wait_for_socket(socket):
    for _ in range(300):
        if socket.exists():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("daemon socket did not appear")


def test_session_import_reopens_candidates_and_osint(tmp_path):
    async def scenario():
        archive = await archived_session(tmp_path / "session.sqlite")
        target = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True)
        try:
            result = await target.session_import(str(archive))
            assert result["candidates"] == 2, result
            assert result["osint"] == 1 and result["skipped"] == 1
            assert len(target.candidates) == 2
            assert target.osint.host_status["api.lab.invalid"] == 200
            assert target.osint.host_pages["api.lab.invalid"] == 2
            surface = target.surface_view()
            assert surface["subdomains_total"] == 1
            assert surface["subdomains"][0]["host"] == "api.lab.invalid"
            assert surface["subdomains"][0]["status"] == 200
            assert surface["subdomain_status_counts"] == {"2": 1}
            view = target.osint.view(kind="email")
            assert view["matched"] == 1
            row = view["records"][0]
            assert row["value"] == "ops@lab.invalid" and row["count"] == 3
            assert row["sources"][0]["url"] == "https://lab.invalid/team"
            target._candidate_store.set_meta("last_auto_prune", {"removed": 9})
            target._last_auto_prune = {"removed": 9}
            # Re-importing replaces the candidates and merges OSINT by value.
            again = await target.session_import(str(archive))
            assert again["candidates_total"] == 2
            assert target.database_view()["auto_prune"] is None
            assert again["candidates"] == 2 and again["candidates_total"] == 2
            assert len(target.candidates) == 2
            assert again["osint"] == 0
            assert len(target.osint.records) == 1
        finally:
            await target.close()

    asyncio.run(scenario())


def test_session_import_skips_hostless_archived_osint_under_enforced_scope(tmp_path):
    async def scenario():
        archive = await archived_session(tmp_path / "session.sqlite")
        with sqlite3.connect(archive) as db:
            db.execute("UPDATE osint_records SET host=''")
            db.commit()
        target = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True)
        try:
            result = await target.session_import(str(archive))
            assert result["osint"] == 0
            assert target.osint.records == {}
        finally:
            await target.close()

    asyncio.run(scenario())


def test_session_import_sanitizes_bad_osint_numbers(tmp_path):
    async def scenario():
        archive = await archived_session(tmp_path / "session.sqlite")
        with sqlite3.connect(archive) as db:
            db.execute("UPDATE osint_records SET first_seen='bad', last_seen=?, count=?",
                       (float("inf"), "many"))
            db.commit()
        target = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True)
        try:
            result = await target.session_import(str(archive))
            assert result["osint"] == 1
            row = next(iter(target.osint.records.values()))
            assert row["count"] == 0
            assert math.isfinite(row["first_seen"]) and math.isfinite(row["last_seen"])
        finally:
            await target.close()

    asyncio.run(scenario())


def test_session_import_rejects_a_foreign_database(tmp_path):
    path = tmp_path / "foreign.sqlite"
    path.write_bytes(b"not a session archive")

    async def scenario():
        controller = Controller(Scope(["lab.invalid"]), True)
        try:
            with pytest.raises(ValueError):
                await controller.session_import(str(path))
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_daemon_restart_resumes_the_imported_session(tmp_path, monkeypatch):
    async def scenario():
        archive = await archived_session(tmp_path / "session.sqlite")
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n*.lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))

        live_archive = tmp_path / "live.sqlite"
        first = asyncio.create_task(serve(socket, scope, True, 1, 1, results_db=live_archive))
        try:
            await wait_for_socket(socket)
            reply = await request(socket, {"cmd": "session-import", "path": str(archive)})
            assert reply["ok"], reply
            assert reply["result"]["candidates"] == 2
        finally:
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
        assert not socket.exists()
        marker = tmp_path / "run" / "candidates.sqlite.resume.json"
        assert json.loads(marker.read_text())["archive"] == str(live_archive)

        second = asyncio.create_task(serve(socket, scope, True, 1, 1))
        try:
            await wait_for_socket(socket)
            listing = await request(socket, {"cmd": "candidates", "limit": 10})
            assert listing["ok"], listing
            assert listing["result"]["total"] == 2
            emails = await request(socket, {"cmd": "osint", "kind": "email"})
            assert emails["ok"], emails
            assert emails["result"]["matched"] == 1
            assert emails["result"]["host_rows"][0]["status"] == 200
        finally:
            second.cancel()
            await asyncio.gather(second, return_exceptions=True)

    asyncio.run(scenario())


def test_standalone_daemon_restores_the_latest_previous_archive(tmp_path, monkeypatch):
    async def scenario():
        archive = await archived_session(tmp_path / "old.sqlite")
        results = tmp_path / "results"
        archived = results / "archive" / "warden-20260101-000000-abcdef.sqlite"
        archived.parent.mkdir(parents=True)
        archive.replace(archived)
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n*.lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))
        current = results / "current.sqlite"
        service = asyncio.create_task(
            serve(socket, scope, True, 1, 1, results_db=current, resume_import=True))
        try:
            await wait_for_socket(socket)
            listing = await request(socket, {"cmd": "candidates", "limit": 10})
            assert listing["ok"], listing
            assert listing["result"]["total"] == 2
            events = await request(socket, {"cmd": "events", "limit": 50})
            assert events["ok"], events
            restored = [row for row in events["result"]["events"] if row["kind"] == "session_restored"]
            assert restored and restored[0]["candidates"] == 2
            emails = await request(socket, {"cmd": "osint", "kind": "email"})
            assert emails["ok"] and emails["result"]["matched"] == 1
        finally:
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
        assert archived.is_file()
        assert current.is_file()

    asyncio.run(scenario())


def test_restart_with_existing_current_restores_it_instead_of_older_archive(tmp_path, monkeypatch):
    async def scenario():
        archive = await archived_session(tmp_path / "old.sqlite")
        results = tmp_path / "results"
        archived = results / "archive" / "warden-20260101-000000-abcdef.sqlite"
        archived.parent.mkdir(parents=True)
        archive.replace(archived)
        current = results / "current.sqlite"
        existing = Controller(Scope(["lab.invalid", "*.lab.invalid"]), True)
        existing.candidates = [
            {"job": "j", "tool": "subfinder", "kind": "asset",
             "value": "existing.lab.invalid", "raw": "existing.lab.invalid",
             "verified": False},
        ]
        await existing.save_async(str(current))
        await existing.close()
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n*.lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))
        service = asyncio.create_task(
            serve(socket, scope, True, 1, 1, results_db=current, resume_import=True))
        try:
            await wait_for_socket(socket)
            listing = await request(socket, {"cmd": "candidates", "limit": 10})
            assert listing["ok"], listing
            assert listing["result"]["total"] == 1
            assert listing["result"]["rows"][0]["value"] == "existing.lab.invalid"
            events = await request(socket, {"cmd": "events", "limit": 50})
            restored = [row for row in events["result"]["events"]
                        if row["kind"] == "session_restored"]
            assert restored and restored[0]["candidates"] == 1
        finally:
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
        assert archived.is_file()
        assert current.is_file()

    asyncio.run(scenario())


def test_standalone_daemon_fresh_start_skips_restoring_the_previous_archive(tmp_path, monkeypatch):
    async def scenario():
        archive = await archived_session(tmp_path / "old.sqlite")
        results = tmp_path / "results"
        archived = results / "archive" / "warden-20260101-000000-abcdef.sqlite"
        archived.parent.mkdir(parents=True)
        archive.replace(archived)
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n*.lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))
        current = results / "current.sqlite"
        service = asyncio.create_task(
            serve(socket, scope, True, 1, 1, results_db=current, resume_import=False))
        try:
            await wait_for_socket(socket)
            listing = await request(socket, {"cmd": "candidates", "limit": 10})
            assert listing["ok"], listing
            assert listing["result"]["total"] == 0
        finally:
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
        assert archived.is_file()

    asyncio.run(scenario())


def test_custom_results_path_does_not_auto_import_sibling_archives(tmp_path, monkeypatch):
    async def scenario():
        archive = await archived_session(tmp_path / "unrelated.sqlite")
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n*.lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
        monkeypatch.setenv("WARDEN_CANDIDATE_DB", str(tmp_path / "run" / "candidates.sqlite"))
        custom = tmp_path / "custom-results.sqlite"
        service = asyncio.create_task(
            serve(socket, scope, True, 1, 1, results_db=custom, resume_import=True))
        try:
            await wait_for_socket(socket)
            listing = await request(socket, {"cmd": "candidates", "limit": 10})
            assert listing["ok"], listing
            assert listing["result"]["total"] == 0
        finally:
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
        assert archive.is_file()
        assert custom.is_file()

    asyncio.run(scenario())
