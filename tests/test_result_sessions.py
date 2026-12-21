"""Session archives are discoverable, readable and never overwritten."""

import os
import sqlite3
from pathlib import Path

import pytest

from warden.environment import archive_previous_results, results_db_path
from warden.sessions import latest_archive, list_sessions, read_candidates, resolve
from warden.store.model import SCHEMA


def _archive(path: Path, candidates: int = 3, scope: tuple = ("lab.invalid",)) -> None:
    database = sqlite3.connect(path)
    database.executescript(SCHEMA)
    for rule in scope:
        database.execute("INSERT INTO targets(rule) VALUES (?)", (rule,))
    database.execute("INSERT INTO jobs(id, tool, target, state) "
                     "VALUES ('j1','subfinder','lab.invalid','succeeded')")
    for index in range(candidates):
        database.execute("INSERT INTO candidates(job, tool, profile, kind, value) "
                         "VALUES (?,?,?,?,?)",
                         ("j1", "subfinder", "unauth", "asset", f"host{index}.lab.invalid"))
    database.execute("INSERT INTO runs(id, state) VALUES ('r1','running')")
    database.commit()
    database.close()


def test_sessions_list_counts_and_page_candidates(tmp_path):
    results = tmp_path / "results"
    (results / "archive").mkdir(parents=True)
    _archive(results / "current.sqlite", candidates=3)
    _archive(results / "archive" / "warden-20260101-000000-abcdef.sqlite", candidates=2)

    listed = list_sessions(results)
    assert listed["error"] == ""
    assert len(listed["sessions"]) == 2
    by_name = {row["name"]: row for row in listed["sessions"]}
    current = by_name["current.sqlite"]
    assert current["current"] is True
    assert current["counts"]["candidates"] == 3
    assert current["counts"]["jobs"] == 1
    assert current["scope"] == ["lab.invalid"]
    assert current["interrupted_runs"] == 1
    assert by_name["warden-20260101-000000-abcdef.sqlite"]["counts"]["candidates"] == 2

    page = read_candidates(results, "current.sqlite", 0, 2)
    assert page["total"] == 3
    assert [row["value"] for row in page["rows"]] == ["host0.lab.invalid", "host1.lab.invalid"]
    tail = read_candidates(results, "current.sqlite", 2, 2)
    assert [row["value"] for row in tail["rows"]] == ["host2.lab.invalid"]
    # An absolute path inside the root is accepted; escaping the root is not.
    assert read_candidates(results, str(results / "current.sqlite"))["total"] == 3
    with pytest.raises(ValueError):
        resolve(results, "../outside.sqlite")
    with pytest.raises(ValueError):
        resolve(results, "notes.txt")
    # A missing results directory is reported, not raised.
    assert list_sessions(tmp_path / "absent")["sessions"] == []


def test_list_sessions_survives_a_file_that_vanishes_during_discovery(tmp_path, monkeypatch):
    results = tmp_path / "results"
    results.mkdir()
    good = results / "good.sqlite"
    racing = results / "racing.sqlite"
    _archive(good)
    _archive(racing)
    original_stat = Path.stat
    calls = {"racing": 0}

    def flaky_stat(self, *args, **kwargs):
        if self == racing:
            calls["racing"] += 1
            if calls["racing"] >= 2:
                raise FileNotFoundError(str(self))
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    listed = list_sessions(results)
    by_name = {row["name"]: row for row in listed["sessions"]}
    assert "good.sqlite" in by_name
    assert by_name["racing.sqlite"]["error"]


def test_list_sessions_ignores_symlinked_archives(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    outside = tmp_path / "outside.sqlite"
    _archive(outside)
    link = results / "linked.sqlite"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    assert list_sessions(results)["sessions"] == []


def test_managed_workspace_keeps_a_stable_archive(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.delenv("WARDEN_MANAGED_WORKSPACE_ID", raising=False)
    standalone = results_db_path()
    assert standalone.parent.name == "results"
    assert standalone.name == "current.sqlite"
    monkeypatch.setenv("WARDEN_MANAGED_WORKSPACE_ID", "abc")
    assert results_db_path().name == "current.sqlite"


def test_latest_archive_ignores_the_live_database_and_prefers_archive_folder(tmp_path):
    results = tmp_path / "results"
    archive = results / "archive"
    archive.mkdir(parents=True)
    _archive(results / "current.sqlite", candidates=5)
    old = archive / "warden-20260101-000000-aaaaaa.sqlite"
    new = archive / "warden-20260102-000000-bbbbbb.sqlite"
    _archive(old, candidates=1)
    _archive(new, candidates=2)
    os.utime(old, (1000, 1000))
    os.utime(new, (2000, 2000))
    loose = results / "warden-20260103-000000-cccccc.sqlite"
    _archive(loose, candidates=3)
    assert latest_archive(results) == new
    assert latest_archive(tmp_path / "missing") is None


def test_corrupt_or_incomplete_archive_raises_a_clear_value_error(tmp_path):
    results = tmp_path / "results"
    results.mkdir()
    (results / "corrupt.sqlite").write_bytes(b"not a database")
    with pytest.raises(ValueError, match="session archive could not be read"):
        read_candidates(results, "corrupt.sqlite")
    incomplete = results / "incomplete.sqlite"
    database = sqlite3.connect(incomplete)
    database.execute("CREATE TABLE other (value TEXT)")
    database.commit()
    database.close()
    with pytest.raises(ValueError, match="session archive could not be read"):
        read_candidates(results, "incomplete.sqlite")


def test_cli_reports_a_corrupt_archive_without_a_traceback(tmp_path, monkeypatch, capsys):
    from warden import cli

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "configure_path", lambda: None)
    monkeypatch.setattr("sys.argv", ["warden", "results-sessions", "--file", "bad.sqlite"])
    results = tmp_path / "warden" / "results"
    results.mkdir(parents=True)
    (results / "bad.sqlite").write_bytes(b"not a database")
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    message = str(exit_info.value)
    assert message.startswith("results-sessions failed:")
    assert "session archive could not be read" in message
    assert "Traceback" not in message
    assert capsys.readouterr().out == ""


def test_previous_session_is_archived_not_overwritten(tmp_path):
    current = tmp_path / "results" / "current.sqlite"
    current.parent.mkdir(parents=True)
    _archive(current, candidates=1)
    Path(str(current) + "-wal").write_bytes(b"wal")
    archived = archive_previous_results(current)
    assert archived is not None
    assert archived.parent.name == "archive" and archived.is_file()
    assert not current.exists()
    # The WAL travels with the archive so its newest rows stay readable.
    assert Path(str(archived) + "-wal").is_file()
    # Only the stable name rotates; a timestamped standalone file is untouched.
    other = current.parent / "warden-20260101-000000-abcdef.sqlite"
    other.write_bytes(b"")
    assert archive_previous_results(other) is None
    assert other.exists()
