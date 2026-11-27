"""Persistence model: the single source of truth for the SQLite snapshot schema.

``save`` is the only writer. The database never exists until the operator asks
for it, and ``--force`` builds a replacement beside the old file and swaps it
in only after the snapshot commits, so a failed write cannot destroy the
previous snapshot.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

SCHEMA = """
PRAGMA user_version=3;
CREATE TABLE targets(rule TEXT PRIMARY KEY);
CREATE TABLE jobs(id TEXT PRIMARY KEY, tool TEXT, target TEXT, profile TEXT,
    state TEXT, started REAL, ended REAL, last_output REAL, returncode INTEGER,
    lines INTEGER, candidates INTEGER, dropped INTEGER, attempts INTEGER,
    rss_bytes INTEGER, cpu_seconds REAL, reason TEXT, cause TEXT, remediation TEXT);
CREATE TABLE candidates(job TEXT, tool TEXT, profile TEXT, kind TEXT, value TEXT,
    raw TEXT, anomalies TEXT, verified INTEGER, proof TEXT, evidence TEXT);
CREATE VIEW findings AS SELECT job,tool,profile,value,raw,proof FROM candidates
    WHERE kind='finding_candidate' AND verified=1;
CREATE TABLE assets(value TEXT PRIMARY KEY);
CREATE TABLE endpoints(value TEXT PRIMARY KEY);
CREATE TABLE parameters(endpoint TEXT, name TEXT, PRIMARY KEY(endpoint,name));
CREATE TABLE services(value TEXT PRIMARY KEY);
CREATE TABLE events(seq INTEGER, time REAL, kind TEXT, data TEXT);
CREATE TABLE categories(number INTEGER PRIMARY KEY, label TEXT, severity TEXT,
    first_line INTEGER, last_line INTEGER, title TEXT);
CREATE TABLE coverage(target TEXT, number INTEGER, status TEXT, note TEXT,
    updated REAL, PRIMARY KEY(target, number));
CREATE TABLE tool_health(tool TEXT, host TEXT, cause TEXT, failures INTEGER,
    circuit_open INTEGER, PRIMARY KEY(tool,host,cause));
CREATE TABLE monitors(id TEXT PRIMARY KEY, tool TEXT, target TEXT, options TEXT,
    interval INTEGER, state TEXT, last_job TEXT, last_diff TEXT);
CREATE TABLE runs(id TEXT PRIMARY KEY, state TEXT, started REAL, ended REAL,
    recipe TEXT, target TEXT, max_hosts INTEGER, summary TEXT, nodes TEXT);
CREATE TABLE job_metrics(job TEXT PRIMARY KEY, requests_sent INTEGER,
    progress_current INTEGER, progress_total INTEGER, proxy_route TEXT, declared_rate INTEGER);
CREATE TABLE http_evidence(id TEXT PRIMARY KEY, job TEXT, url TEXT, method TEXT, status INTEGER, data TEXT);
CREATE TABLE job_context(job TEXT PRIMARY KEY, kind TEXT, data TEXT);
"""

TOOL_COVERAGE_SCHEMA = """
CREATE TABLE tool_coverage(target TEXT, tool TEXT, profile TEXT, mode TEXT,
    status TEXT, job TEXT, updated REAL, candidates INTEGER, dropped INTEGER,
    PRIMARY KEY(target,tool,profile,mode))
"""

TABLES = ("targets", "jobs", "candidates", "assets", "endpoints", "parameters",
          "services", "events", "categories", "coverage", "tool_health",
          "monitors", "runs", "tool_coverage", "job_metrics", "http_evidence", "job_context")


def open_database(path: str, force: bool) -> tuple[sqlite3.Connection, Path, Path]:
    """Open the snapshot target under Warden's no-overwrite policy.

    Returns ``(connection, write_path, destination)``. Without ``force`` the
    destination must not exist. With ``force`` the caller writes to a temporary
    file in the same directory and is responsible for the final atomic replace.
    """
    import os
    import tempfile

    from ..core import Rejected

    requested = Path(path).expanduser()
    if requested.is_symlink():
        raise Rejected("save destination must not be a symlink")
    destination = requested.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if force:
        descriptor, temporary = tempfile.mkstemp(prefix=".warden-save-",
                                                 suffix=".sqlite", dir=destination.parent)
        write_path = Path(temporary)
    else:
        try:
            descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise Rejected("save destination already exists; use --force to replace it") from exc
        write_path = destination
    os.close(descriptor)
    try:
        return sqlite3.connect(write_path), write_path, destination
    except BaseException:
        write_path.unlink(missing_ok=True)
        raise


def verify(path: str) -> dict:
    """Read-only schema check used by tests and by ``doctor``."""
    try:
        uri = Path(path).expanduser().resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db, closing(sqlite3.connect(":memory:")) as reference:
            reference.executescript(SCHEMA + TOOL_COVERAGE_SCHEMA + ";")
            present = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view')")}
            missing = [name for name in (*TABLES, "findings") if name not in present]
            wrong_columns = []
            for table in TABLES:
                actual = [(row[1], row[2]) for row in db.execute(f"PRAGMA table_info({table})")]
                expected = [(row[1], row[2]) for row in reference.execute(f"PRAGMA table_info({table})")]
                if table not in missing and actual != expected:
                    wrong_columns.append(table)
            view = db.execute("SELECT sql FROM sqlite_master WHERE type='view' AND name='findings'").fetchone()
            expected_view = reference.execute("SELECT sql FROM sqlite_master WHERE name='findings'").fetchone()[0]
            view_ok = view is not None and " ".join(view[0].split()) == " ".join(expected_view.split())
            integrity = db.execute("PRAGMA quick_check").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
        return {"path": str(path), "tables": sorted(present), "missing": missing,
                "wrong_columns": wrong_columns, "findings_boundary": view_ok,
                "schema_version": version, "integrity": integrity,
                "ok": not missing and not wrong_columns and view_ok and integrity == "ok" and version == 3}
    except (sqlite3.Error, OSError) as exc:
        return {"path": str(path), "ok": False, "error": str(exc)}


__all__ = ["SCHEMA", "TABLES", "TOOL_COVERAGE_SCHEMA", "open_database", "verify"]
