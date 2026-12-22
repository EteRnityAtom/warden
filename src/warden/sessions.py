"""Read-only discovery of result archives on disk.

The console used to show a single archive path: once ``current.sqlite`` was
replaced by the next launch, every earlier session was still on disk but
nothing could name it. These helpers list the archives under a workspace's
results directory and read one back without ever opening it for writing.
"""

from __future__ import annotations

import json
import sqlite3
import stat
import time
from pathlib import Path

COUNTED = (("jobs", "jobs"), ("candidates", "candidates"),
           ("assets", "assets"), ("endpoints", "endpoints"),
           ("runs", "runs"))
MAX_SESSIONS = 200
MAX_ROWS = 500


def _size(path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += Path(str(path) + suffix).stat().st_size
        except OSError:
            pass
    return total


def _connect(path: Path) -> sqlite3.Connection:
    database = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    database.row_factory = sqlite3.Row
    return database


def describe(path: Path) -> dict:
    """One archive: identity, counts and the scope it was run under."""
    try:
        info = path.stat()
    except OSError as exc:
        return {"name": path.name, "path": str(path), "bytes": 0, "modified": None,
                "current": path.name == "current.sqlite", "counts": {}, "scope": [],
                "error": str(exc)[:200]}
    row = {"name": path.name, "path": str(path), "bytes": _size(path),
           "modified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(info.st_mtime)),
           "current": path.name == "current.sqlite", "counts": {}, "scope": [], "error": ""}
    try:
        database = _connect(path)
    except sqlite3.Error as exc:
        row["error"] = str(exc)[:200]
        return row
    try:
        for label, table in COUNTED:
            try:
                row["counts"][label] = database.execute(
                    f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                row["counts"][label] = None
        try:
            row["scope"] = [record[0] for record in
                            database.execute("SELECT rule FROM targets ORDER BY rule LIMIT 50")]
        except sqlite3.Error:
            row["scope"] = []
        try:
            row["interrupted_runs"] = database.execute(
                "SELECT COUNT(*) FROM runs WHERE state='running'").fetchone()[0]
        except sqlite3.Error:
            row["interrupted_runs"] = 0
    finally:
        database.close()
    return row


def latest_archive(root: Path) -> Path | None:
    """Newest archived session under a results folder, for automatic restore.

    Archived files under ``archive/`` win over old timestamped files in the
    root. The live ``current.sqlite`` is never returned.
    """
    root = Path(root)
    files: list[tuple[int, Path]] = []
    archive_root = root / "archive"
    pools = [archive_root.rglob("*.sqlite") if archive_root.is_dir() else (), root.glob("*.sqlite")]
    for pool in pools:
        for path in pool:
            if path.name == "current.sqlite" or path.is_symlink():
                continue
            try:
                info = path.stat()
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode):
                files.append((info.st_mtime_ns, path))
        if files:
            break
    if not files:
        return None
    files.sort(key=lambda entry: entry[0], reverse=True)
    return files[0][1]


def list_sessions(root: Path) -> dict:
    """Every archive under ``root``, newest first; read-only on purpose."""
    root = Path(root)
    if not root.is_dir():
        return {"root": str(root), "sessions": [], "error": "results directory does not exist yet"}
    files = []
    for path in root.rglob("*.sqlite"):
        if path.is_symlink():
            continue
        try:
            info = path.stat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            files.append((info.st_mtime, path))
    files.sort(key=lambda entry: entry[0], reverse=True)
    sessions = [describe(path) for _mtime, path in files[:MAX_SESSIONS]]
    if sessions and not any(row.get("current") for row in sessions):
        # A standalone daemon writes a timestamped file per launch, so no file
        # is literally named current.sqlite. The newest archive at the root is
        # still this data root's live session; without this marker it was
        # indistinguishable from an archived one.
        live = next((row for row in sessions
                     if Path(row["path"]).parent == root), None)
        if live is not None:
            live["current"] = True
            live["current_reason"] = "newest archive in this data root"
    return {"root": str(root), "sessions": sessions, "error": ""}


def archived_jobs(path: Path, *, limit: int = 200, offset: int = 0,
                  state: str | None = None) -> dict:
    """Read job history out of one results archive, newest start first.

    Live jobs only exist in the daemon's memory, so after a restart the archive
    held every finished job while ``warden jobs`` reported none. This is the
    read-only view of that history.
    """
    path = Path(path)
    if not path.is_file():
        return {"path": str(path), "jobs": [], "total": 0,
                "error": "results archive does not exist"}
    limit = max(1, min(int(limit), MAX_ROWS))
    offset = max(0, min(int(offset), 10 ** 9))
    where, params = "", []
    if state:
        where, params = " WHERE state = ?", [state]
    try:
        database = _connect(path)
    except sqlite3.Error as exc:
        return {"path": str(path), "jobs": [], "total": 0, "error": str(exc)[:200]}
    try:
        total = database.execute(f"SELECT COUNT(*) FROM jobs{where}", params).fetchone()[0]
        rows = database.execute(
            "SELECT id,tool,target,profile,state,started,ended,returncode,lines,candidates,"
            "dropped,attempts,reason FROM jobs" + where +
            " ORDER BY started DESC, rowid DESC LIMIT ? OFFSET ?", (*params, limit, offset))
        jobs = [{**dict(row), "archived": True} for row in rows]
        wanted = {job["id"] for job in jobs if isinstance(job.get("id"), str)}
        observed = {job_id: [] for job_id in wanted}
        observed_total = {job_id: 0 for job_id in wanted}
        if wanted:
            try:
                marks = ",".join("?" for _ in wanted)
                candidate_rows = database.execute(
                    f"SELECT job, evidence FROM candidates WHERE job IN ({marks}) "
                    "OR evidence LIKE '%observations%'", tuple(sorted(wanted)))
                for row in candidate_rows:
                    raw = row["evidence"]
                    if not isinstance(raw, str) or "observations" not in raw:
                        continue
                    try:
                        evidence = json.loads(raw)
                    except (TypeError, ValueError):
                        continue
                    entries = evidence.get("observations") if isinstance(evidence, dict) else None
                    if not isinstance(entries, list):
                        continue
                    for entry in entries:
                        if not isinstance(entry, dict):
                            continue
                        job_id = entry.get("job")
                        if job_id not in observed:
                            continue
                        try:
                            count = max(1, int(entry.get("count") or 1))
                        except (TypeError, ValueError):
                            count = 1
                        observed_total[job_id] += count
                        if len(observed[job_id]) < MAX_ROWS:
                            observed[job_id].append({
                                key: entry[key] for key in
                                ("job", "tool", "profile", "time", "count", "last_time",
                                 "signature", "severity", "finding_id", "source", "snapshot_sha256")
                                if key in entry})
            except sqlite3.Error:
                pass
        for job in jobs:
            entries = observed.get(job.get("id"), [])
            if entries:
                job["observations"] = entries
                job["observation_count"] = observed_total.get(job.get("id"), len(entries))
    except sqlite3.Error as exc:
        return {"path": str(path), "jobs": [], "total": 0, "error": str(exc)[:200]}
    finally:
        database.close()
    return {"path": str(path), "total": total, "jobs": jobs, "error": ""}


def resolve(root: Path, name: str) -> Path:
    """A session file inside ``root``; anything escaping it is refused."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("session file is required")
    root = Path(root).resolve()
    requested = Path(name)
    candidate = (requested if requested.is_absolute() else root / requested).resolve()
    if candidate != root and root not in candidate.parents:
        raise ValueError("session file is outside the results directory")
    if candidate.suffix != ".sqlite":
        raise ValueError("unknown session file")
    if not candidate.is_file() and not requested.is_absolute() and requested.parent == Path("."):
        archived = (root / "archive" / requested).resolve()
        if archived == root or root not in archived.parents:
            raise ValueError("session file is outside the results directory")
        if archived.suffix == ".sqlite" and archived.is_file():
            candidate = archived
    if not candidate.is_file():
        raise ValueError("unknown session file")
    return candidate


def read_candidates(root: Path, name: str, offset: int = 0, limit: int = 100) -> dict:
    """Candidate rows of one archive, with the count the whole file holds."""
    path = resolve(root, name)
    offset = max(0, min(int(offset), 10 ** 9))
    limit = max(1, min(int(limit), MAX_ROWS))
    try:
        database = _connect(path)
        try:
            total = database.execute("SELECT COUNT(*) FROM candidates").fetchone()[0]
            rows = [dict(row) for row in database.execute(
                "SELECT job, tool, profile, kind, value FROM candidates ORDER BY rowid LIMIT ? OFFSET ?",
                (limit, offset))]
        finally:
            database.close()
    except sqlite3.Error as exc:
        raise ValueError(f"session archive could not be read: {exc}") from exc
    return {"path": str(path), "total": total, "offset": offset, "limit": limit, "rows": rows}
