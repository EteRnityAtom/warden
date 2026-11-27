"""Drift between a saved Warden snapshot and live state (or another snapshot).

Nettacker, ARL-Next and Sn1per all treat "what changed since the last scan" as
first-class output: a new host, a newly open service or a new finding matters
more than the whole historical list. Warden keeps state in memory unless the
operator saves it, so the saved SQLite snapshot is the natural baseline.
"""

from __future__ import annotations

import heapq
import json
import sqlite3
import stat
import time
from pathlib import Path

KINDS = frozenset({"asset", "endpoint", "service", "finding_candidate"})
MAX_SNAPSHOT_BYTES = 4_000_000_000
MAX_SNAPSHOT_ROWS = 1_000_000
MAX_IDENTITY_BYTES = 64_000_000
MAX_QUERY_SECONDS = 10.0
MAX_DISPLAY_BYTES = 1_000_000
MAX_SQLITE_VALUE_BYTES = 1_000_000


def _reject(message: str):
    from .core import Rejected

    return Rejected(message)


def _snapshot_path(value: str) -> Path:
    if not isinstance(value, str) or not value:
        raise _reject("snapshot path must be text")
    path = Path(value).expanduser()
    try:
        info = path.lstat()
    except OSError as exc:
        raise _reject("cannot read snapshot: " + type(exc).__name__) from exc
    if stat.S_ISLNK(info.st_mode):
        raise _reject("snapshot must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise _reject("snapshot must be a regular file")
    if info.st_size > MAX_SNAPSHOT_BYTES:
        raise _reject("snapshot exceeds the supported size")
    # Immutable SQLite reads deliberately skip journals. A live/uncheckpointed
    # WAL would otherwise look like a valid older snapshot and report false
    # removals, so require the completed snapshot this API promises to compare.
    for suffix in ('-wal', '-journal'):
        journal = Path(str(path) + suffix)
        try:
            if journal.lstat().st_size:
                raise _reject('snapshot has a live SQLite journal; use a completed, checkpointed snapshot')
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise _reject('cannot inspect the snapshot journal') from exc
    return path.resolve()


def validate_options(kind: str | None, limit: int):
    if kind is not None and (not isinstance(kind, str) or kind not in KINDS):
        raise _reject("invalid candidate kind")
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise _reject("diff limit must be an integer between 1 and 1000")


def _metadata(connection) -> dict:
    """Read recorded scan incompleteness without guessing from unrelated live state."""
    available = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone()
    if available is None:
        return {'available': False, 'incomplete': None, 'note': 'Snapshot has no job completeness metadata.'}
    columns = {row[1] for row in connection.execute('PRAGMA table_info(jobs)')}
    if not {'dropped', 'state'} <= columns:
        return {'available': False, 'incomplete': None, 'note': 'Snapshot job completeness columns are unavailable.'}
    dropped, unfinished, invalid = connection.execute(
        "SELECT COALESCE(SUM(CASE WHEN typeof(dropped)='integer' AND dropped>=0 THEN dropped ELSE 0 END),0), "
        "COALESCE(SUM(CASE WHEN state='succeeded' THEN 0 ELSE 1 END),0), "
        "COALESCE(SUM(CASE WHEN typeof(dropped)!='integer' OR dropped<0 THEN 1 ELSE 0 END),0) FROM jobs"
    ).fetchone()
    return {'available': not bool(invalid), 'dropped': dropped, 'non_successful_jobs': unfinished,
            'incomplete': True if dropped or unfinished else None if invalid else False,
            'candidate_cap_known': False,
            'note': 'Saved job drops/states are checked. This snapshot format does not record its candidate buffer cap.'}


def read_snapshot(value: str, kind: str | None = None) -> tuple[set[tuple[str, str]], dict]:
    """Stream a bounded identity set and recorded completeness from a saved snapshot.

    Refuse excessive work explicitly: a partial read must never look like assets
    disappeared. The selected kind is filtered by SQLite before materialization.
    """
    validate_options(kind, 1)
    path = _snapshot_path(value)
    try:
        original = path.stat()
    except OSError as exc:
        raise _reject('snapshot changed before comparison; retry with a completed snapshot') from exc
    deadline = time.monotonic() + MAX_QUERY_SECONDS
    try:
        connection = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    except sqlite3.Error as exc:
        raise _reject("cannot open snapshot: " + type(exc).__name__) from exc
    try:
        # Reject oversized records inside SQLite, before its Python adapter can
        # allocate a giant str/bytes object from a malformed snapshot.
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_SQLITE_VALUE_BYTES)
        connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10_000)
        connection.execute('PRAGMA query_only=ON')
        query = 'SELECT kind, value FROM candidates' + (' WHERE kind=?' if kind is not None else '')
        rows = connection.execute(query, (kind,) if kind is not None else ())
        result, identity_bytes = set(), 0
        for count, row in enumerate(rows, 1):
            if count > MAX_SNAPSHOT_ROWS:
                raise _reject('snapshot diff exceeds its row budget; compare a smaller or kind-filtered snapshot')
            if time.monotonic() >= deadline:
                raise _reject('snapshot comparison exceeded its processing budget')
            if not isinstance(row[0], str) or row[0] not in KINDS or not isinstance(row[1], str):
                raise _reject('snapshot contains an invalid candidate identity')
            identity = row[0], row[1]
            if identity not in result:
                identity_bytes += len(row[0].encode('utf-8')) + len(row[1].encode('utf-8'))
                if identity_bytes > MAX_IDENTITY_BYTES:
                    raise _reject('snapshot diff exceeds its identity memory budget; compare a smaller or kind-filtered snapshot')
                result.add(identity)
        metadata = _metadata(connection)
    except sqlite3.Error as exc:
        if time.monotonic() >= deadline:
            raise _reject('snapshot comparison exceeded its processing budget') from exc
        raise _reject("file is not a Warden snapshot: " + type(exc).__name__) from exc
    finally:
        connection.close()
    try:
        after = path.stat()
    except OSError as exc:
        raise _reject('snapshot changed during comparison; retry with a completed snapshot') from exc
    if (original.st_dev, original.st_ino, original.st_size, original.st_mtime_ns, original.st_ctime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise _reject('snapshot changed during comparison; retry with a completed snapshot')
    return result, metadata


def read_candidates(value: str, kind: str | None = None) -> set[tuple[str, str]]:
    """Compatibility wrapper returning only the saved candidate identities."""
    return read_snapshot(value, kind)[0]


def _difference(first, second, limit):
    count = 0

    def identities():
        nonlocal count
        for identity in first:
            if identity not in second:
                count += 1
                yield identity

    sample = heapq.nsmallest(limit, identities())
    return count, [{'kind': kind, 'value': value} for kind, value in sample]


def _fit_sample(rows, budget):
    selected, size = [], 0
    for row in rows:
        # Daemon replies escape Unicode by default; measure that representation
        # rather than UTF-8 text length so a valid report fits its IPC envelope.
        length = len(json.dumps(row, ensure_ascii=True).encode('ascii')) + 2
        if size + length > budget:
            break
        selected.append(row)
        size += length
    return selected


def compare_sets(baseline: set[tuple[str, str]], current: set[tuple[str, str]],
                 kind: str | None = None, limit: int = 200, *, baseline_name: str,
                 current_name: str) -> dict:
    validate_options(kind, limit)
    if kind is not None:
        if any(row[0] != kind for row in baseline):
            baseline = {row for row in baseline if row[0] == kind}
        if any(row[0] != kind for row in current):
            current = {row for row in current if row[0] == kind}
    added_count, added = _difference(current, baseline, limit)
    removed_count, removed = _difference(baseline, current, limit)
    fitted_added = _fit_sample(added, MAX_DISPLAY_BYTES // 2)
    fitted_removed = _fit_sample(removed, MAX_DISPLAY_BYTES // 2)
    bytes_limited = len(fitted_added) < len(added) or len(fitted_removed) < len(removed)
    return {
        "baseline": baseline_name,
        "current": current_name,
        "kind": kind,
        "baseline_total": len(baseline),
        "current_total": len(current),
        "common": len(baseline) - removed_count,
        "added_count": added_count,
        "removed_count": removed_count,
        "added": fitted_added,
        "removed": fitted_removed,
        "display_truncated": added_count > len(fitted_added) or removed_count > len(fitted_removed),
        "display_bytes_limited": bytes_limited,
        "note": "Drift compares candidate identities only; it does not prove a removed "
                "asset is offline, only that the compared state no longer observed it. "
                "Check completeness before interpreting removals.",
    }


def _completeness(result, baseline, current):
    statuses = baseline.get('incomplete'), current.get('incomplete')
    result['incomplete'] = True if True in statuses else None if None in statuses else False
    result['completeness'] = {'baseline': baseline, 'current': current}
    return result


def diff_snapshot(path: str, current: set[tuple[str, str]], kind: str | None = None,
                  limit: int = 200, *, current_metadata=None) -> dict:
    validate_options(kind, limit)
    identities, metadata = read_snapshot(path, kind)
    return _completeness(compare_sets(identities, current, kind, limit,
                        baseline_name=str(_snapshot_path(path)), current_name="live"), metadata,
                        current_metadata if current_metadata is not None else {'available': False, 'incomplete': None})


def diff_files(baseline: str, current: str, kind: str | None = None, limit: int = 200) -> dict:
    validate_options(kind, limit)
    before, before_metadata = read_snapshot(baseline, kind)
    after, after_metadata = read_snapshot(current, kind)
    return _completeness(compare_sets(before, after, kind, limit,
                        baseline_name=str(_snapshot_path(baseline)),
                        current_name=str(_snapshot_path(current))), before_metadata, after_metadata)


__all__ = ["KINDS", "compare_sets", "diff_files", "diff_snapshot", "read_candidates", "read_snapshot", "validate_options"]
