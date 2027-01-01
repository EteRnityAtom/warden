"""Disk-backed live candidate log with a bounded in-memory window.

The daemon no longer keeps every normalized candidate dictionary in a Python
list. Each accepted result is appended to a private SQLite log as it arrives;
console pages, exports, diffs and the periodic archive stream from that log.
Only a small recent window is cached for repeat sightings and the finding UI.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

DEFAULT_WINDOW = 2_000
DEFAULT_INDEX_LIMIT = 2_000
DEFAULT_SEEN_LIMIT = 5_000
FETCH_CHUNK = 256
DELETE_CHUNK = 500
MAX_DROPPED_RECORDS = 200_000
LOGGER = logging.getLogger(__name__)
URL_PREFIXES = ("http://", "https://", "ws://", "wss://")

SCHEMA = """
CREATE TABLE IF NOT EXISTS candidates(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT,
    finding_id TEXT,
    run_id TEXT,
    kind TEXT,
    job TEXT,
    tool TEXT,
    norm TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS candidates_kind ON candidates(kind);
CREATE INDEX IF NOT EXISTS candidates_job ON candidates(job);
CREATE INDEX IF NOT EXISTS candidates_dedup ON candidates(dedup_key);
CREATE INDEX IF NOT EXISTS candidates_finding ON candidates(finding_id);
CREATE TABLE IF NOT EXISTS candidate_jobs(
    candidate_id INTEGER NOT NULL,
    job TEXT NOT NULL,
    PRIMARY KEY(candidate_id, job)
);
CREATE INDEX IF NOT EXISTS candidate_jobs_job ON candidate_jobs(job);
CREATE TABLE IF NOT EXISTS surface_assets(
    value TEXT PRIMARY KEY,
    candidate_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS surface_endpoints(
    value TEXT PRIMARY KEY,
    candidate_id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS surface_parameters(
    value TEXT NOT NULL,
    name TEXT NOT NULL,
    candidate_id INTEGER NOT NULL,
    PRIMARY KEY(value, name)
);
CREATE TABLE IF NOT EXISTS surface_services(
    value TEXT PRIMARY KEY,
    candidate_id INTEGER NOT NULL
);
-- Every candidate that contributes a surface key, so deleting a candidate does
-- not need to scan the whole candidate log to find the next owner.
CREATE TABLE IF NOT EXISTS surface_owners(
    table_name TEXT NOT NULL,
    value TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    candidate_id INTEGER NOT NULL,
    PRIMARY KEY(table_name, value, name, candidate_id)
);
CREATE INDEX IF NOT EXISTS surface_owners_candidate ON surface_owners(candidate_id);
-- Small durable facts about the log itself, such as the last automatic prune.
-- Kept here so they survive a daemon restart with the workspace.
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Dropped records keep the reason, category, cause and fix beside the job.
CREATE TABLE IF NOT EXISTS dropped_records(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job TEXT,
    tool TEXT,
    reason TEXT NOT NULL,
    category TEXT NOT NULL,
    cause TEXT,
    remediation TEXT,
    value TEXT,
    time REAL
);
CREATE INDEX IF NOT EXISTS dropped_records_job ON dropped_records(job);
CREATE INDEX IF NOT EXISTS dropped_records_category ON dropped_records(category);
"""


def _encode(candidate: dict) -> str:
    return json.dumps(candidate, ensure_ascii=False, separators=(",", ":"))


def _dedup_key(key) -> str | None:
    if key is None:
        return None
    try:
        return json.dumps(list(key), ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return json.dumps(str(key))


def _decode(payload: str) -> dict | None:
    try:
        value = json.loads(payload)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _surface_host(value: str) -> str:
    """Extract the host used by the in-memory surface bookkeeping."""
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
    except ValueError:
        return ""
    return host.removesuffix(".").lower() if host else ""


def _candidate_surface_refs(candidate: dict, normalized=None) -> dict[str, set]:
    """Surface keys one candidate contributes, used when rehoming deleted rows."""
    refs: dict[str, set] = {"assets": set(), "endpoints": set(),
                            "parameters": set(), "services": set()}
    kind = candidate.get("kind")
    value = candidate.get("value")
    if not isinstance(value, str):
        return refs
    if kind == "service":
        refs["services"].add(value)
        host = _surface_host(value)
        if host:
            refs["assets"].add(host)
    elif value.startswith(URL_PREFIXES):
        endpoint = normalized if isinstance(normalized, str) and normalized else value
        refs["endpoints"].add(endpoint)
        host = _surface_host(value)
        if host:
            refs["assets"].add(host)
        try:
            query = urlsplit(value).query
        except ValueError:
            query = ""
        for name, _value in parse_qsl(query, keep_blank_values=True):
            refs["parameters"].add((endpoint, name))
    elif kind == "asset":
        refs["assets"].add(value.lower())
    return refs


def _surface_table(kind: str) -> str:
    tables = {"assets": "surface_assets", "endpoints": "surface_endpoints",
              "parameters": "surface_parameters", "services": "surface_services"}
    try:
        return tables[kind]
    except KeyError as exc:
        raise ValueError(f"unknown surface kind: {kind}") from exc


def _job_values(candidate: dict) -> list[str]:
    """Return a candidate's own job and every valid observation job."""
    values = [candidate.get("job")]
    observations = candidate.get("observations")
    if isinstance(observations, list):
        values.extend(row.get("job") for row in observations
                      if isinstance(row, dict))
    return list(dict.fromkeys(value for value in values
                              if isinstance(value, str) and value))


def _key_owner(encoded) -> str:
    if not encoded:
        return ""
    try:
        value = json.loads(encoded)
    except (TypeError, ValueError):
        return ""
    return value[0] if isinstance(value, list) and value and isinstance(value[0], str) else ""


class CandidateStore(Sequence):
    """Append-only candidate log implementing enough of ``list`` for clients.

    ``:memory:`` is used when no path is supplied, so library/test controllers
    keep their existing single-process behaviour. The daemon always supplies a
    private file path, which moves the full result set out of process memory.
    """

    def __init__(self, path: Path | str | None = None, window: int = DEFAULT_WINDOW):
        self.path = Path(path).expanduser() if path is not None else None
        self.window = max(1, int(window))
        if self.path is not None:
            parent = self.path.parent
            parent_existed = parent.exists()
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not parent_existed:
                # Never tighten permissions on an existing operator directory.
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
            self._db = sqlite3.connect(str(self.path), isolation_level=None,
                                       check_same_thread=False)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        else:
            self._db = sqlite3.connect(":memory:", isolation_level=None,
                                       check_same_thread=False)
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            # Long crawls can append for hours between checkpoints. Cap the WAL
            # file at 64 MiB after each checkpoint so it cannot grow to GBs and
            # slow every page read.
            self._db.execute("PRAGMA journal_size_limit=67108864")
            self._db.executescript(SCHEMA)
        self._dropped_count = int(self._db.execute(
            "SELECT COUNT(*) FROM dropped_records").fetchone()[0])
        self._cache: OrderedDict[int, dict] = OrderedDict()
        self._stored: dict[int, str] = {}
        self._rowids: dict[int, int] = {}
        self._total = 0
        self._max_id = 0
        # Monotonic counter for read caches keyed on the candidate log.
        self._version = 0
        self._refresh_counts()
        self._backfill_surfaces()
        self._backfill_surface_owners()
        self.prune_legacy_ffuf_wildcards()
        self.deduplicate_non_findings()

    # -- internal -----------------------------------------------------
    def _refresh_counts(self) -> None:
        row = self._db.execute(
            "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM candidates").fetchone()
        self._total, self._max_id = int(row[0]), int(row[1])

    def _remember(self, rowid: int, candidate: dict, payload: str | None = None) -> None:
        previous = self._cache.get(rowid)
        if previous is not None and previous is not candidate:
            if self._rowids.get(id(previous)) == rowid:
                self._rowids.pop(id(previous), None)
        self._cache[rowid] = candidate
        self._cache.move_to_end(rowid)
        if payload is not None:
            self._stored[rowid] = payload
        self._rowids[id(candidate)] = rowid
        while len(self._cache) > self.window:
            old_id, old = self._cache.popitem(last=False)
            self._stored.pop(old_id, None)
            if self._rowids.get(id(old)) == old_id:
                self._rowids.pop(id(old), None)

    def _jobs(self, candidate: dict) -> list[str]:
        return _job_values(candidate)

    def _add_surface(self, kind: str, value, candidate_id: int) -> None:
        table = _surface_table(kind)
        with self._transaction():
            if kind == "parameters":
                if not isinstance(value, (tuple, list)) or len(value) != 2:
                    return
                url, name = str(value[0]), str(value[1])
                self._db.execute(
                    f"INSERT OR IGNORE INTO {table}(value,name,candidate_id)"
                    " VALUES(?,?,?)", (url, name, candidate_id))
                self._db.execute(
                    "INSERT OR IGNORE INTO surface_owners"
                    "(table_name,value,name,candidate_id) VALUES(?,?,?,?)",
                    (table, url, name, candidate_id))
            else:
                if not isinstance(value, str):
                    return
                self._db.execute(
                    f"INSERT OR IGNORE INTO {table}(value,candidate_id) VALUES(?,?)",
                    (value, candidate_id))
                self._db.execute(
                    "INSERT OR IGNORE INTO surface_owners"
                    "(table_name,value,name,candidate_id) VALUES(?,?,'',?)",
                    (table, value, candidate_id))

    def _record_surfaces(self, candidate: dict, candidate_id: int,
                         normalized=None, include_urls: bool = False) -> None:
        """Derive the four surface sets while the candidate is written."""
        kind = candidate.get("kind")
        value = candidate.get("value")
        if not isinstance(value, str):
            return
        if kind == "service":
            self._add_surface("services", value, candidate_id)
            host = _surface_host(value)
            if host:
                self._add_surface("assets", host, candidate_id)
        elif (kind == "endpoint" or include_urls) and value.startswith(URL_PREFIXES):
            endpoint = normalized if isinstance(normalized, str) and normalized else value
            self._add_surface("endpoints", endpoint, candidate_id)
            host = _surface_host(value)
            if host:
                self._add_surface("assets", host, candidate_id)
            try:
                query = urlsplit(value).query
            except ValueError:
                return
            for name, _value in parse_qsl(query, keep_blank_values=True):
                self._add_surface("parameters", (endpoint, name), candidate_id)
        elif kind == "asset" and not value.startswith(URL_PREFIXES):
            self._add_surface("assets", value.lower(), candidate_id)

    def _backfill_surfaces(self) -> None:
        """Populate surface tables for a log created before they existed."""
        if not self._total:
            return
        with self._lock:
            count = sum(
                int(self._db.execute(f"SELECT COUNT(*) FROM {_surface_table(kind)}")
                    .fetchone()[0])
                for kind in ("assets", "endpoints", "parameters", "services"))
            if count:
                return
            with self._transaction():
                for rowid, payload in self._db.execute(
                        "SELECT id,payload FROM candidates ORDER BY id"):
                    candidate = _decode(payload)
                    if candidate is not None:
                        self._record_surfaces(candidate, int(rowid), include_urls=True)

    def _backfill_surface_owners(self) -> None:
        """Populate owner rows for a log whose surface tables predate them."""
        if not self._total:
            return
        with self._lock:
            count = int(self._db.execute(
                "SELECT COUNT(*) FROM surface_owners").fetchone()[0])
            if count:
                return
            existing = {
                table: {row[0] for row in self._db.execute(f"SELECT value FROM {table}")}
                for table in ("surface_assets", "surface_endpoints", "surface_services")
            }
            existing_parameters = {
                (row[0], row[1]) for row in self._db.execute(
                    "SELECT value,name FROM surface_parameters")}
            pending: list[tuple] = []
            with self._transaction():
                for rowid, payload, normalized in self._db.execute(
                        "SELECT id,payload,norm FROM candidates ORDER BY id"):
                    candidate = _decode(payload)
                    if candidate is None:
                        continue
                    refs = _candidate_surface_refs(candidate, normalized)
                    candidate_id = int(rowid)
                    for kind in ("assets", "endpoints", "services"):
                        table = _surface_table(kind)
                        for value in refs[kind]:
                            if value in existing[table]:
                                pending.append((table, value, "", candidate_id))
                    for value, name in refs["parameters"]:
                        if (value, name) in existing_parameters:
                            pending.append(("surface_parameters", value, name, candidate_id))
                    if len(pending) >= 1_000:
                        self._db.executemany(
                            "INSERT OR IGNORE INTO surface_owners"
                            "(table_name,value,name,candidate_id) VALUES(?,?,?,?)",
                            pending)
                        pending.clear()
                if pending:
                    self._db.executemany(
                        "INSERT OR IGNORE INTO surface_owners"
                        "(table_name,value,name,candidate_id) VALUES(?,?,?,?)",
                        pending)

    def prune_legacy_ffuf_wildcards(self) -> dict:
        """Delete FFUF wildcard leftovers kept by the old first-25 filter.

        Older logs stored 25 copies of each repeated wildcard response, and
        earlier logs stored every copy. One pass removes non-finding FFUF
        fingerprints repeated at least ``WILDCARD_REPEAT_LIMIT`` times in one
        job. A meta marker makes the scan one-time; fresh empty logs are marked
        at creation so new workspaces are never pruned.
        """
        meta_key = 'legacy_ffuf_wildcards_pruned'
        if self.get_meta(meta_key):
            return {'removed': 0, 'skipped': True}
        if not self._total:
            self.set_meta(meta_key, {'version': 1, 'removed': 0, 'fresh': True})
            return {'removed': 0, 'skipped': True}
        from ..ffuf import WILDCARD_REPEAT_LIMIT, candidate_fingerprint

        groups: dict[tuple, list[int]] = {}
        with self._lock:
            cursor = self._db.execute(
                "SELECT id,job,payload FROM candidates"
                " WHERE tool='ffuf' AND kind!='finding_candidate'")
            while True:
                rows = cursor.fetchmany(2000)
                if not rows:
                    break
                for rowid, job, payload in rows:
                    candidate = _decode(payload)
                    if candidate is None:
                        continue
                    fingerprint = candidate_fingerprint(candidate, job)
                    if fingerprint is not None:
                        groups.setdefault(fingerprint, []).append(int(rowid))
        doomed = {rowid for ids in groups.values()
                  if len(ids) >= WILDCARD_REPEAT_LIMIT for rowid in ids}
        if not doomed:
            self.set_meta(meta_key, {'version': 1, 'removed': 0})
            return {'removed': 0, 'skipped': False}
        affected = {
            "surface_assets": set(), "surface_endpoints": set(),
            "surface_parameters": set(), "surface_services": set(),
        }
        ordered = sorted(doomed)
        removed = 0
        for start in range(0, len(ordered), 2000):
            chunk = ordered[start:start + 2000]
            marks = ",".join("?" * len(chunk))
            with self._lock:
                with self._transaction():
                    for table, keys in self._owned_surface_keys(chunk).items():
                        affected[table].update(keys)
                    self._db.execute(
                        f"DELETE FROM surface_owners WHERE candidate_id IN ({marks})", chunk)
                    self._db.execute(
                        f"DELETE FROM candidate_jobs WHERE candidate_id IN ({marks})", chunk)
                    self._db.execute(
                        f"DELETE FROM candidates WHERE id IN ({marks})", chunk)
                removed += len(chunk)
        with self._lock:
            for rowid in list(self._cache):
                if rowid in doomed:
                    candidate = self._cache.pop(rowid)
                    self._stored.pop(rowid, None)
                    if self._rowids.get(id(candidate)) == rowid:
                        self._rowids.pop(id(candidate), None)
            self._refresh_counts()
            self._reconcile_surfaces(affected)
            self._version += 1
        self.set_meta(meta_key, {'version': 1, 'removed': removed})
        return {'removed': removed, 'skipped': False}

    def rekey_non_findings(self) -> int:
        """Point legacy tool-owned non-finding rows at their shared keys.

        Older logs stored FFUF path/query/host discoveries under a tool-owned
        key, so a later crawler or FFUF run could insert the same URL again.
        Reflected FFUF inputs and other tools now use the shared key; body and
        header fuzz inputs keep their request-input identity.
        """
        from ..ffuf import input_identity

        with self._lock:
            rows = self._db.execute(
                "SELECT id,dedup_key,norm,payload FROM candidates"
                " WHERE kind IS NOT NULL AND kind!='finding_candidate'"
                " AND dedup_key IS NOT NULL AND dedup_key NOT LIKE '[\"\",%'"
            ).fetchall()
        updates = []
        for rowid, encoded, norm, payload in rows:
            candidate = _decode(payload) or {}
            if candidate.get("tool") != "ffuf":
                continue
            value = str(candidate.get("value", ""))
            if not value:
                continue
            evidence = candidate.get("evidence")
            record = evidence.get("record") if isinstance(evidence, dict) else None
            if not isinstance(record, dict) or input_identity(record, value):
                continue
            key = ("", candidate.get("profile") or "unauth",
                   norm if isinstance(norm, str) and norm else value, "", "")
            new_encoded = _dedup_key(key)
            if new_encoded != encoded:
                updates.append((new_encoded, int(rowid)))
        if updates:
            with self._lock, self._transaction():
                self._db.executemany("UPDATE candidates SET dedup_key=? WHERE id=?", updates)
            self._version += 1
        return len(updates)

    def deduplicate_non_findings(self) -> dict:
        """Merge duplicate endpoint, asset and service rows left by old logs.

        Legacy tool-owned keys are rekeyed first. FFUF body/header inputs stay
        separate because they are distinct requests on the same URL. Deleted
        rows' jobs move to the surviving shared row.
        """
        self.rekey_non_findings()
        with self._lock:
            groups = self._db.execute(
                "SELECT kind,norm,GROUP_CONCAT(id) FROM candidates"
                " WHERE kind IS NOT NULL AND kind!='finding_candidate'"
                " GROUP BY kind,norm HAVING COUNT(*)>1").fetchall()
        merged = removed = 0
        for _kind, _norm, ids_text in groups:
            ids = [int(part) for part in str(ids_text).split(",") if part]
            rows = []
            for start in range(0, len(ids), FETCH_CHUNK):
                chunk = ids[start:start + FETCH_CHUNK]
                marks = ",".join("?" * len(chunk))
                rows.extend(self._db.execute(
                    f"SELECT id,dedup_key,payload FROM candidates WHERE id IN ({marks})",
                    chunk).fetchall())
            rows.sort(key=lambda row: int(row[0]))
            if len(rows) < 2:
                continue

            shared_rows = [row for row in rows if not _key_owner(row[1])]
            if len(shared_rows) < 2:
                continue
            survivor_id = int(shared_rows[0][0])
            duplicates = [int(row[0]) for row in shared_rows[1:]]
            jobs = set()
            for row in shared_rows[1:]:
                candidate = _decode(row[2])
                if candidate is not None:
                    jobs.update(_job_values(candidate))
            for start in range(0, len(duplicates), FETCH_CHUNK):
                chunk = duplicates[start:start + FETCH_CHUNK]
                marks = ",".join("?" * len(chunk))
                jobs.update(row[0] for row in self._db.execute(
                    f"SELECT job FROM candidate_jobs WHERE candidate_id IN ({marks})",
                    chunk).fetchall() if isinstance(row[0], str))
            removed += self.delete_ids(duplicates)["removed"]
            if jobs:
                with self._lock, self._transaction():
                    self._db.executemany(
                        "INSERT OR IGNORE INTO candidate_jobs(candidate_id,job) VALUES(?,?)",
                        [(survivor_id, job) for job in sorted(jobs)])
            merged += 1
        return {"groups": merged, "removed": removed}

    @contextmanager
    def _transaction(self):
        """Make the candidate row and its job index commit atomically."""
        started = not self._db.in_transaction
        if started:
            self._db.execute("BEGIN")
        try:
            yield
        except BaseException:
            if started:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
        else:
            if started:
                self._db.execute("COMMIT")

    def _insert(self, candidate: dict, *, key=None, normalized=None,
                run_id=None) -> int:
        payload = _encode(candidate)
        finding_id = (candidate.get("finding_id")
                      if candidate.get("kind") == "finding_candidate" else None)
        norm = normalized if isinstance(normalized, str) else str(candidate.get("value", ""))
        with self._transaction():
            cursor = self._db.execute(
                "INSERT INTO candidates(dedup_key,finding_id,run_id,kind,job,tool,norm,payload)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (_dedup_key(key), finding_id, run_id, candidate.get("kind"),
                 candidate.get("job"), candidate.get("tool"), norm, payload))
            rowid = int(cursor.lastrowid)
            self._db.executemany(
                "INSERT OR IGNORE INTO candidate_jobs(candidate_id,job) VALUES(?,?)",
                [(rowid, job) for job in self._jobs(candidate)])
            self._record_surfaces(candidate, rowid, normalized=norm)
        self._remember(rowid, candidate, payload)
        self._total += 1
        self._max_id = max(self._max_id, rowid)
        self._version += 1
        return rowid

    def _persist_row(self, rowid: int, candidate: dict) -> bool:
        payload = _encode(candidate)
        if payload == self._stored.get(rowid):
            return False
        finding_id = (candidate.get("finding_id")
                      if candidate.get("kind") == "finding_candidate" else None)
        # Keep the normalized value recorded at insert. Mutations (triage,
        # verification, merged evidence) never change the value itself, and
        # rewriting norm with the raw value made SQL filters disagree with
        # the rows that _insert had normalized.
        existing = self._db.execute(
            "SELECT norm, payload FROM candidates WHERE id=?", (rowid,)).fetchone()
        previous = _decode(existing[1]) if existing is not None else None
        if (existing is not None and isinstance(existing[0], str)
                and previous is not None
                and previous.get("value") == candidate.get("value")):
            norm = existing[0]
        else:
            norm = str(candidate.get("value", ""))
        with self._transaction():
            self._db.execute(
                "UPDATE candidates SET payload=?, finding_id=?, kind=?, job=?, tool=?,"
                " norm=? WHERE id=?",
                (payload, finding_id, candidate.get("kind"), candidate.get("job"),
                 candidate.get("tool"), norm, rowid))
            self._db.execute("DELETE FROM candidate_jobs WHERE candidate_id=?", (rowid,))
            self._db.executemany(
                "INSERT OR IGNORE INTO candidate_jobs(candidate_id,job) VALUES(?,?)",
                [(rowid, job) for job in self._jobs(candidate)])
            self._record_surfaces(candidate, rowid, normalized=norm)
        self._stored[rowid] = payload
        self._version += 1
        return True

    def _reader(self) -> sqlite3.Connection:
        if self.path is None:
            return self._db
        uri = self.path.resolve().as_uri() + "?mode=ro"
        return sqlite3.connect(uri, uri=True, check_same_thread=False)

    def _iter_query_with_ids(self, sql: str, params=(), *,
                             use_cache: bool = True) -> Iterator[tuple[int, dict]]:
        """Stream ``(candidate_id, candidate)`` pairs for a SQL query."""
        connection = self._reader()
        try:
            if connection is self._db:
                # A memory database shares one connection with the writer. Hold
                # the lock for the consumer's pass so a save thread cannot use
                # two cursors on the connection at once.
                with self._lock:
                    cursor = connection.execute(sql, params)
                    while True:
                        rows = cursor.fetchmany(FETCH_CHUNK)
                        if not rows:
                            break
                        for rowid, payload in rows:
                            cached = self._cache.get(int(rowid)) if use_cache else None
                            if cached is not None:
                                yield int(rowid), cached
                                continue
                            candidate = _decode(payload)
                            if candidate is None:
                                continue
                            if use_cache:
                                self._remember(int(rowid), candidate, payload)
                            yield int(rowid), candidate
                return
            cursor = connection.execute(sql, params)
            while True:
                rows = cursor.fetchmany(FETCH_CHUNK)
                if not rows:
                    break
                for rowid, payload in rows:
                    with self._lock:
                        cached = self._cache.get(int(rowid)) if use_cache else None
                    if cached is not None:
                        yield int(rowid), cached
                        continue
                    candidate = _decode(payload)
                    if candidate is None:
                        continue
                    if use_cache:
                        with self._lock:
                            self._remember(int(rowid), candidate, payload)
                    yield int(rowid), candidate
        finally:
            if connection is not self._db:
                connection.close()

    def _iter_query(self, sql: str, params=(), *, use_cache: bool = True) -> Iterator[dict]:
        for _rowid, candidate in self._iter_query_with_ids(sql, params, use_cache=use_cache):
            yield candidate

    def endpoint_values(self) -> list[str]:
        """Return stored endpoint URLs for the archive-probe fallback."""
        values = []
        seen = set()
        connection = self._reader()
        try:
            cursor = connection.execute(
                "SELECT payload FROM candidates WHERE kind='endpoint'")
            while True:
                rows = cursor.fetchmany(FETCH_CHUNK)
                if not rows:
                    break
                for (payload,) in rows:
                    candidate = _decode(payload)
                    if not candidate or candidate.get("kind") != "endpoint":
                        continue
                    value = candidate.get("value")
                    if isinstance(value, str) and value and value not in seen:
                        seen.add(value)
                        values.append(value)
        finally:
            if connection is not self._db:
                connection.close()
        return values

    def _page_query(self, sql: str, params=(), offset: int = 0,
                    limit: int = 100, *, use_cache: bool = True) -> list[tuple[int, dict]]:
        connection = self._reader()
        query = sql + " LIMIT ? OFFSET ?"
        arguments = (*params, max(0, limit), max(0, offset))
        try:
            if connection is self._db:
                with self._lock:
                    rows = connection.execute(query, arguments).fetchall()
            else:
                rows = connection.execute(query, arguments).fetchall()
        finally:
            if connection is not self._db:
                connection.close()
        result = []
        for rowid, payload in rows:
            with self._lock:
                cached = self._cache.get(int(rowid)) if use_cache else None
            if cached is not None:
                result.append((int(rowid), cached))
                continue
            candidate = _decode(payload)
            if candidate is None:
                continue
            if use_cache:
                with self._lock:
                    self._remember(int(rowid), candidate, payload)
            result.append((int(rowid), candidate))
        return result

    # -- sequence / list compatibility --------------------------------
    @property
    def version(self) -> int:
        """Changes whenever rows are added or replaced (for read caches)."""
        return self._version

    def __len__(self) -> int:
        return self._total

    def __bool__(self) -> bool:
        return self._total > 0

    def __iter__(self) -> Iterator[dict]:
        return self._iter_query("SELECT id,payload FROM candidates ORDER BY id")

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._total)
            if step != 1:
                return [self[position] for position in range(start, stop, step)]
            amount = max(0, stop - start)
            rows = self._page_query("SELECT id,payload FROM candidates ORDER BY id",
                                    (), start, amount)
            return [candidate for _rowid, candidate in rows]
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("candidate indices must be integers")
        position = index + self._total if index < 0 else index
        if position < 0 or position >= self._total:
            raise IndexError("candidate index out of range")
        rows = self._page_query("SELECT id,payload FROM candidates ORDER BY id",
                                (), position, 1)
        if not rows:
            raise IndexError("candidate index out of range")
        return rows[0][1]

    def __eq__(self, other) -> bool:
        if isinstance(other, CandidateStore):
            return self is other
        if isinstance(other, Sequence) and not isinstance(other, (str, bytes)):
            if len(self) != len(other):
                return False
            return all(left == right for left, right in zip(self, other, strict=True))
        return NotImplemented

    def __repr__(self) -> str:
        with self._lock:
            cached = len(self._cache)
        return (f"CandidateStore(path={str(self.path) if self.path else ':memory:'!r}, "
                f"total={self._total}, cached={cached})")

    # -- writer API ----------------------------------------------------
    def append(self, candidate: dict, *, key=None, normalized=None,
               run_id=None) -> None:
        if not isinstance(candidate, dict):
            raise TypeError("candidate must be a mapping")
        with self._lock:
            self._insert(candidate, key=key, normalized=normalized, run_id=run_id)

    def extend(self, rows) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                for candidate in rows:
                    if isinstance(candidate, dict):
                        self._insert(candidate)
            except BaseException:
                self._db.execute("ROLLBACK")
                self._cache.clear()
                self._stored.clear()
                self._rowids.clear()
                self._refresh_counts()
                raise
            else:
                self._db.execute("COMMIT")

    def replace(self, rows) -> None:
        with self._lock:
            self._db.execute("BEGIN")
            try:
                self._db.execute("DELETE FROM candidates")
                self._db.execute("DELETE FROM candidate_jobs")
                for table in ("surface_owners", "surface_assets", "surface_endpoints",
                              "surface_parameters", "surface_services"):
                    self._db.execute(f"DELETE FROM {table}")
                self._db.execute("DELETE FROM sqlite_sequence WHERE name='candidates'")
                for candidate in rows:
                    if isinstance(candidate, dict):
                        self._insert(candidate)
            except BaseException:
                self._db.execute("ROLLBACK")
                self._cache.clear()
                self._stored.clear()
                self._rowids.clear()
                self._refresh_counts()
                raise
            else:
                self._db.execute("COMMIT")
            self._cache.clear()
            self._stored.clear()
            self._rowids.clear()
            self._refresh_counts()
            self._version += 1

    def clear(self) -> None:
        self.replace(())
        with self._lock:
            self._reclaim()

    def _reclaim(self) -> dict:
        """Return deleted pages to the filesystem after a destructive rewrite.

        VACUUM needs a moment of exclusivity; a background surface walk or an
        archive reader can hold a read transaction, so a busy timeout is set
        and the failure is reported instead of being hidden from the caller.
        """
        try:
            self._db.execute("PRAGMA busy_timeout=30000")
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._db.execute("VACUUM")
        except sqlite3.Error as exc:
            return {"vacuumed": False, "vacuum_error": str(exc)[:200]}
        return {"vacuumed": True, "vacuum_error": ""}

    def prune(self, predicate) -> dict:
        """Delete candidates the caller marks stale, streaming from disk.

        A campaign with millions of rows cannot be walked inside one lock hold,
        so the scan uses a separate read-only connection and deletions commit
        in bounded batches. Surface rows and job links for a deleted candidate
        go with it, so a later run can add the same value again.
        """
        if not callable(predicate):
            raise TypeError("candidate predicate must be callable")
        if self.path is None:
            source = [(int(row[0]), row[1]) for row in
                      self._db.execute("SELECT id,payload FROM candidates ORDER BY id")]
            connection = None
        else:
            connection = self._reader()
            source = connection.execute("SELECT id,payload FROM candidates ORDER BY id")
        removed = kept = 0
        batch: list[int] = []
        affected: dict[str, set] = {
            "surface_assets": set(), "surface_endpoints": set(),
            "surface_parameters": set(), "surface_services": set(),
        }

        def flush() -> None:
            nonlocal removed
            if not batch:
                return
            marks = ",".join("?" * len(batch))
            with self._lock:
                self._db.execute("BEGIN")
                try:
                    for table, values in self._owned_surface_keys(batch).items():
                        affected[table].update(values)
                    self._db.execute(
                        f"DELETE FROM surface_owners WHERE candidate_id IN ({marks})", batch)
                    self._db.execute(
                        f"DELETE FROM candidate_jobs WHERE candidate_id IN ({marks})", batch)
                    self._db.execute(
                        f"DELETE FROM candidates WHERE id IN ({marks})", batch)
                except BaseException:
                    self._db.execute("ROLLBACK")
                    raise
                else:
                    self._db.execute("COMMIT")
                for rowid in batch:
                    candidate = self._cache.pop(rowid, None)
                    self._stored.pop(rowid, None)
                    if candidate is not None and self._rowids.get(id(candidate)) == rowid:
                        self._rowids.pop(id(candidate), None)
            removed += len(batch)
            batch.clear()

        try:
            for rowid, payload in source:
                candidate = _decode(payload)
                if candidate is not None and predicate(candidate):
                    batch.append(int(rowid))
                    if len(batch) >= 2_000:
                        flush()
                else:
                    kept += 1
        finally:
            if connection is not None:
                connection.close()
        flush()
        reclaimed = {"vacuumed": True, "vacuum_error": ""}
        if removed:
            with self._lock:
                self._refresh_counts()
                self._reconcile_surfaces(affected)
                self._version += 1
                # VACUUM needs the writer lock; an append arriving mid-vacuum
                # would otherwise race the rewrite of the same file.
                reclaimed = self._reclaim()
        return {"removed": removed, "kept": kept, **reclaimed}

    def _owned_surface_keys(self, ids: list[int]) -> dict[str, set]:
        """Surface keys whose stored owner is one of ``ids``."""
        affected: dict[str, set] = {
            "surface_assets": set(), "surface_endpoints": set(),
            "surface_parameters": set(), "surface_services": set(),
        }
        if not ids:
            return affected
        marks = ",".join("?" * len(ids))
        for table in ("surface_assets", "surface_endpoints", "surface_services"):
            affected[table].update(
                row[0] for row in self._db.execute(
                    f"SELECT value FROM {table} WHERE candidate_id IN ({marks})",
                    ids))
        affected["surface_parameters"].update(
            (row[0], row[1]) for row in self._db.execute(
                "SELECT value,name FROM surface_parameters"
                f" WHERE candidate_id IN ({marks})", ids))
        return affected

    def _reconcile_surfaces(self, affected: dict[str, set]) -> None:
        """Keep or reassign surface rows whose owner candidate was deleted."""
        if not any(affected.values()):
            return
        kinds = {"surface_assets": "assets", "surface_endpoints": "endpoints",
                 "surface_parameters": "parameters", "surface_services": "services"}
        with self._transaction():
            for table, kind in kinds.items():
                wanted = affected[table]
                if not wanted:
                    continue
                if kind == "parameters":
                    pairs = sorted(wanted)
                    for start in range(0, len(pairs), DELETE_CHUNK):
                        chunk = pairs[start:start + DELETE_CHUNK]
                        values = sorted({value for value, _name in chunk})
                        marks = ",".join("?" * len(values))
                        rows = self._db.execute(
                            "SELECT value,name,MIN(candidate_id) FROM surface_owners"
                            f" WHERE table_name=? AND value IN ({marks}) GROUP BY value,name",
                            (table, *values)).fetchall()
                        owners = {(row[0], row[1]): int(row[2]) for row in rows
                                  if row[2] is not None}
                        updates = [(owners[pair], pair[0], pair[1]) for pair in chunk
                                   if pair in owners]
                        deletes = [(pair[0], pair[1]) for pair in chunk
                                   if pair not in owners]
                        if deletes:
                            self._db.executemany(
                                "DELETE FROM surface_parameters WHERE value=? AND name=?",
                                deletes)
                        if updates:
                            self._db.executemany(
                                "UPDATE surface_parameters SET candidate_id=?"
                                " WHERE value=? AND name=?", updates)
                else:
                    values = sorted(wanted)
                    for start in range(0, len(values), DELETE_CHUNK):
                        chunk = values[start:start + DELETE_CHUNK]
                        marks = ",".join("?" * len(chunk))
                        rows = self._db.execute(
                            "SELECT value,MIN(candidate_id) FROM surface_owners"
                            f" WHERE table_name=? AND value IN ({marks}) AND name=''"
                            " GROUP BY value", (table, *chunk)).fetchall()
                        owners = {row[0]: int(row[1]) for row in rows
                                  if row[1] is not None}
                        updates = [(owners[value], value) for value in chunk
                                   if value in owners]
                        deletes = [(value,) for value in chunk if value not in owners]
                        if deletes:
                            self._db.executemany(f"DELETE FROM {table} WHERE value=?",
                                                 deletes)
                        if updates:
                            self._db.executemany(
                                f"UPDATE {table} SET candidate_id=? WHERE value=?",
                                updates)

    def kind_counts(self) -> dict[str, int]:
        """Rows per candidate kind in the durable log."""
        with self._lock:
            rows = self._db.execute(
                "SELECT COALESCE(kind, 'unknown'), COUNT(*) FROM candidates"
                " GROUP BY kind").fetchall()
        return {str(kind): int(count) for kind, count in rows}

    def oldest_ids(self, kind: str, limit: int = 1, *,
                   allow_verified: bool = True) -> list[int]:
        """Oldest candidate row ids for one kind, skipping verified findings."""
        ids: list[int] = []
        if limit <= 0:
            return ids
        connection = self._reader()
        try:
            cursor = connection.execute(
                "SELECT id,payload FROM candidates WHERE kind=? ORDER BY id", (kind,))
            while len(ids) < limit:
                rows = cursor.fetchmany(500)
                if not rows:
                    break
                for rowid, payload in rows:
                    if kind == "finding_candidate" and not allow_verified:
                        candidate = _decode(payload)
                        if candidate is not None and candidate.get("verified"):
                            continue
                    ids.append(int(rowid))
                    if len(ids) >= limit:
                        break
        finally:
            if connection is not self._db:
                connection.close()
        return ids

    def delete_ids(self, ids) -> dict:
        """Delete candidate rows without dropping surface rows still in use."""
        values = sorted({int(value) for value in ids if isinstance(value, int)
                         and not isinstance(value, bool) and value > 0})
        if not values:
            return {"removed": 0, "kept": self._total, "removed_keys": []}
        with self._lock:
            rows = []
            for start in range(0, len(values), DELETE_CHUNK):
                chunk = values[start:start + DELETE_CHUNK]
                marks = ",".join("?" * len(chunk))
                rows.extend(self._db.execute(
                    f"SELECT id,dedup_key FROM candidates WHERE id IN ({marks})",
                    chunk).fetchall())
            existing = [int(row[0]) for row in rows]
            if not existing:
                return {"removed": 0, "kept": self._total, "removed_keys": []}
            removed_keys = [str(row[1]) for row in rows if row[1] is not None]
            self._db.execute("BEGIN")
            try:
                affected = {
                    "surface_assets": set(), "surface_endpoints": set(),
                    "surface_parameters": set(), "surface_services": set(),
                }
                for start in range(0, len(existing), DELETE_CHUNK):
                    chunk = existing[start:start + DELETE_CHUNK]
                    marks = ",".join("?" * len(chunk))
                    for table, keys in self._owned_surface_keys(chunk).items():
                        affected[table].update(keys)
                    self._db.execute(
                        f"DELETE FROM surface_owners WHERE candidate_id IN ({marks})",
                        chunk)
                    self._db.execute(
                        f"DELETE FROM candidate_jobs WHERE candidate_id IN ({marks})",
                        chunk)
                    self._db.execute(
                        f"DELETE FROM candidates WHERE id IN ({marks})", chunk)
                self._reconcile_surfaces(affected)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            else:
                self._db.execute("COMMIT")
            for rowid in existing:
                candidate = self._cache.pop(rowid, None)
                self._stored.pop(rowid, None)
                if candidate is not None and self._rowids.get(id(candidate)) == rowid:
                    self._rowids.pop(id(candidate), None)
            self._refresh_counts()
            self._version += 1
            return {"removed": len(existing), "kept": self._total,
                    "removed_keys": removed_keys}

    def persist(self, candidate: dict) -> bool:
        """Write back operator mutations (verification, triage, evidence)."""
        if not isinstance(candidate, dict):
            return False
        with self._lock:
            rowid = self._rowids.get(id(candidate))
            if rowid is None and candidate.get("finding_id"):
                # A finding anchor can outlive the bounded cache window; its
                # durable group id still identifies the row to update.
                row = self._db.execute(
                    "SELECT id FROM candidates WHERE finding_id=? ORDER BY id LIMIT 1",
                    (candidate["finding_id"],)).fetchone()
                if row is not None:
                    rowid = int(row[0])
            if rowid is None:
                return False
            # A read may have decoded the same row into a newer dictionary.
            # Keep the operator's object as the canonical copy so a later
            # finding-anchor mutation cannot write an older payload back.
            if self._cache.get(rowid) is not candidate:
                self._remember(rowid, candidate, self._stored.get(rowid))
            return self._persist_row(rowid, candidate)

    def sync(self) -> int:
        """Persist every cached candidate whose dictionary was mutated."""
        changed = 0
        with self._lock:
            for rowid, candidate in list(self._cache.items()):
                changed += int(self._persist_row(rowid, candidate))
        return changed

    # -- lookup / query API -------------------------------------------
    def find(self, key) -> dict | None:
        encoded = _dedup_key(key)
        if encoded is None:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT id,payload FROM candidates WHERE dedup_key=?"
                " ORDER BY id LIMIT 1", (encoded,)).fetchone()
        if row is None:
            return None
        candidate = _decode(row[1])
        if candidate is not None:
            with self._lock:
                self._remember(int(row[0]), candidate, row[1])
        return candidate

    def candidate_at(self, index: int) -> dict | None:
        """Return the candidate whose canonical console index is ``index``.

        Console indices are stable row identities (``rowid - 1``) exposed by
        ``CandidateSelection``. They are deliberately not list positions: after
        a prune leaves gaps, the surviving row keeps the same index the console
        already links to, and fetching it must still resolve to that row.
        """
        if type(index) is not int or isinstance(index, bool) or index < 0:
            return None
        rowid = index + 1
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM candidates WHERE id=?", (rowid,)).fetchone()
        if row is None:
            return None
        candidate = _decode(row[0])
        if candidate is not None:
            with self._lock:
                self._remember(rowid, candidate, row[0])
        return candidate

    def find_finding(self, finding_id: str | None) -> dict | None:
        """Return one representative row for a finding group."""
        if not finding_id:
            return None
        with self._lock:
            rows = self._db.execute(
                "SELECT id,payload FROM candidates WHERE finding_id=?"
                " ORDER BY id LIMIT 100", (finding_id,)).fetchall()
            best = None
            for rowid, payload in rows:
                candidate = self._cache.get(int(rowid))
                if candidate is None:
                    candidate = _decode(payload)
                    if candidate is None:
                        continue
                    self._remember(int(rowid), candidate, payload)
                if candidate.get("verified"):
                    return candidate
                best = best or candidate
            return best

    def finding_rows(self) -> Iterator[dict]:
        """Stream finding rows in group order without caching the group."""
        return self._iter_query(
            "SELECT id,payload FROM candidates WHERE kind='finding_candidate'"
            " AND finding_id IS NOT NULL ORDER BY finding_id,id", use_cache=False)

    def update_finding_group(self, finding_id: str | None, mutate) -> int:
        """Apply ``mutate`` to every row in a finding group on disk.

        This is used for operator actions such as verification and triage. It
        streams rows in bounded chunks and never retains the group in memory.
        """
        if not finding_id:
            return 0
        changed = 0
        with self._lock:
            connection = None
            rows = None
            if self.path is None:
                rows = self._db.execute(
                    "SELECT id,payload FROM candidates WHERE finding_id=? ORDER BY id",
                    (finding_id,)).fetchall()
            else:
                connection = self._reader()
            try:
                if rows is None:
                    assert connection is not None
                    cursor = connection.execute(
                        "SELECT id,payload FROM candidates WHERE finding_id=? ORDER BY id",
                        (finding_id,))
                    while True:
                        chunk = cursor.fetchmany(FETCH_CHUNK)
                        if not chunk:
                            break
                        changed += self._apply_group_rows(chunk, mutate)
                else:
                    changed += self._apply_group_rows(rows, mutate)
            finally:
                if connection is not None and connection is not self._db:
                    connection.close()
        return changed

    def _apply_group_rows(self, rows, mutate) -> int:
        changed = 0
        for raw_id, payload in rows:
            candidate = _decode(payload)
            if candidate is None or not mutate(candidate):
                continue
            rowid = int(raw_id)
            self._persist_row(rowid, candidate)
            self._remember(rowid, candidate, _encode(candidate))
            changed += 1
        return changed

    def for_jobs(self, job_ids, kind: str | None = None) -> Iterator[dict]:
        identities = {job for job in job_ids if isinstance(job, str)}
        if not identities:
            return iter(())
        if len(identities) <= 900:
            marks = ",".join("?" for _ in identities)
            sql = ("SELECT DISTINCT c.id,c.payload FROM candidates c"
                   " JOIN candidate_jobs cj ON cj.candidate_id=c.id"
                   f" WHERE cj.job IN ({marks})")
            params = tuple(identities)
            if kind is not None:
                sql += " AND c.kind=?"
                params += (kind,)
            sql += " ORDER BY c.id"
            return self._iter_query(sql, params)

        def stream():
            for candidate in self:
                if set(_job_values(candidate)) & identities and (
                        kind is None or candidate.get("kind") == kind):
                    yield candidate

        return stream()

    def count_until(self, max_id: int) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) FROM candidates WHERE id<=?", (max_id,)).fetchone()
        return int(row[0])

    def page_until(self, max_id: int, offset: int, limit: int) -> list[dict]:
        rows = self._page_query(
            "SELECT id,payload FROM candidates WHERE id<=? ORDER BY id",
            (max_id,), offset, limit, use_cache=False)
        return [candidate for _rowid, candidate in rows]

    def snapshot_view(self) -> "CandidateView":
        self.sync()
        return CandidateView(self)

    # -- surface API ---------------------------------------------------
    def surface_rows(self, kind: str, max_id: int | None = None):
        """Stream a surface set, optionally pinned to a candidate cutoff."""
        table = _surface_table(kind)
        columns = "value,name" if kind == "parameters" else "value"
        sql = f"SELECT {columns} FROM {table}"
        params = ()
        if max_id is not None:
            sql += " WHERE candidate_id<=?"
            params = (max_id,)
        sql += " ORDER BY value" + (",name" if kind == "parameters" else "")
        connection = self._reader()
        try:
            if connection is self._db:
                with self._lock:
                    cursor = connection.execute(sql, params)
                    for row in cursor:
                        yield tuple(row) if kind == "parameters" else row[0]
                return
            cursor = connection.execute(sql, params)
            for row in cursor:
                yield tuple(row) if kind == "parameters" else row[0]
        finally:
            if connection is not self._db:
                connection.close()

    def surface_count(self, kind: str, max_id: int | None = None) -> int:
        table = _surface_table(kind)
        sql = f"SELECT COUNT(*) FROM {table}"
        params = ()
        if max_id is not None:
            sql += " WHERE candidate_id<=?"
            params = (max_id,)
        with self._lock:
            return int(self._db.execute(sql, params).fetchone()[0])

    def surface_has(self, kind: str, value, max_id: int | None = None) -> bool:
        table = _surface_table(kind)
        if kind == "parameters":
            if not isinstance(value, (tuple, list)) or len(value) != 2:
                return False
            sql = f"SELECT 1 FROM {table} WHERE value=? AND name=?"
            params = (str(value[0]), str(value[1]))
        else:
            if not isinstance(value, str):
                return False
            sql = f"SELECT 1 FROM {table} WHERE value=?"
            params = (value,)
        if max_id is not None:
            sql += " AND candidate_id<=?"
            params += (max_id,)
        sql += " LIMIT 1"
        with self._lock:
            return self._db.execute(sql, params).fetchone() is not None

    def add_surface(self, kind: str, value) -> None:
        with self._lock:
            self._add_surface(kind, value, self._max_id)

    def record_drop(self, job: str, tool: str, reason: str, category: str,
                    cause: str = "", remediation: str = "", value: str = "") -> None:
        """Persist one dropped record with its reason and advice."""
        if not reason or not category:
            return
        with self._lock:
            if self._dropped_count >= MAX_DROPPED_RECORDS:
                remove = self._dropped_count - MAX_DROPPED_RECORDS + 1
                cursor = self._db.execute(
                    "DELETE FROM dropped_records WHERE id IN"
                    " (SELECT id FROM dropped_records ORDER BY id LIMIT ?)", (remove,))
                self._dropped_count = max(0, self._dropped_count - max(0, cursor.rowcount))
            if self._dropped_count >= MAX_DROPPED_RECORDS:
                return
            self._db.execute(
                "INSERT INTO dropped_records(job,tool,reason,category,cause,remediation,value,time)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (job, tool, reason, category, cause, remediation, value, time.time()))
            self._dropped_count += 1

    def dropped_rows(self, job: str | None = None, category: str | None = None,
                     limit: int = 100) -> list[dict]:
        """Read recent dropped records, optionally by job or category."""
        limit = max(1, min(1000, int(limit)))
        sql = "SELECT job,tool,reason,category,cause,remediation,value,time FROM dropped_records"
        clauses, params = [], []
        if job:
            clauses.append("job=?")
            params.append(job)
        if category:
            clauses.append("category=?")
            params.append(category)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        keys = ("job", "tool", "reason", "category", "cause", "remediation", "value", "time")
        return [dict(zip(keys, row, strict=True)) for row in rows]

    def get_meta(self, key: str):
        """Read a small JSON value stored beside the log, or ``None``."""
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return None

    def set_meta(self, key: str, value) -> None:
        """Persist a small JSON value; the candidate rows remain untouched."""
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)",
                             (key, payload))

    def delete_meta(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM meta WHERE key=?", (key,))

    def stats(self) -> dict:
        size = None
        if self.path is not None:
            size = 0
            for suffix in ("", "-wal", "-shm"):
                try:
                    size += Path(str(self.path) + suffix).stat().st_size
                except OSError:
                    pass
        with self._lock:
            return {"backend": "sqlite", "path": str(self.path) if self.path else ":memory:",
                    "total": self._total, "cached": len(self._cache),
                    "window": self.window, "bytes": size}

    def close(self) -> None:
        with self._lock:
            try:
                self._db.close()
            except sqlite3.Error:
                LOGGER.warning("failed to close candidate store", exc_info=True)


class CandidateView(Sequence):
    """Point-in-time read-only view used by snapshot capture/export threads."""

    def __init__(self, store: CandidateStore):
        self._store = store
        self._max_id = store._max_id
        self._total = store.count_until(self._max_id)

    def __len__(self) -> int:
        return self._total

    def __bool__(self) -> bool:
        return self._total > 0

    def __iter__(self) -> Iterator[dict]:
        return self._store._iter_query(
            "SELECT id,payload FROM candidates WHERE id<=? ORDER BY id",
            (self._max_id,), use_cache=False)

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._total)
            if step != 1:
                return [self[position] for position in range(start, stop, step)]
            return self._store.page_until(self._max_id, start, max(0, stop - start))
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("candidate indices must be integers")
        position = index + self._total if index < 0 else index
        if position < 0 or position >= self._total:
            raise IndexError("candidate index out of range")
        rows = self._store.page_until(self._max_id, position, 1)
        if not rows:
            raise IndexError("candidate index out of range")
        return rows[0]

    def __eq__(self, other) -> bool:
        if isinstance(other, Sequence) and not isinstance(other, (str, bytes)):
            if len(self) != len(other):
                return False
            return all(left == right for left, right in zip(self, other, strict=True))
        return NotImplemented


class CandidateSelection(Sequence):
    """Lazy filtered view over the store; never materialises the full result."""

    def __init__(self, source, *, kind: str | None = None,
                 params_only: bool = False, job: str | None = None,
                 run_jobs=None, scripts: bool = False):
        if isinstance(source, CandidateView):
            self._store = source._store
            self._max_id = source._max_id
            self._use_cache = False
        else:
            self._store = source
            self._max_id = None
            self._use_cache = True
        self._kind = kind
        self._params_only = bool(params_only)
        self._job = job
        self._run_jobs = set(run_jobs) if run_jobs is not None else None
        self._scripts = bool(scripts)
        self._sql, self._params, self._count_sql = self._build()
        # Kind, job and script predicates are pushed into SQLite.  Params-only
        # and run membership still need the decoded candidate.  Counts use the
        # SQL predicate whenever no Python-only check remains.
        self._sql_complete = (self._run_jobs is None and not self._params_only
                              and not self._scripts)

    def _build(self):
        # Push the cheap predicates into SQLite so a filtered view does not
        # decode every campaign candidate.  Iteration still yields ``id - 1``
        # as the canonical index, which is exactly the candidate's position in
        # the append-only log and keeps console links stable across filters.
        clauses = []
        params = []
        if self._max_id is not None:
            clauses.append("c.id<=?")
            params.append(self._max_id)
        if self._kind is not None:
            clauses.append("c.kind=?")
            params.append(self._kind)
        if self._job is not None:
            clauses.append("EXISTS (SELECT 1 FROM candidate_jobs cj"
                           " WHERE cj.candidate_id=c.id AND cj.job=?)")
            params.append(self._job)
        if self._scripts:
            # Match a JavaScript path suffix, including a query or fragment.
            # A broad ``%.js%`` would drag in hosts whose names merely contain
            # that sequence; the suffix shape lets SQLite skip the JSON decode
            # for those rows.
            suffixes = []
            for extension in ("js", "mjs", "cjs"):
                suffixes.append(f"lower(c.norm) LIKE '%.{extension}'")
                suffixes.append(f"lower(c.norm) LIKE '%.{extension}?%'")
                suffixes.append(f"lower(c.norm) LIKE '%.{extension}#%'")
            clauses.append("(" + " OR ".join(suffixes) + ")")
        if self._params_only:
            # Parameters live in a URL query or a client-side route fragment.
            # The normalized value can drop a fragment, so also inspect the
            # original candidate value stored in the payload. String search is
            # cheaper than parsing the payload as JSON for every campaign row;
            # _accept still applies url_has_parameters, which rejects a lone
            # '?' and non-HTTP values.
            clauses.append("(instr(c.norm, '?') > 0 OR instr(c.norm, '#') > 0"
                           " OR instr(c.payload, '?') > 0 OR instr(c.payload, '#') > 0)")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return (f"SELECT c.id,c.payload FROM candidates c{where} ORDER BY c.id",
                tuple(params), f"SELECT COUNT(*) FROM candidates c{where}")

    def _accept(self, candidate: dict) -> bool:
        if self._kind is not None and candidate.get("kind") != self._kind:
            return False
        if self._job is not None or self._run_jobs is not None:
            jobs = set(_job_values(candidate))
            if self._job is not None and self._job not in jobs:
                return False
            if self._run_jobs is not None and not jobs & self._run_jobs:
                return False
        if self._scripts:
            from ..core import is_script_url

            if not is_script_url(candidate.get("value", "")):
                return False
        if self._params_only:
            from ..core import url_has_parameters

            if not url_has_parameters(candidate.get("value", "")):
                return False
        return True

    def __iter__(self) -> Iterator[tuple[int, dict]]:
        # Indices are canonical positions in the full candidate log, not
        # positions inside this filtered view. The console and exports use
        # them to fetch the same candidate after changing a filter.
        for rowid, candidate in self._store._iter_query_with_ids(
                self._sql, self._params, use_cache=self._use_cache):
            if self._accept(candidate):
                yield int(rowid) - 1, candidate

    def __len__(self) -> int:
        if self._sql_complete:
            connection = self._store._reader()
            try:
                if connection is self._store._db:
                    with self._store._lock:
                        row = connection.execute(
                            self._count_sql, self._params).fetchone()
                else:
                    row = connection.execute(
                        self._count_sql, self._params).fetchone()
                return int(row[0])
            finally:
                if connection is not self._store._db:
                    connection.close()
        return sum(1 for _index, _candidate in self)

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step != 1:
                return [self[position] for position in range(start, stop, step)]
            return self._page(start, max(0, stop - start))
        if not isinstance(index, int) or isinstance(index, bool):
            raise TypeError("candidate indices must be integers")
        total = len(self)
        position = index + total if index < 0 else index
        if position < 0 or position >= total:
            raise IndexError("candidate index out of range")
        rows = self._page(position, 1)
        return rows[0]

    def _page(self, offset: int, limit: int) -> list[tuple[int, dict]]:
        page = []
        skipped = 0
        for index, candidate in self:
            if skipped < offset:
                skipped += 1
                continue
            page.append((index, candidate))
            if len(page) >= limit:
                break
        return page


class CandidateIndex(dict):
    """Bounded dedup index; a miss falls back to the persistent log."""

    _missing = object()

    def __init__(self, store: CandidateStore, limit: int = DEFAULT_INDEX_LIMIT):
        super().__init__()
        self.store = store
        self.limit = max(1, int(limit))
        self._by_encoded: dict[str, tuple] = {}

    def __setitem__(self, key, value) -> None:
        if key not in self and len(self) >= self.limit:
            self.pop(next(iter(self)))
        super().__setitem__(key, value)
        encoded = _dedup_key(key)
        if encoded is not None:
            self._by_encoded[encoded] = key

    def pop(self, key, default=_missing):
        if key in self:
            value = super().pop(key)
            encoded = _dedup_key(key)
            if encoded is not None and self._by_encoded.get(encoded) == key:
                self._by_encoded.pop(encoded, None)
            return value
        if default is self._missing:
            raise KeyError(key)
        return default

    def __delitem__(self, key) -> None:
        self.pop(key)

    def clear(self) -> None:
        super().clear()
        self._by_encoded.clear()

    def get(self, key, default=None):
        value = super().get(key)
        if value is not None:
            return value
        value = self.store.find(key)
        if value is None:
            return default
        self[key] = value
        return value

    def discard_encoded(self, encoded_keys) -> list:
        """Remove entries whose durable dedup key was deleted."""
        removed = []
        for encoded in {key for key in encoded_keys if key}:
            key = self._by_encoded.get(encoded)
            if key is not None and key in self:
                self.pop(key)
                removed.append(key)
        return removed


class BoundedSet(set):
    """Small LRU-ish set for presence-only state such as seen keys."""

    def __init__(self, limit: int = DEFAULT_SEEN_LIMIT):
        super().__init__()
        self.limit = max(1, int(limit))

    def add(self, value) -> None:
        if value not in self and len(self) >= self.limit:
            self.pop()
        super().add(value)


class SurfaceSet:
    """Set-like view of a surface table in the candidate log.

    Only the existing public set operations are provided. Values stream from
    SQLite, so endpoints, assets, parameters and services no longer grow the
    daemon's resident set with the length of the scan.
    """

    def __init__(self, store: CandidateStore, kind: str, max_id: int | None = None):
        _surface_table(kind)
        self.store = store
        self.kind = kind
        self.max_id = max_id

    def __iter__(self):
        return self.store.surface_rows(self.kind, self.max_id)

    def __len__(self) -> int:
        return self.store.surface_count(self.kind, self.max_id)

    def __bool__(self) -> bool:
        return bool(len(self))

    def __contains__(self, value) -> bool:
        return self.store.surface_has(self.kind, value, self.max_id)

    def add(self, value) -> None:
        self.store.add_surface(self.kind, value)

    def update(self, values) -> None:
        if isinstance(values, SurfaceSet) and values.store is self.store \
                and values.kind == self.kind:
            return
        for value in values:
            self.add(value)

    def copy(self) -> set:
        return set(self)

    def snapshot(self, max_id: int | None) -> "SurfaceSet":
        return SurfaceSet(self.store, self.kind, max_id)

    def __eq__(self, other) -> bool:
        if isinstance(other, SurfaceSet) and other.store is self.store \
                and other.kind == self.kind and other.max_id == self.max_id:
            return len(self) == len(other)
        if not isinstance(other, (set, frozenset, SurfaceSet)):
            return NotImplemented
        return set(self) == set(other)

    def __le__(self, other) -> bool:
        return all(value in other for value in self)

    def __ge__(self, other) -> bool:
        return all(value in self for value in other)

    def __lt__(self, other) -> bool:
        return len(self) < len(other) and self <= other

    def __gt__(self, other) -> bool:
        return len(self) > len(other) and self >= other

    def __sub__(self, other) -> set:
        return set(self) - set(other)

    def __rsub__(self, other) -> set:
        return set(other) - set(self)

    def __or__(self, other) -> set:
        return set(self) | set(other)

    def __and__(self, other) -> set:
        return set(self) & set(other)

    def isdisjoint(self, other) -> bool:
        return not any(value in other for value in self)

    def __repr__(self) -> str:
        return f"SurfaceSet({self.kind!r}, size={len(self)})"


__all__ = ["BoundedSet", "CandidateIndex", "CandidateSelection", "CandidateStore",
           "CandidateView", "DEFAULT_INDEX_LIMIT", "DEFAULT_SEEN_LIMIT",
           "DEFAULT_WINDOW", "SurfaceSet"]
