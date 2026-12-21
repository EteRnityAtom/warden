"""Reopen a saved results archive in the live session.

``restore`` reads an untrusted snapshot and caps the rows it accepts.  The
results archive is the operator's own session log, so reopening it streams the
candidate rows in batches and merges the archived OSINT records instead of
materializing a large list.  Validation and scope filtering still apply.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from .model import verify
from .restore import _json_value, _number, _scope_allows, _text

# Far above a normal session but still a bound.  The archive is written by this
# daemon, so the cap only guards against a damaged or foreign file.
MAX_CANDIDATES = 2_000_000
MAX_OSINT = 100_000
MAX_OSINT_HOSTS = 100_000
MAX_VALUE = 8_192
MAX_RAW = 20_000
MAX_JSON = 65_536
MAX_SOURCES = 5
BATCH = 2_000
KINDS = frozenset({"asset", "endpoint", "service", "finding_candidate"})
OSINT_KINDS = ("email", "phone", "address", "social", "document", "bucket")


def open_archive(path) -> Path:
    """Validate an archived results database and return its resolved path."""
    requested = Path(path).expanduser()
    if requested.is_symlink():
        raise ValueError("session archive must not be a symlink")
    try:
        resolved = requested.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"session archive not found: {exc}") from exc
    if not resolved.is_file():
        raise ValueError("session archive must be a regular file")
    check = verify(str(resolved))
    if not check.get("ok"):
        raise ValueError("session archive failed verification: "
                         + (check.get("error") or "schema or integrity mismatch"))
    return resolved


def _connect(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def stream_candidates(path: Path, scope, *, limit: int = MAX_CANDIDATES, stats=None):
    """Yield validated, in-scope candidate mappings from an archive."""
    stats = stats if stats is not None else {}
    stats.setdefault("skipped", 0)
    try:
        with closing(_connect(path)) as db:
            cursor = db.execute(
                "SELECT job,tool,profile,kind,value,raw,anomalies,verified,proof,evidence"
                " FROM candidates ORDER BY rowid LIMIT ?", (int(limit) + 1,))
            for index, row in enumerate(cursor):
                if index >= limit:
                    stats["truncated"] = True
                    return
                value, kind = row["value"], row["kind"]
                if (not _text(row["job"], 128, empty=False)
                        or not _text(row["tool"], 128, empty=False)
                        or not _text(value, MAX_VALUE, empty=False) or kind not in KINDS
                        or not _text(row["raw"] or "", MAX_RAW)
                        or not _text(row["proof"] or "", 4_000)
                        or not _text(row["profile"] or "", 64)):
                    stats["skipped"] += 1
                    continue
                if not _scope_allows(scope, value):
                    stats["skipped"] += 1
                    continue
                cost = (len(value) + len(row["raw"] or "")
                        + len(row["evidence"] or "") + len(row["anomalies"] or ""))
                if cost > MAX_JSON:
                    stats["skipped"] += 1
                    continue
                yield {
                    "job": row["job"], "tool": row["tool"],
                    "profile": row["profile"] or "unauth", "kind": kind,
                    "value": value, "raw": row["raw"] or "",
                    "anomalies": _json_value(row["anomalies"], list),
                    "verified": row["verified"] == 1,
                    "proof": row["proof"] or None,
                    "evidence": _json_value(row["evidence"], dict),
                }
    except sqlite3.Error as exc:
        raise ValueError(f"session archive could not be read: {exc}") from exc


def _text_list(value, limit: int, *, sources: bool = False) -> list:
    parsed = _json_value(value, list)
    rows = []
    for item in parsed[:limit]:
        if sources:
            if not isinstance(item, dict):
                continue
            url, context = item.get("url"), item.get("context", "")
            if _text(url, MAX_VALUE, empty=False) and _text(context, 400):
                rows.append({"url": url, "context": context})
        elif _text(item, 253, empty=False):
            rows.append(item)
    return rows


def read_osint_hosts(path: Path, scope, *, limit: int = MAX_OSINT_HOSTS,
                     stats=None) -> list[dict]:
    """Return archived per-host HTTP observations.

    Archives written before the host table existed simply have none; this is
    not an error. Older rows may carry a page count without a numeric status;
    those restore the page budget but are not treated as a live observation.
    """
    stats = stats if stats is not None else {}
    stats.setdefault("skipped", 0)
    hosts = []
    try:
        with closing(_connect(path)) as db:
            table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='osint_hosts'").fetchone()
            if table is None:
                return hosts
            cursor = db.execute(
                "SELECT host,status,pages FROM osint_hosts ORDER BY host LIMIT ?",
                (int(limit) + 1,))
            for index, row in enumerate(cursor):
                if index >= limit:
                    stats["truncated"] = True
                    break
                host = str(row["host"] or "").strip().lower().rstrip(".")
                if (not _text(host, 253, empty=False)
                        or any(character.isspace() for character in host)):
                    stats["skipped"] += 1
                    continue
                if getattr(scope, "enforce", False) and not _scope_allows(
                        scope, "https://" + host + "/"):
                    stats["skipped"] += 1
                    continue
                code = row["status"]
                pages = row["pages"]
                hosts.append({
                    "host": host,
                    "status": code if type(code) is int and 200 <= code <= 500 else None,
                    "pages": pages if type(pages) is int and pages > 0 else 0,
                })
    except sqlite3.Error as exc:
        raise ValueError(f"session archive could not be read: {exc}") from exc
    return hosts


def read_osint(path: Path, scope, *, limit: int = MAX_OSINT, stats=None) -> list[dict]:
    """Return validated, in-scope archived OSINT records."""
    stats = stats if stats is not None else {}
    stats.setdefault("skipped", 0)
    records = []
    try:
        with closing(_connect(path)) as db:
            table = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='osint_records'").fetchone()
            if table is None:
                return records
            cursor = db.execute(
                "SELECT kind,value,host,first_seen,last_seen,count,sources,hosts"
                " FROM osint_records LIMIT ?", (int(limit) + 1,))
            for index, row in enumerate(cursor):
                if index >= limit:
                    stats["truncated"] = True
                    break
                kind, value = row["kind"], row["value"]
                host = str(row["host"] or "")
                if (kind not in OSINT_KINDS or not _text(value, MAX_VALUE, empty=False)
                        or not _text(host, 253)):
                    stats["skipped"] += 1
                    continue
                if getattr(scope, "enforce", False):
                    if not host or not _scope_allows(scope, "https://" + host + "/"):
                        stats["skipped"] += 1
                        continue
                sources = _text_list(row["sources"], MAX_SOURCES, sources=True)
                hosts_list = _text_list(row["hosts"], MAX_SOURCES)
                if getattr(scope, "enforce", False):
                    sources = [source for source in sources
                               if _scope_allows(scope, source["url"])]
                    hosts_list = [name for name in hosts_list
                                  if _scope_allows(scope, "https://" + name + "/")]
                records.append({
                    "kind": kind, "value": value, "host": host,
                    "first_seen": _number(row["first_seen"], 0),
                    "last_seen": _number(row["last_seen"], 0),
                    "count": _number(row["count"], 0),
                    "sources": sources,
                    "hosts": hosts_list,
                })
    except sqlite3.Error as exc:
        raise ValueError(f"session archive could not be read: {exc}") from exc
    return records


__all__ = ["BATCH", "MAX_CANDIDATES", "MAX_OSINT", "MAX_OSINT_HOSTS",
           "open_archive", "read_osint", "read_osint_hosts", "stream_candidates"]
