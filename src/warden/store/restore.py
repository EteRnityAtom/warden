"""Read-only validation for restoring a saved session snapshot.

The snapshot is untrusted input.  This module verifies the schema, reads a
bounded subset, drops the snapshot's own scope rules, and filters every row
against the running daemon's current scope.  It never writes to the snapshot.
"""

from __future__ import annotations

import json
import hashlib
import logging
import math
import sqlite3
from contextlib import closing
from pathlib import Path

LOGGER = logging.getLogger(__name__)
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_CANDIDATES = 100_000
MAX_JOBS = 10_000
MAX_SURFACE = 200_000
MAX_PARAMETERS = 500_000
MAX_VALUE = 8_192
MAX_RAW = 20_000
MAX_JSON = 65_536
MAX_TOTAL_BYTES = 128 * 1024 * 1024
KINDS = frozenset({"asset", "endpoint", "service", "finding_candidate"})
TERMINAL_STATES = frozenset({"succeeded", "failed", "killed", "interrupted", "quarantined"})


def _text(value, limit: int, *, empty: bool = True) -> bool:
    return (isinstance(value, str) and "\x00" not in value
            and len(value) <= limit and (empty or bool(value.strip())))


def _json_value(value, kind):
    if not isinstance(value, str):
        return kind()
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return kind()
    return parsed if isinstance(parsed, kind) else kind()


def _number(value, default=0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    return value


def _optional_number(value):
    return _number(value, None)


def _scope_allows(scope, value: str) -> bool:
    try:
        return bool(value) and scope.allows(value)
    except Exception:  # noqa: BLE001 - a malformed row must not abort the restore
        LOGGER.warning("restore row failed scope validation", exc_info=True)
        return False


def _verify(path: Path) -> dict:
    from .model import verify

    try:
        return verify(str(path))
    except Exception as exc:  # noqa: BLE001 - verification is the trust boundary
        LOGGER.warning("restore snapshot verification failed", exc_info=True)
        return {"ok": False, "error": str(exc)}


def read_snapshot(path: str, scope) -> dict:
    """Return validated, in-scope snapshot rows without modifying live state."""
    from ..core import Rejected

    requested = Path(path).expanduser()
    if requested.is_symlink():
        raise Rejected("restore snapshot must not be a symlink")
    try:
        resolved = requested.resolve(strict=True)
    except OSError as exc:
        raise Rejected(f"restore snapshot not found: {exc}") from exc
    if not resolved.is_file():
        raise Rejected("restore snapshot must be a regular file")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        raise Rejected(f"restore snapshot is unreadable: {exc}") from exc
    if size > MAX_FILE_BYTES:
        raise Rejected("restore snapshot exceeds the 512 MiB limit")
    check = _verify(resolved)
    if not check.get("ok"):
        reason = check.get("error") or (
            "missing=" + ",".join(check.get("missing") or [])
            + "; wrong_columns=" + ",".join(check.get("wrong_columns") or [])
            + "; findings_boundary=" + str(check.get("findings_boundary"))
            + "; schema_version=" + str(check.get("schema_version"))
            + "; integrity=" + str(check.get("integrity")))
        raise Rejected(f"restore snapshot failed verification: {reason}")

    digest = hashlib.sha256()
    try:
        with resolved.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise Rejected(f"restore snapshot is unreadable: {exc}") from exc

    skipped = {"out_of_scope": 0, "invalid": 0}
    truncated = False
    spent = 0
    candidates: list[dict] = []
    jobs: list[dict] = []
    assets: list[str] = []
    endpoints: list[str] = []
    parameters: list[tuple[str, str]] = []
    services: list[str] = []

    uri = resolved.as_uri() + "?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            metrics = {
                row["job"]: {"requests_sent": max(0, int(_number(row["requests_sent"], 0))),
                             "rate": max(0, int(_number(row["declared_rate"], 0)))}
                for row in db.execute(
                    "SELECT job, requests_sent, declared_rate FROM job_metrics LIMIT ?",
                    (MAX_JOBS,))
                if isinstance(row["job"], str)
            }

            for index, row in enumerate(db.execute(
                    "SELECT job,tool,profile,kind,value,raw,anomalies,verified,proof,evidence "
                    "FROM candidates LIMIT ?", (MAX_CANDIDATES + 1,))):
                if index >= MAX_CANDIDATES:
                    truncated = True
                    break
                value = row["value"]
                kind = row["kind"]
                if (not _text(row["job"], 128, empty=False) or not _text(row["tool"], 128, empty=False)
                        or not _text(value, MAX_VALUE, empty=False) or kind not in KINDS
                        or not _text(row["raw"] or "", MAX_RAW)
                        or not _text(row["proof"] or "", 4_000)
                        or not _text(row["profile"] or "", 64)):
                    skipped["invalid"] += 1
                    continue
                if not _scope_allows(scope, value):
                    skipped["out_of_scope"] += 1
                    continue
                anomalies = _json_value(row["anomalies"], list)
                evidence = _json_value(row["evidence"], dict)
                cost = len(value) + len(row["raw"] or "") + len(row["evidence"] or "") + len(row["anomalies"] or "")
                if cost > MAX_JSON or spent + cost > MAX_TOTAL_BYTES:
                    truncated = True
                    break
                spent += cost
                candidates.append({
                    "job": row["job"], "tool": row["tool"], "profile": row["profile"] or "unauth",
                    "kind": kind, "value": value, "raw": row["raw"] or "",
                    "anomalies": anomalies, "verified": row["verified"] == 1,
                    "proof": row["proof"] or None, "evidence": evidence,
                })

            for index, row in enumerate(db.execute(
                    "SELECT id,tool,target,profile,state,started,ended,last_output,returncode,"
                    "lines,candidates,dropped,attempts,rss_bytes,cpu_seconds,reason,cause,remediation "
                    "FROM jobs LIMIT ?", (MAX_JOBS + 1,))):
                if index >= MAX_JOBS:
                    truncated = True
                    break
                if (not _text(row["id"], 128, empty=False) or not _text(row["tool"], 128, empty=False)
                        or not _text(row["target"], MAX_VALUE, empty=False) or not row["state"]):
                    skipped["invalid"] += 1
                    continue
                if not _scope_allows(scope, row["target"]):
                    skipped["out_of_scope"] += 1
                    continue
                state = row["state"] if row["state"] in TERMINAL_STATES else "interrupted"
                reason = row["reason"] or ""
                if "restored from snapshot" not in reason:
                    reason = (reason + " · restored from snapshot").strip(" ·")
                metric = metrics.get(row["id"], {})
                jobs.append({
                    "id": row["id"], "tool": row["tool"], "target": row["target"],
                    "profile": row["profile"] or "unauth", "state": state,
                    "started": _optional_number(row["started"]),
                    "ended": _optional_number(row["ended"]),
                    "last_output": _optional_number(row["last_output"]),
                    "returncode": _optional_number(row["returncode"]),
                    "lines": max(0, int(_number(row["lines"]))),
                    "dropped": max(0, int(_number(row["dropped"]))),
                    "attempts": max(0, int(_number(row["attempts"]))),
                    "rss_bytes": max(0, int(_number(row["rss_bytes"]))),
                    "cpu_seconds": max(0.0, float(_number(row["cpu_seconds"], 0.0))),
                    "reason": reason, "cause": row["cause"] or "",
                    "remediation": row["remediation"] or "",
                    "requests_sent": max(0, int(metric.get("requests_sent", 0))),
                    "rate": max(1, int(metric.get("rate", 1))),
                })

            for table, target, limit in (("assets", assets, MAX_SURFACE),
                                         ("endpoints", endpoints, MAX_SURFACE),
                                         ("services", services, MAX_SURFACE)):
                for index, row in enumerate(db.execute(
                        f"SELECT value FROM {table} LIMIT ?", (limit + 1,))):
                    if index >= limit:
                        truncated = True
                        break
                    value = row["value"]
                    if not _text(value, MAX_VALUE, empty=False):
                        skipped["invalid"] += 1
                    elif not _scope_allows(scope, value):
                        skipped["out_of_scope"] += 1
                    elif value not in target:
                        target.append(value)

            for index, row in enumerate(db.execute(
                    "SELECT endpoint,name FROM parameters LIMIT ?", (MAX_PARAMETERS + 1,))):
                if index >= MAX_PARAMETERS:
                    truncated = True
                    break
                endpoint, name = row["endpoint"], row["name"]
                if (not _text(endpoint, MAX_VALUE, empty=False) or not _text(name, 1_024, empty=False)):
                    skipped["invalid"] += 1
                elif not _scope_allows(scope, endpoint):
                    skipped["out_of_scope"] += 1
                elif (endpoint, name) not in parameters:
                    parameters.append((endpoint, name))
    except sqlite3.Error as exc:
        raise Rejected(f"restore snapshot could not be read: {exc}") from exc

    return {
        "path": str(resolved), "sha256": digest.hexdigest(),
        "jobs": jobs, "candidates": candidates, "assets": assets, "endpoints": endpoints,
        "parameters": parameters, "services": services,
        "skipped": skipped, "truncated": truncated,
    }


__all__ = ["read_snapshot"]
