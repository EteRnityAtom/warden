"""Read-only offline access to Warden result archives.

This module never imports the daemon or opens the daemon socket.  Every SQLite
connection uses ``mode=ro`` and ``query_only``.  It provides a local static
report, a loopback web viewer, exports in the same formats as the live export
command, sidecar manifest/report generation and an explicit prune command.
"""

from __future__ import annotations

import csv
import hashlib
import html
import hmac
import json
import os
import signal
import sqlite3
import sys
import tempfile
import threading
import time
import webbrowser
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlsplit

STATIC_JOB_LIMIT = 5000
STATIC_CANDIDATE_LIMIT = 50000
STATIC_ENDPOINT_LIMIT = 20000
STATIC_FINDINGS_LIMIT = 10000
STATIC_RUN_LIMIT = 1000
STATIC_JS_REPORTS = 30
STATIC_ARTIFACT_BYTES = 120_000
STATIC_ARTIFACT_TOTAL = 1_500_000
SERVER_ARTIFACT_LIMIT = 2_000_000
MAX_ROWS = 500
URL_PREFIXES = ("http://", "https://", "ws://", "wss://")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

TABLE_SPECS = {
    "jobs": {
        "source": "jobs",
        "search": ("id", "tool", "target", "profile", "state", "reason", "cause", "remediation"),
        "order": "started DESC, rowid DESC",
        "has_tool": True,
        "has_state": True,
    },
    "candidates": {
        "source": "candidates",
        "search": ("job", "tool", "profile", "kind", "value", "raw", "proof"),
        "order": "rowid ASC",
        "has_tool": True,
        "has_kind": True,
    },
    "endpoints": {
        "source": "endpoints",
        "search": ("value",),
        "order": "value ASC",
    },
    "findings": {
        "source": "findings",
        "search": ("job", "tool", "profile", "value", "raw", "proof"),
        "order": "value ASC, job ASC",
        "has_tool": True,
    },
    "runs": {
        "source": "runs",
        "search": ("id", "state", "recipe", "target"),
        "order": "started DESC, rowid DESC",
        "has_state": True,
    },
}


def _iso(timestamp) -> str:
    if timestamp in (None, ""):
        return ""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(timestamp)))
    except (TypeError, ValueError, OSError):
        return str(timestamp)


def resolve_archive(path) -> Path:
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise ValueError(f"results archive does not exist: {resolved}")
    return resolved.resolve()


def open_archive_ro(path) -> sqlite3.Connection:
    resolved = resolve_archive(path)
    uri = resolved.as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=2)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    return connection


def _table_exists(connection: sqlite3.Connection, name: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name=?", (name,)
    ).fetchone()
    return row is not None


def _columns(connection: sqlite3.Connection, name: str) -> list[str]:
    try:
        return [row[1] for row in connection.execute(f"PRAGMA table_info({name})")]
    except sqlite3.Error:
        return []


def _safe_count(connection: sqlite3.Connection, name: str) -> int | None:
    if not _table_exists(connection, name):
        return None
    try:
        return int(connection.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0])
    except sqlite3.Error:
        return None


def _archive_counts(connection: sqlite3.Connection) -> dict:
    names = ("targets", "jobs", "candidates", "findings", "assets", "endpoints",
             "parameters", "services", "runs", "events", "osint_records", "osint_hosts")
    return {name: _safe_count(connection, name) for name in names}


def _targets(connection: sqlite3.Connection) -> list[str]:
    if not _table_exists(connection, "targets"):
        return []
    try:
        return [row[0] for row in connection.execute(
            "SELECT rule FROM targets ORDER BY rule LIMIT 200")]
    except sqlite3.Error:
        return []


def _archive_hosts(connection: sqlite3.Connection) -> tuple[set[str], list[str]]:
    hosts: set[str] = set()
    rules: list[str] = []
    for rule in _targets(connection):
        if not isinstance(rule, str):
            continue
        rules.append(rule)
        value = rule.strip().lower()
        if "://" in value:
            host = (urlsplit(value).hostname or "").lower()
        else:
            host = value.lstrip("*.").split("/", 1)[0].split(":", 1)[0]
        if host:
            hosts.add(host)
    for table in ("endpoints", "assets"):
        if not _table_exists(connection, table):
            continue
        try:
            for (value,) in connection.execute(f"SELECT value FROM {table} LIMIT 20000"):
                if not isinstance(value, str):
                    continue
                if "://" in value:
                    host = (urlsplit(value).hostname or "").lower()
                else:
                    host = value.strip().lower().lstrip("*.")
                if host:
                    hosts.add(host)
        except sqlite3.Error:
            pass
    return hosts, rules


def _report_matches(hosts: set[str], rules: list[str], target: str) -> bool:
    if not hosts and not rules:
        return True
    try:
        report_host = (urlsplit(target or "").hostname or "").lower()
    except ValueError:
        report_host = ""
    if not report_host:
        return False
    if report_host in hosts:
        return True
    for rule in rules:
        base = rule.strip().lower().lstrip("*.").split("/", 1)[0].split(":", 1)[0]
        if base and (report_host == base or report_host.endswith("." + base)):
            return True
    return False


def _data_root(data_root=None) -> Path:
    if data_root is not None:
        return Path(data_root).expanduser()
    from .environment import data_root as configured_root

    return configured_root()


def _artifact_paths(report_path: Path, report: dict) -> dict[str, dict]:
    """Relative report-directory paths that a viewer may read."""
    base = report_path.parent.resolve()
    allowed: dict[str, dict] = {}
    report_file = report_path.resolve()
    allowed["report.json"] = {"path": report_file, "role": "report", "url": "",
                              "kind": "report", "original_source": ""}
    assets = report.get("assets")
    if not isinstance(assets, list):
        return allowed
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        for key, role in (("stored_as", "raw"), ("beautified_as", "beautified")):
            relative = asset.get(key)
            if not isinstance(relative, str) or not relative or relative in allowed:
                continue
            if Path(relative).is_absolute() or ".." in Path(relative).parts:
                continue
            candidate = (base / relative).resolve()
            if base not in candidate.parents or candidate.is_symlink() or not candidate.is_file():
                continue
            allowed[relative] = {
                "path": candidate,
                "role": role,
                "url": str(asset.get("url") or ""),
                "kind": str(asset.get("kind") or ""),
                "original_source": str(asset.get("original_source") or ""),
            }
    return allowed


def _artifact_files(report_path: Path, report: dict) -> list[dict]:
    files = []
    for relative, meta in _artifact_paths(report_path, report).items():
        try:
            size = meta["path"].stat().st_size
        except OSError:
            size = 0
        files.append({
            "path": relative,
            "role": meta["role"],
            "url": meta["url"],
            "kind": meta["kind"],
            "original_source": meta["original_source"],
            "bytes": size,
        })
    files.sort(key=lambda row: (0 if row["role"] == "report" else 1, row["path"]))
    return files


def scan_js_reports(data_root=None, connection: sqlite3.Connection | None = None) -> list[dict]:
    base = _data_root(data_root)
    js_root = base / "js-analysis"
    if not js_root.is_dir():
        return []
    hosts: set[str] = set()
    rules: list[str] = []
    if connection is not None:
        hosts, rules = _archive_hosts(connection)
    reports = []
    for report_path in sorted(js_root.rglob("report.json")):
        if report_path.is_symlink():
            continue
        try:
            if any(part.is_symlink() for part in report_path.relative_to(js_root).parents if str(part) != "."):
                continue
            report = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(report, dict):
            continue
        target = str(report.get("target") or "")
        if connection is not None and not _report_matches(hosts, rules, target):
            continue
        try:
            relative = report_path.relative_to(base).as_posix()
            directory = report_path.parent.relative_to(base).as_posix()
        except ValueError:
            continue
        frameworks = [str(row.get("name")) for row in report.get("frameworks", [])
                      if isinstance(row, dict)]
        libraries = [f"{row.get('name')} {row.get('version')}".strip()
                     for row in report.get("libraries", []) if isinstance(row, dict)]
        counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
        reports.append({
            "id": relative,
            "report_file": relative,
            "dir": directory,
            "target": target,
            "generated_at": str(report.get("generated_at") or ""),
            "capture": report.get("capture") if isinstance(report.get("capture"), dict) else {},
            "counts": counts,
            "frameworks": frameworks[:40],
            "libraries": libraries[:40],
            "secrets": len(report.get("secrets") or []) if isinstance(report.get("secrets"), list) else 0,
            "endpoints": len(report.get("endpoints") or []) if isinstance(report.get("endpoints"), list) else 0,
            "assets": len(report.get("assets") or []) if isinstance(report.get("assets"), list) else 0,
            "_path": report_path,
        })
    reports.sort(key=lambda row: (row.get("generated_at") or "", row.get("target") or ""), reverse=True)
    return reports


def _public_report_summary(item: dict) -> dict:
    return {key: value for key, value in item.items() if not key.startswith("_")}


def _parse_json_value(value, fallback):
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str) or not value.strip():
        return fallback
    try:
        parsed = json.loads(value)
    except ValueError:
        return fallback
    return parsed


def _candidate_row(row: sqlite3.Row | dict) -> dict:
    data = dict(row)
    data.pop("_rowid", None)
    data["anomalies"] = _parse_json_value(data.get("anomalies"), [])
    data["evidence"] = _parse_json_value(data.get("evidence"), {})
    data["verified"] = bool(data.get("verified"))
    if data.get("proof") is None:
        data.pop("proof", None)
    return data


def _run_row(row: sqlite3.Row | dict) -> dict:
    data = dict(row)
    data["summary"] = _parse_json_value(data.get("summary"), {})
    data["nodes"] = _parse_json_value(data.get("nodes"), {})
    return data


def _query_rows(connection: sqlite3.Connection, table: str, q: str = "", kind: str | None = None,
                tool: str | None = None, state: str | None = None,
                offset: int = 0, limit: int | None = 100,
                max_limit: int | None = MAX_ROWS) -> dict:
    spec = TABLE_SPECS.get(table)
    if spec is None:
        raise ValueError("unknown offline table")
    source = spec["source"]
    if not _table_exists(connection, source):
        return {"table": table, "rows": [], "total": 0, "offset": 0, "limit": limit}
    offset = max(0, int(offset))
    if limit is not None:
        limit = max(1, int(limit))
        if max_limit is not None:
            limit = min(limit, max_limit)
    columns = set(_columns(connection, source))
    clauses: list[str] = []
    params: list = []
    q = str(q or "").strip()
    if q:
        escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        searchable = [column for column in spec["search"] if column in columns]
        if searchable:
            clauses.append("(" + " OR ".join(
                f"lower(CAST({column} AS TEXT)) LIKE lower(?) ESCAPE '\\'"
                for column in searchable) + ")")
            params.extend([f"%{escaped}%"] * len(searchable))
    if kind and spec.get("has_kind") and "kind" in columns:
        clauses.append("kind = ?")
        params.append(kind)
    if tool and spec.get("has_tool") and "tool" in columns:
        clauses.append("lower(CAST(tool AS TEXT)) LIKE lower(?)")
        params.append(f"%{str(tool).strip()}%")
    if state and spec.get("has_state") and "state" in columns:
        clauses.append("state = ?")
        params.append(state)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = int(connection.execute(
        f"SELECT COUNT(*) FROM {source}{where}", params).fetchone()[0])
    rows = connection.execute(
        f"SELECT * FROM {source}{where} ORDER BY {spec['order']} LIMIT ? OFFSET ?",
        (*params, -1 if limit is None else limit, offset)).fetchall()
    if table == "candidates":
        result_rows = [_candidate_row(row) for row in rows]
    elif table == "runs":
        result_rows = [_run_row(row) for row in rows]
    elif table == "endpoints":
        result_rows = [{"value": row["value"]} for row in rows]
    else:
        result_rows = [dict(row) for row in rows]
    return {"table": table, "rows": result_rows, "total": total,
            "offset": offset, "limit": limit}


def query_table(archive, table: str, q: str = "", kind: str | None = None,
                tool: str | None = None, state: str | None = None,
                offset: int = 0, limit: int | None = 100,
                max_limit: int | None = MAX_ROWS) -> dict:
    with closing(open_archive_ro(archive)) as connection:
        return _query_rows(connection, table, q=q, kind=kind, tool=tool, state=state,
                           offset=offset, limit=limit, max_limit=max_limit)


def _archive_meta(connection: sqlite3.Connection, archive: Path) -> dict:
    try:
        info = archive.stat()
        size = info.st_size
        modified = _iso(info.st_mtime)
    except OSError:
        size, modified = 0, ""
    try:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.Error:
        version = None
    return {
        "file": archive.name,
        "path": str(archive),
        "bytes": size,
        "modified": modified,
        "schema_version": version,
        "readonly": True,
    }


def _load_report(report_path: Path) -> dict:
    try:
        data = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _load_js_report_detail(item: dict, *, max_file_bytes: int = STATIC_ARTIFACT_BYTES,
                           budget: list[int] | None = None) -> dict:
    report_path: Path = item["_path"]
    report = _load_report(report_path)
    allowed = _artifact_paths(report_path, report)
    artifacts: list[dict] = []
    files = _artifact_files(report_path, report)
    for file_info in files:
        relative = file_info["path"]
        if relative == "report.json":
            continue
        meta = allowed.get(relative)
        if meta is None:
            continue
        entry = {**file_info, "content": None, "truncated": False, "embedded": False}
        path: Path = meta["path"]
        try:
            raw = path.read_bytes()
        except OSError:
            raw = b""
        truncated = len(raw) > max_file_bytes
        if truncated:
            raw = raw[:max_file_bytes]
        if budget is not None and budget[0] <= 0:
            entry["truncated"] = True
        elif budget is not None and len(raw) > budget[0]:
            raw = raw[:budget[0]]
            budget[0] = 0
            truncated = True
            entry["truncated"] = True
            entry["embedded"] = True
            entry["content"] = raw.decode("utf-8", "replace")
        else:
            if budget is not None:
                budget[0] -= len(raw)
            entry["embedded"] = True
            entry["content"] = raw.decode("utf-8", "replace")
        if truncated:
            entry["truncated"] = True
        artifacts.append(entry)
    return {"summary": _public_report_summary(item), "report": report,
            "files": files, "artifacts": artifacts}


def archive_summary(archive, data_root=None) -> dict:
    resolved = resolve_archive(archive)
    with closing(open_archive_ro(resolved)) as connection:
        meta = _archive_meta(connection, resolved)
        counts = _archive_counts(connection)
        targets = _targets(connection)
        js_reports = [_public_report_summary(item)
                      for item in scan_js_reports(data_root, connection)]
    return {
        "archive": meta,
        "generated_at": _iso(time.time()),
        "readonly": True,
        "counts": counts,
        "targets": targets,
        "js_reports": js_reports,
    }


def _build_manifest(connection: sqlite3.Connection, archive: Path, data_root=None) -> dict:
    meta = _archive_meta(connection, archive)
    js_reports = [_public_report_summary(item)
                  for item in scan_js_reports(data_root, connection)]
    return {
        "schema": 1,
        "tool": "warden",
        "kind": "results-archive-manifest",
        "generated_at": _iso(time.time()),
        "archive": meta,
        "readonly": True,
        "scope": _targets(connection),
        "counts": _archive_counts(connection),
        "js_reports": js_reports,
        "sidecars": {
            "manifest": f"{archive.stem}.manifest.json",
            "report": f"{archive.stem}.report.html",
            "latest_manifest": "manifest.json",
            "latest_report": "report.html",
        },
    }


def _build_static_data(connection: sqlite3.Connection, archive: Path, data_root=None) -> dict:
    meta = _archive_meta(connection, archive)
    counts = _archive_counts(connection)
    targets = _targets(connection)
    specs = (
        ("jobs", STATIC_JOB_LIMIT),
        ("candidates", STATIC_CANDIDATE_LIMIT),
        ("endpoints", STATIC_ENDPOINT_LIMIT),
        ("findings", STATIC_FINDINGS_LIMIT),
        ("runs", STATIC_RUN_LIMIT),
    )
    tables: dict[str, dict] = {}
    for table, cap in specs:
        result = _query_rows(connection, table, limit=cap, max_limit=cap)
        tables[table] = {
            "rows": result["rows"],
            "total": result["total"],
            "truncated": result["total"] > len(result["rows"]),
        }
    budget = [STATIC_ARTIFACT_TOTAL]
    js_reports = []
    for item in scan_js_reports(data_root, connection)[:STATIC_JS_REPORTS]:
        detail = _load_js_report_detail(item, budget=budget)
        detail["id"] = item["id"]
        js_reports.append(detail)
    return {
        "archive": meta,
        "generated_at": _iso(time.time()),
        "readonly": True,
        "counts": counts,
        "targets": targets,
        "tables": tables,
        "js_reports": js_reports,
        "truncated": {table: row["truncated"] for table, row in tables.items()},
    }


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".warden-sidecar-", suffix=path.suffix,
                                             dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        try:
            temp_path.chmod(0o600)
        except OSError:
            pass
        os.replace(temp_path, path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def write_archive_sidecars(archive, data_root=None) -> dict:
    resolved = resolve_archive(archive)
    with closing(open_archive_ro(resolved)) as connection:
        manifest = _build_manifest(connection, resolved, data_root)
        static_data = _build_static_data(connection, resolved, data_root)
    manifest_path = resolved.with_name(f"{resolved.stem}.manifest.json")
    report_path = resolved.with_name(f"{resolved.stem}.report.html")
    _atomic_write_text(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    report_html = render_viewer_html(static_data, mode="static")
    _atomic_write_text(report_path, report_html)
    latest_manifest = ""
    latest_report = ""
    siblings = []
    for candidate in resolved.parent.glob("*.sqlite"):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            siblings.append((candidate.stat().st_mtime, candidate.resolve()))
        except OSError:
            continue
    siblings.sort(key=lambda pair: pair[0], reverse=True)
    if siblings and siblings[0][1] == resolved:
        alias_manifest = resolved.parent / "manifest.json"
        alias_report = resolved.parent / "report.html"
        _atomic_write_text(alias_manifest, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        _atomic_write_text(alias_report, report_html)
        latest_manifest = str(alias_manifest)
        latest_report = str(alias_report)
    return {
        "archive": str(resolved),
        "manifest": str(manifest_path),
        "report": str(report_path),
        "latest_manifest": latest_manifest,
        "latest_report": latest_report,
        "js_reports": len(manifest.get("js_reports", [])),
        "counts": manifest.get("counts", {}),
    }


def _run_job_ids(connection: sqlite3.Connection, run_id: str) -> set[str]:
    if not _table_exists(connection, "runs"):
        raise ValueError("unknown candidate run")
    row = connection.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise ValueError("unknown candidate run")
    ids: set[str] = set()
    record = dict(row)
    summary = _parse_json_value(record.get("summary"), {})
    if isinstance(summary, dict):
        for value in summary.get("job_ids") or []:
            if isinstance(value, str):
                ids.add(value)
    nodes = _parse_json_value(record.get("nodes"), {})
    if isinstance(nodes, dict):
        for identity, node in nodes.items():
            ids.add(str(identity))
            if isinstance(node, dict):
                if isinstance(node.get("job"), str):
                    ids.add(node["job"])
                for value in node.get("jobs") or []:
                    if isinstance(value, str):
                        ids.add(value)
    if _table_exists(connection, "jobs"):
        existing = {row[0] for row in connection.execute("SELECT id FROM jobs")}
        ids = {value for value in ids if value in existing or value == run_id}
        if run_id in existing:
            ids.add(run_id)
    return ids


def _url_has_parameters(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"} or not hostname:
        return False
    query = parts.query
    if not query and "?" in parts.fragment:
        query = parts.fragment.split("?", 1)[1]
    return bool(query) and any(
        name for name, _value in parse_qsl(query, keep_blank_values=True))


def _export_candidates(connection: sqlite3.Connection, kind: str | None = None,
                       params_only: bool = False, job: str | None = None,
                       run: str | None = None) -> list[tuple[int, dict]]:
    if kind is not None and kind not in {"asset", "endpoint", "service", "finding_candidate"}:
        raise ValueError("invalid candidate kind")
    if job is not None:
        exists = (connection.execute("SELECT 1 FROM jobs WHERE id=?", (job,)).fetchone()
                  if _table_exists(connection, "jobs") else None)
        if exists is None:
            raise ValueError("unknown candidate job")
    run_jobs = _run_job_ids(connection, run) if run is not None else None
    if run_jobs is not None and not run_jobs:
        return []
    clauses = []
    params: list = []
    if kind is not None:
        clauses.append("kind = ?")
        params.append(kind)
    if job is not None:
        clauses.append("job = ?")
        params.append(job)
    if run_jobs is not None:
        clauses.append("job IN (" + ",".join("?" for _ in run_jobs) + ")")
        params.extend(sorted(run_jobs))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = connection.execute(
        f"SELECT rowid AS _rowid, * FROM candidates{where} ORDER BY rowid ASC", params).fetchall()
    pool = []
    for positional, row in enumerate(rows):
        rowid = row["_rowid"] if "_rowid" in row.keys() else positional + 1
        index = max(0, int(rowid) - 1) if isinstance(rowid, int) else positional
        candidate = _candidate_row(row)
        if params_only and not _url_has_parameters(candidate.get("value")):
            continue
        pool.append((index, candidate))
    return pool


def _write_sarif(output, pool, kind, params_only, job, run) -> None:
    rule_kinds = ("asset", "endpoint", "service", "finding_candidate")
    rules = [{
        "id": f"warden/{name}",
        "name": f"Warden{name.replace('_', ' ').title().replace(' ', '')}",
        "shortDescription": {"text": f"Warden {name.replace('_', ' ')} candidate"},
        "fullDescription": {"text": "Tool-observed candidate. Manual verification is required "
                                    "before treating this as a finding."},
        "defaultConfiguration": {"level": "note"},
    } for name in rule_kinds]
    results = []
    for index, candidate in pool:
        value = str(candidate.get("value", ""))
        tool = str(candidate.get("tool", ""))
        kind_name = str(candidate.get("kind", ""))
        message = f"{tool} observed {kind_name}: {value}. Manual verification is required."
        result = {
            "ruleId": f"warden/{kind_name}", "level": "note",
            "message": {"text": message},
            "partialFingerprints": {"wardenIdentity/v1": hashlib.sha256(
                f"{kind_name}\0{value}".encode()).hexdigest()},
            "properties": {
                "candidate_index": index, "tool": tool,
                "profile": candidate.get("profile", "unauth"),
                "kind": kind_name, "verified": bool(candidate.get("verified")),
                "proof": candidate.get("proof"), "job": candidate.get("job"),
                "signals": candidate.get("anomalies", []),
            },
        }
        if candidate.get("job") is None and run is not None:
            result["properties"]["run"] = run
        if value.startswith(URL_PREFIXES) and not any(
                character.isspace() or ord(character) < 32 for character in value):
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": value}}}]
        results.append(result)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Warden", "rules": rules}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}],
            "results": results,
            "properties": {
                "filters": {"kind": kind, "params_only": params_only, "job": job, "run": run},
                "manual_verification_required": True,
            },
        }],
    }
    json.dump(document, output, ensure_ascii=False, indent=2)
    output.write("\n")


def _write_candidate_html(output, pool, connection, archive: Path, kind, params_only, job, run) -> None:
    generated = time.strftime("%Y-%m-%d %H:%M:%S")
    rules = ", ".join(_targets(connection)) or "unrestricted"
    filters = {"kind": kind, "params_only": params_only, "job": job, "run": run}
    active = ", ".join(f"{key}={value}" for key, value in filters.items()
                       if value not in (None, False)) or "none"
    rows = []
    verified = 0
    for index, candidate in pool:
        if candidate.get("verified"):
            verified += 1
        value = html.escape(str(candidate["value"]))
        proof = html.escape(str(candidate.get("proof") or ""))
        anomalies = html.escape(", ".join(str(item) for item in candidate.get("anomalies", [])))
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"value\">{}</td>"
            "<td>{}</td><td>{}</td><td>{}</td></tr>".format(
                index, html.escape(str(candidate.get("tool", ""))),
                html.escape(str(candidate.get("profile", "unauth"))),
                html.escape(str(candidate.get("kind", ""))), value, anomalies,
                "yes" if candidate.get("verified") else "no", proof))
    try:
        dropped = int(connection.execute("SELECT COALESCE(SUM(dropped),0) FROM jobs").fetchone()[0])
    except sqlite3.Error:
        dropped = 0
    jobs_count = _safe_count(connection, "jobs") or 0
    css = (
        "body{margin:0;background:#f6f7f9;color:#1c2430;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}"
        "header{padding:28px 32px;background:#101820;color:#eef3f8}"
        "header h1{margin:0 0 6px;font-size:22px;letter-spacing:.04em}"
        "header p{margin:0;color:#9fb0c2;font-size:13px}"
        "main{padding:22px 32px;display:grid;gap:18px}"
        ".cards{display:flex;flex-wrap:wrap;gap:12px}"
        ".card{background:#fff;border:1px solid #dbe1e8;border-radius:8px;padding:12px 16px;min-width:120px}"
        ".card b{display:block;font-size:22px}.card span{color:#5d6b7a;font-size:12px}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dbe1e8;border-radius:8px;overflow:hidden}"
        "th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #edf0f4;vertical-align:top;font-size:13px}"
        "th{background:#f0f3f7;color:#48586a;text-transform:uppercase;font-size:11px;letter-spacing:.06em}"
        "td.value{word-break:break-all;font-family:ui-monospace,Menlo,Consolas,monospace}"
        "footer{padding:0 32px 28px;color:#5d6b7a;font-size:12px}"
        "tr:last-child td{border-bottom:0}"
    )
    output.write(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>Warden candidate report</title><style>" + css + "</style></head><body>"
        "<header><h1>Warden candidate report</h1>"
        f"<p>Generated {html.escape(generated)}. Archive: {html.escape(archive.name)}. "
        f"Scope: {html.escape(rules)}. Candidates require manual verification.</p></header><main>"
        "<div class=\"cards\">"
        f"<div class=\"card\"><b>{len(pool)}</b><span>candidates</span></div>"
        f"<div class=\"card\"><b>{verified}</b><span>operator verified</span></div>"
        f"<div class=\"card\"><b>{dropped}</b><span>dropped</span></div>"
        f"<div class=\"card\"><b>{jobs_count}</b><span>jobs in archive</span></div>"
        "</div><p style=\"color:#5d6b7a;font-size:12px\">Filters: " + html.escape(active) + "</p>"
        "<table><thead><tr><th>#</th><th>tool</th><th>profile</th><th>kind</th><th>candidate</th>"
        "<th>signals</th><th>verified</th><th>proof</th></tr></thead><tbody>"
        + ("".join(rows) or "<tr><td colspan=\"8\">No candidates match these filters.</td></tr>")
        + "</tbody></table></main><footer>Warden never promotes tool output to a verified finding "
        "automatically. This report contains no scripts and no external resources.</footer>"
        "</body></html>\n")


def export_archive(archive, destination, format_name: str, kind: str | None = None,
                   params_only: bool = False, job: str | None = None,
                   run: str | None = None, force: bool = False) -> dict:
    if format_name not in {"ndjson", "csv", "markdown", "html", "sarif"}:
        raise ValueError("export format must be ndjson, csv, markdown, html or sarif")
    resolved = resolve_archive(archive)
    requested = Path(destination).expanduser()
    if requested.is_symlink():
        raise ValueError("export destination must not be a symlink")
    target = requested.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and not force:
        raise ValueError("export destination already exists")
    with closing(open_archive_ro(resolved)) as connection:
        pool = _export_candidates(connection, kind=kind, params_only=params_only,
                                  job=job, run=run)
        descriptor, temporary = tempfile.mkstemp(prefix=".warden-export-",
                                                 suffix=target.suffix, dir=target.parent)
        temp_path = Path(temporary)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as output:
                if format_name == "ndjson":
                    for _index, candidate in pool:
                        output.write(json.dumps(candidate, ensure_ascii=False) + "\n")
                elif format_name == "csv":
                    writer = csv.writer(output)
                    writer.writerow(["job", "tool", "profile", "kind", "value",
                                     "anomalies", "verified", "proof"])
                    for _index, candidate in pool:
                        value = str(candidate["value"])
                        if value.lstrip().startswith(("=", "+", "-", "@")):
                            value = "'" + value
                        proof = str(candidate.get("proof") or "")
                        if proof.lstrip().startswith(("=", "+", "-", "@")):
                            proof = "'" + proof
                        writer.writerow([
                            candidate["job"], candidate["tool"], candidate.get("profile", "unauth"),
                            candidate["kind"], value,
                            ",".join(str(item) for item in candidate.get("anomalies", [])),
                            str(bool(candidate["verified"])).lower(), proof,
                        ])
                elif format_name == "markdown":
                    output.write("# Warden candidate export\n\nAll entries require manual verification.\n\n")
                    output.write("| Tool | Profile | Kind | Candidate | SSWLR | Verified |\n|---|---|---|---|---|---|\n")
                    for _index, candidate in pool:
                        value = html.escape(str(candidate["value"])).replace("|", "\\|").replace("\n", " ")
                        anomaly_text = ", ".join(str(item) for item in candidate.get("anomalies", []))
                        output.write(
                            f"| {candidate['tool']} | {candidate.get('profile', 'unauth')} | "
                            f"{candidate['kind']} | {value} | {anomaly_text} | "
                            f"{bool(candidate['verified'])} |\n")
                elif format_name == "sarif":
                    _write_sarif(output, pool, kind, params_only, job, run)
                else:
                    _write_candidate_html(output, pool, connection, resolved,
                                          kind, params_only, job, run)
            try:
                temp_path.chmod(0o600)
            except OSError:
                pass
            os.replace(temp_path, target)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
    return {
        "archive": str(resolved),
        "path": str(target),
        "format": format_name,
        "candidates": len(pool),
        "filters": {"kind": kind, "params_only": params_only, "job": job,
                    **({"run": run} if run is not None else {})},
    }


def prune_archives(root, keep: int, dry_run: bool = False) -> dict:
    if type(keep) is not int or keep < 1:
        raise ValueError("keep must be a positive integer")
    root = Path(root).expanduser()
    if not root.is_dir():
        raise ValueError(f"results directory does not exist: {root}")
    files = []
    for path in root.rglob("*.sqlite"):
        if path.is_symlink():
            continue
        try:
            info = path.stat()
        except OSError:
            continue
        if not path.is_file():
            continue
        files.append((info.st_mtime, path))
    files.sort(key=lambda pair: (pair[0], pair[1].name), reverse=True)
    keep_paths = {path for _mtime, path in files[:keep]}
    current = {path for _mtime, path in files if path.name == "current.sqlite"}
    keep_paths |= current
    delete_paths = [path for _mtime, path in files if path not in keep_paths]
    removed = []
    freed = 0
    for archive in delete_paths:
        related = [archive]
        for suffix in ("-wal", "-shm"):
            related.append(Path(str(archive) + suffix))
        related.append(archive.with_name(f"{archive.stem}.manifest.json"))
        related.append(archive.with_name(f"{archive.stem}.report.html"))
        for item in related:
            try:
                if item.is_symlink() or not item.is_file():
                    continue
                size = item.stat().st_size
            except OSError:
                continue
            freed += size
            if not dry_run:
                try:
                    item.unlink()
                except OSError:
                    continue
            removed.append(str(item.relative_to(root)))
    return {
        "root": str(root.resolve()),
        "keep": keep,
        "dry_run": bool(dry_run),
        "kept": sorted(str(path.relative_to(root)) for path in keep_paths),
        "deleted": removed,
        "freed_bytes": freed,
    }


def _viewer_template() -> str:
    return r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'">
<title>__TITLE__</title>
<style>
:root{color-scheme:light;--bg:#f4f6f8;--panel:#fff;--ink:#19232f;--muted:#5c6b7a;--line:#dce3ea;--brand:#16324a;--accent:#0b6b63}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
header{background:var(--brand);color:#eef5fb;padding:18px 24px}header h1{margin:0 0 4px;font-size:20px}header p{margin:0;color:#a9bdd0;font-size:12px}
main{padding:18px 24px;max-width:1500px;margin:0 auto}.cards{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:110px}.card b{display:block;font-size:19px}.card span{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0}.tabs button{border:1px solid var(--line);background:var(--panel);padding:6px 11px;border-radius:7px;cursor:pointer;color:var(--ink)}
.tabs button.active{background:var(--brand);color:#fff;border-color:var(--brand)}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}
.controls input,.controls select{padding:6px 8px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--ink)}
.controls button{padding:6px 11px;border:1px solid var(--line);border-radius:6px;background:#fff;cursor:pointer}
.hidden{display:none!important}.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef2f5;vertical-align:top;word-break:break-word}
th{background:#eef3f7;color:#425466;text-transform:uppercase;font-size:10px;letter-spacing:.05em;position:sticky;top:0}
td.mono{font-family:ui-monospace,Menlo,Consolas,monospace}.muted{color:var(--muted);font-size:12px}
.pager{display:flex;gap:8px;align-items:center;margin:10px 0}.pager button{padding:5px 10px;border:1px solid var(--line);border-radius:6px;background:#fff;cursor:pointer}
.js-layout{display:grid;grid-template-columns:minmax(220px,320px) 1fr;gap:12px}.js-list{display:grid;gap:6px;align-content:start}
.js-list button{text-align:left;padding:8px;border:1px solid var(--line);border-radius:7px;background:#fff;cursor:pointer}.js-list button.active{border-color:var(--accent);box-shadow:inset 3px 0 0 var(--accent)}
pre{background:#0f1a24;color:#dce8f2;padding:12px;border-radius:7px;overflow:auto;max-height:65vh;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
.file-buttons{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}.file-buttons button{padding:5px 9px;border:1px solid var(--line);border-radius:6px;background:#fff;cursor:pointer;font-size:12px}.file-buttons button.active{background:var(--accent);color:#fff;border-color:var(--accent)}
#status{margin:8px 0;color:#9a3b1a;font-size:12px;min-height:18px}.pill{display:inline-block;padding:1px 6px;border-radius:10px;background:#e7f2f0;color:#0b6b63;font-size:11px;margin:0 4px 4px 0}
@media(max-width:800px){.js-layout{grid-template-columns:1fr}main{padding:12px}}
</style>
</head>
<body>
<header><h1>Warden offline results viewer</h1><p id="archiveMeta">Read-only archive viewer — no daemon connection.</p></header>
<main>
<div class="cards" id="cards"></div>
<div id="scopeLine" class="muted"></div>
<div class="tabs" id="tabs">
<button data-tab="jobs">Jobs</button><button data-tab="candidates">Candidates</button>
<button data-tab="endpoints">Endpoints</button><button data-tab="findings">Findings</button>
<button data-tab="runs">Runs</button><button data-tab="jsreports">JS reports</button>
</div>
<div class="controls" id="controls">
<input id="q" placeholder="Search this view" style="min-width:230px">
<select id="kindFilter" class="hidden"><option value="">All kinds</option><option value="asset">asset</option><option value="endpoint">endpoint</option><option value="service">service</option><option value="finding_candidate">finding_candidate</option></select>
<select id="stateFilter" class="hidden"><option value="">All states</option><option value="queued">queued</option><option value="running">running</option><option value="succeeded">succeeded</option><option value="failed">failed</option><option value="cancelled">cancelled</option><option value="timeout">timeout</option></select>
<input id="toolFilter" class="hidden" placeholder="Tool filter">
<button id="searchBtn">Search</button><button id="resetBtn">Reset</button>
</div>
<div id="status"></div>
<div id="tableWrap" class="panel"><div class="muted" style="padding:12px">Loading…</div></div>
<div id="jsWrap" class="hidden">
<div class="js-layout">
<div class="js-list" id="jsList"></div>
<div>
<div id="jsSummary" class="muted"></div>
<div class="file-buttons" id="jsFiles"></div>
<pre id="jsContent">Select a JS report.</pre>
</div>
</div>
</div>
<div class="pager hidden" id="pager"><button id="prevBtn">← Prev</button><span id="pageInfo"></span><button id="nextBtn">Next →</button></div>
</main>
<script>
const OFFLINE = __BOOTSTRAP__;
const STATIC = window.__WARDEN_STATIC_DATA__ || null;
const state = {tab:"jobs", offset:0, limit:100, q:"", kind:"", tool:"", stateFilter:"", summary:null, rows:[], total:0, jsId:null, jsReport:null, jsFiles:[], jsArtifacts:null, jsActiveFile:"report.json"};
const $ = (id) => document.getElementById(id);
function esc(value){return String(value ?? "").replace(/[&<>"']/g, (c)=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmt(value){if(value === null || value === undefined || value === "") return ""; if(typeof value === "number" && value > 1000000000) return new Date(value*1000).toISOString().replace(".000Z","Z"); if(typeof value === "object") return JSON.stringify(value); return String(value);}
async function getJSON(url){
  const options = OFFLINE.mode === "server" ? {headers: {"X-Warden-Token": OFFLINE.token}, cache: "no-store"} : {};
  const response = await fetch(url, options);
  if(!response.ok) throw new Error(await response.text());
  return response.json();
}
if(location.search.indexOf("token=") !== -1) history.replaceState(null, "", location.pathname + location.hash);
function setStatus(message){ $("status").textContent = message || ""; }
function counts(summary){
  const c = summary.counts || {};
  const labels = [["jobs","jobs"],["candidates","candidates"],["endpoints","endpoints"],["findings","findings"],["runs","runs"],["assets","assets"],["services","services"]];
  $("cards").innerHTML = labels.map(([key,label])=>"<div class='card'><b>"+esc(c[key] === null || c[key] === undefined ? "—" : c[key])+"</b><span>"+label+"</span></div>").join("");
  const scope = summary.targets && summary.targets.length ? summary.targets.join(", ") : "unrestricted / no targets recorded";
  const archive = summary.archive || {};
  $("scopeLine").textContent = "Archive: " + (archive.file || "") + " · Scope: " + scope + " · Read-only";
  $("archiveMeta").textContent = "Read-only offline archive" + (archive.file ? " · " + archive.file + " · " + (archive.bytes || 0) + " bytes" : "") + " — no daemon connection.";
}
async function loadSummary(){
  let summary;
  if(OFFLINE.mode === "static"){
    summary = {archive:STATIC.archive, counts:STATIC.counts, targets:STATIC.targets, js_reports:STATIC.js_reports.map((r)=>r.summary || r)};
  } else {
    summary = await getJSON("/api/offline/summary");
  }
  state.summary = summary;
  counts(summary);
  renderJsList(summary.js_reports || []);
}
function switchControls(){
  $("kindFilter").classList.toggle("hidden", state.tab !== "candidates");
  $("stateFilter").classList.toggle("hidden", state.tab !== "jobs" && state.tab !== "runs");
  $("toolFilter").classList.toggle("hidden", !["jobs","candidates","findings"].includes(state.tab));
  $("controls").classList.toggle("hidden", state.tab === "jsreports");
  $("tableWrap").classList.toggle("hidden", state.tab === "jsreports");
  $("jsWrap").classList.toggle("hidden", state.tab !== "jsreports");
  $("pager").classList.toggle("hidden", state.tab === "jsreports");
  for(const button of document.querySelectorAll("#tabs button")) button.classList.toggle("active", button.dataset.tab === state.tab);
}
function staticFiltered(table){
  const tableData = (STATIC.tables && STATIC.tables[table]) || {rows:[], total:0, truncated:false};
  const q = state.q.trim().toLowerCase();
  const rows = tableData.rows.filter((row)=>{
    if(q && !JSON.stringify(row).toLowerCase().includes(q)) return false;
    if(table === "candidates" && state.kind && (row.kind || "") !== state.kind) return false;
    if((table === "jobs" || table === "runs") && state.stateFilter && (row.state || "") !== state.stateFilter) return false;
    if(["jobs","candidates","findings"].includes(table) && state.tool && !String(row.tool || "").toLowerCase().includes(state.tool.toLowerCase())) return false;
    return true;
  });
  return rows;
}
async function loadTab(){
  switchControls();
  if(state.tab === "jsreports"){ setStatus(STATIC && STATIC.truncated ? "Static report rows may be capped; open the archive with 'warden results view' for full search." : ""); return; }
  setStatus("");
  try {
    let rows, total, truncated = false;
    if(OFFLINE.mode === "static"){
      const filtered = staticFiltered(state.tab);
      total = filtered.length;
      rows = filtered.slice(state.offset, state.offset + state.limit);
      const meta = (STATIC.truncated && STATIC.truncated[state.tab]) || false;
      truncated = meta;
    } else {
      const params = new URLSearchParams({table:state.tab, offset:String(state.offset), limit:String(state.limit), q:state.q, kind: state.tab === "candidates" ? state.kind : "", tool:["jobs","candidates","findings"].includes(state.tab) ? state.tool : "", state:(state.tab === "jobs" || state.tab === "runs") ? state.stateFilter : ""});
      const data = await getJSON("/api/offline/rows?" + params.toString());
      rows = data.rows; total = data.total;
    }
    state.rows = rows; state.total = total;
    renderTable(rows, total, truncated);
  } catch(error){ setStatus("Could not load rows: " + error.message); }
}
function cellValue(column, value){
  if(["started","ended","last_output"].includes(column)) return fmt(value);
  if(column === "summary" || column === "nodes" || column === "evidence") return JSON.stringify(value);
  if(column === "verified") return value ? "yes" : "no";
  return fmt(value);
}
function renderTable(rows, total, truncated){
  if(!rows.length){ $("tableWrap").innerHTML = "<div class='muted' style='padding:12px'>No rows match the current filters.</div>"; }
  else {
    const columns = Object.keys(rows[0]);
    const shown = columns.filter((column)=>column !== "raw" && column !== "evidence" && column !== "nodes");
    let html = "<table><thead><tr>" + shown.map((column)=>"<th>"+esc(column)+"</th>").join("") + "</tr></thead><tbody>";
    for(const row of rows){
      html += "<tr>" + shown.map((column)=>{
        const text = cellValue(column, row[column]);
        const mono = ["id","job","value","target","url","proof","snippet","line"].includes(column) ? " class='mono'" : "";
        return "<td"+mono+">" + esc(text) + "</td>";
      }).join("") + "</tr>";
    }
    html += "</tbody></table>";
    $("tableWrap").innerHTML = html;
  }
  const note = truncated ? " · static report shows a capped subset of this table; use the offline server for full paging" : "";
  $("pageInfo").textContent = total ? ("Showing " + (state.offset + 1) + "–" + (state.offset + rows.length) + " of " + total + note) : "0 rows" + note;
  $("prevBtn").disabled = state.offset <= 0;
  $("nextBtn").disabled = state.offset + rows.length >= total;
  $("pager").classList.toggle("hidden", state.tab === "jsreports");
}
function renderJsList(reports){
  const list = $("jsList");
  if(!reports.length){ list.innerHTML = "<div class='muted'>No JS analysis reports found for this archive scope.</div>"; return; }
  list.innerHTML = reports.map((report)=>{
    const c = report.counts || {};
    return "<button data-id='"+esc(report.id)+"'>" + esc(report.target || report.id) + "<br><span class='muted'>" + esc(report.generated_at || "") + " · endpoints " + esc(c.endpoints ?? report.endpoints ?? 0) + " · secrets " + esc(c.secrets_known_regex ?? report.secrets ?? 0) + " · " + esc((report.capture && report.capture.mode) || "http") + "</span></button>";
  }).join("");
  for(const button of list.querySelectorAll("button")) button.onclick = ()=>openJsReport(button.dataset.id);
  if(reports.length){ openJsReport(reports[0].id); }
}
async function openJsReport(id){
  state.jsId = id; state.jsActiveFile = "report.json";
  for(const button of $("jsList").querySelectorAll("button")) button.classList.toggle("active", button.dataset.id === id);
  try {
    if(OFFLINE.mode === "static"){
      const detail = (STATIC.js_reports || []).find((row)=>row.id === id);
      if(!detail){ setStatus("JS report not embedded."); return; }
      state.jsReport = detail.report || {};
      state.jsFiles = detail.files || [];
      state.jsArtifacts = detail.artifacts || [];
    } else {
      const detail = await getJSON("/api/offline/js-report?id=" + encodeURIComponent(id));
      state.jsReport = detail.report || {};
      state.jsFiles = detail.files || [];
      state.jsArtifacts = null;
    }
    const report = state.jsReport;
    const c = report.counts || {};
    const fw = (report.frameworks || []).map((row)=>row.name || row).join(", ");
    $("jsSummary").innerHTML = "<b>" + esc(report.target || id) + "</b> · generated " + esc(report.generated_at || "") + " · capture " + esc((report.capture && report.capture.mode) || "http") + "<br>"
      + "assets " + esc(c.assets ?? (report.assets || []).length) + " · endpoints " + esc(c.endpoints ?? (report.endpoints || []).length) + " · secrets " + esc(c.secrets_known_regex ?? 0) + " known/" + esc(c.secrets_high_entropy ?? 0) + " entropy · routes " + esc(c.routes ?? 0)
      + (fw ? "<br>Frameworks: " + esc(fw) : "");
    const files = [{path:"report.json", role:"report", kind:"report", bytes:0, url:"", original_source:""}, ...state.jsFiles.filter((row)=>row.path !== "report.json")];
    $("jsFiles").innerHTML = files.map((row)=>{
      const label = row.role === "report" ? "report.json" : (row.role + " · " + row.kind + (row.original_source ? " · " + row.original_source : "") + " · " + row.path);
      return "<button data-file='"+esc(row.path)+"'>" + esc(label) + "</button>";
    }).join("");
    for(const button of $("jsFiles").querySelectorAll("button")) button.onclick = ()=>showJsFile(button.dataset.file);
    showJsFile("report.json");
  } catch(error){ setStatus("Could not load JS report: " + error.message); }
}
async function showJsFile(file){
  state.jsActiveFile = file;
  for(const button of $("jsFiles").querySelectorAll("button")) button.classList.toggle("active", button.dataset.file === file);
  try {
    let text = "";
    if(file === "report.json"){
      text = JSON.stringify(state.jsReport || {}, null, 2);
    } else if(OFFLINE.mode === "static"){
      const artifact = (state.jsArtifacts || []).find((row)=>row.path === file);
      if(!artifact){ text = "Artifact not embedded in the static report (open the archive in the offline server, or use the archive's artifacts directory)."; }
      else if(artifact.content === null || artifact.content === undefined){ text = artifact.embedded === false ? "Artifact content omitted from the static report to keep its size bounded." : "Artifact content unavailable."; }
      else { text = artifact.content + (artifact.truncated ? "\n\n[truncated in static report]" : ""); }
    } else {
      const data = await getJSON("/api/offline/artifact?id=" + encodeURIComponent(state.jsId) + "&file=" + encodeURIComponent(file));
      text = data.content + (data.truncated ? "\n\n[truncated]" : "");
    }
    $("jsContent").textContent = text;
  } catch(error){ $("jsContent").textContent = "Could not load file: " + error.message; }
}
function resetPaging(){ state.offset = 0; }
for(const button of document.querySelectorAll("#tabs button")){
  button.onclick = ()=>{ state.tab = button.dataset.tab; resetPaging(); setStatus(""); loadTab(); };
}
$("searchBtn").onclick = ()=>{ state.q = $("q").value; state.kind = $("kindFilter").value; state.stateFilter = $("stateFilter").value; state.tool = $("toolFilter").value; resetPaging(); loadTab(); };
$("q").addEventListener("keydown", (event)=>{ if(event.key === "Enter") $("searchBtn").click(); });
$("kindFilter").onchange = ()=>$("searchBtn").click();
$("stateFilter").onchange = ()=>$("searchBtn").click();
$("resetBtn").onclick = ()=>{ $("q").value=""; $("kindFilter").value=""; $("stateFilter").value=""; $("toolFilter").value=""; state.q=state.kind=state.stateFilter=state.tool=""; resetPaging(); loadTab(); };
$("prevBtn").onclick = ()=>{ state.offset = Math.max(0, state.offset - state.limit); loadTab(); };
$("nextBtn").onclick = ()=>{ state.offset += state.limit; loadTab(); };
(async ()=>{
  try { await loadSummary(); state.tab = "jobs"; await loadTab(); }
  catch(error){ setStatus("Offline viewer failed to start: " + error.message); }
})();
</script>
</body>
</html>
"""


def render_viewer_html(static_data: dict | None = None, *, mode: str = "static",
                       token: str = "", archive_name: str = "") -> str:
    bootstrap = {"mode": mode}
    if mode == "server":
        bootstrap["token"] = token
        bootstrap["archive_name"] = archive_name
    else:
        bootstrap["archive_name"] = ((static_data or {}).get("archive") or {}).get("file", "")
    embedded = ""
    if mode == "static" and static_data is not None:
        payload = json.dumps(static_data, ensure_ascii=False).replace("</", "<\\/")
        embedded = "\n<script>window.__WARDEN_STATIC_DATA__ = " + payload + ";</script>"
    page = _viewer_template()
    page = page.replace("__TITLE__", html.escape("Warden offline results" + (f" — {archive_name}" if archive_name else "")))
    page = page.replace("__BOOTSTRAP__", json.dumps(bootstrap, ensure_ascii=False).replace("</", "<\\/"))
    if embedded:
        page = page.replace("</head>", embedded + "\n</head>")
    return page


class OfflineViewer:
    """Loopback-only read-only HTTP server over one SQLite archive."""

    def __init__(self, archive, host: str = "127.0.0.1", port: int = 0,
                 data_root=None, token: str | None = None, allowed_hosts=None,
                 auth_file=None):
        from .console_security import allowed_host_set

        if host not in LOOPBACK_HOSTS:
            raise ValueError("offline viewer binds loopback hosts only")
        self.archive = resolve_archive(archive)
        self.host = host
        self.port = int(port)
        self.data_root = data_root
        self.token = token or os.urandom(24).hex()
        self.allowed_hosts = allowed_host_set(allowed_hosts)
        self.auth_file = (Path(auth_file) if auth_file is not None
                          else self.archive.parent / "web.url")
        self.httpd: ThreadingHTTPServer | None = None
        self.base_url = ""
        self.url = ""
        self._cache_lock = threading.Lock()
        self._js_cache: list[dict] | None = None

    def js_reports(self) -> list[dict]:
        with self._cache_lock:
            if self._js_cache is None:
                with closing(open_archive_ro(self.archive)) as connection:
                    self._js_cache = scan_js_reports(self.data_root, connection)
            return list(self._js_cache)

    def summary(self) -> dict:
        with closing(open_archive_ro(self.archive)) as connection:
            meta = _archive_meta(connection, self.archive)
            counts = _archive_counts(connection)
            targets = _targets(connection)
        return {
            "archive": meta,
            "generated_at": _iso(time.time()),
            "readonly": True,
            "counts": counts,
            "targets": targets,
            "js_reports": [_public_report_summary(item) for item in self.js_reports()],
        }

    def js_report(self, report_id: str) -> dict:
        item = next((row for row in self.js_reports() if row["id"] == report_id), None)
        if item is None:
            raise ValueError("unknown JS report")
        report_path: Path = item["_path"]
        report = _load_report(report_path)
        return {"id": report_id, "summary": _public_report_summary(item),
                "report": report, "files": _artifact_files(report_path, report)}

    def artifact(self, report_id: str, file_name: str) -> dict:
        item = next((row for row in self.js_reports() if row["id"] == report_id), None)
        if item is None:
            raise ValueError("unknown JS report")
        report_path: Path = item["_path"]
        report = _load_report(report_path)
        allowed = _artifact_paths(report_path, report)
        meta = allowed.get(file_name)
        if meta is None:
            raise ValueError("artifact is not listed in this report")
        path: Path = meta["path"]
        raw = path.read_bytes()
        truncated = len(raw) > SERVER_ARTIFACT_LIMIT
        if truncated:
            raw = raw[:SERVER_ARTIFACT_LIMIT]
        return {"id": report_id, "file": file_name, "role": meta["role"],
                "bytes": len(raw), "truncated": truncated,
                "content": raw.decode("utf-8", "replace")}

    def start(self) -> str:
        viewer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "WardenOffline/1"

            def log_message(self, *_args):
                return

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                if content_type.startswith("text/html"):
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, payload: dict) -> None:
                self._send(status, (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"),
                           "application/json; charset=utf-8")

            def _authorized(self) -> bool:
                query = parse_qs(urlsplit(self.path).query)
                supplied = (query.get("token") or [None])[0]
                if supplied is None:
                    supplied = self.headers.get("X-Warden-Token")
                if not isinstance(supplied, str):
                    return False
                return hmac.compare_digest(supplied, viewer.token)

            def _host_ok(self) -> bool:
                from .console_security import host_header_allowed, single_host_header

                host = single_host_header(self.headers)
                return host_header_allowed(host, viewer.allowed_hosts, viewer.port)

            def do_GET(self):
                if not self._host_ok():
                    self._json(403, {"error": "forbidden: invalid Host header"})
                    return
                if not self._authorized():
                    self._json(403, {"error": "forbidden: valid viewer token required"})
                    return
                parsed = urlsplit(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)
                try:
                    if path in ("/", "/index.html"):
                        page = render_viewer_html(mode="server", token=viewer.token,
                                                  archive_name=viewer.archive.name)
                        self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
                        return
                    if path == "/api/offline/summary":
                        self._json(200, viewer.summary())
                        return
                    if path == "/api/offline/rows":
                        table = (query.get("table") or [""])[0]
                        if table not in TABLE_SPECS:
                            raise ValueError("unknown offline table")
                        limit = max(1, min(int((query.get("limit") or ["100"])[0]), MAX_ROWS))
                        offset = max(0, int((query.get("offset") or ["0"])[0]))
                        self._json(200, query_table(
                            viewer.archive, table,
                            q=(query.get("q") or [""])[0],
                            kind=(query.get("kind") or [None])[0] or None,
                            tool=(query.get("tool") or [None])[0] or None,
                            state=(query.get("state") or [None])[0] or None,
                            offset=offset, limit=limit))
                        return
                    if path == "/api/offline/js-report":
                        report_id = (query.get("id") or [""])[0]
                        self._json(200, viewer.js_report(report_id))
                        return
                    if path == "/api/offline/artifact":
                        report_id = (query.get("id") or [""])[0]
                        file_name = (query.get("file") or [""])[0]
                        self._json(200, viewer.artifact(report_id, file_name))
                        return
                    self._json(404, {"error": "not found"})
                except (ValueError, OSError) as exc:
                    self._json(400, {"error": str(exc)})
                except sqlite3.Error as exc:
                    self._json(500, {"error": f"archive read failed: {exc}"})

            def _read_only(self):
                if not self._host_ok():
                    self._json(403, {"error": "forbidden: invalid Host header"})
                    return
                self._json(405, {"error": "offline viewer is read-only"})

            do_POST = _read_only
            do_PUT = _read_only
            do_PATCH = _read_only
            do_DELETE = _read_only

        from .console_security import write_private_auth_file

        self.httpd = ThreadingHTTPServer((self.host, self.port), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        display_host = "[::1]" if self.host == "::1" else self.host
        self.base_url = f"http://{display_host}:{self.port}/"
        self.url = self.base_url + "?token=" + self.token
        try:
            write_private_auth_file(self.auth_file, self.url)
        except (OSError, ValueError):
            self.httpd.server_close()
            self.httpd = None
            raise
        return self.url

    def close(self) -> None:
        from .console_security import remove_private_auth_file

        remove_private_auth_file(self.auth_file, self.url)
        if self.httpd is not None:
            self.httpd.server_close()
            self.httpd = None


def serve_archive(archive, *, port: int = 0, host: str = "127.0.0.1",
                  open_browser: bool = False, data_root=None, allowed_hosts=None,
                  auth_file=None) -> None:
    viewer = OfflineViewer(archive, host=host, port=port, data_root=data_root,
                           allowed_hosts=allowed_hosts, auth_file=auth_file)
    url = viewer.start()
    print(viewer.base_url, flush=True)
    print(f"warden: authentication URL written to {viewer.auth_file} (mode 0600)",
          file=sys.stderr, flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    previous_term = None
    if threading.current_thread() is threading.main_thread():
        def _stop_on_term(_signum, _frame):
            raise KeyboardInterrupt
        previous_term = signal.signal(signal.SIGTERM, _stop_on_term)
    try:
        assert viewer.httpd is not None
        viewer.httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if previous_term is not None:
            signal.signal(signal.SIGTERM, previous_term)
        viewer.close()


__all__ = [
    "OfflineViewer", "archive_summary", "export_archive", "open_archive_ro",
    "prune_archives", "query_table", "render_viewer_html", "resolve_archive",
    "scan_js_reports", "serve_archive", "write_archive_sidecars",
]
