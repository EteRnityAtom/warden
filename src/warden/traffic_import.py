"""Import HTTP traffic captured by Burp Suite, Caido or HAR viewers.

This is an offline parser.  It never contacts a target or the daemon.  Use it
to turn captured authenticated/browser traffic into endpoint records that can
be reviewed, filtered, or fed to a normal Warden scope-gated workflow.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 50_000_000
MAX_RECORDS = 100_000
HTTP_URL = re.compile(r"^https?://", re.IGNORECASE)


def _clean_url(value) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not value or len(value) > 4096 or not HTTP_URL.match(value):
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return ""
    try:
        parts = urlsplit(value)
    except ValueError:
        return ""
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return ""
    return value


def _record(url, method=None, status=None, source="traffic") -> dict | None:
    url = _clean_url(url)
    if not url:
        return None
    method = str(method or "GET").strip().upper()[:16] or "GET"
    if not method.isalpha():
        method = "GET"
    row = {"type": "ENDPOINT", "method": method, "url": url, "source": source}
    if isinstance(status, int) and 100 <= status <= 999:
        row["status_code"] = status
    elif isinstance(status, str) and status.isdigit() and 100 <= int(status) <= 999:
        row["status_code"] = int(status)
    return row


def parse_burp_xml(text: str, source: str = "burp") -> list[dict]:
    root = ET.fromstring(text)
    records = []
    for item in root.iter("item"):
        url = item.findtext("url") or ""
        method = item.findtext("method")
        status = item.findtext("status")
        row = _record(url, method, status, source)
        if row:
            records.append(row)
    return records


def parse_har(data, source: str = "har") -> list[dict]:
    if isinstance(data, str):
        data = json.loads(data)
    entries = ((data.get("log") or {}).get("entries") or []) if isinstance(data, dict) else []
    records = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        row = _record(request.get("url"), request.get("method"), response.get("status"), source)
        if row:
            records.append(row)
    return records


def parse_caido(data, source: str = "caido") -> list[dict]:
    if isinstance(data, str):
        stripped = data.strip()
        if not stripped:
            return []
        if stripped.startswith(("[", "{")):
            data = json.loads(stripped)
        else:
            data = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    items = data
    if isinstance(data, dict):
        items = data.get("requests") or data.get("items") or data.get("data") or [data]
    if not isinstance(items, list):
        return []
    records = []
    for item in items:
        if not isinstance(item, dict):
            continue
        request = item.get("request") if isinstance(item.get("request"), dict) else {}
        response = item.get("response") if isinstance(item.get("response"), dict) else {}
        url = item.get("url") or request.get("url") or item.get("uri")
        if not url and item.get("host"):
            scheme = (item.get("scheme") or item.get("protocol")
                      or ("https" if item.get("is_tls") else "http"))
            port = item.get("port")
            host = str(item["host"])
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            netloc = host
            if isinstance(port, int) and 0 < port <= 65535:
                number = port
            elif isinstance(port, str) and port.isdigit():
                number = int(port)
            else:
                number = 0
            default_port = 443 if str(scheme).lower() in {"https", "wss"} else 80
            if number and number != default_port and 1 <= number <= 65535:
                netloc += f":{number}"
            path = item.get("path") or item.get("requestPath") or "/"
            query = item.get("query")
            if isinstance(query, str) and query and "?" not in path:
                path += "?" + query
            url = f"{scheme}://{netloc}{path}"
        method = item.get("method") or request.get("method")
        status = (item.get("status") or item.get("statusCode")
                  or response.get("statusCode") or response.get("status_code"))
        row = _record(url, method, status, source)
        if row:
            records.append(row)
    return records


def detect_format(text: str, filename: str = "") -> str:
    name = filename.lower()
    stripped = text.lstrip()
    if name.endswith((".xml", ".burp")) or stripped.startswith("<"):
        return "burp"
    if name.endswith(".har"):
        return "har"
    try:
        data = json.loads(stripped) if stripped.startswith(("[", "{")) else None
    except ValueError:
        data = None
    if isinstance(data, dict) and "log" in data:
        return "har"
    if name.endswith(".caido"):
        return "caido"
    if isinstance(data, dict) and ("requests" in data or "items" in data):
        return "caido"
    if isinstance(data, list) and any(isinstance(item, dict) and "request" in item for item in data):
        return "caido"
    return "caido"


def load_traffic(path, fmt: str = "auto", limit: int | None = None) -> list[dict]:
    from pathlib import Path

    declared = str(fmt).lower()
    if declared not in {"auto", "burp", "caido", "har"}:
        raise ValueError("format must be auto, burp, caido or har")
    file_path = Path(path)
    if file_path.is_symlink():
        raise ValueError("traffic import path must not be a symlink")
    with file_path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("traffic file exceeds 50 MB")
    text = raw.decode("utf-8-sig", "replace")
    kind = detect_format(text, str(file_path)) if declared == "auto" else declared
    try:
        if kind == "burp":
            records = parse_burp_xml(text)
        elif kind == "har":
            records = parse_har(text)
        else:
            records = parse_caido(text)
    except (ValueError, ET.ParseError, TypeError) as exc:
        raise ValueError(f"could not parse {kind} traffic: {type(exc).__name__}") from exc
    unique, seen = [], set()
    for row in records[:MAX_RECORDS]:
        key = (row["method"], row["url"], row.get("status_code"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
        if limit is not None and len(unique) >= limit:
            break
    return unique


def import_traffic_archive(rows: list[dict], archive_path, *, target: str = "imported-traffic") -> dict:
    """Append imported traffic to a Warden results archive (creating it if needed)."""
    import hashlib
    import sqlite3
    import time

    path = Path(archive_path).expanduser()
    if path.is_symlink():
        raise ValueError("archive path must not be a symlink")
    if path.exists() and not path.is_file():
        raise ValueError("archive path must be a regular file")
    path.parent.mkdir(parents=True, exist_ok=True)
    new_archive = not path.exists()
    job_id = "traffic-" + hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]
    now = time.time()
    connection = sqlite3.connect(str(path))
    try:
        if new_archive:
            from .store.model import SCHEMA, TOOL_COVERAGE_SCHEMA

            connection.executescript(SCHEMA + TOOL_COVERAGE_SCHEMA + ";")
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"jobs", "candidates", "endpoints"} <= tables:
            raise ValueError("target file is not a Warden results archive")
        added = skipped = 0
        with connection:
            connection.execute(
                "INSERT OR IGNORE INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (job_id, "import-traffic", str(target)[:256], "unauth", "succeeded",
                 now, now, now, 0, len(rows), 0, 0, 1, 0, 0.0, "", "", ""))
            existing = {(row[0], row[1]) for row in connection.execute(
                "SELECT value, raw FROM candidates WHERE job=? AND kind='endpoint'", (job_id,))}
            for row in rows:
                url = _clean_url(row.get("url"))
                if not url:
                    skipped += 1
                    continue
                method = str(row.get("method") or "GET").upper()[:16]
                status = row.get("status_code")
                raw = json.dumps({"method": method, "status_code": status,
                                  "source": row.get("source", "traffic")},
                                 sort_keys=True, separators=(",", ":"))
                if (url, raw) in existing:
                    skipped += 1
                    continue
                evidence = json.dumps({"method": method, "status_code": status,
                                       "source": row.get("source", "traffic")},
                                      sort_keys=True, separators=(",", ":"))
                connection.execute(
                    "INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (job_id, "import-traffic", "unauth", "endpoint", url, raw,
                     "[]", 0, None, evidence))
                connection.execute("INSERT OR IGNORE INTO endpoints VALUES(?)", (url,))
                existing.add((url, raw))
                added += 1
            connection.execute(
                "UPDATE jobs SET candidates=(SELECT COUNT(*) FROM candidates WHERE job=?) WHERE id=?",
                (job_id, job_id))
        return {"archive": str(path.resolve()), "job": job_id, "added": added,
                "skipped": skipped, "created": new_archive}
    except sqlite3.Error as exc:
        raise ValueError(f"archive import failed: {exc}") from exc
    finally:
        connection.close()


def replay_traffic(records: list[dict], allowed_domains, *, exact_only: bool = True,
                   rate: int = 1, limit: int = 20, timeout: int = 5) -> list[dict]:
    """Replay GET records through the scope-gated HTTP client; no bodies stored."""
    import time

    from .js_analysis_bridge import Scanner

    domains = [str(domain).strip().lower().lstrip("*.") for domain in (allowed_domains or [])
               if str(domain).strip()]
    if not domains:
        raise ValueError("replay requires at least one --allow-domain")
    if not isinstance(rate, int) or not 1 <= rate <= 100:
        raise ValueError("replay rate must be from 1 to 100")
    if not 1 <= limit <= 50 or not 1 <= timeout <= 120:
        raise ValueError("replay limit must be 1 to 50 and timeout 1 to 120")
    selected = records[:limit]
    if not selected:
        return []
    scanner = Scanner(target=selected[0]["url"], allow_domains=domains, exact_only=exact_only,
                      output_dir=Path("."), request_timeout=timeout)
    results = []
    sent = 0
    for row in selected:
        url = _clean_url(row.get("url"))
        method = str(row.get("method") or "GET").upper()
        base = {"type": "REPLAY", "url": url, "method": method}
        if method != "GET":
            results.append({**base, "skipped": "only GET is replayed"})
            continue
        if not url or not scanner.allowed(url):
            results.append({**base, "skipped": "outside allowed scope"})
            continue
        if sent:
            time.sleep(1.0 / rate)
        sent += 1
        result = scanner._fetch(url)
        results.append({**base, "status": result.status, "bytes": len(result.body),
                        "content_type": result.content_type,
                        "error": result.error or None})
    return results


__all__ = ["detect_format", "import_traffic_archive", "load_traffic", "parse_burp_xml",
           "parse_caido", "parse_har", "replay_traffic"]
