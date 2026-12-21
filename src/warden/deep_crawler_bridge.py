"""Run deep-crawler-go and translate its files into Warden candidate records.

Custom tool paths are deliberately explicit.  Warden does not copy the
crawler's source into this project; it runs the user's reviewed local binary
and parses the artifacts the crawler already writes.  The bridge keeps stdout
strictly line-delimited JSON so the normal Warden parser, scope gate and
candidate store remain the only path into a workspace.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

# The crawler's entropy scanner is a catch-all with no signature or severity;
# its hits stay in the artifact for manual review instead of flooding the
# finding queue and hiding typed signatures.
GENERIC_SECRET_TYPES = {"high_entropy_string"}


def find_binary() -> str | None:
    override = os.environ.get("WARDEN_DEEP_CRAWLER", "").strip()
    if override:
        path = Path(override).expanduser()
        if path.is_file():
            return str(path)
    candidates = []
    try:
        from .environment import managed_bin

        candidates.append(managed_bin() / "deep_crawler")
    except Exception:  # noqa: BLE001 - standalone bridge can run without the package
        pass
    found = shutil.which("deep_crawler")
    if found:
        return found
    candidates.extend((
        Path.home() / ".local" / "share" / "warden" / "bin" / "deep_crawler",
        Path.home() / "deep-crawler-go" / "deep_crawler",
    ))
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
    return None


def latest(directory: Path, prefix: str, suffix: str) -> Path | None:
    matches = sorted(directory.rglob(f"{prefix}_*.{suffix}"),
                     key=lambda path: path.stat().st_mtime_ns, reverse=True)
    return matches[0] if matches else None


def text_lines(path: Path | None) -> list[str]:
    if path is None:
        return []
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    values = []
    for line in content.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "//")):
            continue
        if len(value) <= 131_072:
            values.append(value)
    return values


def json_artifact(path: Path | None):
    """Read one native JSON artifact, returning None when it is absent or bad."""
    if path is None:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def bounded_text(value, limit: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit]


def _location_url(value) -> str:
    if isinstance(value, str):
        return value if value.startswith(("http://", "https://")) else ""
    if isinstance(value, dict):
        for key in ("url", "source"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.startswith(("http://", "https://")):
                return candidate
    return ""


def secret_findings(path: Path | None, limit: int | None = None) -> list[dict]:
    """Turn the crawler's secret hits into findings that carry no secret value."""
    items = json_artifact(path)
    if not isinstance(items, list):
        items = []
    records = []
    generic = 0
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("type"), str):
            continue
        if item["type"] in GENERIC_SECRET_TYPES:
            generic += 1
            continue
        # The crawler records the page under locations[], not item["url"].
        places = [item] + [place for place in item.get("locations") or [] if isinstance(place, dict)]
        url = next((place["url"] for place in places
                    if isinstance(place.get("url"), str)
                    and place["url"].startswith(("http://", "https://"))), "")
        if not url:
            continue
        digest = hashlib.sha256(str(item.get("value", "")).encode()).hexdigest()[:12]
        records.append({
            "type": "FINDING", "url": url[:131_072], "name": item["type"],
            "severity": str(item.get("severity", "unknown"))[:40],
            "rule": f"deep-crawler:{item['type']}:{digest}",
            "source": "deep-crawler-go",
        })
        if limit is not None and len(records) >= limit:
            break
    if generic:
        print(f"deep-crawler: {generic} generic high-entropy hit(s) stay in the "
              "artifact and are not emitted as findings", file=sys.stderr)
    return records


def form_records(path: Path | None, limit: int | None = None) -> list[dict]:
    """Translate discovered HTML forms into records with action, method and inputs."""
    data = json_artifact(path)
    if not isinstance(data, list):
        return []
    records = []
    seen = set()
    for item in data:
        if not isinstance(item, dict) or not isinstance(item.get("form"), dict):
            continue
        page = item.get("source")
        if not isinstance(page, str) or not page.startswith(("http://", "https://")):
            continue
        form = item["form"]
        raw_action = form.get("action") if isinstance(form.get("action"), str) else ""
        try:
            action_url = urljoin(page, raw_action) if raw_action.strip() else page
            parts = urlsplit(action_url)
        except ValueError:
            parts = urlsplit(page)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            parts = urlsplit(page)
        action_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                 parts.query, ""))[:131_072]
        method = bounded_text(form.get("method"), 16).upper() or "GET"
        raw_inputs = form.get("inputs")
        inputs = ([value.strip()[:128] for value in raw_inputs
                   if isinstance(value, str) and value.strip()][:200]
                  if isinstance(raw_inputs, list) else [])
        key = (action_url, method, tuple(inputs), page)
        if key in seen:
            continue
        seen.add(key)
        records.append({
            "type": "FORM", "url": action_url, "found_on": page[:131_072],
            "action": raw_action[:1024], "method": method, "inputs": inputs,
            "source": "deep-crawler-go",
        })
        if limit is not None and len(records) >= limit:
            break
    return records


def technology_records(path: Path | None, target: str,
                       limit: int | None = None) -> list[dict]:
    """Translate the native host-to-technologies map into endpoint records."""
    data = json_artifact(path)
    if not isinstance(data, dict):
        return []
    try:
        target_scheme = urlsplit(target).scheme
    except ValueError:
        target_scheme = "https"
    scheme = target_scheme if target_scheme in {"http", "https"} else "https"
    records = []
    for host, values in data.items():
        if not isinstance(host, str) or not host.strip() or not isinstance(values, list):
            continue
        technologies = [bounded_text(value, 200) for value in values
                        if isinstance(value, str) and value.strip()][:200]
        if not technologies:
            continue
        host = host.strip()
        if "://" in host:
            try:
                parts = urlsplit(host)
            except ValueError:
                continue
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                continue
            url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        else:
            try:
                parts = urlsplit("//" + host)
                if not parts.hostname or parts.path:
                    continue
                _ = parts.port
            except ValueError:
                continue
            url = urlunsplit((scheme, parts.netloc, "/", "", ""))
        records.append({"type": "TECHNOLOGY", "url": url[:131_072],
                        "technologies": technologies, "source": "deep-crawler-go"})
        if limit is not None and len(records) >= limit:
            break
    return records


def logic_flaw_findings(path: Path | None, limit: int | None = None) -> list[dict]:
    """Translate deduped native logic-flaw and security-header hints."""
    data = json_artifact(path)
    if not isinstance(data, list):
        return []
    records = []
    seen = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        flaw_type = bounded_text(item.get("type"), 120) or "logic_flaw"
        places = [item]
        raw_locations = item.get("locations")
        if isinstance(raw_locations, list):
            places.extend(raw_locations)
        elif isinstance(raw_locations, str):
            places.append(raw_locations)
        url = next((found for place in places
                    if (found := _location_url(place))), "")
        if not url:
            continue
        snippet = bounded_text(item.get("snippet"), 500)
        digest = hashlib.sha256(f"{flaw_type}|{snippet}".encode()).hexdigest()[:12]
        rule = f"deep-crawler:logic:{flaw_type}:{digest}"
        key = (url, rule)
        if key in seen:
            continue
        seen.add(key)
        locations = []
        if isinstance(raw_locations, list):
            locations = [found for place in raw_locations
                         if (found := _location_url(place))][:20]
        record = {
            "type": "FINDING", "url": url[:131_072], "name": flaw_type,
            "severity": (bounded_text(item.get("severity"), 40).lower()
                         or "unknown"),
            "rule": rule, "note": bounded_text(item.get("note"), 500),
            "snippet": snippet, "locations": locations,
            "source": "deep-crawler-go",
        }
        seen_count = item.get("seen_count")
        if isinstance(seen_count, int) and not isinstance(seen_count, bool) and seen_count >= 0:
            record["seen_count"] = seen_count
        records.append(record)
        if limit is not None and len(records) >= limit:
            break
    return records


def http_probe_records(path: Path | None,
                       limit: int | None = None) -> list[dict]:
    """Translate native HTTP probe rows, including method-bypass candidates."""
    data = json_artifact(path)
    if not isinstance(data, list):
        return []
    records = []
    seen = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        method = bounded_text(item.get("method"), 16).upper() or "GET"
        record = {"type": "HTTP_PROBE", "url": url[:131_072],
                  "method": method, "source": "deep-crawler-go"}
        status = item.get("status_code")
        if isinstance(status, int) and not isinstance(status, bool):
            record["status_code"] = status
        size = item.get("content_length")
        if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
            record["content_length"] = size
        final_url = item.get("final_url")
        if isinstance(final_url, str) and final_url.startswith(("http://", "https://")):
            record["final_url"] = final_url[:131_072]
        note = bounded_text(item.get("note"), 500)
        if note:
            record["note"] = note
        key = (record["url"], method, record.get("status_code"), note)
        if key in seen:
            continue
        seen.add(key)
        records.append(record)
        if limit is not None and len(records) >= limit:
            break
    return records


def fetch_error_records(path: Path | None,
                       limit: int | None = None) -> list[dict]:
    """Translate native fetch errors into diagnostic records."""
    data = json_artifact(path)
    if not isinstance(data, dict):
        return []
    records = []
    for url, error in data.items():
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        message = bounded_text(error if isinstance(error, str) else str(error), 500)
        records.append({"type": "FETCH_ERROR", "url": url[:131_072],
                        "error": message or "fetch failed",
                        "source": "deep-crawler-go"})
        if limit is not None and len(records) >= limit:
            break
    return records


def add_parameter(url: str, name: str) -> str | None:
    if not isinstance(name, str) or not name or len(name) > 128:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if any(key == name for key, _value in pairs):
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    pairs.append((name, "1"))
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(pairs, doseq=True), ""))


def emit(records: set[tuple[str, str]], url: str, parameter: str = "") -> None:
    if not isinstance(url, str) or not url or len(url) > 131_072:
        return
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    records.add((clean, parameter))


def emit_websocket(records: set[str], url: str) -> None:
    """Keep WebSocket URLs from native endpoint lists as their own records."""
    if not isinstance(url, str) or not url or len(url) > 131_072:
        return
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    if parts.scheme not in {"ws", "wss"} or not parts.hostname:
        return
    clean = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    records.add(clean)


def _temporary_directory():
    """Keep crawler artifacts in Warden's scratch folder when available."""
    try:
        from .environment import ensure_data_root
    except ImportError:
        return tempfile.TemporaryDirectory(prefix="warden-deep-crawler-")
    parent = ensure_data_root() / "tmp"
    if parent.is_symlink():
        raise RuntimeError("Warden tmp directory must not be a symlink")
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="warden-deep-crawler-", dir=parent)


def run(args: argparse.Namespace) -> int:
    binary = find_binary()
    if binary is None:
        print("deep-crawler: executable not found; install it as deep_crawler on PATH "
              "or set WARDEN_DEEP_CRAWLER", file=sys.stderr)
        return 127
    with _temporary_directory() as temporary:
        return _run(args, binary, Path(temporary))


def _run(args: argparse.Namespace, binary: str, output: Path) -> int:
    command = [
        binary,
        "--output", str(output),
        "--max-urls", str(args.max_urls),
        "--max-runtime", str(args.max_runtime),
        "--param-max-endpoints", str(args.param_max_endpoints),
        "--concurrency", str(args.concurrency),
        "--rate-limit", str(args.rate_limit),
    ]
    # Omitting --timeout keeps the crawler's native 10s request timeout.
    # Passing --timeout 0 disables it and can leave a socket stalled forever.
    timeout = getattr(args, "timeout", 0)
    if isinstance(timeout, int) and timeout > 0:
        command.extend(["--timeout", str(timeout)])
    if args.no_passive:
        command.append("--no-passive")
    if args.no_params:
        command.append("--no-params")
    if args.no_subdomains:
        command.append("--no-subdomains")
    if args.render_js:
        command.append("--render-js")
    if args.method_probe:
        command.append("--method-probe")
    if args.proxy:
        command.extend(["--proxy", args.proxy])
    for domain in getattr(args, "allow_domain", None) or []:
        command.extend(["--allow-domain", domain])
    # Go's flag package stops at the first positional argument. Keep the
    # target last or every option after it is silently ignored by the crawler.
    command.append(args.target)

    timed_out = False
    stderr_chunks = []
    returncode = 0
    started = time.monotonic()
    deadline = (started + max(120, args.max_runtime * 60 + 300)
                if args.max_runtime > 0 else None)
    try:
        process = subprocess.Popen(
            command,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=1,
        )
    except OSError as exc:
        print(f"deep-crawler: could not launch: {exc}", file=sys.stderr)
        return 126
    # The crawler may fork before Warden's event loop gets scheduled under load.
    # Set its priority here so it cannot starve the daemon or Web UI.
    try:
        pid = getattr(process, "pid", None)
        if pid and hasattr(os, "setpriority"):
            os.setpriority(os.PRIO_PROCESS, pid, 10)
    except (OSError, ValueError):
        pass

    def drain(stream, keep):
        for line in stream:
            if keep:
                stderr_chunks.append(line.rstrip("\r\n"))
                if len(stderr_chunks) > 400:
                    del stderr_chunks[:200]

    threads = [
        threading.Thread(target=drain, args=(process.stdout, False), daemon=True),
        threading.Thread(target=drain, args=(process.stderr, True), daemon=True),
    ]
    for thread in threads:
        thread.start()
    next_heartbeat = started + 10
    while process.poll() is None:
        now = time.monotonic()
        if deadline is not None and now >= deadline:
            timed_out = True
            returncode = 124
            process.kill()
            break
        if now >= next_heartbeat:
            # The native crawler may print nothing until it exits. A periodic
            # stderr line keeps Warden's stall watchdog informed and shows the
            # job is alive in Activity.
            runtime = f"{args.max_runtime}m" if args.max_runtime > 0 else "unbounded"
            print(f"deep-crawler: running ({int(now - started)}s elapsed; "
                  f"max_runtime={runtime})", file=sys.stderr, flush=True)
            next_heartbeat = now + 10
        time.sleep(0.5)
    try:
        returncode = process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        timed_out = True
        returncode = 124
    for thread in threads:
        thread.join(timeout=2)
    stderr = "\n".join(stderr_chunks) + ("\n" if stderr_chunks else "")

    if stderr:
        # Keep diagnostics out of stdout, where Warden expects only records.
        print(stderr[-8000:], file=sys.stderr, end="")

    records: set[tuple[str, str]] = set()
    websockets: set[str] = set()
    for name in ("endpoints", "all_urls_raw", "javascript_files"):
        for url in text_lines(latest(output, name, "txt")):
            try:
                scheme = urlsplit(url).scheme
            except ValueError:
                continue
            if scheme in {"ws", "wss"}:
                emit_websocket(websockets, url)
            else:
                emit(records, url)
    for path in text_lines(latest(output, "paths", "txt")):
        if path.startswith("http://") or path.startswith("https://"):
            emit(records, path)
        elif path.startswith("/"):
            emit(records, urljoin(args.target, path))

    # A finding's identity travels without the secret itself: Warden stores
    # the source URL, the signature name and a short digest.
    finding_records = secret_findings(latest(output, "sensitive_findings", "json"))
    finding_records.extend(logic_flaw_findings(
        latest(output, "app_logic_flaws", "json")))
    extra_records = []
    extra_records.extend(form_records(latest(output, "forms", "json")))
    extra_records.extend(technology_records(
        latest(output, "technologies", "json"), args.target))
    extra_records.extend(http_probe_records(latest(output, "http_probe", "json")))
    extra_records.extend(fetch_error_records(latest(output, "fetch_errors", "json")))

    matrix = latest(output, "params_matrix", "json")
    if matrix is not None:
        data = json_artifact(matrix)
        if isinstance(data, dict):
            for url, entry in data.items():
                if not isinstance(url, str):
                    continue
                names = (entry if isinstance(entry, list)
                         else list(entry) if isinstance(entry, dict) else [])
                for name in names:
                    if not isinstance(name, str):
                        continue
                    parameterized = add_parameter(url, name)
                    if parameterized:
                        emit(records, parameterized, name)

    # A positive --max-urls caps emitted candidates; 0 emits everything the
    # crawl found to its fixpoint. No hidden ceiling truncates a requested cap.
    limit = args.max_urls if args.max_urls > 0 else None
    emitted = sorted(records) if limit is None else sorted(records)[:limit]
    for url, parameter in emitted:
        record = {"type": "ENDPOINT", "url": url, "source": "deep-crawler-go"}
        if parameter:
            record["parameter"] = parameter
        print(json.dumps(record, separators=(",", ":")))
    websocket_rows = sorted(websockets) if limit is None else sorted(websockets)[:limit]
    for url in websocket_rows:
        print(json.dumps({"type": "WEBSOCKET", "url": url,
                          "source": "deep-crawler-go"}, separators=(",", ":")))
    for finding in finding_records:
        print(json.dumps(finding, separators=(",", ":")))
    for record in sorted(extra_records,
                         key=lambda row: (row["type"], row.get("url", ""),
                                          json.dumps(row, sort_keys=True))):
        print(json.dumps(record, separators=(",", ":")))
    if limit is not None and len(records) > limit:
        print(f"deep-crawler: {len(records) - limit} candidates beyond the "
              f"{limit}-record cap were not emitted", file=sys.stderr)

    if timed_out:
        if records or websockets or finding_records or extra_records:
            # saveResults() is the crawler's last act, so artifacts on disk mean
            # the crawl itself finished and only process teardown overran.
            print("deep-crawler: native process did not exit in time; emitted the "
                  "artifacts it had already written", file=sys.stderr)
            return 0
        print("deep-crawler: native runtime limit exceeded before any artifacts were written",
              file=sys.stderr)
        return 124
    if returncode == 124 and (records or websockets or finding_records or extra_records):
        # deep-crawler-go returns 124 when --max-runtime stops the crawl after
        # writing its artifacts; keep those records as a bounded scan instead
        # of failing the job on the crawler's own runtime limit.
        print("deep-crawler: native runtime limit reached; emitted the "
              "artifacts it had written", file=sys.stderr)
        return 0
    if returncode:
        print(f"deep-crawler: exited {returncode}", file=sys.stderr)
    return returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden bridge for deep-crawler-go")
    parser.add_argument("--target", required=True)
    parser.add_argument("--max-urls", type=int, default=0)
    parser.add_argument("--max-runtime", type=int, default=0)
    parser.add_argument("--param-max-endpoints", type=int, default=0)
    parser.add_argument("--concurrency", type=int, default=5)
    parser.add_argument("--rate-limit", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=0)
    parser.add_argument("--proxy")
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--no-passive", action="store_true")
    parser.add_argument("--no-params", action="store_true")
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--render-js", action="store_true")
    parser.add_argument("--method-probe", action="store_true")
    args = parser.parse_args(argv)
    if (args.max_urls < 0 or args.max_runtime < 0 or args.param_max_endpoints < 0
            or args.timeout < 0):
        print("deep-crawler: invalid output/runtime bound", file=sys.stderr)
        return 2
    for domain in args.allow_domain:
        if (not isinstance(domain, str) or len(domain) > 253
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", domain)):
            print("deep-crawler: invalid allow-domain", file=sys.stderr)
            return 2
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
