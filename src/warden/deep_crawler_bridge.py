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
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

MAX_EMIT = 100_000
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
    found = shutil.which("deep_crawler")
    if found:
        return found
    candidates = (
        Path.home() / ".local" / "share" / "warden" / "bin" / "deep_crawler",
        Path.home() / "deep-crawler-go" / "deep_crawler",
    )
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


def secret_findings(path: Path | None) -> list[dict]:
    """Turn the crawler's secret hits into findings that carry no secret value."""
    try:
        items = json.loads(path.read_text(encoding="utf-8", errors="replace")) if path else []
    except (OSError, ValueError):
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
        if len(records) == 500:
            break
    if generic:
        print(f"deep-crawler: {generic} generic high-entropy hit(s) stay in the "
              "artifact and are not emitted as findings", file=sys.stderr)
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


def run(args: argparse.Namespace) -> int:
    binary = find_binary()
    if binary is None:
        print("deep-crawler: executable not found; install it as deep_crawler on PATH "
              "or set WARDEN_DEEP_CRAWLER", file=sys.stderr)
        return 127
    with tempfile.TemporaryDirectory(prefix="warden-deep-crawler-") as temporary:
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
        "--timeout", str(args.timeout),
    ]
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
    # Go's flag package stops at the first positional argument. Keep the
    # target last or every option after it is silently ignored by the crawler.
    command.append(args.target)

    timed_out = False
    stderr = ""
    returncode = 0
    try:
        result = subprocess.run(
            command,
            text=True,
            capture_output=True,
            # The crawler bounds its own crawl loop with --max-runtime, then
            # still runs bounded post-crawl probes and writes its artifacts.
            # Give that phase room, and never throw away artifacts that were
            # already written just because the process outlived the wait.
            timeout=max(120, args.max_runtime * 60 + 300),
            check=False,
        )
        stderr, returncode = result.stderr or "", result.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stderr = exc.stderr or ""
        returncode = 124
    except OSError as exc:
        print(f"deep-crawler: could not launch: {exc}", file=sys.stderr)
        return 126

    if stderr:
        # Keep diagnostics out of stdout, where Warden expects only records.
        print(stderr[-8000:], file=sys.stderr, end="")

    records: set[tuple[str, str]] = set()
    for name in ("endpoints", "all_urls_raw", "javascript_files"):
        for url in text_lines(latest(output, name, "txt")):
            emit(records, url)

    # A finding's identity travels without the secret itself: Warden stores
    # the source URL, the signature name and a short digest.
    finding_records = secret_findings(latest(output, "sensitive_findings", "json"))

    matrix = latest(output, "params_matrix", "json")
    if matrix is not None:
        try:
            data = json.loads(matrix.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            for url, names in data.items():
                if not isinstance(url, str) or not isinstance(names, list):
                    continue
                for name in names:
                    parameterized = add_parameter(url, name)
                    if parameterized:
                        emit(records, parameterized, name)

    # --max-urls is the documented emit cap; multiplying it here let a
    # 1,500-URL crawl emit 1,835 records and flood downstream stages.
    limit = max(1, min(MAX_EMIT, args.max_urls))
    emitted = sorted(records)[:limit]
    for url, parameter in emitted:
        record = {"type": "ENDPOINT", "url": url, "source": "deep-crawler-go"}
        if parameter:
            record["parameter"] = parameter
        print(json.dumps(record, separators=(",", ":")))
    for finding in finding_records:
        print(json.dumps(finding, separators=(",", ":")))
    if len(records) > limit:
        print(f"deep-crawler: {len(records) - limit} candidates beyond the "
              f"{limit}-record cap were not emitted", file=sys.stderr)

    if timed_out:
        if records:
            # saveResults() is the crawler's last act, so artifacts on disk mean
            # the crawl itself finished and only process teardown overran.
            print("deep-crawler: native process did not exit in time; emitted the "
                  "artifacts it had already written", file=sys.stderr)
            return 0
        print("deep-crawler: native runtime limit exceeded before any artifacts were written",
              file=sys.stderr)
        return 124
    if returncode:
        print(f"deep-crawler: exited {returncode}", file=sys.stderr)
    return returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden bridge for deep-crawler-go")
    parser.add_argument("--target", required=True)
    parser.add_argument("--max-urls", type=int, default=2000)
    parser.add_argument("--max-runtime", type=int, default=10)
    parser.add_argument("--param-max-endpoints", type=int, default=25)
    parser.add_argument("--concurrency", type=int, default=5)
    parser.add_argument("--rate-limit", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--proxy")
    parser.add_argument("--no-passive", action="store_true")
    parser.add_argument("--no-params", action="store_true")
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--render-js", action="store_true")
    parser.add_argument("--method-probe", action="store_true")
    args = parser.parse_args(argv)
    if (not 1 <= args.max_urls <= 100000 or not 1 <= args.max_runtime <= 1440
            or not 0 <= args.param_max_endpoints <= 10000):
        print("deep-crawler: invalid output/runtime bound", file=sys.stderr)
        return 2
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
