"""Scope-gated .git exposure checks used by git-dumper/githack adapters.

These are built-in, GET-only probes.  They use the shared JS scanner HTTP
client so every request is scope-filtered and goes through the meter when one
is enabled.  Only metadata and digests are emitted; no repository content is
stored or printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .js_analysis_bridge import Scanner, _resolve_http

CHECKS = {
    "dumper": (
        ("head", ".git/HEAD", re.compile(rb"^ref:\s+refs/"), "high",
         "Exposed .git directory (HEAD reference)"),
        ("config", ".git/config", re.compile(rb"\[core\]|\[remote"), "high",
         "Exposed .git config"),
        ("index", ".git/index", re.compile(rb"^DIRC"), "high",
         "Exposed .git index (source tree listing)"),
        ("reflog", ".git/logs/HEAD", re.compile(rb"[0-9a-f]{40}"), "medium",
         "Exposed .git reflog"),
    ),
    "hack": (
        ("head", ".git/HEAD", re.compile(rb"^ref:\s+refs/"), "high",
         "Exposed .git directory (HEAD reference)"),
        ("index", ".git/index", re.compile(rb"^DIRC"), "high",
         "Exposed .git index (githack source recovery marker)"),
        ("packed", ".git/packed-refs", re.compile(rb"^# pack-refs|refs/"), "medium",
         "Exposed .git packed refs"),
        ("commit", ".git/COMMIT_EDITMSG", re.compile(rb"\S.{2,}"), "low",
         "Exposed .git commit message"),
    ),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden .git exposure checker")
    parser.add_argument("--target", required=True)
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--request-timeout", type=int, default=15)
    parser.add_argument("--mode", choices=tuple(CHECKS), default="dumper")
    args = parser.parse_args(argv)
    if not 1 <= args.request_timeout <= 120:
        print("git-exposure: invalid request-timeout", file=sys.stderr)
        return 2
    try:
        parts = urlsplit(args.target)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("target must be an HTTP(S) URL")
    except ValueError as exc:
        print(f"git-exposure: invalid target: {exc}", file=sys.stderr)
        return 2
    target = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    domains = []
    for domain in args.allow_domain:
        domain = str(domain).strip().lower()
        if domain and not re.fullmatch(r"[a-z0-9_.:-]+", domain):
            print("git-exposure: invalid allow-domain", file=sys.stderr)
            return 2
        if domain:
            domains.append(domain)
    if not domains:
        domains = [parts.hostname]
    scanner = Scanner(target=target, allow_domains=domains, exact_only=args.no_subdomains,
                      output_dir=Path(args.output_dir), request_timeout=args.request_timeout)
    scanner._setup_store()
    records: list[dict] = []
    probes: list[dict] = []
    errors: list[dict] = []
    for check_id, relative, pattern, severity, title in CHECKS[args.mode]:
        probe_url = _resolve_http(target, "/" + relative)
        clean_url = probe_url.split("?", 1)[0]
        if not probe_url or not clean_url or not scanner.allowed(clean_url):
            if probe_url and len(scanner.skipped_out_of_scope) < 500:
                scanner.skipped_out_of_scope.append({
                    "url": probe_url, "kind": "git_exposure", "reason": "outside scope"})
            continue
        result = scanner._fetch(probe_url, referer=target)
        digest = hashlib.sha256(result.body).hexdigest()[:16]
        probe = {"id": check_id, "path": relative, "status": result.status,
                 "content_type": result.content_type or "", "bytes": len(result.body),
                 "sha256": digest}
        if result.error:
            probe["error"] = result.error
            errors.append({"url": probe_url, "error": result.error})
        probes.append(probe)
        if result.error or result.status != 200:
            continue
        if pattern.search(result.body[:512_000]):
            records.append({
                "type": "ENDPOINT", "url": clean_url, "source": f"git-exposure:{args.mode}",
                "status_code": 200, "content_type": result.content_type or "",
            })
            records.append({
                "type": "FINDING", "url": clean_url, "name": title,
                "severity": severity, "source": f"git-exposure:{args.mode}",
                "rule": f"git-exposure:{args.mode}:{check_id}:{digest}",
                "proof": (f"HTTP 200, {len(result.body)} bytes, "
                          f"{result.content_type or 'unknown content-type'}"),
                "sha256": digest, "confidence": "matched .git content signature",
            })
    if scanner._store_root is not None:
        report = {
            "schema": 1, "tool": f"git-exposure:{args.mode}",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": target,
            "scope": {"allow_domains": scanner.allow_domains, "exact_only": scanner.exact_only},
            "probes": probes, "errors": (errors + scanner.errors)[:500],
            "skipped_out_of_scope": scanner.skipped_out_of_scope[:500],
            "matched": sum(1 for probe in probes
                           if any(row.get("url", "").endswith("/" + probe["path"])
                                  for row in records if row.get("type") == "ENDPOINT")),
        }
        path = scanner._store_root / "report.json"
        temporary = path.with_name(".report.json.tmp")
        temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, path)
        print(f"git-exposure: stored report {path}", file=sys.stderr, flush=True)
    for record in records:
        print(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
