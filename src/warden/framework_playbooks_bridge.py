"""Scope-gated framework playbook checks for Warden.

The bridge detects frameworks from the target response and selected technology
hints, then probes only the reviewed low-impact GET paths from
``framework_playbooks``.  All requests use the shared JS scanner HTTP client,
so they pass through Warden's per-job meter proxy, redirect scope checks and
allow-list pinning.  Sensitive response bodies are never printed or stored;
findings carry a digest and response metadata only.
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

from .framework_playbooks import PLAYBOOKS, playbook_details, playbook_names, select_playbooks
from .js_analysis_bridge import Scanner, _resolve_http

BUILD_ID = re.compile(r"""["']buildId["']\s*:\s*["']([^"']{1,120})["']""")
FINDING_SEVERITIES = {"medium", "high", "critical"}


def _write_report(scanner: Scanner, report: dict) -> None:
    if scanner._store_root is None:
        return
    path = scanner._store_root / "report.json"
    temporary = path.with_name(".report.json.tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    os.replace(temporary, path)
    print(f"framework-playbooks: stored report {path}", file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden framework playbook checker")
    parser.add_argument("--target", required=True)
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--request-timeout", type=int, default=15)
    parser.add_argument("--max-paths", type=int, default=25)
    parser.add_argument("--framework", action="append", default=[],
                        choices=playbook_names())
    args = parser.parse_args(argv)
    if not 1 <= args.request_timeout <= 120 or not 0 <= args.max_paths <= 100:
        print("framework-playbooks: invalid numeric option", file=sys.stderr)
        return 2
    try:
        parts = urlsplit(args.target)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("target must be an HTTP(S) URL")
    except ValueError as exc:
        print(f"framework-playbooks: invalid target: {exc}", file=sys.stderr)
        return 2
    target = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    domains = []
    for domain in args.allow_domain:
        domain = str(domain).strip().lower()
        if domain and not re.fullmatch(r"[a-z0-9_.:-]+", domain):
            print("framework-playbooks: invalid allow-domain", file=sys.stderr)
            return 2
        if domain:
            domains.append(domain)
    if not domains:
        domains = [parts.hostname]
    scanner = Scanner(target=target, allow_domains=domains, exact_only=args.no_subdomains,
                      output_dir=Path(args.output_dir), request_timeout=args.request_timeout)
    scanner._setup_store()
    errors: list[dict] = []
    probes: list[dict] = []
    records: list[dict] = []
    initial = scanner._fetch(target)
    if initial.error and not initial.status:
        errors.append({"url": target, "error": initial.error})
        report = {
            "schema": 1, "tool": "framework-playbooks",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": target, "scope": {"allow_domains": scanner.allow_domains,
                                         "exact_only": scanner.exact_only},
            "detected": [], "reviews": [], "probes": [], "errors": errors,
        }
        _write_report(scanner, report)
        print(f"framework-playbooks: target fetch failed: {initial.error}", file=sys.stderr)
        return 1
    body = initial.body[:2_000_000].decode("utf-8", "replace")
    headers = dict(initial.headers)
    selected = select_playbooks(text=body, headers=headers, requested=args.framework or None)
    build_match = BUILD_ID.search(body)
    build_id = build_match.group(1) if build_match else ""
    plan: list[tuple[str, dict, str, str]] = []
    seen_probes: set[str] = set()
    for key in selected:
        for entry in PLAYBOOKS[key].get("paths", ()):
            path = entry["path"]
            if entry.get("needs_build_id"):
                if not build_id:
                    continue
                path = path.replace("{build_id}", build_id)
            query = entry.get("probe_query", "")
            raw = path + ((("&" if "?" in path else "?") + query) if query else "")
            clean_url = _resolve_http(target, path)
            probe_url = _resolve_http(target, raw)
            if not clean_url or not probe_url:
                continue
            if not scanner.allowed(clean_url) or not scanner.allowed(probe_url):
                if len(scanner.skipped_out_of_scope) < 500:
                    scanner.skipped_out_of_scope.append({
                        "url": probe_url, "kind": "framework_playbook",
                        "reason": "outside scope"})
                continue
            if probe_url in seen_probes:
                continue
            seen_probes.add(probe_url)
            plan.append((key, entry, clean_url, probe_url))
    if args.max_paths > 0:
        plan = plan[:args.max_paths]
    cache = {target: initial}
    endpoint_urls: set[str] = set()

    def emit_endpoint(url: str, status: int = 0, content_type: str = "") -> None:
        if url in endpoint_urls or not scanner.allowed(url):
            return
        endpoint_urls.add(url)
        record = {"type": "ENDPOINT", "url": url, "source": "framework-playbooks"}
        if status:
            record["status_code"] = int(status)
        if content_type:
            record["content_type"] = content_type
        records.append(record)

    for index, (key, entry, clean_url, probe_url) in enumerate(plan, 1):
        book = PLAYBOOKS[key]
        result = cache.get(probe_url)
        if result is None:
            result = scanner._fetch(probe_url, referer=target)
            cache[probe_url] = result
        if result.error and not result.status:
            errors.append({"url": probe_url, "error": result.error})
            probes.append({"playbook": key, "id": entry["id"], "url": probe_url,
                           "status": 0, "error": result.error})
            continue
        ctype = result.content_type or ""
        text = result.body[:1_000_000].decode("utf-8", "replace")
        probe = {"playbook": key, "id": entry["id"], "url": clean_url,
                 "status": result.status, "content_type": ctype,
                 "bytes": len(result.body),
                 "sha256": hashlib.sha256(result.body).hexdigest()[:16]}
        if result.error:
            probe["error"] = result.error
        matched = False
        if result.status in {200, 201, 204, 206} and not entry.get("endpoint_only"):
            if entry.get("match"):
                try:
                    matched = bool(re.search(entry["match"], text, re.IGNORECASE | re.MULTILINE))
                except re.error:
                    matched = False
            elif entry.get("any_non_html"):
                matched = bool(result.body) and "html" not in ctype.lower()
        probe["matched"] = matched
        probes.append(probe)
        if result.status in {200, 201, 204, 206, 401, 403} and not result.error:
            emit_endpoint(clean_url, result.status, ctype)
        if matched:
            digest = probe["sha256"]
            record = {
                "type": "FINDING", "url": clean_url,
                "name": f"{book['name']}: {entry['name']}",
                "severity": entry.get("severity", "info"),
                "rule": f"framework-playbooks:{key}:{entry['id']}:{digest}",
                "source": "framework-playbooks", "framework": book["name"],
                "playbook": key, "status_code": int(result.status),
                "proof": (f"HTTP {result.status}, {len(result.body)} bytes, "
                          f"{ctype or 'unknown content-type'}"),
                "sha256": digest,
            }
            if entry.get("severity") in FINDING_SEVERITIES:
                record["confidence"] = "matched content signature"
            records.append(record)
        if index % 10 == 0:
            print(f"framework-playbooks: probed {index}/{len(plan)} path(s)",
                  file=sys.stderr, flush=True)

    reviews = playbook_details(selected)
    if selected and scanner.allowed(target):
        technologies = [PLAYBOOKS[key]["name"] for key in selected]
        records.append({"type": "TECHNOLOGY", "url": target,
                        "technologies": technologies, "source": "framework-playbooks"})
        for key in selected:
            book = PLAYBOOKS[key]
            checks = [check["id"] for check in book.get("checks", ())]
            if not checks:
                continue
            records.append({
                "type": "FINDING", "url": target,
                "name": f"Framework playbook selected: {book['name']}",
                "severity": "info",
                "rule": f"framework-playbooks:{key}:selected",
                "source": "framework-playbooks", "framework": book["name"],
                "playbook": key,
                "proof": "checks: " + ", ".join(checks),
                "snippet": "; ".join(check["description"] for check in book["checks"])[:400],
            })
    report = {
        "schema": 1, "tool": "framework-playbooks",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": target,
        "scope": {"allow_domains": scanner.allow_domains, "exact_only": scanner.exact_only},
        "detected": selected,
        "reviews": reviews,
        "build_id": build_id,
        "probes": probes,
        "errors": (errors + scanner.errors)[:500],
        "skipped_out_of_scope": scanner.skipped_out_of_scope[:500],
        "counts": {"playbooks": len(selected), "probes": len(probes),
                   "matched": sum(1 for probe in probes if probe.get("matched"))},
    }
    _write_report(scanner, report)
    records.sort(key=lambda item: (
        {"ENDPOINT": 0, "FINDING": 1, "TECHNOLOGY": 2}.get(item.get("type"), 9),
        item.get("url", ""), item.get("rule", ""), item.get("name", "")))
    for record in records:
        print(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
