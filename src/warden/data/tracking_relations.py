#!/usr/bin/env python3
"""Tracking-ID correlation: surface analytics/Pixel IDs a page embeds.

A clean-room, Phase-1-only implementation of a well-known OSINT technique
(sometimes called "relations" discovery): two properties that embed the same
Google Analytics / GTM / Facebook Pixel ID are very likely owned by the same
organisation. Fetches one page, extracts any tracking IDs it finds in the
response body, and prints each one on its own line.

This is deliberately Phase 1 only. Finding *other* domains on the wider
internet that share a given ID needs a paid reverse-analytics API (BuiltWith,
DNSlytics, SecurityTrails) or a search-engine dork -- there is no free,
reliable, ToS-safe way to do that from a script, so this tool does not
pretend to. What it is genuinely useful for today: run it across every host
Warden has already discovered in one engagement and see which of *those*
already-in-scope hosts share an ID -- a free, local, zero-extra-request
correlation signal using data you already have.

Usage: tracking_relations.py -u <url> [-x <proxy-url>]
"""
from __future__ import annotations

import argparse
import re
import sys

PATTERNS = {
    "google_analytics": re.compile(r"\bUA-\d{4,10}-\d{1,4}\b"),
    "google_analytics4": re.compile(r"\bG-[A-Z0-9]{6,12}\b"),
    "google_tag_manager": re.compile(r"\bGTM-[A-Z0-9]{4,10}\b"),
    "facebook_pixel": re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]"),
}
MAX_BODY_BYTES = 4_000_000


def extract_ids(body: str) -> list[str]:
    found: list[str] = []
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(body):
            value = match.group(1) if match.groups() else match.group(0)
            tagged = f"{kind}:{value}"
            if tagged not in found:
                found.append(tagged)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-u", "--url", required=True)
    parser.add_argument("-x", "--proxy", default=None,
                        help="HTTP(S) proxy URL; Warden supplies this when metering is required")
    args = parser.parse_args()

    try:
        import httpx
    except ImportError:
        print("tracking-relations: httpx is unavailable in this Python environment", file=sys.stderr)
        return 1

    try:
        with httpx.Client(proxy=args.proxy, timeout=15.0, verify=True,
                          trust_env=False, follow_redirects=True, max_redirects=3) as client:
            response = client.get(args.url)
    except httpx.HTTPError as exc:
        print(f"tracking-relations: fetch failed: {exc}", file=sys.stderr)
        return 0

    body = response.text[:MAX_BODY_BYTES]
    for tagged_id in extract_ids(body):
        print(tagged_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
