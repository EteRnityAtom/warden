#!/usr/bin/env python3
"""Tracking-ID correlation: surface analytics/Pixel IDs a page embeds.

Fetches one page, extracts Google Analytics/GTM/Facebook Pixel IDs, and prints
one ``kind:value`` per line. Different hosts that share an ID are likely owned
by the same organisation. Run it across known hosts for local correlation.

Usage: tracking_relations.py -u <url> [-x <proxy-url>]
"""
from __future__ import annotations

import argparse
import os
import re
import ssl
import sys
import time

PATTERNS = {
    "google_analytics": re.compile(r"\bUA-\d{4,10}-\d{1,4}\b"),
    "google_analytics4": re.compile(r"\bG-[A-Z0-9]{6,12}\b"),
    "google_tag_manager": re.compile(r"\bGTM-[A-Z0-9]{4,10}\b"),
    "facebook_pixel": re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]"),
}
MAX_BODY_BYTES = 4_000_000
FETCH_TIMEOUT = 20.0
FETCH_ATTEMPTS = 6
RETRY_DELAYS = (2.0, 4.0, 6.0, 8.0, 10.0)
RETRY_STATUS = {408, 425, 429, 500, 502, 503, 504}


def client_verify():
    """Trust the meter CA bundle when running behind Warden's proxy."""
    bundle = os.environ.get("SSL_CERT_FILE") or os.environ.get("REQUESTS_CA_BUNDLE")
    return ssl.create_default_context(cafile=bundle) if bundle else True


def extract_ids(body: str) -> list[str]:
    found = []
    for kind, pattern in PATTERNS.items():
        for match in pattern.finditer(body):
            value = match.group(1) if match.groups() else match.group(0)
            found.append(f"{kind}:{value}")
    return list(dict.fromkeys(found))


def fetch_page(url: str, proxy: str | None = None, timeout: float = FETCH_TIMEOUT,
               attempts: int = FETCH_ATTEMPTS, retry_delays=RETRY_DELAYS, sleep=time.sleep):
    """Fetch one page, retrying short network errors and transient HTTP statuses."""
    import httpx

    last_error = None
    response = None
    with httpx.Client(proxy=proxy, timeout=timeout, verify=client_verify(),
                      trust_env=False, follow_redirects=True, max_redirects=3) as client:
        for attempt in range(max(1, attempts)):
            try:
                response = client.get(url)
            except (httpx.HTTPError, OSError, ssl.SSLError) as exc:
                last_error = exc
            else:
                last_error = None
                if response.status_code not in RETRY_STATUS:
                    return response
            if attempt + 1 < attempts and retry_delays:
                delay = retry_delays[min(attempt, len(retry_delays) - 1)]
                if delay:
                    sleep(delay)
    if last_error is not None:
        raise last_error
    return response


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
        response = fetch_page(args.url, proxy=args.proxy)
    except (httpx.HTTPError, OSError, ssl.SSLError) as exc:
        print(f"tracking-relations: fetch failed after {FETCH_ATTEMPTS} attempts: {exc}", file=sys.stderr)
        return 1

    body = response.text[:MAX_BODY_BYTES]
    for tagged_id in extract_ids(body):
        print(tagged_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
