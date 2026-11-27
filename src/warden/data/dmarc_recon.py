#!/usr/bin/env python3
"""Reverse DMARC recon: find sibling domains via a shared RUA/RUF address.

A clean-room implementation of a well-known, publicly documented OSINT
technique (the same one Jason Haddix's TBHM course packages its own way):
resolve a domain's DMARC TXT record, extract its aggregate/forensic report
address (``rua``/``ruf``), then look up every *other* domain that reports to
the same address in a local, read-only reverse-lookup database. Two domains
sharing a DMARC report address are very likely the same organisation.

This script never ships or fetches that database -- the operator supplies
their own via ``--db``. The expected schema is one table, by default named
``domains``, with at minimum two text columns: ``domain`` and ``rua`` (the
normalised report address each domain's own DMARC record points at). Build
one however you like; this script only ever opens it read-only.

Only one network action happens here: one DNS TXT query against the target's
own ``_dmarc.<domain>`` name, via the system's ``dig``. Everything after that
is a local SQLite read. Output is one sibling domain per line on stdout, the
same shape every other Warden asset-discovery tool already uses, so Warden's
existing generic candidate parser picks it up with no extra wiring.

Usage: dmarc_recon.py <domain> --db <path-to-sqlite> [--table domains]
"""
from __future__ import annotations

import argparse
import re
import sqlite3
import subprocess
import sys

RUA_PATTERN = re.compile(r"ru[af]\s*=\s*mailto:([^;,\s\"]+)", re.IGNORECASE)
MAX_SIBLINGS = 2000


def resolve_dmarc_txt(domain: str, timeout: float = 8.0) -> str:
    """One DNS TXT query against the target's own _dmarc subdomain."""
    try:
        result = subprocess.run(
            ["dig", "+short", "+time=5", "+tries=1", "TXT", f"_dmarc.{domain}"],
            capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"dmarc-recon: DNS lookup failed: {exc}", file=sys.stderr)
        return ""
    return result.stdout.strip()


def extract_report_addresses(txt_output: str) -> list[str]:
    addresses = []
    for line in txt_output.splitlines():
        for match in RUA_PATTERN.finditer(line):
            address = match.group(1).strip().strip('"').lower()
            if address and address not in addresses:
                addresses.append(address)
    return addresses


def reverse_lookup(db_path: str, table: str, addresses: list[str]) -> list[str]:
    """Read-only query; never writes, never trusts the caller's table name."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", table):
        print("dmarc-recon: invalid --table name", file=sys.stderr)
        return []
    try:
        uri = f"file:{db_path}?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error as exc:
        print(f"dmarc-recon: cannot open database read-only: {exc}", file=sys.stderr)
        return []
    siblings: list[str] = []
    try:
        cursor = connection.cursor()
        for address in addresses:
            cursor.execute(
                f"SELECT DISTINCT domain FROM {table} WHERE lower(rua) = ? LIMIT ?",  # noqa: S608 - table name is pattern-validated above
                (address, MAX_SIBLINGS))
            for (domain,) in cursor.fetchall():
                if isinstance(domain, str) and domain and domain not in siblings:
                    siblings.append(domain)
                if len(siblings) >= MAX_SIBLINGS:
                    break
    except sqlite3.Error as exc:
        print(f"dmarc-recon: query failed (unexpected schema?): {exc}", file=sys.stderr)
    finally:
        connection.close()
    return siblings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain")
    parser.add_argument("--db", required=True, help="path to the operator's reverse-lookup SQLite file")
    parser.add_argument("--table", default="domains", help="table name (default: domains)")
    args = parser.parse_args()

    txt = resolve_dmarc_txt(args.domain)
    if not txt:
        print("dmarc-recon: no DMARC TXT record found", file=sys.stderr)
        return 0
    addresses = extract_report_addresses(txt)
    if not addresses:
        print("dmarc-recon: DMARC record has no rua/ruf mailto address", file=sys.stderr)
        return 0
    siblings = reverse_lookup(args.db, args.table, addresses)
    for domain in siblings:
        if domain.lower() != args.domain.lower():
            print(domain)
    return 0


if __name__ == "__main__":
    sys.exit(main())
