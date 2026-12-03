#!/usr/bin/env python3
"""Reverse DMARC recon: find sibling domains via a shared RUA/RUF address.

A clean-room implementation of a well-known, publicly documented OSINT
technique (the same one Jason Haddix's TBHM course packages its own way):
resolve a domain's DMARC TXT record, extract its aggregate/forensic report
address (``rua``/``ruf``), then look up every *other* domain that reports to
the same address in a local, read-only reverse-lookup database. Two domains
sharing a DMARC report address are very likely the same organisation.

This script never ships or fetches that database -- the operator supplies
their own via ``--db``. Two shapes are read, because both are in circulation:
Warden's own builder writes one table ``domains(domain, rua)``, and the TBHM
toolkit ships ``dmarc_records(domain, raw_record, policy, ..., rua, ruf, ...)``
with ``mailto:``-prefixed, comma-separated addresses. When ``--table`` is not
given the table is detected. Addresses are normalised on both sides (prefix,
quotes, case, list separators), so either file matches. The ``ruf`` column is
consulted when the table has one. This script only ever opens the file
read-only.

Only one network action happens here: one DNS TXT query against the target's
own ``_dmarc.<domain>`` name, via the system's ``dig``. Everything after that
is a local SQLite read. Output is one sibling domain per line on stdout, the
same shape every other Warden asset-discovery tool already uses, so Warden's
existing generic candidate parser picks it up with no extra wiring.

Usage: dmarc_recon.py <domain> --db <path-to-sqlite> [--table NAME]
"""
from __future__ import annotations

import argparse
import re
import sqlite3
import subprocess
import sys

RUA_PATTERN = re.compile(r"ru[af]\s*=\s*mailto:([^;,\s\"]+)", re.IGNORECASE)
ADDRESS_SPLIT = re.compile(r"[,;\s]+")
MAX_SIBLINGS = 2000
# Detection order: Warden's own builder first, then the toolkit's snapshot.
TABLE_CANDIDATES = ("domains", "dmarc_records")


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


def normalize_address(value: str) -> str:
    """A lowercase bare address, with a mailto: prefix and quoting removed."""
    address = value.strip().strip('"').strip("'").lower()
    if address.startswith("mailto:"):
        address = address[len("mailto:"):]
    return address.strip().strip('"').strip("'").rstrip(";,")


def split_addresses(value: str) -> list[str]:
    """Every report address in one column value (the toolkit stores lists)."""
    return [address for address in (normalize_address(part) for part in ADDRESS_SPLIT.split(value or ""))
            if "@" in address]


def table_names(connection: sqlite3.Connection) -> set[str]:
    return {name for (name,) in connection.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table'") if isinstance(name, str)}


def columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]).lower() for row in connection.execute(f"PRAGMA table_info({table})")}  # noqa: S608 - validated name


def choose_table(connection: sqlite3.Connection, table: str | None) -> str | None:
    """The requested table when it can answer a reverse lookup, else detect one."""
    names = table_names(connection)
    if table:
        return table if table in names and "rua" in columns(connection, table) else None
    for candidate in TABLE_CANDIDATES:
        if candidate in names and "rua" in columns(connection, candidate):
            return candidate
    for name in sorted(names):
        if "rua" in columns(connection, name):
            return name
    return None


def reverse_lookup(db_path: str, table: str | None = None, addresses: list[str] | None = None) -> list[str]:
    """Read-only query; never writes, never trusts the caller's table name."""
    if table is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", table):
        print("dmarc-recon: invalid --table name", file=sys.stderr)
        return []
    wanted = []
    for value in addresses or []:
        address = normalize_address(str(value))
        if address and "@" in address and address not in wanted:
            wanted.append(address)
    if not wanted:
        return []
    try:
        uri = f"file:{db_path}?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error as exc:
        print(f"dmarc-recon: cannot open database read-only: {exc}", file=sys.stderr)
        return []
    siblings: list[str] = []
    try:
        chosen = choose_table(connection, table)
        if chosen is None:
            print("dmarc-recon: no table with a rua column in this database", file=sys.stderr)
            return []
        has_ruf = "ruf" in columns(connection, chosen)
        cursor = connection.cursor()
        for address in wanted:
            fields = "domain, rua, ruf" if has_ruf else "domain, rua"
            clauses = "instr(lower(rua), ?) > 0" + (" OR instr(lower(ruf), ?) > 0" if has_ruf else "")
            arguments = (address, address) if has_ruf else (address,)
            # No SQL LIMIT: instr() is only a prefilter, so a cap here could fill
            # with rows the boundary check then rejects and hide real matches.
            # Iteration stops at MAX_SIBLINGS matched domains instead.
            cursor.execute(
                f"SELECT {fields} FROM {chosen} WHERE {clauses}",  # noqa: S608 - validated name
                arguments)
            for row in cursor:
                domain = row[0]
                if len(siblings) >= MAX_SIBLINGS:
                    break
                stored = [value for value in row[1:] if isinstance(value, str)]
                # instr() only narrows the scan; the boundary check is here so
                # "a@x.com" cannot match "dmarca@x.com".
                if not any(address in split_addresses(value) for value in stored):
                    continue
                if isinstance(domain, str) and domain and domain not in siblings:
                    siblings.append(domain)
                if len(siblings) >= MAX_SIBLINGS:
                    break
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
    parser.add_argument("--table", default=None,
                        help="table name (default: detected - domains, then dmarc_records)")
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
