#!/usr/bin/env python3
"""Build the reverse-DMARC lookup SQLite file `dmarc-recon` reads.

`dmarc-recon` never ships or downloads this database: it is a map from a
reporting address (`rua`/`ruf`) back to the domains that report there, and the
data belongs to the operator. This script builds that map in the two shapes the
data actually comes in.

    # 1. Domains you already collected (your aggregate reports' policy domains,
    #    a scope list, a bug-bounty programme's in-scope roots). Each one's own
    #    _dmarc TXT record is resolved and its rua/ruf address recorded.
    python3 scripts/build_dmarc_db.py domains.txt --db ~/dmarc.sqlite

    # 2. Rows you already resolved (CSV/TSV with `domain` and `rua` columns,
    #    or a JSON list of objects). No DNS lookup is made.
    python3 scripts/build_dmarc_db.py rows.csv --db ~/dmarc.sqlite

The schema is one table (`domains` by default) with at least two text columns,
`domain` and `rua`, which is exactly what `src/warden/data/dmarc_recon.py`
queries read-only. Re-running with `--merge` adds new pairs without touching
what is already there; without it an existing file is left alone.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sqlite3
import sys
from pathlib import Path

TABLE_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
DOMAIN_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
ADDRESS_PATTERN = re.compile(r"[^@\s]+@[^@\s]+")


def normalize_address(value: str) -> str:
    """A lowercase bare address, with a mailto: prefix and quoting removed."""
    address = value.strip().strip('"').strip("'").lower()
    if address.startswith("mailto:"):
        address = address[len("mailto:"):]
    address = address.strip().strip('"').strip("'").rstrip(";,")
    return address if ADDRESS_PATTERN.fullmatch(address) else ""


def normalize_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if domain.startswith("http://") or domain.startswith("https://"):
        domain = domain.split("://", 1)[1].split("/", 1)[0]
    return domain if DOMAIN_PATTERN.fullmatch(domain) else ""


def read_rows(path: Path) -> list[tuple[str, str]]:
    """(domain, rua) pairs from a CSV/TSV with headers or a JSON list."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("rows", data.get("domains", []))
        rows = []
        for item in data:
            if isinstance(item, dict):
                rows.append((str(item.get("domain", "")), str(item.get("rua", ""))))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                rows.append((str(item[0]), str(item[1])))
        return rows
    sample = text.splitlines()[:1]
    delimiter = "\t" if sample and "\t" in sample[0] else ","
    reader = csv.DictReader(text.splitlines(), delimiter=delimiter)
    if reader.fieldnames and {"domain", "rua"} <= {name.strip().lower() for name in reader.fieldnames}:
        names = {name.strip().lower(): name for name in reader.fieldnames}
        return [(row.get(names["domain"], "") or "", row.get(names["rua"], "") or "")
                for row in reader]
    return [(line, "") for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def resolve_rows(domains: list[str]) -> tuple[list[tuple[str, str]], int]:
    """Resolve each domain's own _dmarc TXT record into (domain, rua) pairs."""
    from warden.data.dmarc_recon import extract_report_addresses, resolve_dmarc_txt

    rows, unresolved = [], 0
    for domain in domains:
        addresses = extract_report_addresses(resolve_dmarc_txt(domain))
        if not addresses:
            unresolved += 1
        rows.extend((domain, address) for address in addresses)
    return rows, unresolved


def build(path: Path, rows, *, table: str = "domains", merge: bool = False) -> dict:
    """Write the reverse-lookup database and return what it now holds."""
    if not TABLE_PATTERN.fullmatch(table):
        raise ValueError("invalid table name")
    if path.exists() and not merge:
        raise FileExistsError(f"{path} already exists; pass --merge to add to it")
    pairs, skipped = [], 0
    for domain, rua in rows:
        host = normalize_domain(str(domain))
        address = normalize_address(str(rua))
        if not host or not address:
            skipped += 1
            continue
        if (host, address) not in pairs:
            pairs.append((host, address))
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            f"CREATE TABLE IF NOT EXISTS {table} ("  # noqa: S608 - name is pattern-validated above
            "domain TEXT NOT NULL, rua TEXT NOT NULL, UNIQUE(domain, rua))")
        connection.execute(
            f"CREATE INDEX IF NOT EXISTS {table}_rua ON {table}(lower(rua))")  # noqa: S608
        connection.executemany(f"INSERT OR IGNORE INTO {table} (domain, rua) VALUES (?, ?)",  # noqa: S608
                               pairs)
        connection.commit()
        stored = connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608
        domains = connection.execute(
            f"SELECT COUNT(DISTINCT domain) FROM {table}").fetchone()[0]  # noqa: S608
    finally:
        connection.close()
    return {"path": str(path), "added": len(pairs), "skipped": skipped,
            "rows": stored, "domains": domains}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path,
                        help="domain list, or CSV/TSV/JSON rows with domain and rua")
    parser.add_argument("--db", type=Path, required=True, help="SQLite file to create or merge into")
    parser.add_argument("--table", default="domains", help="table name (default: domains)")
    parser.add_argument("--merge", action="store_true", help="add to an existing database")
    parser.add_argument("--no-resolve", action="store_true",
                        help="never resolve a domain's _dmarc record (rows must carry rua)")
    arguments = parser.parse_args()

    try:
        rows = read_rows(arguments.input)
    except (OSError, ValueError) as exc:
        print(f"dmarc-db: cannot read {arguments.input}: {exc}", file=sys.stderr)
        return 1
    unresolved = 0
    if any(not str(rua).strip() for _domain, rua in rows):
        if arguments.no_resolve:
            print("dmarc-db: some rows have no rua and --no-resolve was given", file=sys.stderr)
            return 1
        resolved, unresolved = resolve_rows([str(domain) for domain, _rua in rows])
        rows = [(domain, rua) for domain, rua in rows if str(rua).strip()] + resolved
    try:
        result = build(arguments.db, rows, table=arguments.table, merge=arguments.merge)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"dmarc-db: cannot write {arguments.db}: {exc}", file=sys.stderr)
        return 1
    print(f"dmarc-db: {result['domains']} domain(s), {result['rows']} address pair(s) in {result['path']}")
    if result["skipped"]:
        print(f"dmarc-db: skipped {result['skipped']} row(s) without a usable domain and address",
              file=sys.stderr)
    if unresolved:
        print(f"dmarc-db: {unresolved} domain(s) had no DMARC rua/ruf address", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
