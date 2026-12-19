#!/usr/bin/env python3
"""Offline passive subdomain lookup in an OpenINTEL ``subs.db``.

OpenINTEL's forward-DNS measurements of the Cisco Umbrella Top 1M toplist are
packed into one SQLite file with ``domains(domain, sub)`` rows: roughly 40
million unique subdomains, keyed by their registrable root and deduplicated
across a five-year window. The ``openintel-subs`` CLI queries that snapshot;
Warden reads the same file directly, so an operator only has to name it --
there is no binary to build and no query reaches the target or a provider.

Exactly one local read happens: a keyed lookup of the target's own root
domain. Rows are printed one FQDN per line on stdout, the shape every other
Warden asset-discovery stage already reads, so the generic parser picks them
up with no extra wiring. The file is opened read-only, nothing is written, and
no socket is opened. An empty result is a completed, empty lookup.

Usage: openintel_subs.py <domain> --db <path-to-subs.db> [--limit N]
"""
from __future__ import annotations

import argparse
import re
import sqlite3
import sys

DOMAIN_PATTERN = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9_])?")
def open_readonly(path: str) -> sqlite3.Connection:
    """Open the operator's snapshot without any chance of writing to it."""
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)


def lookup(path: str, domain: str, limit: int | None = None) -> list[str]:
    """Every subdomain recorded under ``domain``, in name order.

    ``limit`` is optional. When omitted (the adapter default), the full result
    set is returned; an explicit positive integer can still cap one lookup.
    """
    host = domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.fullmatch(host):
        raise ValueError(f"invalid domain: {domain!r}")
    if limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("limit must be a positive integer")
    connection = open_readonly(path)
    try:
        # The table is the snapshot's own contract, not something the caller
        # picks: a missing table means this file is not an OpenINTEL subs.db.
        if limit is None:
            cursor = connection.execute(
                "SELECT sub FROM domains WHERE domain = ? ORDER BY sub", (host,))
        else:
            cursor = connection.execute(
                "SELECT sub FROM domains WHERE domain = ? ORDER BY sub LIMIT ?",
                (host, limit))
        return [name for (name,) in cursor.fetchall() if isinstance(name, str) and name]
    finally:
        connection.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("domain", help="registrable root domain to look up")
    parser.add_argument("--db", required=True, help="path to the operator's subs.db")
    parser.add_argument("--limit", type=int, default=None,
                        help="optional maximum subdomains to print (default: all)")
    arguments = parser.parse_args()

    try:
        names = lookup(arguments.db, arguments.domain, arguments.limit)
    except (OSError, sqlite3.Error) as exc:
        print(f"openintel-subs: cannot read the snapshot: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"openintel-subs: {exc}", file=sys.stderr)
        return 2
    for name in names:
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
