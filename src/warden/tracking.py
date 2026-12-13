"""Tracking-ID correlation over candidates Warden already holds.

tracking-relations records the GA/GTM/Pixel IDs a page embeds on that page's
candidate. This module groups those IDs by the hosts that carried them, so an
ID seen on more than one in-scope host is visible without any new request.
"""

from __future__ import annotations

from urllib.parse import urlsplit

# One ID can appear on many hosts; keep the payload bounded for the console.
MAX_HOSTS_PER_ID = 100


def shared_tracking_ids(candidates, limit: int = 200, shared_only: bool = False) -> dict:
    """Group candidate records by the tracking ID they carry.

    Only local candidate data is read: no lookup and no network request runs.
    """
    hosts: dict[str, set[str]] = {}
    pages: dict[str, int] = {}
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        value = candidate.get("value")
        if not isinstance(value, str) or "://" not in value:
            continue
        evidence = candidate.get("evidence")
        record = evidence.get("record") if isinstance(evidence, dict) else None
        identifiers = record.get("tracking_ids") if isinstance(record, dict) else None
        if not isinstance(identifiers, list):
            continue
        host = urlsplit(value).hostname
        if not host:
            continue
        for identifier in identifiers:
            if not isinstance(identifier, str) or not identifier:
                continue
            hosts.setdefault(identifier, set()).add(host.lower())
            pages[identifier] = pages.get(identifier, 0) + 1
    # Counts describe the returned view, so a filtered list cannot show a host
    # total that belongs to IDs the filter removed.
    selected = {identifier: names for identifier, names in hosts.items()
                if names and (not shared_only or len(names) > 1)}
    rows = [{"id": identifier,
             "hosts": sorted(names)[:MAX_HOSTS_PER_ID],
             "host_count": len(names),
             "pages": pages[identifier]}
            for identifier, names in selected.items()]
    rows.sort(key=lambda row: (-row["host_count"], -row["pages"], row["id"]))
    return {"total": len(rows),
            "shared": sum(1 for row in rows if row["host_count"] > 1),
            "hosts": len({host for names in selected.values() for host in names}),
            "groups": rows[:limit],
            "truncated": len(rows) > limit}
