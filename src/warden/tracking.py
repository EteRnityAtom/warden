"""Tracking-ID correlation over candidates Warden already holds.

tracking-relations records the GA/GTM/Pixel IDs a page embeds on that page's
candidate. This module groups those IDs by the hosts that carried them, so an
ID seen on more than one in-scope host is visible without any new request.
"""

from __future__ import annotations

from urllib.parse import urlsplit

# One ID can appear on many hosts and pages; keep the payload bounded.
MAX_HOSTS_PER_ID = 100
MAX_PAGES_PER_ID = 50


def shared_tracking_ids(candidates, limit: int = 200, shared_only: bool = False) -> dict:
    """Group candidate records by the tracking ID they carry.

    Only local candidate data is read: no lookup and no network request runs.
    """
    hosts: dict[str, set[str]] = {}
    pages: dict[str, list[dict]] = {}
    page_urls: dict[str, set[str]] = {}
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
            urls = page_urls.setdefault(identifier, set())
            if value not in urls:
                urls.add(value)
                recorded = pages.setdefault(identifier, [])
                if len(recorded) < MAX_PAGES_PER_ID:
                    recorded.append({"url": value, "host": host.lower()})
    for recorded in pages.values():
        recorded.sort(key=lambda page: page["url"])
    # Counts describe the returned view, so a filtered list cannot show a host
    # total that belongs to IDs the filter removed.
    selected = {identifier: names for identifier, names in hosts.items()
                if names and (not shared_only or len(names) > 1)}
    # A row opens the pages it came from, so each row carries those pages.
    rows = [{"id": identifier,
             "hosts": sorted(names)[:MAX_HOSTS_PER_ID],
             "host_count": len(names),
             "page_count": len(page_urls[identifier]),
             "pages": pages[identifier]}
            for identifier, names in selected.items()]
    rows.sort(key=lambda row: (-row["host_count"], -row["page_count"], row["id"]))
    return {"total": len(rows),
            "shared": sum(1 for row in rows if row["host_count"] > 1),
            "hosts": len({host for names in selected.values() for host in names}),
            "groups": rows[:limit],
            "truncated": len(rows) > limit}
