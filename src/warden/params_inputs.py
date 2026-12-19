"""Choose the inputs a bounded parameter-discovery stage can afford.

The deep recon's params stage spent its 50 targets on the seed alone: static
assets (``favicon.ico``, ``favicon-16x16.png?v=4``, ``manifest.webmanifest``),
``%5C``-escaped crawler artifacts and ``http://coderabbit.ai/`` which only
301s to https.  arjun then reported "No parameters were discovered" and no
application host was ever tested.

These helpers are local filters: they send nothing.  They drop values that
cannot carry a parameter and interleave the rest across hosts so a bounded
stage reaches application and API subdomains instead of spending every job on
the seed.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .triage import EXTENSION_TO_FAMILY, extension_of, normalize

# Catalog families whose files never take a parameter. ``config`` stays
# eligible: ``.json``/``.xml`` are API surfaces, not assets. ``script`` stays
# eligible for its dynamic suffixes (``.asmx``, ``.cgi``, ``.pl``).
STATIC_FAMILIES = frozenset({"image", "font", "style", "media", "archive",
                             "database", "crypto", "backup", "log", "document"})
# Static members of the ``script`` family, which also holds dynamic endpoints.
STATIC_SCRIPT_SUFFIXES = frozenset({"js", "mjs", "cjs", "jsx", "ts", "tsx",
                                    "map", "java", "coffee"})
# Query keys that defeat a cache or tag a campaign instead of naming an
# application parameter.  A URL carrying one is still tested, but it no longer
# outranks a real route: ``/api/surveys/?_=1782400141594&token=phc_...``, a
# PostHog beacon, took one of ``k.coderabbit.ai``'s four slots from
# ``/api/v1/dev``, which is where a parameter was actually found.
CACHE_OR_TRACKING_KEYS = frozenset({
    "_", "v", "ver", "version", "ts", "timestamp", "cb", "cache", "cachebust",
    "dpl", "nocache", "ref", "referrer", "fbclid", "gclid", "msclkid",
    "mc_cid", "mc_eid", "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "utm_id",
})

# Suffixes that never carry a parameter and are not in a catalog family.
STATIC_SUFFIXES = frozenset({"webmanifest", "appcache", "manifest", "vtt",
                             "rss", "atom"})


def _https_twin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(("https", parts.netloc, parts.path, parts.query, ""))


def is_eligible(url: str) -> bool:
    """True when a parameter scan of this already-normalised URL can learn something."""
    lowered = url.lower()
    if "%5c" in lowered or "\\" in url:
        # A crawler handed over a Windows path fragment; arjun would escape it
        # again and test a URL no server routes.
        return False
    suffix = extension_of(url)
    if suffix in STATIC_SUFFIXES or suffix in STATIC_SCRIPT_SUFFIXES:
        return False
    return EXTENSION_TO_FAMILY.get(suffix) not in STATIC_FAMILIES


def ranks_as_route(query: str) -> bool:
    """True when the query is evidence the route answers per parameter.

    A cache-buster or campaign id is added by the client or the campaign, not
    read by the application, so a URL carrying one ranks with the plain routes
    instead of ahead of them.  It stays eligible either way.
    """
    keys = {key.lower() for key, _value in parse_qsl(query, keep_blank_values=True)}
    return bool(keys) and not keys & CACHE_OR_TRACKING_KEYS


def select(urls, limit: int | None = None, statuses=None) -> tuple[list[str], dict]:
    """Return ``(ordered, summary)`` of parameter-discovery inputs.

    Static assets, escaped path artifacts, ``http://`` values whose     ``https://`` twin is already in the set and URLs already seen to answer 4xx/5xx are
    dropped: arjun aborts with an upstream ``AttributeError`` on a target whose
    base URL answers an error, so a slot spent there can never find a parameter.
    The stages now probe their inputs first, so a kept URL normally carries a
    fresh status from this run.
    An unknown status is not evidence of an error and keeps the URL.  The
    remaining URLs are interleaved one per host per round, so a bounded stage
    spends its slots on several live hosts instead of the first 50 rows of the
    apex.

    The returned list is not truncated: the caller applies the stage limit so
    its "kept N of M" bookkeeping stays in one place.  ``limit`` only sizes the
    per-host share.
    """
    normalized: list[str] = []
    seen: set[str] = set()
    for value in urls or ():
        if not isinstance(value, str):
            continue
        item = normalize(value)
        if item is None or item in seen:
            continue
        seen.add(item)
        normalized.append(item)

    https_forms = {item for item in normalized if urlsplit(item).scheme == "https"}
    summary = {"input": len(normalized), "static_asset": 0, "escaped": 0,
               "redirect_only": 0, "unanswered": 0, "duplicate_route": 0,
               "eligible": 0, "hosts": 0}
    # The status probe runs httpx with -ports, so httpx reports, and Warden
    # stores, ``http://host:80/path`` for an input it also holds as
    # ``http://host/path``. Normalise the keys here so a 4xx/5xx status found by
    # that probe still drops the URL: a live run kept all 668 inputs because
    # every stored key carried :80 or :443 and no input did.
    known: dict[str, int] = {}
    for key, code in (statuses.items() if isinstance(statuses, dict) else ()):
        if not isinstance(code, int):
            continue
        normalized_key = normalize(key)
        if normalized_key is not None:
            known[normalized_key] = code
    kept: list[str] = []
    for item in normalized:
        parts = urlsplit(item)
        if "%5c" in item.lower() or "\\" in item:
            summary["escaped"] += 1
        elif not is_eligible(item):
            summary["static_asset"] += 1
        elif parts.scheme == "http" and _https_twin(item) in https_forms:
            summary["redirect_only"] += 1
        elif isinstance(known.get(item), int) and 400 <= known[item] <= 599:
            summary["unanswered"] += 1
        else:
            kept.append(item)

    groups: dict[str, list[str]] = {}
    for item in kept:
        groups.setdefault(urlsplit(item).hostname or "", []).append(item)
    for group in groups.values():
        # A URL that already carries a query is a route the application answers
        # per parameter: a live arjun run found ``signing, automation`` on
        # ``/pricing?plan=pro`` and nothing on the SPA roots.  A cache-buster or
        # campaign id is not that evidence, so it ranks with the plain routes.
        # Deeper paths come next (application routes, not the marketing root); a
        # short CDN path still ranks behind both.
        group.sort(key=lambda item: (0 if ranks_as_route(urlsplit(item).query) else 1,
                                     -urlsplit(item).path.rstrip("/").count("/"),
                                     len(item)))
        # One slot per route.  The same path and query on another port is the
        # same handler, and a live run that spent three slots on
        # ``/api/surveys/`` at 80, 8080 and 8443 never reached the four
        # ``/api/v1|v3`` routes of the same host that carry parameters.  The
        # sort above keeps the standard-port https form, which is shortest.
        routes: set[tuple[str, str]] = set()
        unique: list[str] = []
        for item in group:
            parts = urlsplit(item)
            route = (parts.path.rstrip("/"), parts.query)
            if route in routes:
                summary["duplicate_route"] += 1
                continue
            routes.add(route)
            unique.append(item)
        group[:] = unique
    summary["eligible"] = sum(len(group) for group in groups.values())
    summary["hosts"] = len(groups)

    hosts = sorted(groups, key=lambda name: (-len(groups[name]), name))
    share = max(4, -(-limit // max(1, len(hosts)))) if limit else None
    ordered: list[str] = []
    taken = dict.fromkeys(hosts, 0)
    while True:
        progressed = False
        for host in hosts:
            group = groups[host]
            if not group or (share is not None and taken[host] >= share):
                continue
            ordered.append(group.pop(0))
            taken[host] += 1
            progressed = True
        if not progressed:
            break
    if limit and len(ordered) < limit:
        # A host with fewer URLs than its share leaves slots unfilled; fill them
        # from the hosts that still have inputs rather than under-spend.
        for host in hosts:
            for item in groups[host]:
                if len(ordered) >= limit:
                    break
                ordered.append(item)
    return ordered, summary


__all__ = ["CACHE_OR_TRACKING_KEYS", "STATIC_FAMILIES", "STATIC_SCRIPT_SUFFIXES",
           "STATIC_SUFFIXES", "is_eligible", "ranks_as_route", "select"]
