"""Deterministic URL triage for workflow handoff.

This module never sends traffic. It normalizes discovered URLs, deduplicates
them and can collapse them by endpoint, parameter signature or host so an
active validation stage receives a bounded, de-duplicated target set.

The optional attack buckets are deliberately name-based heuristics. A bucket
is a routing hint for the next validation playbook, never a vulnerability
claim or an automatic exploit decision.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .param_catalog import bucket_parameters, extension_family, extension_suffixes

TRACKING_KEYS = frozenset({
    "_ga", "_gl", "dclid", "fbclid", "gclid", "gbraid", "igshid", "mc_cid",
    "mc_eid", "msclkid", "wbraid", "yclid",
})
UNIQUE_MODES = frozenset({"url", "endpoint", "param", "host"})
DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
# Static assets sometimes carry an opaque base64 path/query fragment. It is not
# a parameter name, and indexing it as one polluted the review buckets.
_OPAQUE_PARAMETER = re.compile(r"^[A-Za-z0-9+/_-]{24,}={0,2}$")


def valid_parameter_name(name: str) -> bool:
    """Reject path fragments and base64-like tokens that only look like keys."""
    if not isinstance(name, str):
        return False
    if not name or len(name) > 64:
        return False
    if (any(character in name for character in "\\?#")
            or name.startswith(("-", "/"))
            or any(ord(character) < 32 or ord(character) == 127 for character in name)):
        return False
    if _OPAQUE_PARAMETER.fullmatch(name):
        token = name.rstrip("=")
        mixed = any(character.islower() for character in token) and any(
            character.isupper() for character in token)
        if name.endswith("=") or (mixed and any(character.isdigit() for character in token)) or len(token) >= 40:
            return False
    return True

# Parameter-name routing hints.  Multi-label on purpose: a `url=` parameter is
# both an SSRF sink candidate and an open-redirect candidate, and a `q=` search
# parameter can carry SQLi or XSS.  The operator still chooses the playbook.
BUCKET_ORDER = ("sqli", "xss", "ssrf", "redirect", "traversal", "xxe", "crlf",
                "nosql", "idor", "ssti", "cmdi", "generic")
BUCKETS = frozenset(BUCKET_ORDER)
BUCKET_PARAMS = {
    "sqli": frozenset({
        "id", "ids", "item", "item_id", "itemid", "product", "product_id", "category",
        "cat", "page", "page_id", "user", "user_id", "userid", "account", "account_id",
        "order", "order_id", "orderid", "num", "number", "count", "limit", "offset",
        "start", "end", "date", "year", "month", "filter", "sort", "column",
        # HUNT-style names that frequently carry a database-backed identifier
        # even when the application does not call it "id".
        "admin", "author", "blog", "cart", "cid", "comment", "doc", "document",
        "email", "folder", "group", "image", "key", "module", "news", "post",
        "query", "report", "role", "row", "section", "select", "sql", "table",
        "task", "test", "thread", "ticket", "type", "update", "view", "week",
    }),
    "xss": frozenset({
        "q", "query", "search", "s", "term", "keyword", "keywords", "name", "username",
        "message", "msg", "comment", "body", "content", "title", "description", "text",
        "callback", "jsonp", "lang", "error", "notice", "ref",
    }),
    "ssrf": frozenset({
        "url", "uri", "u", "link", "target", "dest", "destination", "redirect",
        "redirect_url", "redirect_uri", "return", "return_url", "returnurl", "next",
        "continue", "callback", "webhook", "host", "hostname", "domain", "image", "img",
        "image_url", "fetch", "feed", "proxy", "src", "source",
    }),
    "redirect": frozenset({
        "redirect", "redirect_url", "redirect_uri", "return", "return_url", "returnurl",
        "next", "continue", "dest", "destination", "target", "url", "uri", "link",
        "callback", "goto", "out", "view",
    }),
    # Object references are a routing hint only. Warden has no reviewed IDOR
    # scanner, so this bucket feeds a manual two-identity review rather than an
    # automatic attack. Names intentionally overlap sqli/ssrf labels.
    "idor": frozenset({
        "id", "ids", "uid", "uuid", "guid", "user", "user_id", "userid", "account",
        "account_id", "customer", "customer_id", "profile", "profile_id", "member",
        "member_id", "tenant", "tenant_id", "org", "org_id", "organization",
        "organization_id", "group", "group_id", "project", "project_id", "order",
        "order_id", "invoice", "invoice_id", "doc", "document", "document_id", "file",
        "file_id", "object", "object_id", "record", "record_id", "item", "item_id",
        "number", "num", "ref", "reference", "slug", "key",
    }),
    "ssti": frozenset({
        "template", "tpl", "view", "theme", "layout", "render", "format", "page_template",
    }),
    "cmdi": frozenset({
        "cmd", "command", "exec", "execute", "shell", "ping", "system", "run", "process",
        "daemon", "hostname", "ip",
    }),
    # These names are completed by the persisted catalog below. Keeping the
    # bases here preserves the reviewed defaults if an operator replaces the
    # catalog with a narrower local copy.
    "traversal": frozenset({"file", "filename", "path", "page", "include", "download"}),
    "xxe": frozenset({"xml", "xmlfile", "dtd", "entity"}),
    "crlf": frozenset({"url", "redirect", "return", "next", "header", "location"}),
    "nosql": frozenset({"id", "user", "query", "filter", "where"}),
}

# Package data is the canonical vocabulary; the literal sets above are the
# reviewed safety net for the categories that existed before the catalog.
_CATALOG_PARAMS = bucket_parameters()
BUCKET_PARAMS = {name: frozenset(set(BUCKET_PARAMS.get(name, ())) |
                                 set(_CATALOG_PARAMS.get(name, ())))
                 for name in BUCKET_ORDER}
EXTENSION_GROUPS = extension_suffixes()
EXTENSION_TO_FAMILY = {suffix: family for family, suffixes in EXTENSION_GROUPS.items()
                       for suffix in suffixes}
# Asset-serving routes carry query parameters that are transform instructions,
# not injectable inputs. The Next.js image optimizer answers
# /_next/image?url=…&w=…&q=… with a resized image, and a validator pointed at
# it burns its whole budget: one sstimap job spent 3,600 s on such a URL before
# its wall-clock timeout killed it.
ASSET_ROUTES = ("/_next/image", "/_next/static/", "/_vercel/image", "/_ipx/",
                "/cdn-cgi/image/", "/imgproxy/", "/image_proxy", "/resize-image",
                "/.netlify/images", "/thumbor/")


def _split(value):
    if not isinstance(value, str) or not value or len(value) > 131072 or "\x00" in value:
        return None
    # Crawlers often hand over HTML-escaped hrefs. Treat ``&amp;`` as the
    # query separator it represents instead of parsing ``amp;name`` as a
    # parameter name.
    parts = urlsplit(value.strip().replace("&amp;", "&"))
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS or parts.username is not None or parts.password is not None:
        return None
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.lower().rstrip(".")
    if not host or any(character.isspace() for character in host):
        return None
    if ":" in host:
        try:
            import ipaddress
            if ipaddress.ip_address(host).version != 6:
                return None
        except ValueError:
            return None
        netloc = "[" + host + "]"
    else:
        netloc = host
    if port is not None and port != DEFAULT_PORTS[scheme]:
        netloc += ":" + str(port)
    return scheme, netloc, parts.path or "/", parts.query


def normalize(value: str, *, drop_tracking: bool = False) -> str | None:
    """Return an http(s)/ws(s) URL without fragment, default port or query disorder."""
    split = _split(value)
    if split is None:
        return None
    scheme, netloc, path, raw_query = split
    pairs = parse_qsl(raw_query, keep_blank_values=True)
    if drop_tracking:
        pairs = [(key, item) for key, item in pairs
                 if key.lower() not in TRACKING_KEYS and not key.lower().startswith("utm_")]
    pairs.sort(key=lambda pair: (pair[0].lower(), pair[0], pair[1]))
    return urlunsplit((scheme, netloc, path, urlencode(pairs, doseq=True), ""))


def parameters(normalized: str) -> list[str]:
    """Sorted unique non-empty parameter names of an already normalised URL."""
    query = urlsplit(normalized).query
    return sorted({key for key, _value in parse_qsl(query, keep_blank_values=True)
                   if valid_parameter_name(key)})


def classify(normalized: str) -> frozenset[str]:
    """Return the parameter-name attack buckets for an already normalised URL.

    URLs without query parameters have no bucket.  URLs with parameters that
    do not match a specific hint are returned as ``generic`` so every
    parameter-bearing candidate still has a deterministic handoff.
    """
    names = parameters(normalized)
    if not names:
        return frozenset()
    lowered = {name.casefold() for name in names}
    found = {bucket for bucket, hints in BUCKET_PARAMS.items() if lowered & hints}
    return frozenset(found or {"generic"})


def classify_url(value: str) -> frozenset[str]:
    """Classify a raw URL without sending traffic; invalid input yields no buckets."""
    normalized = normalize(value)
    return classify(normalized) if normalized is not None else frozenset()


def extension_of(normalized: str) -> str:
    """Return the lower-case file suffix of an already normalised URL.

    Compound suffixes such as ``tar.gz`` are kept as one suffix, because an
    archive handoff should not be confused with the ``gz`` transport encoding.
    """
    name = urlsplit(normalized).path.rsplit("/", 1)[-1].lower()
    if "." not in name:
        return ""
    parts = name.rsplit(".", 2)
    if len(parts) == 3 and ".".join(parts[-2:]) in EXTENSION_TO_FAMILY:
        return ".".join(parts[-2:])
    suffix = parts[-1]
    # Count every ordinary suffix for sorting, not only the known static
    # families.  ``.php``/``.aspx`` are still endpoint languages, while
    # ``.zip``/``.png`` additionally receive a static family below.
    return suffix if 2 <= len(suffix) <= 16 and suffix.isalnum() else ""


def extension_group(normalized: str) -> str:
    """Return the catalog family for a URL suffix, or an empty string."""
    return extension_family(extension_of(normalized))


def asset_route(path: str) -> bool:
    """True when a URL path is an asset-transformer route, not an endpoint."""
    lowered = path.casefold()
    return any(lowered == route or lowered.startswith(route) for route in ASSET_ROUTES)


def static_asset(normalized: str) -> bool:
    """True for a static file or an asset-transforming route with parameters."""
    suffix = extension_of(normalized)
    if suffix and extension_family(suffix):
        return True
    return asset_route(urlsplit(normalized).path)


def triage(values, *, unique: str = "url", params_only: bool = False,
           drop_tracking: bool = False, bucket: str | None = None,
           extension: str | None = None, exclude_static: bool = False,
           sample_limit: int = 5) -> dict:
    """Normalise, filter and group URLs without any network activity.

    ``unique`` selects the handoff signature:
    ``url`` keeps every distinct normalised URL, ``endpoint`` collapses values
    that differ only by query string, ``param`` additionally collapses parameter
    order/values to one representative URL per named parameter set (the useful
    handoff for XSS/SQLi validation), and ``host`` keeps one URL per origin.

    ``bucket`` optionally keeps only URLs whose parameter names match one of
    the deterministic attack buckets in ``BUCKETS``.  Use ``all`` to compute
    bucket counts without filtering.  This is local routing only: no request
    is sent and no tool is launched.
    """
    if unique not in UNIQUE_MODES:
        raise ValueError("unique must be url, endpoint, param or host")
    if type(params_only) is not bool or type(drop_tracking) is not bool or type(exclude_static) is not bool:
        raise ValueError("triage switches must be booleans")
    if bucket not in (None, "all") and bucket not in BUCKETS:
        raise ValueError("bucket must be all or one of " + ", ".join(BUCKET_ORDER))
    if type(sample_limit) is not int or not 1 <= sample_limit <= 50:
        raise ValueError("sample_limit must be 1..50")
    selected_extension = None
    if extension is not None:
        if not isinstance(extension, str) or not extension.strip():
            raise ValueError("extension must be a suffix or extension family")
        selected_extension = extension.strip().lower().lstrip(".")
        if selected_extension not in EXTENSION_GROUPS and selected_extension not in EXTENSION_TO_FAMILY:
            raise ValueError("extension must be a known suffix or extension family")
    if isinstance(values, str):
        values = [values]
    if values is None:
        values = []
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise TypeError("triage values must be a collection of URLs")

    groups = {}
    parameter_names = set()
    bucket_counts = {name: 0 for name in BUCKET_ORDER}
    extension_counts = {}
    extension_family_counts = {}
    extension_samples = {}
    seen = invalid = without_params = duplicates = bucket_filtered = 0
    extension_filtered = static_filtered = static_count = 0
    for raw in values:
        seen += 1
        normalized = normalize(raw, drop_tracking=drop_tracking)
        if normalized is None:
            invalid += 1
            continue
        parts = urlsplit(normalized)
        names = parameters(normalized)
        suffix = extension_of(normalized)
        family = extension_family(suffix) if suffix else ""
        is_static = bool(family) or asset_route(parts.path)
        if suffix:
            extension_counts[suffix] = extension_counts.get(suffix, 0) + 1
            samples = extension_samples.setdefault(suffix, [])
            if len(samples) < sample_limit:
                samples.append(normalized)
        if family:
            extension_family_counts[family] = extension_family_counts.get(family, 0) + 1
        if is_static:
            static_count += 1
        if not names:
            without_params += 1
            if params_only or unique == "param":
                continue
        parameter_names.update(names)
        labels = classify(normalized)
        for label in labels:
            bucket_counts[label] += 1
        if bucket not in (None, "all") and bucket not in labels:
            bucket_filtered += 1
            continue
        if selected_extension is not None and suffix != selected_extension and family != selected_extension:
            extension_filtered += 1
            continue
        if exclude_static and is_static:
            static_filtered += 1
            continue
        endpoint = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if unique == "url":
            key = normalized
        elif unique == "endpoint":
            key = endpoint
        elif unique == "param":
            key = endpoint + "?" + "&".join(names)
        else:
            key = parts.netloc
        previous = groups.get(key)
        if previous is None:
            groups[key] = normalized
        else:
            duplicates += 1
            if normalized < previous:
                groups[key] = normalized

    urls = sorted(groups.values())
    parameterized = sum(1 for value in urls if parameters(value))
    endpoint_count = len({urlunsplit((urlsplit(value).scheme, urlsplit(value).netloc,
                                      urlsplit(value).path, "", "")) for value in urls})
    return {
        "urls": urls,
        "input": seen,
        "output": len(urls),
        "collapsed": duplicates,
        "invalid": invalid,
        "without_params": without_params,
        "parameterized": parameterized,
        "unparameterized": len(urls) - parameterized,
        "endpoint_count": endpoint_count,
        "param_count": len(parameter_names),
        "parameters": sorted(parameter_names)[:100],
        "samples": urls[:sample_limit],
        "unique": unique,
        "params_only": params_only,
        "drop_tracking": drop_tracking,
        "bucket": bucket,
        "bucket_filtered": bucket_filtered,
        "bucket_counts": bucket_counts,
        "buckets": {name: count for name, count in bucket_counts.items() if count},
        "extension": selected_extension,
        "exclude_static": exclude_static,
        "extension_counts": dict(sorted(extension_counts.items())),
        "extension_families": dict(sorted(extension_family_counts.items())),
        "extension_samples": dict(sorted(extension_samples.items())),
        "static_count": static_count,
        "extension_filtered": extension_filtered,
        "static_filtered": static_filtered,
    }


__all__ = [
    "ASSET_ROUTES", "BUCKETS", "BUCKET_ORDER", "BUCKET_PARAMS", "DEFAULT_PORTS",
    "TRACKING_KEYS", "EXTENSION_GROUPS", "EXTENSION_TO_FAMILY", "UNIQUE_MODES",
    "asset_route", "classify", "classify_url", "extension_group", "extension_of",
    "normalize", "parameters", "static_asset", "triage",
]
