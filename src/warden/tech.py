"""Normalise technology fingerprints from reviewed HTTP adapters.

The two adapters that deliberately collect technology data are httpx (JSON
``tech``/``webserver`` fields) and whatweb (plugin/value output).  Keeping the
normalisation here means the candidate store, surface view and browser use the
same bounded ``{name, version, source}`` records instead of parsing tool text in
several places.
"""

from __future__ import annotations

import re

MAX_TECHNOLOGIES = 40
MAX_NAME = 100
MAX_VERSION = 80
_VERSIONED = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9 ._+()&'/-]{0,99}?)\s*"
    r"(?:[:/]\s*|\s+)(?P<version>\d[A-Za-z0-9._+~-]{0,79})\s*$"
)
_WHATWEB_TOKEN = re.compile(r"([A-Za-z][A-Za-z0-9_.-]{0,60})\[([^\]]*)\]")
# Plugins that describe metadata rather than an installed technology.
_WHATWEB_NOISE = frozenset({
    "Country", "IP", "Title", "RedirectLocation", "UncommonHeaders", "HTML5",
    "Script", "Meta-Refresh", "Cookies", "Cookie", "Email", "Phone", "Address",
    "Account", "Open-Graph-Protocol", "Twitter-Cards", "HttpOnly",
    "Strict-Transport-Security", "X-Frame-Options", "X-XSS-Protection",
    "Content-Security-Policy", "Referrer-Policy", "Permissions-Policy",
    "X-Content-Type-Options", "Set-Cookie", "Link", "Powered-By",
})
# Plugins where the value names the product (or where the plugin itself is the
# product and the value is its version).
_WHATWEB_VALUE_IS_PRODUCT = frozenset({
    "HTTPServer", "X-Powered-By", "MetaGenerator", "Powered-By", "Server",
})
_WHATWEB_PRODUCTS = frozenset({
    "nginx", "Apache", "Apache-Tomcat", "IIS", "Microsoft-IIS", "OpenSSL",
    "PHP", "ASP.NET", "ASP", "Java", "Python", "Ruby", "Node.js", "Deno",
    "WordPress", "Drupal", "Joomla", "Magento", "Shopify", "Wix", "Squarespace",
    "Laravel", "Symfony", "Django", "Flask", "Rails", "Express", "Next.js",
    "Nuxt.js", "Vue.js", "React", "AngularJS", "Angular", "jQuery", "Bootstrap",
    "Cloudflare", "Amazon-CloudFront", "AWS", "Google-Analytics", "HSTS",
})


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip(" \t,;|")


def _item(name: str, version: str = "", source: str = "") -> dict | None:
    name = _clean(str(name))[:MAX_NAME]
    version = _clean(str(version))[:MAX_VERSION]
    if not name or not re.search(r"[A-Za-z]", name):
        return None
    if name.lower() in {"unknown", "unidentified", "none", "n/a", "null"}:
        return None
    # Strip a product prefix repeated by whatweb's value, e.g.
    # HTTPServer[nginx/1.18.0] -> name nginx, not "HTTPServer nginx".
    if version and name.lower() in {version.split("/", 1)[0].lower(),
                                    version.split(" ", 1)[0].lower()}:
        name = version.split("/", 1)[0].split(" ", 1)[0]
    return {"name": name, "version": version, "source": source}


def normalise_one(value, source: str = "", trusted: bool = False) -> dict | None:
    """Return one bounded technology record from a tool value.

    ``trusted`` is set only for values that came from a tool's technology field
    or a parsed whatweb plugin. Untrusted bare values must look like a product
    name rather than arbitrary prose.
    """
    if isinstance(value, dict):
        name = value.get("name") or value.get("product") or value.get("technology")
        version = value.get("version") or value.get("ver") or ""
        return _item(name or "", str(version), source) if name else None
    if not isinstance(value, str):
        return None
    value = _clean(value)
    if not value or len(value) > 240:
        return None
    match = _VERSIONED.match(value)
    if match:
        return _item(match.group("name"), match.group("version"), source)
    # A bare product name is useful, but do not turn arbitrary prose into a
    # technology claim. Tool-provided fields are trusted; a manually supplied
    # string must be a single token or contain a capital/digit marker.
    if (re.fullmatch(r"[A-Za-z][A-Za-z0-9 ._+()&'/-]{1,99}", value)
            and (trusted or len(value.split()) == 1
                 or any(char.isupper() or char.isdigit() for char in value))):
        return _item(value, "", source)
    return None


def normalise_many(values, source: str = "", trusted: bool = False) -> list[dict]:
    if values is None:
        return []
    if isinstance(values, (str, dict)):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        return []
    result: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for value in values:
        item = normalise_one(value, source, trusted)
        if item is None:
            continue
        key = (item["name"].casefold(), item["version"].casefold())
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
        if len(result) >= MAX_TECHNOLOGIES:
            break
    return result


def from_record(record, source: str = "") -> list[dict]:
    """Extract technology records from an adapter's parsed JSON/record."""
    if not isinstance(record, dict):
        return []
    values = []
    for key in ("tech", "technologies", "technology", "tech_stack"):
        candidate = record.get(key)
        if candidate is not None:
            values.extend(candidate if isinstance(candidate, (list, tuple, set)) else [candidate])
    # httpx includes the HTTP server only when -server is selected; Warden
    # requests it explicitly with the technology detector, but keep this
    # fallback for older records and for whatweb's metadata.
    webserver = record.get("webserver") or record.get("web_server")
    if webserver:
        values.append(webserver)
    return normalise_many(values, source, trusted=True)


def whatweb_technologies(line: str) -> list[dict]:
    """Parse ``Name[value]`` plugins from one whatweb output line.

    Only reviewed product/version pairs are retained.  ``Country``, ``IP``,
    ``Title`` and security-header plugins are metadata, not technologies.
    """
    _, separator, rest = line.partition(" ")
    if not separator:
        return []
    values: list[dict] = []
    for match in _WHATWEB_TOKEN.finditer(rest):
        plugin, raw_value = match.group(1), _clean(match.group(2))
        if plugin in _WHATWEB_NOISE:
            continue
        if plugin in _WHATWEB_VALUE_IS_PRODUCT:
            item = normalise_one(raw_value, "whatweb", trusted=True)
            if item:
                values.append(item)
            continue
        # A plugin whose value is a version, e.g. PHP[8.2.1] or jQuery[3.7].
        if raw_value and re.match(r"\d", raw_value):
            item = normalise_one(f"{plugin} {raw_value}", "whatweb", trusted=True)
            if item:
                values.append(item)
            continue
        if plugin in _WHATWEB_PRODUCTS and not raw_value:
            item = normalise_one(plugin, "whatweb", trusted=True)
            if item:
                values.append(item)
    # Some whatweb plugins print a bare product name outside the
    # ``Plugin[value]`` form. Only retain reviewed product names here so a
    # status marker or page word cannot become a technology claim.
    remainder = _WHATWEB_TOKEN.sub(" ", rest)
    for token in re.findall(r"\b[A-Za-z][A-Za-z0-9_.-]{1,60}\b", remainder):
        if token in _WHATWEB_PRODUCTS:
            item = normalise_one(token, "whatweb", trusted=True)
            if item:
                values.append(item)
    return normalise_many(values, "whatweb", trusted=True)


def whatweb_json_technologies(record: dict) -> list[dict]:
    """Read the plugin map from whatweb's ``--log-json`` record.

    A plugin value is ``{"version": [...]}`` or ``{"string": [...]}``; the
    plugin name is the product for most entries while HTTPServer, X-Powered-By
    and MetaGenerator carry the product in the string value.
    """
    if not isinstance(record, dict) or not isinstance(record.get("plugins"), dict):
        return []
    values: list[dict] = []
    for plugin, details in record["plugins"].items():
        if plugin in _WHATWEB_NOISE or not isinstance(details, dict):
            continue
        version = details.get("version")
        if isinstance(version, list) and version:
            raw = _clean(str(version[0]))
            item = normalise_one(f"{plugin} {raw}", "whatweb", trusted=True)
            if item:
                values.append(item)
            continue
        string = details.get("string")
        if isinstance(string, list) and string:
            raw = _clean(str(string[0]))
            if plugin in _WHATWEB_VALUE_IS_PRODUCT:
                for part in raw.split(","):
                    item = normalise_one(part.strip(), "whatweb", trusted=True)
                    if item:
                        values.append(item)
            elif raw and re.match(r"\d", raw):
                item = normalise_one(f"{plugin} {raw}", "whatweb", trusted=True)
                if item:
                    values.append(item)
            continue
        if plugin in _WHATWEB_PRODUCTS:
            item = normalise_one(plugin, "whatweb", trusted=True)
            if item:
                values.append(item)
    return normalise_many(values, "whatweb", trusted=True)


def from_candidate(candidate: dict) -> list[dict]:
    """Return all technologies attached to one candidate row."""
    if not isinstance(candidate, dict):
        return []
    values = normalise_many(candidate.get("tech"), candidate.get("tool", ""), trusted=True)
    evidence = candidate.get("evidence")
    if isinstance(evidence, dict):
        values.extend(from_record(evidence.get("record"), candidate.get("tool", "")))
    # Preserve order and remove duplicates across the two storage forms.
    return normalise_many(values, candidate.get("tool", ""), trusted=True)


def label(item: dict) -> str:
    return f"{item.get('name', '')} {item.get('version', '')}".strip()
