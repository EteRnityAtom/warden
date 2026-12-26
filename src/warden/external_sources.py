"""Key-optional external data source connectors (passive OSINT).

Each connector talks to a well-known third-party API, reads credentials from
environment variables only, returns normalized rows and never prints or stores
the credentials.  Base URLs can be overridden with WARDEN_*_API_BASE for
proxies/tests.  These lookups do not contact the target.
"""

from __future__ import annotations

import base64
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

DEFAULT_BASES = {
    "shodan": "https://api.shodan.io",
    "fofa": "https://fofa.info",
    "censys": "https://search.censys.io",
    "whoxy": "https://api.whoxy.com",
    "rdap": "https://rdap.org",
    "bgp": "https://api.bgpview.io",
    "msrealm": "https://login.microsoftonline.com",
    "doh": "https://dns.google",
}
BASES_ENV = {
    "shodan": "WARDEN_SHODAN_API_BASE",
    "fofa": "WARDEN_FOFA_API_BASE",
    "censys": "WARDEN_CENSYS_API_BASE",
    "whoxy": "WARDEN_WHOXY_API_BASE",
    "rdap": "WARDEN_RDAP_API_BASE",
    "bgp": "WARDEN_BGP_API_BASE",
    "msrealm": "WARDEN_MS_REALM_API_BASE",
    "doh": "WARDEN_DOH_API_BASE",
}
DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$")


class SourceError(ValueError):
    """A connector failed; messages never contain credentials."""


def _base(name: str) -> str:
    return os.environ.get(BASES_ENV[name], DEFAULT_BASES[name]).rstrip("/")


def _http(url: str, headers: dict | None = None, *, timeout: float = 20.0,
          max_bytes: int = 5_000_000, data: bytes | None = None) -> bytes:
    request = Request(url, headers=headers or {}, data=data)
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except HTTPError as exc:
        raise SourceError(f"provider returned HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise SourceError(f"provider request failed: {type(exc).__name__}") from None
    if len(raw) > max_bytes:
        raise SourceError("provider response exceeds size limit")
    return raw


def _json(url: str, headers: dict | None = None, **kwargs):
    raw = _http(url, headers, **kwargs)
    try:
        return json.loads(raw)
    except ValueError:
        raise SourceError("provider returned invalid JSON") from None


def _domain(value: str) -> str:
    domain = str(value or "").strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        raise SourceError("invalid domain")
    return domain


def _rows(source: str, values, limit: int) -> list[dict]:
    rows, seen = [], set()
    for value in values:
        if not isinstance(value, str):
            continue
        value = value.strip()
        if not value or len(value) > 4096 or value in seen:
            continue
        seen.add(value)
        rows.append({"type": "EXTERNAL", "source": source, "value": value})
        if limit and len(rows) >= limit:
            break
    return rows


def shodan_subdomains(domain: str, api_key: str | None = None, limit: int = 0) -> list[dict]:
    domain = _domain(domain)
    key = api_key or os.environ.get("SHODAN_API_KEY", "")
    if not key:
        raise SourceError("SHODAN_API_KEY is not set")
    query = urlencode({"key": key})
    data = _json(f"{_base('shodan')}/dns/domain/{quote(domain)}?{query}")
    values = []
    for name in data.get("subdomains") or []:
        if isinstance(name, str) and name:
            values.append(name if name.endswith("." + domain) else f"{name}.{domain}")
    for item in data.get("data") or []:
        if isinstance(item, dict) and isinstance(item.get("subdomain"), str):
            sub = item["subdomain"]
            values.append(sub if sub.endswith("." + domain) else f"{sub}.{domain}")
    return _rows("shodan", values, limit)


def fofa_search(query: str, email: str | None = None, key: str | None = None,
                limit: int = 0) -> list[dict]:
    email = email or os.environ.get("FOFA_EMAIL", "")
    key = key or os.environ.get("FOFA_KEY", "")
    if not email or not key:
        raise SourceError("FOFA_EMAIL and FOFA_KEY are required")
    encoded = base64.b64encode(str(query).encode()).decode()
    params = urlencode({"email": email, "key": key, "qbase64": encoded,
                        "size": min(limit, 1000) if limit else 1000, "fields": "host,ip,port"})
    data = _json(f"{_base('fofa')}/api/v1/search/all?{params}")
    values = []
    for item in data.get("results") or []:
        if isinstance(item, list) and item:
            host = item[0] if isinstance(item[0], str) else ""
            if host:
                values.append(host if "://" in host else f"http://{host}")
        elif isinstance(item, dict) and item.get("host"):
            values.append(str(item["host"]))
    return _rows("fofa", values, limit)


def censys_search(query: str, api_id: str | None = None, api_secret: str | None = None,
                  limit: int = 0) -> list[dict]:
    api_id = api_id or os.environ.get("CENSYS_API_ID", "")
    api_secret = api_secret or os.environ.get("CENSYS_API_SECRET", "")
    if not api_id or not api_secret:
        raise SourceError("CENSYS_API_ID and CENSYS_API_SECRET are required")
    token = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()
    params = urlencode({"q": query, "per_page": min(limit, 100) if limit else 100})
    data = _json(f"{_base('censys')}/api/v2/hosts/search?{params}",
                 headers={"Authorization": f"Basic {token}", "Accept": "application/json"})
    values = []
    for hit in ((data.get("result") or {}).get("hits") or []):
        if not isinstance(hit, dict):
            continue
        if hit.get("ip"):
            values.append(str(hit["ip"]))
        names = hit.get("names") or hit.get("name") or []
        if isinstance(names, str):
            names = [names]
        for name in names:
            if isinstance(name, str):
                values.append(name)
    return _rows("censys", values, limit)


def whoxy_reverse(query: str, api_key: str | None = None, limit: int = 0) -> list[dict]:
    key = api_key or os.environ.get("WHOXY_API_KEY", "")
    if not key:
        raise SourceError("WHOXY_API_KEY is not set")
    params = urlencode({"key": key, "reverse": "whois", "query": query, "mode": "live"})
    data = _json(f"{_base('whoxy')}/?{params}")
    values = []
    for item in data.get("search_result") or data.get("domains") or []:
        if isinstance(item, dict):
            value = item.get("domain_name") or item.get("domain")
            if isinstance(value, str):
                values.append(value)
    return _rows("whoxy", values, limit)


def rdap_lookup(domain: str, limit: int = 0) -> list[dict]:
    domain = _domain(domain)
    data = _json(f"{_base('rdap')}/domain/{quote(domain)}")
    values = []
    if isinstance(data.get("ldhName"), str):
        values.append(data["ldhName"].lower())
    for server in data.get("nameservers") or []:
        if isinstance(server, dict) and isinstance(server.get("ldhName"), str):
            values.append(server["ldhName"].lower())
    return _rows("rdap", values, limit)


def bgp_lookup(query: str, limit: int = 0) -> list[dict]:
    query = str(query or "").strip()
    if not query:
        raise SourceError("BGP query is required")
    if re.fullmatch(r"(?i)as\d+", query):
        data = _json(f"{_base('bgp')}/asn/{quote(query)}/prefixes")
        values = [item.get("prefix") for item in (data.get("data") or {}).get("prefixes") or []
                  if isinstance(item, dict)]
    else:
        data = _json(f"{_base('bgp')}/ip/{quote(query)}")
        values = [item.get("prefix") for item in (data.get("data") or {}).get("prefixes") or []
                  if isinstance(item, dict)]
        if isinstance((data.get("data") or {}).get("ip"), str):
            values.insert(0, data["data"]["ip"])
    return _rows("bgp", values, limit)


def _doh_answers(name: str, record_type: str) -> list[str]:
    params = urlencode({"name": name, "type": record_type})
    data = _json(f"{_base('doh')}/resolve?{params}")
    answers = []
    for item in data.get("Answer") or []:
        if isinstance(item, dict) and isinstance(item.get("data"), str):
            answers.append(item["data"].strip().strip('"').rstrip(".").lower())
    return answers


def _dns_saas_rows(domain: str) -> tuple[list[dict], list[str]]:
    failures = []
    try:
        mx = _doh_answers(domain, "MX")
    except SourceError as exc:
        mx, failures = [], ["mx: " + str(exc)]
    try:
        txt = _doh_answers(domain, "TXT")
    except SourceError as exc:
        txt = []
        failures.append("txt: " + str(exc))
    dkim = []
    try:
        dkim = _doh_answers("google._domainkey." + domain, "TXT")
    except SourceError:
        pass
    hosts = [value.split()[-1].lower().rstrip(".") for value in mx if value]
    texts = " | ".join(txt + dkim).lower()
    providers: dict[str, list[str]] = {}

    def add(provider: str, evidence: str) -> None:
        providers.setdefault(provider, [])
        if evidence not in providers[provider]:
            providers[provider].append(evidence)

    for host in hosts:
        if host.endswith("mail.protection.outlook.com"):
            add("microsoft365", "mx:" + host)
        if host in {"aspmx.l.google.com", "smtp.google.com"} or re.fullmatch(
                r"alt[1-4]\.aspmx\.l\.google\.com", host):
            add("google-workspace", "mx:" + host)
        if host.endswith("zoho.com") or host.endswith("zohomail.com"):
            add("zoho", "mx:" + host)
        if host.endswith("pphosted.com") or host.endswith("proofpoint.com"):
            add("proofpoint", "mx:" + host)
        if host.endswith("mimecast.com"):
            add("mimecast", "mx:" + host)
    if "spf.protection.outlook.com" in texts:
        add("microsoft365", "spf")
    if "_spf.google.com" in texts or dkim:
        add("google-workspace", "spf/dkim")
    if "zoho.com" in texts or "zohomail.com" in texts:
        add("zoho", "spf")
    verification = {
        "slack-domain-verification": "slack",
        "atlassian-domain-verification": "atlassian",
        "google-site-verification": "google-site-verification",
        "facebook-domain-verification": "meta",
        "ms=ms": "microsoft365-verification",
        "zoom_verification": "zoom",
        "docusign=": "docusign",
        "cisco-ci-domain-verification": "cisco",
    }
    for token, provider in verification.items():
        if token.lower() in texts:
            add(provider, "txt:" + token)
    rows = [{"type": "EXTERNAL", "source": "saas-tenant", "provider": provider,
             "domain": domain, "confidence": "strong" if any(
                 item.startswith("mx:") for item in evidence) else "medium",
             "evidence": evidence}
            for provider, evidence in sorted(providers.items())]
    return rows, failures


def saas_tenant(domain: str, limit: int = 0) -> list[dict]:
    domain = _domain(domain)
    rows: list[dict] = []
    failures: list[str] = []
    url = (f"{_base('msrealm')}/getuserrealm.srf?"
           + urlencode({"login": f"user@{domain}", "xml": "1"}))
    try:
        raw = _http(url).decode("utf-8", "replace")
        fields = {}
        for key in ("NameSpaceType", "FederationBrandName", "AuthURL"):
            match = re.search(rf"<{key}>(.*?)</{key}>", raw, re.IGNORECASE | re.DOTALL)
            if match:
                fields[key] = match.group(1).strip()
        if fields:
            rows.append({"type": "EXTERNAL", "source": "saas-tenant", "provider": "microsoft",
                         "domain": domain, **fields})
    except SourceError as exc:
        failures.append("microsoft realm: " + str(exc))
    try:
        dns_rows, dns_failures = _dns_saas_rows(domain)
    except SourceError as exc:
        dns_rows, dns_failures = [], [str(exc)]
    rows.extend(dns_rows)
    failures.extend(dns_failures)
    if not rows and failures:
        raise SourceError("saas-tenant lookup failed: " + "; ".join(failures)[:300])
    return rows[:limit] if limit else rows


CONNECTORS = {
    "shodan": shodan_subdomains,
    "fofa": fofa_search,
    "censys": censys_search,
    "whoxy": whoxy_reverse,
    "reverse-whois": whoxy_reverse,
    "rdap": rdap_lookup,
    "bgp": bgp_lookup,
    "saas": saas_tenant,
}


def query_source(source: str, query: str, limit: int = 0) -> list[dict]:
    key = str(source or "").strip().lower()
    if key not in CONNECTORS:
        raise SourceError("unknown external source: " + key)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 0:
        raise SourceError("limit must be 0 or more")
    return CONNECTORS[key](query, limit=limit)


__all__ = ["CONNECTORS", "SourceError", "bgp_lookup", "censys_search", "fofa_search",
           "query_source", "rdap_lookup", "saas_tenant", "shodan_subdomains",
           "whoxy_reverse"]
