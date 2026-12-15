"""Scope, job adapters, in-memory store and the isolated async runner."""
from __future__ import annotations

import asyncio
import contextlib
import copy
import csv
import hashlib
import heapq
import html
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import signal
import socket
import sys
import stat
import tempfile
import threading
import time
import uuid
from collections import Counter, OrderedDict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from .adapters.registry import http_tools as _adapter_http_tools
from .adapters.registry import names as _adapter_names
from .adapters.registry import stdin_tools as _adapter_stdin_tools
from .anomalies import SSWLR
from .capacity import MAX_RATE_CAP
from .errors import Rejected
from .findings import (TRIAGE_NOTE_REQUIRED, TRIAGE_STATES, canonical_finding_id,
                       finding_severity, finding_signature, normalize_triage,
                       semantic_finding_identity)
from .health import remediate
from .health.supervisor import Supervisor
from .health.taxonomy import (REMEDIATIONS, STALL_MARKER, TIMEOUT_MARKER, bounded_negative,
                              classify, diagnose, tolerated_crash)
from .store.model import SCHEMA, TOOL_COVERAGE_SCHEMA
from .store.candidates import (BoundedSet, CandidateIndex, CandidateSelection,
                               CandidateStore, CandidateView, SurfaceSet)


# gau 2.2.4 supports exactly these providers.  Keep the full set available:
# provider coverage varies by target, and empty results are not proof that a
# provider is useless: OTX, Wayback, CommonCrawl and URLScan index different
# URLs, and some sites simply have no archived rows.  The bridge bounds each
# lane so an unavailable archive cannot hold the whole job open.
ALL_GAU_PROVIDERS = ("wayback", "commoncrawl", "otx", "urlscan")
GAU_PROVIDER_TIMEOUT = 45


@dataclass(slots=True)
class _SurfaceTechnology:
    """One fingerprint in a cached surface snapshot.

    A host's stack is a list of small ``{name, version, source, url}`` response
    dicts, and the same products repeat across hundreds of thousands of hosts.
    The cache keeps this slotted record instead, with the name, version and
    source strings shared through one intern pool per build, so a fingerprint
    costs a fraction of its response dict.
    """

    name: str
    version: str
    source: str
    url: str

    def as_response(self) -> dict:
        return {"name": self.name, "version": self.version,
                "source": self.source, "url": self.url}


@dataclass(slots=True)
class _SurfaceSubdomain:
    """One strict child host in a cached surface snapshot.

    The daemon caches every subdomain row so an arbitrary console search is
    answered exactly without re-walking the candidate log. A response dict per
    host is far larger than the values the console renders, so the cache keeps
    this fixed record instead and expands only the returned page. Its
    technologies are compact :class:`_SurfaceTechnology` records, never dicts.
    """

    host: str
    domain: str
    assets: int
    services: int
    endpoints: int
    findings: int
    parameters: tuple
    technologies: tuple
    asn: tuple
    waf: tuple
    priority: int
    status: int | None

    def as_response(self) -> dict:
        row = {"host": self.host, "domain": self.domain, "assets": self.assets,
               "services": self.services, "endpoints": self.endpoints,
               "findings": self.findings, "parameters": list(self.parameters),
               "technologies": [item.as_response() for item in self.technologies],
               "asn": list(self.asn),
               "waf": list(self.waf), "priority": self.priority}
        if self.status is not None:
            row["status"] = self.status
            row["live"] = True
        return row


@dataclass(slots=True)
class _SurfaceHost:
    """Bounded per-host accumulator for one surface build.

    A 1.75M-candidate campaign holds one of these per distinct host, so slots
    keep the record small and every collection stays unset until the first
    value arrives: an unprobed host is a name and four counters.
    """

    host: str
    assets: int = 0
    services: int = 0
    endpoints: int = 0
    findings: int = 0
    parameters: list | set | None = None
    technologies: dict | None = None
    asn: set | None = None
    waf: set | None = None
    status: int | None = None
    samples: list | None = None

    @property
    def priority(self) -> int:
        """Triage hint only: findings x10, services x3, endpoints x2, assets."""
        return self.findings * 10 + self.services * 3 + self.endpoints * 2 + self.assets

    def as_response(self) -> dict:
        row = {"host": self.host, "assets": self.assets, "services": self.services,
               "endpoints": self.endpoints, "findings": self.findings,
               "priority": self.priority,
               "parameters": sorted(self.parameters)[:20] if self.parameters else [],
               "technologies": _sorted_technologies(self.technologies, 30),
               "asn": sorted(self.asn)[:5] if self.asn else [],
               "waf": sorted(self.waf)[:5] if self.waf else [],
               "samples": list(self.samples) if self.samples else []}
        if self.status is not None:
            row["status"] = self.status
            row["live"] = True
        return row


@dataclass(slots=True)
class _SurfaceEndpoint:
    """One normalised endpoint identity and the detail a returned page needs."""

    host: str
    technologies: list | None = None
    size: int | None = None
    status: int | None = None


_SURFACE_STATUS_RANK = {2: 0, 3: 1, 4: 2, 5: 3}


def _surface_status_key(code: int) -> tuple[int, int]:
    """Order codes the way the console prefers them: 2xx, 3xx, 4xx, 5xx."""
    return (_SURFACE_STATUS_RANK.get(code // 100, 4), code)


def _surface_preferred_status(current: int | None, code: int) -> int:
    """Keep the single status the console would display, not every sighting."""
    if current is None:
        return code
    return min(current, code, key=_surface_status_key)


def _sorted_technologies(values, limit: int) -> list:
    """Technology records sorted by name then version, keeping ``limit`` rows."""
    if not values:
        return []
    rows = values.values() if isinstance(values, dict) else values
    return sorted(rows, key=lambda item: (item["name"].casefold(),
                                          item["version"].casefold()))[:limit]


def _compact_technologies(values, limit: int,
                          shared: dict[str, str]) -> tuple[_SurfaceTechnology, ...]:
    """One host's fingerprints as compact records, sorted and capped.

    ``shared`` is the build's intern pool for technology text: the first copy
    of a name, version or source is kept and every later host reuses it, so a
    snapshot of hundreds of thousands of hosts holds each string once.
    """
    # Every row technology is a strict ``{name, version, source, url}`` record
    # built in this method's caller, so all four keys are always present.
    return tuple(
        _SurfaceTechnology(name=shared.setdefault(item["name"], item["name"]),
                           version=shared.setdefault(item["version"], item["version"]),
                           source=shared.setdefault(item["source"], item["source"]),
                           url=item["url"])
        for item in _sorted_technologies(values, limit))


def _surface_endpoint_probe(candidate: dict) -> tuple[int | None, int | None]:
    """Read the HTTP status and response size attached to a probe candidate."""
    record = candidate.get("raw")
    if isinstance(record, str):
        try:
            record = json.loads(record)
        except (TypeError, ValueError):
            record = None
    if not isinstance(record, dict):
        evidence = candidate.get("evidence")
        record = evidence.get("record") if isinstance(evidence, dict) else None
    if not isinstance(record, dict):
        return None, None
    size = record.get("content_length")
    size = size if type(size) is int and size >= 0 else None
    status = record.get("status_code")
    status = status if type(status) is int and 100 <= status <= 599 else None
    return status, size


def _surface_host_of(value: str) -> str | None:
    """Lower-case host a candidate value belongs to, or ``None`` without one."""
    if network_of(value) is not None:
        # A network has no host-level surface to group, and reading its first
        # octet as a hostname would invent a host that was never observed.
        return None
    try:
        if "://" in value:
            host = urlsplit(value).hostname
        else:
            head = value.split("/", 1)[0]
            host = head.rsplit(":", 1)[0] if head.count(":") == 1 else head
    except (ValueError, UnicodeError):
        return None
    if not host or any(character.isspace() for character in host):
        return None
    return host.lower().rstrip(".")

class StallError(TimeoutError):
    pass


def valid_dns_name(name: str) -> bool:
    if len(name) > 253 or re.fullmatch(r"[0-9.]+", name):
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
               for label in name.lower().split("."))


def host_of(value: str) -> str:
    if not isinstance(value, str):
        raise Rejected("target must be text")
    # Strip first: tool output and piped files arrive with a trailing CR or
    # space, which is padding, not a malformed target. Embedded whitespace and
    # control characters still reject.
    value = value.strip()
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise Rejected("empty or malformed target")
    if not value or len(value) > 4096:
        raise Rejected("empty or malformed target")
    try:
        ip = ipaddress.ip_address(value)
        if getattr(ip, "scope_id", None):
            raise Rejected("scoped IPv6 addresses are not supported")
        return str(ip)
    except Rejected:
        raise
    except ValueError:
        pass
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
    except ValueError as exc:
        raise Rejected("malformed target authority") from exc
    if parsed.scheme and parsed.scheme not in ("http", "https"):
        raise Rejected("only HTTP(S) URLs or hostnames are accepted")
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise Rejected("malformed hostname or port") from exc
    if parsed.username or parsed.password or not hostname:
        raise Rejected("credentials and empty hostnames are forbidden")
    if port == 0 or "%" in hostname:
        raise Rejected("ambiguous host or port")
    if hostname.endswith(".."):
        raise Rejected("malformed DNS hostname")
    hostname = hostname.removesuffix(".").lower()
    try:
        ipaddress.ip_address(hostname)
    except ValueError as exc:
        if not valid_dns_name(hostname):
            raise Rejected("malformed DNS hostname") from exc
    return hostname


def is_bare_host(value: str, host: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return value.rstrip(".").lower() == host


PDCP_KEY_LINE = re.compile(r"^(?:pdcp_)?api[_-]?key\s*:\s*(.+)$", re.IGNORECASE)


def pdcp_key_source(store=None) -> str:
    """Where a PDCP key is reachable from, or ``""`` when there is none.

    asnmap authenticates from ``PDCP_API_KEY`` or from its own provider config,
    so a host that is already set up outside Warden must not be refused here.
    Only the source name is returned: the key itself never enters a log, an
    event or a job record.
    """
    try:
        if store is not None and store.get("PDCP_API_KEY"):
            return "store"
    except (KeyError, OSError, ValueError):
        pass
    if os.environ.get("PDCP_API_KEY", "").strip():
        return "environment"
    root = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    for relative in (os.path.join("asnmap", "config.yaml"),
                     os.path.join("pdcp", "credentials.yaml")):
        path = os.path.join(root, relative)
        try:
            if os.path.getsize(path) > 65536:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    text = line.strip()
                    if not text or text.startswith("#"):
                        continue
                    match = PDCP_KEY_LINE.match(text)
                    if match and match.group(1).strip():
                        return "config"
        except OSError:
            continue
    return ""


def network_of(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The network a value is, or ``None`` when it is not one.

    asnmap answers with network ranges. A range is a discovered network, not a
    hostname, so it is retained as its own canonical asset value instead of
    being dropped as a malformed host. A bare address is not a range: it stays
    on the host path, including the /32 form a caller may write. The parsed
    network is returned so callers can compare rules without reparsing it.
    """
    if not isinstance(value, str) or "/" not in value:
        return None
    text = value.strip()
    if not text or any(character.isspace() for character in text):
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


class Scope:
    def __init__(self, lines: list[str], *, enforce: bool = True):
        self.enforce = enforce
        self.rules = []
        if not enforce:
            self.rules = list(dict.fromkeys(line.strip() for line in lines if line.strip() and not line.strip().startswith('#')))
            return
        for line in lines:
            rule = line.strip().lower()
            if not rule or rule.startswith("#"):
                continue
            if "://" in rule or ("/" in rule and not re.fullmatch(r"[^/]+/\d+", rule)):
                raise Rejected(f"invalid scope rule: {rule}")
            try:
                self.rules.append(ipaddress.ip_network(rule, strict=False))
                continue
            except ValueError:
                pass
            rule = rule.removesuffix(".") if not rule.endswith("..") else rule
            name = rule.removeprefix("*.")
            if not valid_dns_name(name):
                raise Rejected(f"invalid scope rule: {rule}")
            self.rules.append(rule)
        self.rules = list(dict.fromkeys(self.rules))
        if not self.rules and enforce:
            raise Rejected("scope file has no valid rules")

    def warnings(self) -> list[str]:
        """Exact DNS rules never imply authorization for their subdomains."""
        if not self.enforce:
            return []
        return [f"exact scope rule {rule} excludes subdomains; add *.{rule} only if authorized"
                for rule in self.rules if isinstance(rule, str) and not rule.startswith("*.")
                and f"*.{rule}" not in self.rules]

    def allows(self, target: str) -> bool:
        if not self.enforce:
            return isinstance(target, str) and bool(target) and '\x00' not in target
        network = network_of(target)
        if network is not None:
            # A range is authorised only when an authorised CIDR rule covers all
            # of it: a domain rule never authorises a network, and a wider
            # reported range is not silently narrowed to the authorised part.
            # Matching the rule's class keeps the families apart: subnet_of()
            # raises rather than answering when the versions differ, so a scope
            # file mixing IPv4 and IPv6 rules must not be compared across them.
            return any(isinstance(rule, type(network)) and network.subnet_of(rule)
                       for rule in self.rules)
        host = host_of(target)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        for rule in self.rules:
            if isinstance(rule, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if ip is not None and ip in rule:
                    return True
            elif rule.startswith("*."):
                if host.endswith(rule[1:]) and host != rule[2:]:
                    return True
            elif host == rule:
                return True
        return False


SENSITIVE_TOKENS = ("otp|verify|verification|confirm|activate|reset|unlock|resend|invite|"
                    "accept|unsubscribe|revoke|magic-?link|approve|reject|cancel|delete|"
                    "payout|withdraw|transfer|redeem|signout|logout|payment|refund|"
                    "checkout|admin|password|session|auth|authentication|role|permission|"
                    "invoice|export")
# Tools colour their output (dalfox marks a POC in magenta). An escape sequence
# inside a captured URL is a control character, so it must never reach validation.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SENSITIVE = re.compile(rf"(?:^|[/_.-])(?:{SENSITIVE_TOKENS})(?:$|[/_.-])", re.IGNORECASE)
KATANA_EXCLUDE = (rf"(?i)^https?://[^/?#]+(?:.*[/_.?&=;-](?:{SENSITIVE_TOKENS})"
                  r"(?:$|[/_.?&#=;-])|.*%[0-9a-f]{2})")
HTTP_TOOLS = {"httpx", "ffuf", "nuclei", "katana", "whatweb"}
# Tools that must reach the network through the job's meter even in native mode.
# None of them takes a proxy flag: subjs is a static Go binary whose only
# verified route is mediated-fetch, and the two JavaScript parsers read the
# proxy from the environment. Native mode ran all three direct, so they fetched
# pages and bundles outside the scope-gated meter and returned nothing behind
# Cloudflare.
ALWAYS_METERED_TOOLS = frozenset({"subjs", "linkfinder", "secretfinder"})
SENSITIVE_OVERRIDABLE = {"ffuf", "nuclei", "katana", "httpx", "whatweb"}
TOOLS = {"subfinder", "assetfinder", "gau", "waybackurls", "dnsx", "httpx", "ffuf", "nuclei", "katana", "whatweb", "naabu"}
TOOL_OPTIONS = {
    "subfinder": {"rate", "proxy"},
    "assetfinder": {"rate", "threads"},
    "gau": {"rate", "threads", "proxy"},
    "waybackurls": {"rate", "threads"},
    "dnsx": {"rate", "threads"},
    "httpx": {"rate", "threads", "proxy", "haddix_preset", "gate_probe", "body_hash", "screenshot"},
    "ffuf": {"rate", "threads", "wordlist", "verb", "unsafe_verb_approved", "sensitive_approved", "proxy", "recursion", "recursion_depth", "recursion_strategy", "fuzz_url", "request_body", "headers"},
    "nuclei": {"rate", "threads", "templates", "templates_approved", "sensitive_approved", "proxy", "profile", "severity", "tags"},
    "katana": {"rate", "threads", "sensitive_approved", "proxy", "profile", "depth", "js_crawl"},
    "whatweb": {"rate", "threads", "proxy"},
    "naabu": {"rate", "threads", "ports", "scan_type"},
}
# Tools whose candidates are host:port records. The TLS scanners belong here:
# they report the endpoint they audited, which is a service, not an asset.
SERVICE_TOOLS = {"naabu", "masscan", "nmap", "rustscan", "sslscan", "sslyze", "testssl"}
_HASH64 = re.compile(r"[a-f0-9]{64}\Z", re.IGNORECASE)


def _body_hash(record) -> str:
    """Return a reviewed body digest from a tool record, if one is present.

    HTTPX emits a scalar or a small map depending on version. Only a SHA-256
    shaped value is retained, so an arbitrary tool field cannot become a change
    signal later.
    """
    if not isinstance(record, dict):
        return ""
    candidates = [record.get("body_sha256"), record.get("sha256")]
    for key in ("hash", "hashes", "body_hash"):
        value = record.get(key)
        if isinstance(value, dict):
            candidates.extend(value.get(name) for name in
                              ("body_sha256", "sha256", "body", "body_sha-256"))
        else:
            candidates.append(value)
    return next((value.lower() for value in candidates
                 if isinstance(value, str) and _HASH64.fullmatch(value)), "")


def _body_asn(record) -> str:
    """Keep the ASN/owner string attached to an HTTPX or ASNMap row."""
    if not isinstance(record, dict):
        return ""
    raw = next((record.get(key) for key in
                ("asn", "as_number", "asn_number", "asn_id") if record.get(key) not in (None, "")), "")
    if isinstance(raw, dict):
        number = (raw.get("asn") or raw.get("as_number") or raw.get("number")
                  or raw.get("autonomous_system_number"))
        owner = raw.get("as_name") or raw.get("org") or raw.get("name") or raw.get("description")
        country = raw.get("as_country") or raw.get("country")
    else:
        number, owner, country = raw, record.get("asn_name") or record.get("org"), record.get("country")
    parts = [str(value).strip() for value in (number, owner, country)
             if isinstance(value, (str, int)) and str(value).strip()]
    return " | ".join(parts)[:200]


def _merge_tracking_ids(candidate: dict, record: dict) -> None:
    """Union the tracking IDs a page embeds into that page's one candidate."""
    incoming = record.get("tracking_ids")
    if not isinstance(incoming, list):
        return
    evidence = candidate.setdefault("evidence", {})
    kept = evidence.get("record")
    if not isinstance(kept, dict):
        kept = evidence["record"] = {}
    known = kept.get("tracking_ids")
    merged = list(known) if isinstance(known, list) else []
    for identifier in incoming:
        if isinstance(identifier, str) and identifier not in merged:
            merged.append(identifier)
    kept["tracking_ids"] = merged[:100]


def _body_waf(record) -> str:
    """A WAF/CDN name is display metadata, not a vulnerability claim."""
    if not isinstance(record, dict):
        return ""
    # httpx-waf answers "App" when it matches no known WAF signature: that is
    # its fallback bucket, not a product, so a real cdn_name is what an
    # operator can act on. A matched WAF name still wins over the CDN.
    value = next((record.get(key) for key in ("waf", "waf_name", "cdn_name")
                  if isinstance(record.get(key), str) and record[key].strip()
                  and record[key].strip().lower() != "app"), "")
    return value.strip()[:120] if value else ""


# A drop reason is free text ("no candidate field", "out of scope", ...); the run
# report groups them so an operator can tell whether a total came from scope
# exclusion or from lines that were never records (IP addresses, netblocks).
DROP_BUCKET_MARKERS = (
    ("out_of_scope", ("out of scope",)),
    ("not_a_host_record", ("no candidate field", "invalid imported resource",
                           "invalid service record", "invalid service port",
                           "rejected candidate", "candidate value exceeds",
                           "tool record exceeds", "candidate record exceeds")),
    ("capacity", ("candidate buffer full", "exceeds 1000 ports")),
)


def drop_bucket(reason: str) -> str:
    """The report bucket a free-form drop reason belongs to."""
    lowered = str(reason).lower()
    for bucket, markers in DROP_BUCKET_MARKERS:
        if any(marker in lowered for marker in markers):
            return bucket
    return "other"


# A reverse-DNS PTR name reports the address a record belongs to, not a host:
# amass prints "131.9.166.129.in-addr.arpa (FQDN) --> ptr_record --> host", so
# the arpa side is an address lookup artifact rather than a host anywhere.
REVERSE_DNS_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")

# Names kept per job to split out-of-scope drops; beyond this the remainder is
# still counted, just not attributed to a reference or a host.
DROP_NAME_LIMIT = 20_000


def drop_buckets(jobs) -> dict[str, int]:
    """Bucket counts for why a set of jobs dropped records.

    Out-of-scope drops are split by name: a reverse-DNS PTR artifact
    (``*.in-addr.arpa``, ``*.ip6.arpa``) is an address lookup, and a name that
    only appeared as a record target (a CNAME/MX/NS name such as CloudFront,
    Akamai or Outlook) is third-party infrastructure the scan followed. Neither
    is a host to add to scope.
    """
    buckets: Counter = Counter()
    for job in jobs:
        for reason, count in job.drop_reasons.items():
            if reason != "out of scope":
                buckets[drop_bucket(reason)] += count
        for name, count in job.out_of_scope_names.items():
            if name.endswith(REVERSE_DNS_SUFFIXES):
                buckets["reverse_dns"] += count
            elif name in job.scope_references:
                buckets["external_reference"] += count
            else:
                buckets["out_of_scope"] += count
        unattributed = job.drop_reasons.get("out of scope", 0) - sum(job.out_of_scope_names.values())
        if unattributed > 0:
            buckets["out_of_scope"] += unattributed
    return dict(buckets.most_common())


def _usage_error(job) -> bool:
    """True when a tolerated nonzero exit is really a CLI usage error."""
    from .adapters.registry import get as adapter_for

    adapter = getattr(job, 'adapter', None) or adapter_for(job.tool)
    pattern = getattr(getattr(adapter, 'spec', None), 'usage_error_re', None)
    if pattern is None:
        return False
    return any(line and pattern.search(str(line)) for line in (job.stderr or ()))


_GOBUSTER_WILDCARD = re.compile(
    r"matches the provided options for non existing urls.*?\(Length:\s*(\d+)\)",
    re.IGNORECASE | re.DOTALL)


def _gobuster_wildcard_size(tool: str, stderr) -> int | None:
    """The response size gobuster measured on its own random path.

    gobuster refuses to scan a host that answers every unknown path alike: it
    exits 1 before printing a result and names the response length it measured.
    app.coderabbit.ai answers every path with the same 200 shell, so the gobuster
    job failed in 1 s while dirsearch on the same host kept scanning. The abort
    carries the exact length, so excluding that measured size lets the scan run
    without guessing at a wildcard page.
    """
    if tool != 'gobuster':
        return None
    for line in stderr or ():
        match = _GOBUSTER_WILDCARD.search(str(line))
        if match:
            return int(match.group(1))
    return None


def _tolerated_exits(tool: str) -> frozenset[int]:
    """Exit codes an adapter declares as a completed scan, not a failure.

    A spec may compute them from the installed build (dalfox changed what exit
    1 means between majors); the static set stays as the fallback.
    """
    from .adapters.registry import get as adapter_for

    spec = getattr(adapter_for(tool), "spec", None)
    if spec is None:
        return frozenset()
    dynamic = getattr(spec, "ok_codes", None)
    if dynamic is not None:
        try:
            return frozenset(dynamic())
        except (OSError, ValueError, TypeError):
            pass
    return getattr(spec, "nonzero_ok", frozenset())
TOOLS |= set(_adapter_names())
HTTP_TOOLS |= _adapter_http_tools()
MONITOR_TOOLS = {"subfinder", "assetfinder", "gau", "waybackurls", "dnsx", "httpx",
                 "whatweb", "urlfinder"}


def positive_int(value, name: str, ceiling: int) -> int:
    if type(value) is not int or not 1 <= value <= ceiling:
        raise Rejected(f"{name} must be an integer from 1 to {ceiling}")
    return value


def rate_int(value, ceiling: int, name: str = "rate") -> int:
    """A request rate inside the daemon's declared ceiling.

    The ceiling is a startup setting (``--rate-cap``), so an over-cap value can
    never be admitted by the scheduler. Say how to raise it instead of only
    repeating the range the operator already exceeded.
    """
    if type(value) is not int or not 1 <= value <= ceiling:
        raise Rejected(
            f"{name} must be an integer from 1 to {ceiling}; this daemon's "
            f"declared ceiling is {ceiling} (start it with --rate-cap N to allow more)")
    return value


def limit_int(value, name: str, ceiling: int) -> int:
    """Non-negative integer; 0 means no limit."""
    if type(value) is not int or not 0 <= value <= ceiling:
        raise Rejected(f"{name} must be an integer from 0 to {ceiling} (0 means unlimited)")
    return value


_WORDLIST_CACHE = OrderedDict()
_WORDLIST_LOCK = threading.Lock()
NATIVE_WORDLIST_TOOLS = frozenset({'ffuf', 'feroxbuster', 'dirsearch', 'gobuster', 'wfuzz', 'arjun', 'x8'})
PAYLOAD_HTTP_TOOLS = NATIVE_WORDLIST_TOOLS | {'nomore403', 'crlfuzz'}


def scan_wordlist(path: str, allow_sensitive: bool = False, cancelled=None,
                  ignore_comments: bool = False, dirsearch_extensions: bool = False,
                  native_input: bool = False) -> int:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise Rejected('wordlist must be a regular file')
        entries = os.fdopen(descriptor, 'r', encoding='utf-8-sig', errors='replace')
    except BaseException:
        os.close(descriptor)
        raise
    with entries:
        info = os.fstat(entries.fileno())
        signature = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
                     allow_sensitive, ignore_comments, dirsearch_extensions, native_input)
        with _WORDLIST_LOCK:
            if signature in _WORDLIST_CACHE:
                return _WORDLIST_CACHE[signature]
        first, count = None, 0
        limit = 65535 if native_input else 1024
        for line_number, entry in enumerate(iter(lambda: entries.readline(limit + 2), ''), 1):
            if cancelled is not None and cancelled.is_set():
                raise InterruptedError('wordlist check cancelled')
            if len(entry.encode('utf-8')) > limit:
                raise Rejected(f'wordlist contains an overlong line at line {line_number}')
            raw = entry.rstrip('\r\n')
            # Match FFUF's stripComments: ASCII-space-prefixed headers and
            # inline " #" comments. In -D/-e mode FFUF expands %ext% records
            # before applying -ic, so those records still need validation.
            comments_apply = ignore_comments and not (
                dirsearch_extensions and re.search(r'%ext%', raw, re.IGNORECASE))
            if comments_apply:
                if raw.lstrip(' ').startswith('#'):
                    continue
                raw = raw.partition(' #')[0]
            value = raw.strip()
            if not value:
                continue
            if first is None:
                first, count = value, 1
            elif value != first:
                count = 2
        after = os.fstat(entries.fileno())
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (info.st_size, info.st_mtime_ns, info.st_ctime_ns):
            raise Rejected('wordlist changed during validation; retry the launch')
        with _WORDLIST_LOCK:
            _WORDLIST_CACHE[signature] = count
            while len(_WORDLIST_CACHE) > 128:
                _WORDLIST_CACHE.popitem(last=False)
        return count


def validated_ports(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9,-]{1,100}", value):
        raise Rejected("ports must be a short comma-separated TCP port list")
    total = 0
    for item in value.split(","):
        parts = item.split("-")
        if len(parts) > 2 or any(not part for part in parts):
            raise Rejected("invalid TCP port range")
        first = int(parts[0])
        last = int(parts[-1])
        if not 1 <= first <= last <= 65535:
            raise Rejected("TCP ports must be from 1 to 65535")
        total += last - first + 1
    if total > 1000:
        raise Rejected("at most 1000 TCP ports may be scanned per job")
    return value


def validated_proxy(value: str | None) -> str | None:
    if value is None:
        return None
    if (not isinstance(value, str) or len(value) > 300 or
            any(character.isspace() or ord(character) < 32 for character in value)):
        raise Rejected("proxy must be a short URL")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise Rejected("proxy port is invalid") from exc
    if (parsed.scheme not in {"http", "https", "socks5"} or not parsed.hostname or
            port is None or port == 0 or parsed.username or parsed.password or
            parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise Rejected("proxy must be an unauthenticated HTTP(S) or SOCKS5 host:port URL")
    return value


def is_script_url(value: str) -> bool:
    """Return whether a candidate URL points at a JavaScript file."""
    try:
        return urlsplit(value).path.lower().endswith((".js", ".mjs", ".cjs"))
    except ValueError:
        return False


def url_has_parameters(value: str) -> bool:
    """Return whether a candidate value is a URL with a real query parameter.

    A finding candidate is still a URL when scanners report one, so the
    parameter-URL view must not require ``kind == "endpoint"``. Numeric and
    blank-valued query keys count (for example ``?8``); a lone ``?`` does not.
    Query strings carried in a fragment are included for client-side-routed
    applications.
    """
    if not isinstance(value, str):
        return False
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"} or not hostname:
        return False
    query = parts.query
    if not query and "?" in parts.fragment:
        query = parts.fragment.split("?", 1)[1]
    from .triage import valid_parameter_name

    return bool(query) and any(valid_parameter_name(name) for name, _value in parse_qsl(
        query, keep_blank_values=True))


def sensitive_url(target: str) -> bool:
    """Conservatively hold URLs that look like state-changing workflows."""
    parts = urlsplit(target)
    def sensitive_component(value: str) -> bool:
        for _ in range(10):
            if SENSITIVE.search(value):
                return True
            decoded = unquote(value)
            if decoded == value:
                return False
            value = decoded
        # An unusually deep encoding chain is ambiguous; hold it for review.
        return True

    if sensitive_component(parts.path):
        return True
    return any(sensitive_component(key) or sensitive_component(value)
               for key, value in parse_qsl(parts.query, keep_blank_values=True))


def command_for(tool: str, target: str, opts: dict, rate_cap: int) -> list[str]:
    from .adapters.native_args import expand
    from .adapters.native_options import NATIVE_OPTIONS, apply, validate

    opts = expand(tool, opts)
    if not isinstance(opts, dict):
        raise Rejected('options must be an object')
    validate(tool, opts)
    extra = set(NATIVE_OPTIONS.get(tool, {})) - TOOL_OPTIONS.get(tool, set())
    base = {key: value for key, value in opts.items() if key not in extra}
    return apply(tool, _command_for_base(tool, target, base, rate_cap), opts)


def _gau_fanout_command(target: str, options: dict, cap: int, total_timeout: int) -> list[str]:
    """Build a bounded gau command for the selected providers."""
    providers = tuple(dict.fromkeys(
        part.strip() for part in str(options.get("providers", "")).split(",")
        if part.strip()
    ))
    if not providers:
        raise Rejected("gau requires at least one provider")
    raw_threads = options.get("threads", 4)
    if isinstance(raw_threads, bool) or not isinstance(raw_threads, (int, str)):
        raise Rejected("gau threads must be an integer from 1 to 4")
    try:
        threads = int(raw_threads)
    except ValueError as error:
        raise Rejected("gau threads must be an integer from 1 to 4") from error
    if isinstance(raw_threads, str) and str(threads) != raw_threads.strip():
        raise Rejected("gau threads must be an integer from 1 to 4")
    if not 1 <= threads <= 4:
        raise Rejected("gau threads must be between 1 and 4")
    concurrency = max(1, min(threads, len(providers)))
    batches = (len(providers) + concurrency - 1) // concurrency
    provider_timeout = min(GAU_PROVIDER_TIMEOUT, max(1, total_timeout // max(1, batches)))
    base_options = {key: value for key, value in options.items()
                    if key not in {"providers", "threads"}}
    base_options["threads"] = 1
    base_command = command_for("gau", target, base_options, cap)
    if base_command and base_command[-1] == target:
        base_command = base_command[:-1]
    base_args = base_command[1:] if base_command and base_command[0] == "gau" else base_command
    return [sys.executable, "-u", "-m", "warden.gau_bridge",
            "--target", target,
            "--providers", ",".join(providers),
            "--concurrency", str(concurrency),
            "--provider-timeout", str(provider_timeout),
            "--base-json", json.dumps(base_args, separators=(",", ":"))]


def _command_for_base(tool: str, target: str, opts: dict, rate_cap: int) -> list[str]:
    if tool not in TOOLS or tool not in TOOL_OPTIONS:
        raise Rejected(f"unsupported tool: {tool}")
    if not isinstance(opts, dict):
        raise Rejected("options must be an object")
    from .adapters.options import COMMON_OPTIONS

    allowed = TOOL_OPTIONS[tool] | COMMON_OPTIONS
    if set(opts) - allowed:
        raise Rejected(f"unsupported options: {', '.join(sorted(set(opts)-allowed))}")
    from .adapters.options import OPTION_META

    for name in {'recursion', 'recursion_depth', 'recursion_strategy', 'depth', 'js_crawl', 'severity', 'tags', 'fuzz_url', 'request_body', 'headers'} & opts.keys():
        OPTION_META[name].validate(opts[name])
    fixed_slot = tool in {"assetfinder", "gau", "waybackurls", "whatweb"}
    default_threads = 4 if tool == "gau" else (1 if fixed_slot else 5)
    threads = positive_int(opts.get("threads", default_threads), "threads", 100)
    rate = rate_int(opts.get("rate", 1 if fixed_slot else min(5, rate_cap)), rate_cap)
    proxy = validated_proxy(opts.get("proxy")) if "proxy" in TOOL_OPTIONS[tool] else None
    host = host_of(target)
    if "://" in target:
        if urlsplit(target).fragment:
            raise Rejected("URL fragments are not valid scan targets")
    elif not is_bare_host(target, host):
        raise Rejected("target must be a bare host or HTTP(S) URL")
    if tool == "subfinder":
        if not is_bare_host(target, host):
            raise Rejected("subfinder requires a bare domain")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise Rejected("subfinder requires a DNS domain, not an IP address")
        command = ["subfinder", "-d", host, "-all", "-silent", "-duc", "-rl", str(rate)]
        return [*command, "-proxy", proxy] if proxy else command
    if tool == "assetfinder":
        if not is_bare_host(target, host) or threads != 1 or rate != 1:
            raise Rejected("assetfinder requires a bare domain, threads=1 and rate=1")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ["assetfinder", "-subs-only", host]
        raise Rejected("assetfinder requires a DNS domain")
    if tool == "gau":
        if not is_bare_host(target, host) or rate != 1:
            raise Rejected("gau requires a bare domain and rate=1")
        if not 1 <= threads <= 4:
            raise Rejected("gau threads must be between 1 and 4")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # gau runs one worker per provider lane. One worker serialized four
            # providers and exceeded a wide run's job budget; a small pool
            # completes the same set of providers in well under a minute. The
            # per-request timeout stays bounded too.
            command = ["gau", "--json", "--threads", str(threads), "--timeout", "20"]
            if proxy:
                command += ["--proxy", proxy]
            # The bridge appends the target, and the fanout strips a trailing
            # target from the shared base, so the target stays last.
            return [*command, host]
        raise Rejected("gau requires a DNS domain")
    if tool == "waybackurls":
        if not is_bare_host(target, host) or threads != 1 or rate != 1:
            raise Rejected("waybackurls requires a bare domain, threads=1 and rate=1")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ["waybackurls", "-no-subs"]
        raise Rejected("waybackurls requires a DNS domain")
    if tool == "dnsx":
        if not is_bare_host(target, host):
            raise Rejected("dnsx requires a bare domain")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return ["dnsx", "-silent", "-duc", "-rl", str(rate), "-t", str(threads), "-j"]
        raise Rejected("dnsx requires a DNS domain")
    if tool == "naabu":
        if not is_bare_host(target, host):
            raise Rejected("naabu requires a bare hostname or IP address")
        ports = validated_ports(opts.get("ports", "80,443"))
        # Connect scan by default. naabu's SYN default is blind under WSL
        # mirrored networking and in containers without raw-socket reach, where
        # it reports no ports for hosts that answer on 80/443. The full word is
        # spelled out because the shorthand is not accepted by every build.
        scan = OPTION_META['scan_type'].validate(opts.get("scan_type", "connect"))
        return ["naabu", "-host", host, "-p", ports, "-rate", str(rate),
                "-c", str(threads), "-s", scan, "-duc", "-j", "-silent", "-no-stdin"]
    if tool == "httpx":
        # Technology detection is part of the default probe so every subdomain
        # carries a stack without requiring a second tool invocation. Operators
        # can still disable it with the structured tech_detect=false control.
        from .adapters.options import probe_preset_conflict

        wide = bool(opts.get("haddix_preset"))
        gate = bool(opts.get("gate_probe"))
        conflict = probe_preset_conflict(opts)
        if conflict:
            # Same predicate pipeline validation uses, so a submission and its
            # built command cannot disagree about the preset pair.
            raise Rejected(conflict)
        command = ["httpx", "-u", target, "-silent", "-duc", "-rl", str(rate),
                   "-t", "15" if (wide or gate) else str(threads),
                   "-td", "-json"]
        if wide or gate:
            # Haddix's default wide probe: response identity, host metadata,
            # redirect location and the common alternate web ports. The target
            # is still the single scoped URL/host; scope is enforced before and
            # after parsing.
            flags = ["-sc", "-title", "-cl", "-server", "-asn", "-location", "-fr",
                     "-ports", "80,8080,443,8443,4443,8888"]
            if not gate:
                # -pa dials every resolved address and emitted only per-IP
                # duplicates of the same URL: on five coderabbit.ai hosts it
                # produced 68 rows for the same 20 URLs at 239 s, against 20
                # rows at 122 s without it. The gate probe skips it; -ports is
                # what adds the :8080/:8443 endpoints, so it stays.
                flags.append("-pa")
            command[1:1] = flags + ["-random-agent"]
        if opts.get("body_hash"):
            command.extend(["-hash", "sha256"])
        if opts.get("screenshot"):
            # Keep the PNG out of JSON (it would be a huge base64 line) and
            # persist the emitted screenshot path before the job workspace is
            # removed. A missing browser is a normal, explicit job failure.
            command.extend(["-ss", "-esb", "-ehb"])
        return [*command, "-proxy", proxy] if proxy else command
    if tool == "whatweb":
        if urlsplit(target).scheme not in {"http", "https"}:
            raise Rejected("whatweb requires an HTTP(S) URL")
        if rate != 1:
            raise Rejected("whatweb has no native rate flag; use the shared HTTP meter limit")
        # No --no-errors: WhatWeb's own "ERROR Opening: <url> - <cause>" line is
        # the only diagnostic a zero-result scan can carry. Suppressing it made a
        # page that could not be opened indistinguishable from a page with no
        # fingerprints, so the stage reported "empty" with no cause. The line is
        # not a URL, so the parser drops it as a candidate and the drop event
        # keeps the text.
        command = ["whatweb", "--color=never", "--aggression=1",
                   f"--max-threads={threads}", "--follow-redirect=never", target]
        if proxy:
            address = urlsplit(proxy)
            if address.scheme != "http":
                raise Rejected("whatweb native proxy requires an HTTP proxy")
            command.extend(["--proxy", f"{address.hostname}:{address.port}"])
        return command
    if tool == "ffuf":
        from .ffuf import template

        wordlist = opts.get("wordlist")
        if not isinstance(wordlist, str) or not Path(wordlist).is_file():
            raise Rejected("ffuf requires an existing wordlist")
        url, body, headers, verb = template(target, opts)
        if not isinstance(verb, str) or not re.fullmatch(r"[A-Z]{3,10}", verb):
            raise Rejected("verb must be an uppercase HTTP method")
        # No -s: silent mode suppresses the ":: Progress: [n/m]" line on stderr,
        # which is the only progress this tool publishes. -noninteractive keeps
        # the console from waiting on a terminal we do not provide.
        command = ["ffuf", "-u", url, "-w", wordlist, "-X", verb, "-rate", str(rate),
                   "-t", str(threads), "-json", "-noninteractive"]
        if body is not None:
            command.extend(['-d', body])
        for header in headers:
            command.extend(['-H', header])
        if opts.get('recursion'):
            command.extend(['-recursion', '-recursion-depth', str(opts.get('recursion_depth', 2)),
                            '-recursion-strategy', opts.get('recursion_strategy', 'default')])
        elif 'recursion_depth' in opts or 'recursion_strategy' in opts:
            raise Rejected('recursion depth/strategy requires recursion=true')
        return [*command, "-x", proxy] if proxy else command
    if tool in {"nuclei", "katana"} and urlsplit(target).scheme not in {"http", "https"}:
        raise Rejected(f"{tool} requires an HTTP(S) URL")
    if tool == "nuclei":
        # -stats keeps a finding-only scan audible: a curated ~1.2k template
        # set at one request per second can match nothing for many minutes, and
        # a silent job was killed as stalled at 600 s. The stats line goes to
        # stderr every 10 s, so a live scan keeps resetting the watchdog and a
        # real hang still goes quiet and is bounded.
        command = ["nuclei", "-u", target, "-jsonl", "-omit-raw", "-ni", "-dr", "-duc",
                   "-stats", "-si", "10", "-rl", str(rate), "-c", str(threads), "-silent"]
        templates = opts.get("templates")
        if templates is None or templates == "":
            # Setup provisions a pinned local set; an explicit path still wins
            # and is never replaced by the default. A whole-checkout default
            # (14.5k templates) cannot finish inside a job timeout, so the
            # default is the curated subset; the full tree is still available
            # by passing it explicitly.
            from .environment import nuclei_default_templates, nuclei_templates_dir

            provisioned = nuclei_templates_dir()
            templates = nuclei_default_templates(provisioned)
            if not templates and (provisioned / "http").is_dir():
                templates = str(provisioned)
        selections = templates.split(",") if isinstance(templates, str) else []
        if not selections or any(not item.strip() or not Path(item).exists()
                                 for item in selections):
            raise Rejected("nuclei requires an existing, reviewed local template file or "
                           "directory; run 'warden setup' to install the pinned set or "
                           "pass --templates PATH")
        command.extend(["-t", templates])
        if 'severity' in opts:
            severities = opts['severity'].split(',')
            if any(value not in {'info', 'low', 'medium', 'high', 'critical', 'unknown'} for value in severities):
                raise Rejected('invalid Nuclei severity list')
            command.extend(['-severity', opts['severity']])
        if 'tags' in opts:
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}(?:,[A-Za-z0-9_-]{1,64}){0,49}', opts['tags']):
                raise Rejected('invalid Nuclei tag list')
            command.extend(['-tags', opts['tags']])
        if proxy:
            command.extend(["-p", proxy])
        return command
    command = ["katana", "-u", target, "-jsonl", "-omit-raw", "-omit-body",
               "-dr", "-duc", "-rl", str(rate),
               "-c", str(threads), "-silent"]
    if 'depth' in opts:
        command.extend(['-d', str(opts['depth'])])
    if opts.get('js_crawl'):
        command.append('-jc')
    return [*command, "-proxy", proxy] if proxy else command


@dataclass
class Job:
    id: str
    tool: str
    target: str
    command: list[str]
    stdin_data: str | None = field(default=None, repr=False)
    resolved_ips: frozenset[str] = field(default_factory=frozenset, repr=False)
    options: dict = field(default_factory=dict)
    run_id: str | None = field(default=None, repr=False)
    profile: str = "unauth"
    auth_headers: tuple[str, ...] = field(default_factory=tuple, repr=False)
    auth_file: Path | None = field(default=None, repr=False)
    proxy_file: Path | None = field(default=None, repr=False)
    proxy_route: str = "direct"
    secret_files: list[Path] = field(default_factory=list, repr=False)
    meter: object | None = field(default=None, repr=False)
    meter_url: str | None = field(default=None, repr=False)
    requests_sent: int = 0
    template_bundle: object | None = field(default=None, repr=False)
    tool_workspace: object | None = field(default=None, repr=False)
    local_document: object | None = field(default=None, repr=False)
    # The targets a batched stage handed this job, kept because a retry must
    # re-fetch the same pages after stdin_data became the local document URLs.
    stdin_targets: list[str] | None = field(default=None, repr=False)
    staged_templates: str | None = field(default=None, repr=False)
    # HTTP status per observed URL, so a crawl stage only spends a slot on a
    # host that actually served a page instead of a 403 wildcard/error page.
    observed_status: dict[str, int] = field(default_factory=dict, repr=False)
    rate: int = 1
    state: str = "queued"
    started: float | None = None
    attempt_started: float | None = None
    ended: float | None = None
    last_output: float | None = None
    returncode: int | None = None
    clean_negative: bool = False
    # Set when a stall or an exhausted budget is a completed negative for a
    # findings-only scanner (see BOUNDED_NEGATIVES), so a stage reports the
    # outcome from the job instead of re-reading its stderr.
    bounded_negative: str = field(default="", repr=False)
    # Set when a job streamed results and was then stopped by its own wall-clock
    # budget: the output stands, so the job is a shortened scan, not a failure.
    bounded_timeout: str = field(default="", repr=False)
    lines: int = 0
    output_capped: bool = False
    candidates: int = 0
    progress_current: int = 0
    progress_total: int = 0
    rate_limit_hits: int = 0
    blocked_parameters: set[str] = field(default_factory=set, repr=False)
    held_urls: OrderedDict = field(default_factory=OrderedDict, repr=False)
    requests_held: int = 0
    reason: str = ""
    cause: str = ""
    remediation: str = ""
    attempts: int = 0
    dropped: int = 0
    # Why each record was dropped, so a run report can explain a large total
    # (scope exclusions and non-record graph lines look identical when summed).
    drop_reasons: dict[str, int] = field(default_factory=dict, repr=False)
    # Out-of-scope drops by name, and every name this job saw as a record
    # target, so a report can separate external infrastructure from real hosts.
    out_of_scope_names: dict[str, int] = field(default_factory=dict, repr=False)
    scope_references: set[str] = field(default_factory=set, repr=False)
    rss_bytes: int = 0
    cpu_seconds: float = 0.0
    osint_fed: bool = False
    child_pids: tuple[int, ...] = field(default=(), repr=False)
    stderr: deque = field(default_factory=lambda: deque(maxlen=30))
    process: asyncio.subprocess.Process | None = field(default=None, repr=False)
    reaped_process: asyncio.subprocess.Process | None = field(default=None, repr=False)
    task: asyncio.Task | None = field(default=None, repr=False)
    checkpoint_token: str | None = field(default=None, repr=False)
    checkpoint_run_id: str | None = field(default=None, repr=False)
    checkpoint_node_id: str | None = field(default=None, repr=False)
    observed: set[str] = field(default_factory=set, repr=False)
    # Per-job output survives the global candidate cap, so a downstream
    # pipeline stage never starves just because subfinder filled the buffer.
    outputs: set[tuple[str, str]] = field(default_factory=set, repr=False)
    sswlr: SSWLR = field(default_factory=SSWLR, repr=False)
    adapter: object | None = field(default=None, repr=False)
    parser_state: dict = field(default_factory=dict, repr=False)
    native_mode: bool = False
    report: dict | None = field(default=None, repr=False)
    use_meter: bool | None = None
    # Absolute NDJSON path kept by a keep-raw BBOT launch; None when the run's
    # output was temporary or was discarded because it was never written.
    raw_output: str | None = None

    def view(self) -> dict:
        result = {k: getattr(self, k) for k in ("id", "tool", "target", "profile", "state", "started", "ended", "last_output", "returncode", "lines", "output_capped", "candidates", "dropped", "attempts", "rss_bytes", "cpu_seconds", "reason", "cause", "remediation", "raw_output")}
        now = time.time()
        process = self.process
        live = process is not None and process.returncode is None and self.reaped_process is not process
        result['pid'] = process.pid if live else None
        result['last_pid'] = process.pid if process is not None else None
        result['child_pids'] = list(self.child_pids) if live else []
        elapsed = max(0.0, (self.ended or now) - self.started) if self.started else 0.0
        result["elapsed_seconds"] = round(elapsed, 1)
        # A finished job has no "last event": letting this keep growing made an
        # ended job look 451 seconds stalled in the console.
        result["last_event_age_seconds"] = (round(max(0.0, now - self.last_output), 1)
                                            if self.last_output and not self.ended else None)
        result["discoveries_per_minute"] = round(self.candidates * 60 / elapsed, 2) if elapsed else 0.0
        result["progress_percent"] = (round(self.progress_current * 100 / self.progress_total, 1)
                                      if self.progress_total else None)
        result["proxy_route"] = self.proxy_route
        from .traffic import describe as traffic_description
        result['traffic'] = traffic_description(self)
        result["requests_sent"] = self.meter.requests if self.meter is not None else self.requests_sent
        result['requests_held'] = self.requests_held
        if self.report is not None:
            result['report'] = dict(self.report)
        if "fallback_runs" in self.options:
            result["fallback_runs"] = self.options["fallback_runs"]
            result["fallback_state"] = self.options.get("fallback_state")
        return result


class Controller:
    def __init__(self, scope: Scope, authorized: bool, parallel: int = 3, rate_cap: int = 5,
                 host_parallel: int = 3, max_candidates: int | None = None,
                 backoff_base: float = 1.0,
                 checklist_index: Path | None = None,
                 host_rate_cap: int | None = None,
                 journal: str | Path | None = None, scheduler: Controller | None = None,
                 native_mode: bool = False, meter_http: bool = False,
                 checkpoint_store=None, max_output_lines: int | None = None,
                 candidate_store=None, auto_prune_dead: bool = False):
        from .coverage import Coverage
        from .environment import checklist_index as bundled_checklist_index
        from .profiles import ProfileStore
        from .secrets import SecretStore
        self.scope, self.authorized = scope, authorized
        self.native_mode, self.default_meter_http = native_mode, meter_http
        # Optional durable checkpointing. The daemon opens the private store;
        # library/test Callers keep the in-memory-only behaviour unless they
        # explicitly inject one.
        self.checkpoints = checkpoint_store
        self._scheduler = scheduler
        checklist_index = checklist_index or bundled_checklist_index()
        self.coverage = Coverage(scope, checklist_index)
        self.secrets = scheduler.secrets if scheduler is not None else SecretStore()
        from .evidence import EvidenceStore

        self.evidence = EvidenceStore(self.secrets.redact)
        self.profiles = scheduler.profiles if scheduler is not None else ProfileStore()
        from .capacity import (DEFAULT_MAX_CANDIDATES, DEFAULT_MAX_OUTPUT_LINES,
                               MAX_PARALLEL, MAX_RATE_CAP)

        self.parallel = positive_int(parallel, "parallel", MAX_PARALLEL)
        self.rate_cap = positive_int(rate_cap, "rate cap", MAX_RATE_CAP)
        self.host_rate_cap = positive_int(host_rate_cap if host_rate_cap is not None else rate_cap,
                                          "host rate cap", MAX_RATE_CAP)
        from .meter import Bucket, SharedGovernor

        self.request_governor = (scheduler.request_governor if scheduler is not None
                                 else SharedGovernor(self.rate_cap, self.host_rate_cap))
        self._osint_bucket = Bucket(self.rate_cap)
        self.host_parallel = positive_int(host_parallel, "host parallel", MAX_PARALLEL)
        # Discovery is bounded by default so a wide engagement cannot grow the
        # candidate log without limit. None selects the workspace default and an
        # explicit 0 is the opt-out that keeps every discovery.
        cap = DEFAULT_MAX_CANDIDATES if max_candidates is None else max_candidates
        self.max_candidates = (None if cap == 0
                               else positive_int(cap, "candidate cap", 10_000_000))
        # Handoffs are independently bounded so a full shared buffer cannot
        # withhold a stage's own discoveries from the next pipeline stage.
        self.max_job_outputs = (None if self.max_candidates is None
                                else max(1_000, self.max_candidates))
        # A job may not keep streaming long after the candidate buffer is full.
        # The default follows the operator's candidate cap, with a small floor
        # so a one-candidate smoke run still has room for diagnostics. An
        # unlimited candidate cap still bounds output at the workspace default;
        # an explicit 0 for output lines limits the producer by its timeout only.
        if max_output_lines is None:
            self.max_output_lines = (DEFAULT_MAX_OUTPUT_LINES if self.max_candidates is None
                                     else max(100, self.max_candidates))
        elif max_output_lines == 0:
            self.max_output_lines = None
        else:
            self.max_output_lines = positive_int(max_output_lines, "output line cap", 10_000_000)
        self.backoff_base = backoff_base
        self.jobs: dict[str, Job] = {}
        # Job history is unbounded by default; runs/monitors/schedules keep
        # their small UI-state caps. A positive jobs value restores a hard cap.
        self.state_limits = {"jobs": 0, "runs": 1000, "monitors": 100, "schedules": 100}
        self.events: deque = deque(maxlen=2000)
        from .tool_reports import Reports

        self.tool_reports = Reports()
        self.event_seq = 0
        self.events_evicted = 0
        from .iprotator import IpRotator
        from .osint import OsintCrawler

        # Both producers are daemon-lifetime state, like monitors. The rotator
        # only supplies proxies to jobs that explicitly opt in; the OSINT
        # crawler starts itself when a successful recon job feeds it.
        self.rotator = IpRotator(event=self.event)

        async def osint_admit(host):
            # OSINT shares Warden's global/host rate governor. A paused daemon
            # denies admission and the crawler re-queues until it resumes.
            return await self.request_governor.acquire(
                host, self._osint_bucket,
                ready=lambda: self.launch_gate.is_set() and not self.closing)

        self.osint = OsintCrawler(scope, event=self.event, admit=osint_admit)
        # Live results are appended to a private SQLite log. Only a bounded
        # recent window stays in memory; every query streams from the log.
        self._candidate_source = None
        self._candidate_store = (candidate_store if candidate_store is not None
                                 else CandidateStore())
        # Finding groups are derived from the candidate log on demand. Keeping
        # every finding dictionary here would reintroduce the unbounded result
        # set the durable log exists to remove.
        self.assets = SurfaceSet(self._candidate_store, "assets")
        self.endpoints = SurfaceSet(self._candidate_store, "endpoints")
        self.parameters = SurfaceSet(self._candidate_store, "parameters")
        self.services = SurfaceSet(self._candidate_store, "services")
        self.tool_coverage: dict[tuple[str, str, str, str], dict] = {}
        self.seen_candidates = BoundedSet()
        # Survivor lookup for a deduplicated candidate, so a repeat sighting can be
        # recorded as an observation instead of vanishing.
        self.candidate_index = CandidateIndex(self._candidate_store)
        # AIMD memory: the rate each (tool, host) pair actually tolerated, learned
        # from 429/403 telemetry and from clean runs, never from a config guess.
        self.adaptive: dict[tuple[str, str], int] = {}
        self.dropped = 0
        self.candidate_evictions = 0
        self.failures: dict[tuple[str, str, str], int] = {}
        self.journal_path = Path(journal).expanduser() if journal else None
        self.journal = None
        self.results_db_path: Path | None = None
        self.results_db_status = {"enabled": False, "path": None, "state": "disabled",
                                  "saves": 0, "last_saved": None, "error": "",
                                  "jobs": 0, "candidates": 0, "runs": 0, "osint": 0}
        self._archive_task: asyncio.Task | None = None
        self._archive_dirty = False
        # Prune inventory that never answered after a successful HTTP probe.
        # Off for library/test controllers; the daemon enables it so a finished
        # probe does not leave a dead tail in the store until someone clicks.
        self.auto_prune_dead = bool(auto_prune_dead)
        self._prune_task: asyncio.Task | None = None
        # Bumped by delete-all so an in-flight scan cannot record a result for
        # rows the operator just cleared.
        self._prune_epoch = 0
        # Covered hosts waiting for one scan. A run's coverage is derived from
        # its finished jobs in the finalizer, so only this queue is stateful.
        self._prune_hosts_pending: set[str] = set()
        # Last automatic scan result, surfaced in the console's Database page.
        # It is stored in the candidate log so a daemon restart keeps it.
        stored = self._candidate_store.get_meta("last_auto_prune")
        self._last_auto_prune = stored if isinstance(stored, dict) else None
        # The console polls the surface every few seconds, and a large campaign
        # holds hundreds of thousands of candidates. Cache the built snapshot
        # so a poll never repeats the full walk; ``surface_snapshot`` serves the
        # previous one while a worker thread builds the next.
        self._surface_lock = threading.Lock()
        self._surface_cache: dict[tuple, tuple] = {}
        self._surface_building: set[tuple] = set()
        if self.journal_path is not None:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            from .journal import Journal

            self.journal = Journal(self.journal_path)
        self.reserved_rate = 0
        self.host_reserved_rate: dict[str, int] = {}
        self.rate_condition = asyncio.Condition()
        self.running_jobs = 0
        self.host_running_jobs: dict[str, int] = {}
        self.launch_gate = asyncio.Event()
        self.launch_gate.set()
        self.monitors: dict[str, dict] = {}
        self.schedules: dict[str, dict] = {}
        self.runs: dict[str, dict] = {}
        self.notifier = None
        self.notification_last = {"enabled": False, "queued": 0, "sent": 0,
                                  "failed": 0, "dropped": 0}
        self.closing = False
        self._sampling_task = None
        self.scope_warnings = scope.warnings()
        for warning in self.scope_warnings:
            self.event("scope_warning", message=warning)
        if not self.coverage.categories:
            self.event("coverage_warning", message=f"v32 index unavailable: {checklist_index}")

    def _insert_job(self, job: Job):
        limit = self.state_limits["jobs"]
        if self.closing or (limit and len(self.jobs) >= limit):
            raise Rejected("job capacity reached or daemon is closing; save and start a new session")
        self._archive_dirty = True
        if self._scheduler is not None:
            self._scheduler._insert_job(job)
        self.jobs[job.id] = job

    @property
    def candidates(self):
        source = self._candidate_source
        return source if source is not None else self._candidate_store

    @property
    def candidates_version(self) -> int:
        """Version of the candidate log, for read caches."""
        return getattr(self.candidates, "version", 0)

    @candidates.setter
    def candidates(self, rows):
        if isinstance(rows, (CandidateStore, CandidateView)):
            self._candidate_source = rows
            return
        self._candidate_source = None
        self._candidate_store.replace(rows)
        if hasattr(self, "candidate_index"):
            self.candidate_index.clear()
        if hasattr(self, "seen_candidates"):
            self.seen_candidates.clear()

    def _check_state_room(self, kind: str):
        limit = self.state_limits[kind]
        if self.closing or (limit and len(getattr(self, kind)) >= limit):
            raise Rejected(f"{kind} capacity reached or daemon is closing")

    def _candidate_capacity_reached(self) -> bool:
        return (self.max_candidates is not None
                and len(self.candidates) >= self.max_candidates)

    def _make_candidate_room(self, kind: str) -> bool:
        """Make room for one kind by pruning the lowest-value over-quota row.

        A kind may borrow idle quota while the log has room. Once the log is
        full, an over-quota kind or a lower-priority kind gives up its oldest
        row. Findings are highest priority and verified findings are never
        auto-pruned.
        """
        if self.max_candidates is None or len(self.candidates) < self.max_candidates:
            return True
        if self.max_candidates <= 3:
            return False
        from .capacity import CANDIDATE_KIND_PRIORITY, candidate_kind_limits

        limits = candidate_kind_limits(self.max_candidates) or {}
        counts = self.candidates.kind_counts()
        unused = sum(max(0, limits.get(name, 0) - counts.get(name, 0))
                     for name in limits if name != kind)
        if counts.get(kind, 0) >= limits.get(kind, 0) + unused:
            return False
        new_priority = CANDIDATE_KIND_PRIORITY.get(kind, 0)
        donors = [(name, count) for name, count in counts.items()
                  if name != kind and count > 0
                  and (count > limits.get(name, 0)
                       or CANDIDATE_KIND_PRIORITY.get(name, 0) < new_priority)]
        if not donors:
            return False
        over = [(name, count) for name, count in donors
                if count > limits.get(name, 0)]
        pool = over or donors
        victim = min(pool, key=lambda item: (
            CANDIDATE_KIND_PRIORITY.get(item[0], 0), -item[1], item[0]))[0]
        ids = self.candidates.oldest_ids(
            victim, 1, allow_verified=victim != "finding_candidate")
        if not ids:
            return False
        deleted = self.candidates.delete_ids(ids)
        if not deleted.get("removed"):
            return False
        self.candidate_evictions += deleted["removed"]
        for key in self.candidate_index.discard_encoded(deleted.get("removed_keys", ())):
            self.seen_candidates.discard(key)
        self._invalidate_surface()
        self._archive_dirty = True
        self.event("candidate_evicted", reason="candidate buffer full: kind limit",
                   victim_kind=victim, replaced_by=kind, removed=deleted["removed"])
        return True


    def _journal(self, record: dict) -> None:
        # Lifecycle stop events are useful in the live event stream but are not
        # part of the caller's explicit journal sequence.
        if self.journal is not None and not self.closing:
            self.journal.enqueue(record)

    def event(self, kind: str, **data):
        self.event_seq += 1
        item = {"seq": self.event_seq, "time": time.time(), "kind": kind, **data}
        if self.events.maxlen is not None and len(self.events) >= self.events.maxlen:
            self.events_evicted += 1
        self.events.append(item)
        self._archive_dirty = True
        self._journal({"record": "event", **item})
        if self.notifier is not None:
            self.notifier.enqueue(item)

    def events_page(self, after: int | None = None, limit: int = 50) -> dict:
        """Earliest events after a cursor, with pagination and eviction metadata."""
        if type(limit) is not int or not 1 <= limit <= 2000:
            raise Rejected("event limit must be from 1 to 2000")
        if after is not None and (type(after) is not int or after < 0):
            raise Rejected("event cursor must be a nonnegative integer")
        pool = [event for event in self.events
                if after is None or event["seq"] > after]
        page = pool[:limit]
        return {"events": page,
                "next_after": page[-1]["seq"] if page else after,
                "has_more": len(pool) > len(page),
                "evicted": self.events_evicted,
                "oldest": self.events[0]["seq"] if self.events else None,
                "retained": len(self.events)}

    async def pause(self) -> dict:
        async with self.rate_condition:
            self.launch_gate.clear()
        self.event("scheduler_paused")
        return {"paused": True, "running_jobs": sum(j.state == "running" for j in self.jobs.values())}

    async def close(self):
        """Stop producers before jobs, then reap every managed process group."""
        self.closing = True
        try:
            await self.osint.stop()
        except Exception:  # noqa: BLE001 - close every remaining producer
            pass
        try:
            await self.rotator.stop()
        except Exception:  # noqa: BLE001 - close every remaining producer
            pass
        if self._sampling_task is not None:
            self._sampling_task.cancel()
            await asyncio.gather(self._sampling_task, return_exceptions=True)
        producers = [item.get("task") for item in
                     (*self.schedules.values(), *self.monitors.values(), *self.runs.values())]
        for task in producers:
            if task is not None and not task.done():
                task.cancel()
        await asyncio.gather(*(task for task in producers if task is not None), return_exceptions=True)
        tasks = [job.task for job in self.jobs.values() if job.task is not None]
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*(self._terminate(job) for job in self.jobs.values()), return_exceptions=True)
        if self.notifier is not None:
            await self.notifier.stop()
        if self.journal is not None:
            await asyncio.to_thread(self.journal.close)
        if self._archive_task is not None:
            self._archive_task.cancel()
            await asyncio.gather(self._archive_task, return_exceptions=True)
            self._archive_task = None
            await self._archive_once()
        if self._prune_task is not None:
            # The prune runs in a worker thread; wait for it rather than
            # closing the SQLite handle underneath a running statement.
            await asyncio.gather(self._prune_task, return_exceptions=True)
            self._prune_task = None
        self._candidate_store.close()

    def start_results_archive(self, path=None, interval: float = 5.0):
        """Continuously write the live result set to a private SQLite archive."""
        from .environment import results_db_path

        if self._archive_task is not None:
            return self.results_db_status
        if interval <= 0:
            raise Rejected("archive interval must be positive")
        destination = (Path(path).expanduser() if path is not None else results_db_path())
        # Do not chmod an arbitrary existing directory supplied by the operator;
        # only a newly created archive directory gets the private mode.
        destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.results_db_path = destination
        self.results_db_status.update(enabled=True, path=str(destination), state="waiting", error="")
        self._archive_dirty = True
        self._archive_task = asyncio.create_task(self._archive_loop(interval))
        return self.results_db_status

    async def _archive_loop(self, interval: float) -> None:
        while not self.closing:
            await asyncio.sleep(interval)
            if self._archive_dirty and not self.closing:
                await self._archive_once()

    async def _archive_once(self) -> None:
        if self.results_db_path is None:
            return
        from .persistence import capture

        self._archive_dirty = False
        self.results_db_status.update(state="saving", error="")
        from .osint import _valid_address

        osint_records = [dict(row) for row in self.osint.records.values()
                         if row.get("kind") != "address" or _valid_address(str(row.get("value", "")))]
        # Only a fetch that actually produced a status is an observation; a
        # queued page whose request failed has a page count but no code.
        osint_hosts = [
            {"host": host, "status": code,
             "pages": self.osint.host_pages.get(host, 0)}
            for host, code in sorted(self.osint.host_status.items())
        ]
        try:
            snapshot = capture(self)
            result = await asyncio.to_thread(snapshot.save, str(self.results_db_path), True)
            await asyncio.to_thread(self._archive_osint, self.results_db_path,
                                    osint_records, osint_hosts)
        except asyncio.CancelledError:
            self._archive_dirty = True
            raise
        except Exception as exc:  # noqa: BLE001 - one failed archive must not stop scans
            self._archive_dirty = True
            self.results_db_status.update(state="error", error=str(exc)[:400])
            return
        self.results_db_status.update(state="ready", saves=self.results_db_status["saves"] + 1,
                                      last_saved=time.time(), error="",
                                      jobs=result.get("jobs", 0),
                                      candidates=result.get("candidates", 0),
                                      runs=len(self.runs), osint=len(osint_records))

    @staticmethod
    def _archive_osint(path: Path, records: list[dict], hosts=()) -> None:
        import sqlite3

        def status_of(value):
            return value if type(value) is int and 100 <= value <= 599 else None

        def pages_of(value):
            return value if type(value) is int and value > 0 else 0

        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS osint_records(kind TEXT, value TEXT, "
                       "host TEXT, first_seen REAL, last_seen REAL, count INTEGER, "
                       "sources TEXT, hosts TEXT, PRIMARY KEY(kind,value))")
            db.execute("DELETE FROM osint_records")
            db.executemany("INSERT INTO osint_records VALUES(?,?,?,?,?,?,?,?)", [
                (row.get("kind"), row.get("value"), row.get("host"), row.get("first_seen"),
                 row.get("last_seen"), row.get("count", 0), json.dumps(row.get("sources", [])),
                 json.dumps(row.get("hosts", []))) for row in records
                if row.get("kind") and row.get("value")])
            # The crawler's per-host observations are memory-only unless they
            # are written with the records.  Persist both the numeric status
            # and page count so a restored session can show real codes.
            db.execute("CREATE TABLE IF NOT EXISTS osint_hosts(host TEXT PRIMARY KEY, "
                       "status INTEGER, pages INTEGER)")
            db.execute("DELETE FROM osint_hosts")
            db.executemany("INSERT OR REPLACE INTO osint_hosts VALUES(?,?,?)", [
                (row.get("host"), status_of(row.get("status")), pages_of(row.get("pages")))
                for row in hosts
                if isinstance(row, dict) and isinstance(row.get("host"), str)
                and row.get("host")])
            db.commit()

    async def resume(self) -> dict:
        async with self.rate_condition:
            self.launch_gate.set()
            self.rate_condition.notify_all()
        self.event("scheduler_resumed")
        return {"paused": False}

    async def osint_scan(self, target: str | None = None) -> dict:
        """Queue one target, or every observed host, for the OSINT crawler.

        The crawl still consumes the same in-scope GET-only path as automatic
        feeding; this does not bypass authorization or scope.
        """
        if not self.authorized or self.closing:
            raise Rejected("authorization gate is closed or daemon is shutting down")
        added = 0
        if target is not None:
            if not isinstance(target, str) or not target.strip():
                raise Rejected("OSINT target must be a host or URL")
            if not self.scope.allows(target):
                raise Rejected("OSINT target is out of scope")
            if not self.osint.add_target(target.strip()):
                raise Rejected("target produced no new in-scope page")
            added = 1
        else:
            for host in heapq.nsmallest(5_000, self.assets):
                if self.osint.add_target(host):
                    added += 1
            if not added:
                for candidate in self.candidates[-2_000:]:
                    if (candidate.get("kind") in {"asset", "endpoint"}
                            and network_of(str(candidate.get("value", ""))) is None):
                        if self.osint.add_target(str(candidate.get("value", ""))):
                            added += 1
        self.osint.start()
        result = self.osint.view()
        result["added"] = added
        return result

    async def set_parallel(self, parallel: int, host_parallel: int | None = None) -> dict:
        from .capacity import MAX_PARALLEL

        value = positive_int(parallel, "parallel", MAX_PARALLEL)
        host_value = (positive_int(host_parallel, "host parallel", MAX_PARALLEL)
                      if host_parallel is not None else self.host_parallel)
        async with self.rate_condition:
            self.parallel = value
            self.host_parallel = host_value
            self.rate_condition.notify_all()
        self.event("parallel_changed", parallel=value, host_parallel=host_value)
        return {"parallel": value, "host_parallel": host_value}

    def ingest(self, path: str, fmt: str = "auto", resource_scope: str | None = None) -> dict:
        """Synchronous API for an explicitly scoped local report import."""
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        from .ingest import ingest_file, load_resource_scope

        report = ingest_file(path, fmt)
        return self._apply_ingest(path, report, load_resource_scope(resource_scope))

    async def ingest_async(self, path: str, fmt: str = "auto",
                           resource_scope: str | None = None) -> dict:
        """Keep report parsing and scope-file I/O off the daemon event loop."""
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        from .ingest import ingest_file, load_resource_scope

        report, scope = await asyncio.gather(asyncio.to_thread(ingest_file, path, fmt),
                                             asyncio.to_thread(load_resource_scope, resource_scope))
        return self._apply_ingest(path, report, scope)

    def _apply_ingest(self, path: str, report: dict, resource_scope) -> dict:
        rows = report["findings"]
        job_id = uuid.uuid4().hex[:12]
        tool = report["format"]
        job = Job(job_id, f"ingest:{tool}", path, [tool, path], options={"source": "ingest"})
        job.state, job.started, job.ended = "succeeded", time.time(), time.time()
        self._insert_job(job)
        added = 0
        for row in rows:
            value = str(row.get("value", "")).strip()
            if not value or any(ord(char) < 32 for char in value):
                self._drop(job, "invalid imported resource", value)
                continue
            try:
                allowed_host = self.scope.allows(value)
            except (Rejected, ValueError):
                allowed_host = False
            if not allowed_host and not resource_scope.allows(value):
                self._drop(job, "imported resource is out of scope", value)
                continue
            key = (job.tool, "unauth", value, str(row.get("check", "")), "")
            existing = self.candidate_index.get(key)
            if existing is not None:
                # A report that repeats a resource is an observation of it, not a
                # silent duplicate: the same shared update path as live results.
                self._record_observation(existing, job)
                continue
            candidate = {"job": job.id, "tool": job.tool, "profile": "unauth",
                         "kind": "finding_candidate", "value": value[:4096],
                         "raw": self.secrets.redact(str(row.get("raw", value)))[:20000],
                         "anomalies": [],
                         "verified": False, "proof": None,
                         "evidence": {"check": row.get("check"), "severity": row.get("severity"),
                                      "source": row.get("source", tool),
                                      "source_sha256": report.get("source_sha256"),
                                      "resource_scope_sha256": resource_scope.fingerprint,
                                      "record_sha256": row.get("record_sha256"),
                                      "raw_truncated": row.get("raw_truncated", False)}}
            self._prepare_finding(candidate)
            anchor = self._finding_anchor(candidate)
            if anchor is not None:
                self._record_observation(anchor, job, signature=candidate.get("signature"),
                                         severity=candidate.get("severity"),
                                         finding_id=candidate.get("finding_id"))
                self.candidate_index[key] = anchor
                self.seen_candidates.add(key)
                continue
            if not self._make_candidate_room("finding_candidate"):
                self._drop(job, "candidate buffer full", value)
                continue
            self.seen_candidates.add(key)
            self.candidates.append(candidate, key=key)
            self.candidate_index[key] = candidate
            self._register_finding(candidate)
            self.candidates.persist(candidate)
            # Imported findings already live in the candidate log. Copying one
            # output tuple per finding into every ingest job is a second
            # unbounded result set that no pipeline consumes.
            self.coverage.observe(job.tool, value, job.id, finding=True,
                                  authorized_resource=not allowed_host or not self.scope.enforce)
            job.candidates += 1
            added += 1
            self.event("candidate", job=job.id, tool=job.tool, category="finding_candidate",
                       value=value[:500])
        # Ingest is out-of-band (a local report, not a scanned target); record it
        # under the report path label without scope/host parsing.
        record = {"target": Path(path).name, "tool": job.tool, "profile": "unauth",
                  "mode": "ingest", "status": job.state,
                  "job": job.id, "updated": time.time(),
                  "candidates": job.candidates, "dropped": job.dropped}
        self.tool_coverage[(record["target"], job.tool, "unauth", "ingest")] = record
        self.event("ingest_complete", job=job.id, format=report["format"],
                   findings=len(rows), added=added)
        return {"job": job.id, "format": report["format"], "findings": len(rows),
                "added": added, "dropped": job.dropped, "path": path}

    async def notifications_enable(self, config: str, approved: bool,
                                   provider: str | None = None) -> dict:
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if self.notifier is not None:
            raise Rejected("notifications are already enabled")
        from .notifications import Notifier

        self.notifier = Notifier(config, True if self.native_mode else approved, provider, self.event)
        self.event("notifications_enabled", provider=provider)
        return self.notifier.status()

    async def notifications_disable(self) -> dict:
        if self.notifier is None:
            raise Rejected("notifications are not enabled")
        status = await self.notifier.stop()
        self.notification_last = status
        self.notifier = None
        self.event("notifications_disabled")
        return status

    def notifications_status(self) -> dict:
        if self.notifier is None:
            return dict(self.notification_last)
        return self.notifier.status()

    def record_tool_coverage(self, job: Job, target: str | None = None):
        source_input = bool(job.options.get('source_job'))
        adapter_input = (hasattr(job.adapter, 'definition')
                         and job.adapter.definition['input']['kind'] in {'path', 'text'})
        local_input = bool(job.options.get('exact_args')) or source_input or adapter_input
        target = (target or job.target) if local_input else host_of(target or job.target)
        mode = job.options.get("profile", "") if job.tool == "bbot" else (
            "hosted" if job.tool == "trickest" else "")
        record = {"target": target, "tool": job.tool, "profile": job.profile,
                  "mode": mode, "status": job.state,
                  "job": job.id, "updated": time.time(),
                  "candidates": job.candidates, "dropped": job.dropped}
        self.tool_coverage[(target, job.tool, job.profile, mode)] = record
        if not local_input:
            self.coverage.observe(job.tool, target, job.id, failed=job.state != "succeeded")
        self.event("tool_coverage", **record)

    CHAIN_SUGGESTIONS: ClassVar[dict[str, list[str]]] = {
        "sqlmap": ["validate manually with candidate-verify, then test for authz bypass on the same endpoint"],
        "ghauri": ["confirm manually and check for stacked queries or out-of-band exfiltration"],
        "commix": ["confirm command execution manually and pivot to file read / environment disclosure"],
        "dalfox": ["confirm in a browser, then test for stored XSS and CSP bypass paths"],
        "crlfuzz": ["confirm header injection and test for response splitting / cache poisoning"],
        "interactsh-client": ["correlate callback with the triggering request and confirm blind SSRF/XXE"],
    }

    def _chain_hint(self, candidate: dict) -> None:
        """Suggest the next manual primitive when a strong finding lands."""
        tool = candidate.get("tool", "")
        value = str(candidate.get("value", ""))
        hints = list(self.CHAIN_SUGGESTIONS.get(tool, ()))
        if tool.startswith("ingest:"):
            hints.append("review the cloud posture finding in context and verify with account evidence")
        if "ssrf" in value.lower():
            hints.append("attempt metadata endpoint access and internal service enumeration from SSRF")
        if hints:
            self.event("chain_suggestion", job=candidate.get("job"), tool=tool,
                       value=value[:500], next=hints[:3])

    def coverage_view(self, target: str | None = None) -> dict:
        result = self.coverage.view(target)
        host = (target if target in self.coverage.resource_targets else host_of(target)) if target is not None else None
        result["tools"] = [record for record in self.tool_coverage.values()
                           if host is None or record["target"] == host]
        return result

    def profile_diff(self, target: str, tool: str, left: str, right: str) -> dict:
        if not self.scope.allows(target):
            raise Rejected("profile diff target is out of scope")
        if not self._uses_meter(tool):
            raise Rejected("profile diff requires a metered HTTP adapter")
        if not isinstance(left, str) or not isinstance(right, str):
            raise Rejected("profile names must be text")
        if left == right:
            raise Rejected("profile diff needs two distinct profiles")
        def latest(profile: str) -> Job | None:
            return next((job for job in reversed(list(self.jobs.values()))
                         if job.tool == tool and job.profile == profile and
                         job.target == target and job.state == "succeeded"), None)
        first, second = latest(left), latest(right)
        if first is None or second is None:
            raise Rejected("both profiles need a successful run for this target and tool")
        left_values = first.observed
        right_values = second.observed
        only_left = left_values - right_values
        only_right = right_values - left_values
        return {"target": target, "tool": tool, "left": left, "right": right,
                "left_job": first.id, "right_job": second.id,
                "only_left": sorted(only_left)[:200],
                "only_right": sorted(only_right)[:200],
                "only_left_count": len(only_left), "only_right_count": len(only_right),
                "display_truncated": len(only_left) > 200 or len(only_right) > 200,
                "common": len(left_values & right_values),
                "left_total": len(left_values), "right_total": len(right_values),
                "incomplete": first.dropped > 0 or second.dropped > 0 or
                (self.max_candidates is not None
                 and (len(left_values) >= self.max_candidates
                      or len(right_values) >= self.max_candidates))}

    def diff_snapshot(self, path: str, kind: str | None = None, limit: int = 200,
                      against: str | None = None) -> dict:
        """Synchronous library comparison; async clients use diff_snapshot_async."""
        from . import drift

        drift.validate_options(kind, limit)
        if against is None:
            current, metadata = self._diff_snapshot_state(kind)
            return drift.diff_snapshot(path, current, kind, limit, current_metadata=metadata)
        return drift.diff_files(path, against, kind, limit)

    def _diff_snapshot_state(self, kind):
        from . import drift

        current, identity_bytes = set(), 0
        for candidate in self.candidates:
            if kind is not None and candidate['kind'] != kind:
                continue
            identity = candidate['kind'], candidate['value']
            if identity not in current:
                identity_bytes += len(identity[0].encode('utf-8')) + len(identity[1].encode('utf-8'))
                if len(current) >= drift.MAX_SNAPSHOT_ROWS or identity_bytes > drift.MAX_IDENTITY_BYTES:
                    raise Rejected('live diff exceeds its identity budget; compare a kind-filtered or smaller workspace')
                current.add(identity)
        non_successful = sum(job.state != 'succeeded' for job in self.jobs.values())
        capped = self._candidate_capacity_reached()
        metadata = {'available': True, 'dropped': self.dropped,
                    'non_successful_jobs': non_successful, 'candidate_cap_reached': capped,
                    'incomplete': bool(self.dropped or capped or non_successful)}
        return current, metadata

    async def diff_snapshot_async(self, path: str, kind: str | None = None, limit: int = 200,
                                  against: str | None = None) -> dict:
        """Freeze live identities/counters on the loop; perform file work off-loop."""
        from . import drift

        drift.validate_options(kind, limit)
        if against is not None:
            return await asyncio.to_thread(drift.diff_files, path, against, kind, limit)
        current, metadata = self._diff_snapshot_state(kind)
        return await asyncio.to_thread(drift.diff_snapshot, path, current, kind, limit,
                                       current_metadata=metadata)

    def _prepare(self, tool: str, target: str, options: dict,
                 command_target: str | None = None, meter_proxy: str | None = None) -> tuple[dict, list[str]]:
        if self.closing:
            raise Rejected("daemon is shutting down")
        if not isinstance(options, dict):
            raise Rejected("options must be an object")
        options = dict(options)
        rotate_ip = options.pop("rotate_ip", False)
        if type(rotate_ip) is not bool and rotate_ip is not None:
            raise Rejected("rotate_ip must be true or false")
        if rotate_ip:
            # A retry reuses the exits assigned to the job; a new submission
            # advances the round-robin so one job never changes IP mid-run.
            # Metered jobs may use mubeng for plain HTTP; HTTPS always uses a
            # validated upstream so destination TLS verification stays on.
            proxy = options.get("proxy") if isinstance(options.get("proxy"), str) else None
            secure = options.get("secure_proxy") if isinstance(options.get("secure_proxy"), str) else None
            if proxy is None and not self.rotator.available:
                raise Rejected("IP rotator is not running or has no validated proxies; start it first")
            metered = self._metered(tool, {key: value for key, value in options.items()
                                           if key not in {"upstream_ca", "secure_proxy"}})
            if proxy is None:
                proxy = self.rotator.next_proxy(secure=not metered)
            if secure is None:
                secure = self.rotator.next_proxy(secure=True) if metered else proxy
            if proxy is None or secure is None:
                raise Rejected("IP rotator has no validated proxies; start it and wait for a live pool")
            options = {**{key: value for key, value in options.items()
                          if key not in {"proxy", "secure_proxy"}},
                       "proxy": proxy, "secure_proxy": secure}
        from .execution import expand_native as expand

        options = expand(tool, options)
        if options.get('exact_args') and options.get('rotation') is not None:
            raise Rejected("rotation requires the metered HTTP route; exact_args cannot use it")
        if not options.get('exact_args'):
            # Inputs Warden itself can supply (a DNS wordlist, a resolver list)
            # are resolved here, so submission and readiness agree on what will
            # actually be launched.
            from .inputs import supply_defaults

            options = supply_defaults(tool, options)
        from .adapters.registry import get as adapter_for

        custom = adapter_for(tool)
        if custom is not None and hasattr(custom, 'definition'):
            options, command = custom.prepare(target, options)
            if custom.definition['input']['kind'] in {'url', 'host'} and not self.scope.allows(options['input_value']):
                raise Rejected('tool input is outside the operator-configured scope filter')
            options.setdefault('rate', 1)
            for key, default in (('timeout', 3600), ('stall_timeout', 600)):
                positive_int(options.get(key, default), key, 86400)
            return options, command
        if self.native_mode and options.get('exact_args'):
            from .execution import raw_arguments

            if not self.scope.allows(target):
                raise Rejected('target is outside the operator-configured scope filter')
            tokens = raw_arguments(options['exact_args'])
            if tokens and tokens[0] in {tool, getattr(getattr(custom, 'spec', None), 'binary', tool)}:
                tokens.pop(0)
            try:
                host = host_of(target)
            except Rejected:
                host = target
            url = target if '://' in target else 'https://' + target
            tokens = [token.replace('{target}', target).replace('{host}', host).replace('{url}', url) for token in tokens]
            options = {key: value for key, value in options.items() if key in {'exact_args', 'timeout', 'stall_timeout', 'attempt_timeout'}}
            options['rate'] = 1
            for key, default in (('timeout', 3600), ('stall_timeout', 600), ('attempt_timeout', options.get('timeout', 3600))):
                positive_int(options.get(key, default), key, 86400)
            if options.get('attempt_timeout', 0) > options.get('timeout', 3600):
                raise Rejected('attempt timeout must not exceed the job timeout')
            return options, [getattr(getattr(custom, 'spec', None), 'binary', tool), *tokens]
        native_extra = options.pop('native_extra', [])
        supplied_native_rate = 'rate' in options
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not self.scope.allows(target):
            self.event("scope_block", target=target)
            raise Rejected("target is out of scope")
        from .adapters.registry import get as adapter_for

        adapter = adapter_for(tool)
        spec = getattr(adapter, 'spec', None)
        if spec is not None and spec.blocked_reason and not self.native_mode:
            raise Rejected(spec.blocked_reason)
        # asnmap's -auth flag configures credentials interactively, so the
        # adapter always passes -auth=false and no launch may open a terminal
        # prompt. It still needs a PDCP key in the environment: without one the
        # provider answers unauthorized and asnmap's own error path opens
        # /dev/tty, which a headless daemon can never answer. Refuse the launch
        # and name the fix instead of letting it fail as a stage error.
        #
        # This holds in native mode too. Restricting it to the metered mode let
        # a native run launch an unauthenticated asnmap, which printed its
        # banner, answered nothing and left the stage "empty" with no cause.
        if (tool == "asnmap"
                and not (isinstance(options, dict) and options.get("exact_args"))
                and not pdcp_key_source(self.secrets)):
            raise Rejected(
                "asnmap requires a PDCP API key: without one the provider rejects "
                "the lookup and asnmap tries to prompt on a terminal the daemon "
                "does not have. Store one with 'warden key-set PDCP_API_KEY', "
                "export PDCP_API_KEY, or configure asnmap's own provider config")
        if tool in {"puredns", "shuffledns"} and shutil.which("massdns") is None:
            raise Rejected(f"{tool} requires massdns; run setup to install the dependency")
        if tool == "testssl":
            from .environment import installed_binary
            if installed_binary("warden-testssl-openssl") is None:
                raise Rejected("testssl requires its capability-probe wrapper; run setup")
        host = host_of(target)
        if "://" in target:
            if urlsplit(target).fragment:
                raise Rejected("URL fragments are not valid scan targets")
        elif not is_bare_host(target, host):
            raise Rejected("target must be a bare host or HTTP(S) URL")
        if not self.native_mode and remediate.circuit_open(self.failures, tool, host):
            raise Rejected(f"{tool} circuit is open for {host}; inspect why and use fix after remediation")
        options = dict(options)
        if tool == "deep-crawler":
            # The adapter runs the user's Go crawler, whose own scope is the
            # target host plus every subdomain of it. Those requests never pass
            # through Warden's ingest gate, which only filters results after
            # the fact, so pin the crawler to the exact target host unless this
            # engagement's scope really does cover one of its subdomains. This
            # is an enforcement, not a default: an explicit false from a form
            # or saved default must not widen the crawl beyond the scope.
            if not self.scope.allows("warden-deep-crawl-probe." + host):
                options["no_subdomains"] = True
            else:
                options.setdefault("no_subdomains", False)
        if tool == 'ffuf':
            from .ffuf import scoped

            scoped(target, options, self.scope)
        if tool == 'subzy':
            from .config.subzy import selected_fingerprints

            options['fingerprints'] = str(selected_fingerprints(options.get('fingerprints')))
        if "capture_evidence" in options and (type(options["capture_evidence"]) is not bool or not self._uses_meter(tool)):
            raise Rejected("capture_evidence must be a boolean for a metered HTTP adapter")
        rotation_path = options.get("rotation")
        if rotation_path is not None and (not self._uses_meter(tool) or not isinstance(rotation_path, str)
                or not Path(rotation_path).is_file() or options.get("proxy") is not None):
            raise Rejected("rotation requires a binding file, a metered HTTP adapter and no separate proxy")
        upstream_ca = options.get("upstream_ca")
        if upstream_ca is not None and (not self._uses_meter(tool) or not isinstance(upstream_ca, str)
                or not Path(upstream_ca).is_file() or Path(upstream_ca).stat().st_size > 1_000_000):
            raise Rejected("upstream_ca must be a CA bundle up to 1 MB for a metered HTTP adapter")
        if tool == "nuclei" and not options.get("templates"):
            # Resolve the curated default once, so the plan, the command and the
            # metered template bundle all describe the same selection.
            from .environment import nuclei_default_templates, nuclei_templates_dir

            selection = nuclei_default_templates(nuclei_templates_dir())
            if selection:
                options["templates"] = selection
        if options.get("screenshot") and self._metered(tool, options):
            # The headless browser's page subrequests do not go through the
            # loopback meter. Do not silently turn an opted-in capture into an
            # unmetered traffic path; native execution is the reviewed route.
            raise Rejected("HTTPX screenshots require native execution; headless subrequests cannot be metered")
        if "wordlist" in options:
            from .wordlists import resolve_wordlist

            options["wordlist"] = resolve_wordlist(options["wordlist"])
        if isinstance(options.get("templates"), str) and options["templates"].startswith(
                "@trickest/cve/"):
            from .config.trickest_assets import resolve_asset

            options["templates"] = resolve_asset(options["templates"], "cve",
                                                  allow_directory=True)
        profile = options.get("profile", "unauth")
        if profile != "unauth":
            if not self._uses_meter(tool):
                raise Rejected("auth profiles require a metered HTTP adapter")
            if urlsplit(target).scheme not in {'http', 'https'}:
                raise Rejected('an auth profile requires a full HTTP(S) URL to bind its origin')
            self.profiles.headers(profile)
        cap = MAX_RATE_CAP if self.native_mode and not self._metered(tool, options) else min(self.rate_cap, self.host_rate_cap)
        fixed_rate = tool in {"assetfinder", "gau", "waybackurls", "whatweb", "deep-crawler"} or (
            spec is not None and "rate" not in spec.options)
        if self._metered(tool, options):
            fixed_rate = False
        supplied_rate = "rate" in options
        options.setdefault("rate", 1 if fixed_rate
                           else max(1, cap // self.parallel))
        # Packet-rate tools are not HTTP request streams: masscan's --rate is
        # packets/sec, and 5 pkts/s would make a port scan unusable. They keep
        # their own band (default 1000) and reserve a single scheduler slot.
        if spec is not None and spec.rate_unit == "packets":
            options["rate"] = positive_int(options["rate"] if supplied_rate else 1000,
                                           "packet rate", 100_000)
        else:
            # Reject an over-cap rate here instead of carrying it into the job: slot()
            # can only ever admit rates within the cap, so an oversized reservation
            # would queue forever rather than fail. The stored rate and the command
            # rate must therefore be this one effective value.
            options["rate"] = rate_int(options["rate"], cap)
        if not supplied_rate and not fixed_rate and self._rate_controlled(tool):
            learned = self.adaptive.get((tool, host_of(target)))
            if learned:
                options["rate"] = max(1, min(learned, cap))
        if tool in {"assetfinder", "waybackurls", "whatweb"}:
            options.setdefault("threads", 1)
        elif tool == "gau":
            # Keep every provider gau supports, including CommonCrawl and
            # URLScan when they return zero URLs on a particular target.  Their
            # coverage is target-specific, and an empty archive for one site is
            # not a reason to remove a source for every future site.  gau's
            # built-in fanout can still hang on wayback, so the all-provider
            # default goes through the bounded per-provider bridge.
            options.setdefault("threads", 4)
            options.setdefault("providers", ",".join(ALL_GAU_PROVIDERS))
        total_timeout = positive_int(options.get("timeout", 3600), "timeout", 86400)
        stall_default = 600
        if tool == "deep-crawler":
            # The bridge stays silent until the crawler exits and writes its
            # artifacts, so its only output is the final emit. The bridge's own
            # subprocess cap is max_runtime + 5 minutes; add the same margin
            # again so the controller never kills it as it times out and emits.
            max_runtime = positive_int(options.get("max_runtime", 10), "max runtime", 1440)
            stall_default = min(86400, max_runtime * 60 + 600)
        options["stall_timeout"] = positive_int(options.get("stall_timeout", stall_default),
                                              "stall timeout", 86400)
        # ``timeout`` is the budget for the whole job, retries and backoff included.
        # A shorter per-attempt cap may be supplied, never a longer one.
        if "attempt_timeout" in options:
            attempt_timeout = positive_int(options["attempt_timeout"], "attempt timeout", 86400)
            if attempt_timeout > total_timeout:
                raise Rejected("attempt timeout must not exceed the job timeout")
        native_proxy = ("proxy" in TOOL_OPTIONS.get(tool, set()) or
                         (spec is not None and ("proxy" in spec.options or spec.proxy_flag is not None)))
        from .routing import route_for

        if options.get("secure_proxy") is not None:
            validated_proxy(options["secure_proxy"])
        proxy = options.get("proxy")
        if self._metered(tool, options):
            validated_proxy(proxy)
            proxy = meter_proxy
            route_for(tool, meter_proxy or "http://127.0.0.1:1", native_proxy, spec)
        else:
            route_for(tool, proxy, native_proxy, spec)
        build_options = {key: value for key, value in options.items()
                         if key not in {"upstream_ca", "rotation", "capture_evidence", "secure_proxy"}
                         and (key != "proxy" or native_proxy)}
        if native_proxy and proxy:
            build_options["proxy"] = proxy
        else:
            build_options.pop("proxy", None)
        if self._metered(tool, options) and ((spec is not None and "rate" not in spec.options) or tool == "whatweb"):
            build_options["rate"] = 1
        # Route every structured gau run through the bounded bridge, including
        # explicit single-provider runs such as a Wayback-only job.  Raw native
        # argument runs are handled above and must keep their exact argv.
        fanout = tool == "gau" and not native_extra
        if fanout:
            command = _gau_fanout_command(host, build_options, cap, total_timeout)
        else:
            command = (adapter.build_cmd(command_target or target, build_options, cap)
                       if adapter else command_for(tool, command_target or target, build_options, cap))
            if self.native_mode or native_extra:
                from .execution import compose

                command = compose(tool, command, native_extra, command_target or target,
                                  keep_rate=self._keeps_native_rate(tool, options, supplied_native_rate))
        if self._metered(tool, options) and tool == "httpx" and "-pa" in command:
            # httpx -pa resolves every address and dials each one itself, which
            # bypasses the loopback proxy entirely: the probe then emits nothing
            # and the run reports zero HTTP requests. It is only usable on the
            # direct native path, so a metered run drops it and says so.
            command = [token for token in command if token != "-pa"]
            self.event("meter_flag_dropped", tool=tool, flag="-pa",
                       reason="httpx -pa dials each address directly and cannot be metered")
        if self._metered(tool, options) and any(
                token in {"-ss", "-screenshot", "--screenshot"} for token in command):
            # Native arg composition can also add the headless-browser flag.
            # Reject after composition so no launch path bypasses the meter.
            raise Rejected("HTTPX screenshots require native execution; headless subrequests cannot be metered")
        if native_extra:
            options['native_extra'] = native_extra
        return options, command

    @staticmethod
    def _reservation(tool: str, options: dict) -> int:
        """Scheduler units a job holds: one for packet-rate scanners, else its rate."""
        from .adapters.registry import get as adapter_for

        if Controller._uses_meter(tool):
            return 0  # Actual shared buckets meter traffic; idle jobs need no RPS reservation.
        spec = getattr(adapter_for(tool), "spec", None)
        return 1 if spec is not None and spec.rate_unit == "packets" else options["rate"]

    async def _resolve_host(self, tool: str, host: str) -> frozenset[str]:
        """Resolve one scanning target, retrying a lookup that timed out.

        A burst of lookups can time out for hosts that answer in a fraction of
        a second on their own: 27 of 115 ports inputs timed out during a full
        recon. ``wait_for`` raises a bare ``TimeoutError``, so the failure was
        reported as ``cannot resolve naabu target: `` -- an empty error that
        reads like an empty target. The lookup is retried once, and every
        failure names the host and its reason so a genuine resolution failure
        cannot be mistaken for a missing target.
        """
        attempt = 0
        while True:
            attempt += 1
            try:
                answers = await asyncio.wait_for(asyncio.to_thread(
                    socket.getaddrinfo, host, None, type=socket.SOCK_STREAM), 10)
            except TimeoutError:
                if attempt >= 2:
                    raise Rejected(f"cannot resolve {tool} target {host}: "
                                   "no answer within 10 s") from None
                continue
            except OSError as exc:
                detail = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
                raise Rejected(f"cannot resolve {tool} target {host}: {detail}") from exc
            resolved = frozenset(str(ipaddress.ip_address(answer[4][0])) for answer in answers)
            if not resolved:
                raise Rejected(f"{tool} target {host} resolved to no addresses")
            return resolved

    async def _prepare_target(self, tool: str, target: str, options: dict):
        from .adapters.registry import get as adapter_for

        spec = getattr(adapter_for(tool), "spec", None)
        if spec is not None and spec.preflight is not None:
            # A build that cannot produce parseable output is refused here, as
            # one clear message, instead of running until its stall check.
            problem = await asyncio.to_thread(spec.preflight)
            if problem:
                raise Rejected(problem)
        resolved_ips: frozenset[str] = frozenset()
        command_target = None
        if tool in SERVICE_TOOLS and not (self.native_mode and isinstance(options, dict) and options.get('exact_args')):
            if not self.authorized or not self.scope.allows(target):
                raise Rejected("authorization or scope gate failed")
            host = host_of(target)
            try:
                resolved_ips = frozenset({str(ipaddress.ip_address(host))})
            except ValueError:
                resolved_ips = await self._resolve_host(tool, host)
            if tool in {"masscan", "nmap", "naabu"}:
                command_target = min(resolved_ips, key=lambda value: (ipaddress.ip_address(value).version, value))
        options, command = self._prepare(tool, target, options, command_target)
        return options, command, resolved_ips

    async def submit(self, tool: str, target: str, options: dict, *,
                     checkpoint_run_id: str | None = None,
                     checkpoint_node_id: str | None = None,
                     checkpoint_input_id: str | None = None,
                     run_id: str | None = None,
                     stdin_values: list[str] | None = None) -> dict:
        from .adapters.registry import get as adapter_for

        # The budget starts at submission, not at process spawn: resolver lookups,
        # wordlist scans and installs all consume it like execution does.
        submitted_at = time.monotonic()
        rotate_ip = isinstance(options, dict) and options.get("rotate_ip") is True
        if isinstance(options, dict) and options.get("rotate_ip") not in (None, True, False):
            raise Rejected("rotate_ip must be true or false")
        raw_timeout = options.get("timeout", 3600) if isinstance(options, dict) else 3600
        guard = raw_timeout if type(raw_timeout) is int and 0 < raw_timeout <= 86400 else 3600
        try:
            async with asyncio.timeout(guard):
                options, command, resolved_ips = await self._prepare_target(tool, target, options)
                await self._check_wordlist(tool, options)
                if rotate_ip:
                    options["rotate_ip"] = True
        except TimeoutError:
            # Preparation is part of the job, so it cannot outlive the budget and
            # still return a job that looks schedulable.
            raise Rejected("job preparation exceeded its timeout") from None
        rate = options['rate'] if self._uses_meter(tool) else self._reservation(tool, options)
        adapter = adapter_for(tool)
        if adapter is not None and hasattr(adapter, 'definition'):
            target = options['input_value']
        # A tool that prompts after a confirmed hit needs one written answer in a
        # batch job; otherwise it spins on EOF forever. Adapters that take a
        # target list keep their own stdin contract instead.
        prompt_reply = getattr(adapter, "prompt_reply", None)
        job = Job(uuid.uuid4().hex[:12], tool, target, command,
                  run_id=run_id,
                  stdin_data=prompt_reply if prompt_reply else
                  ((target if tool in {"hakrawler", "subjs"} or
                    getattr(adapter, "stdin_kind", "host") == "url"
                    else host_of(target)) + "\n"
                   if tool in {"waybackurls", "dnsx"} | _adapter_stdin_tools() else None),
                  options=dict(options), rate=rate,
                  resolved_ips=resolved_ips,
                  profile=options.get("profile", "unauth"),
                  adapter=adapter, native_mode=self.native_mode and not self._metered(tool, options), use_meter=self._metered(tool, options),
                  auth_headers=self.profiles.headers(options.get("profile", "unauth")))
        if (adapter is not None and hasattr(adapter, 'definition') and
                adapter.definition['input']['kind'] == 'path' and adapter.definition['input']['mode'] == 'stdin'):
            job.stdin_data = None
        if stdin_values is not None:
            # A batched stage hands one job several targets. Only a tool whose
            # stdin contract is one independent target per line can batch, and
            # every extra target passes the same scope gate as the first.
            if job.stdin_data is None:
                raise Rejected(f"{tool} does not read a target list on stdin")
            values = [str(value) for value in stdin_values]
            if not 1 <= len(values) <= 1000:
                raise Rejected("a batched job needs 1 to 1000 stdin targets")
            url_stdin = tool in {"hakrawler", "subjs"} or getattr(adapter, "stdin_kind", "host") == "url"
            lines = []
            for value in values:
                if not self.scope.allows(value):
                    self.event("scope_block", target=value)
                    raise Rejected("target is out of scope")
                lines.append(value if url_stdin else host_of(value))
            job.stdin_data = "\n".join(dict.fromkeys(lines)) + "\n"
            job.stdin_targets = list(dict.fromkeys(values))
        from .routing import route_for

        spec = getattr(adapter_for(tool), "spec", None)
        job.proxy_route = "metered" if self._metered(tool, options) else route_for(tool, options.get("proxy"),
                                    "proxy" in TOOL_OPTIONS.get(tool, set()) or
                                    (spec is not None and ("proxy" in spec.options or spec.proxy_flag is not None)), spec)
        self._insert_job(job)
        if checkpoint_run_id is not None and checkpoint_node_id is not None:
            self._checkpoint_start_job(job, checkpoint_run_id, checkpoint_node_id,
                                       checkpoint_input_id)
        self.event("queued", job=job.id, tool=tool, target=target)
        budget = options.get("timeout", 3600)
        job.task = asyncio.create_task(self._run(job, budget, submitted_at + budget))
        return job.view()

    @staticmethod
    async def _check_wordlist(tool: str, options: dict):
        from .adapters.registry import get

        if hasattr(get(tool), 'definition'):
            return
        if tool == 'shuffledns' and options.get('trusted_resolvers'):
            from .adapters.spec import resolver_list
            from .config.inputs import read_text

            path = resolver_list(options, tool, 'trusted_resolvers')
            def check_trusted():
                entries = [entry for entry in read_text(path).splitlines() if entry]
                if not entries or len(entries) > 10000:
                    raise Rejected('Shuffledns needs 1â€“10000 trusted resolver IPs')
                for entry in entries:
                    if not entry:
                        continue
                    try:
                        address = ipaddress.ip_address(entry.strip('[]'))
                        if str(address) != entry and not (address.version == 6 and entry == f'[{address}]'):
                            raise ValueError('non-canonical resolver')
                        if address.version == 6 and not entry.startswith('['):
                            raise ValueError('unbracketed IPv6')
                    except ValueError as exc:
                        raise Rejected('This Shuffledns build requires trusted resolver IPv4 or bracketed IPv6 addresses without ports; use Puredns for custom trusted ports') from exc
            await asyncio.to_thread(check_trusted)
        if 'wordlist' not in options:
            return
        cancelled = threading.Event()
        try:
            parameter_count = await asyncio.to_thread(scan_wordlist, options['wordlist'],
                                    tool in {'puredns', 'shuffledns'} or options.get('sensitive_approved') is True,
                                    cancelled, tool == 'ffuf' and options.get('ignore_wordlist_comments') is True,
                                    tool == 'ffuf' and options.get('dirsearch_wordlist') is True
                                    and bool(options.get('extensions')), native_input=tool in NATIVE_WORDLIST_TOOLS)
            if tool == 'arjun':
                if not parameter_count:
                    raise Rejected('Arjun requires a nonempty parameter wordlist')
                if parameter_count == 1 and options.get('chunk_size', 500) > 1:
                    raise Rejected('This Arjun build divides by zero with fewer than two unique parameters and chunk size >1; use native -c 1 or a larger wordlist')
        except asyncio.CancelledError:
            cancelled.set()
            raise
        except OSError as exc:
            raise Rejected(f'cannot read wordlist: {exc}') from exc

    async def submit_source(self, tool: str, path: str, source_root: str, timeout: int = 300) -> dict:
        from . import source_jobs

        if not self.authorized or self.closing:
            raise Rejected("authorization gate is closed or daemon is shutting down")
        if tool not in source_jobs.TOOLS:
            raise Rejected("source jobs support gitleaks and trufflehog")
        positive_int(timeout, "timeout", 3600)
        limit = self.state_limits["jobs"]
        if limit and len(self.jobs) >= limit:
            raise Rejected("job history is full; save and start a new daemon")
        creation = asyncio.create_task(asyncio.to_thread(source_jobs.snapshot_source, path, source_root))
        try:
            snapshot = await asyncio.shield(creation)
        except asyncio.CancelledError:
            snapshot = await creation
            await asyncio.to_thread(snapshot.cleanup)
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise Rejected("cannot snapshot source: " + type(exc).__name__) from exc
        if self.closing:
            await asyncio.to_thread(snapshot.cleanup)
            raise Rejected("daemon is shutting down")
        job = Job(uuid.uuid4().hex[:12], tool, snapshot.source_path, [], rate=0,
                  options={"source_job": True, "source_root": source_root, "timeout": timeout,
                           "source_id": snapshot.source_id, "snapshot_sha256": snapshot.manifest_sha256})
        try:
            self._insert_job(job)
        except Rejected:
            await asyncio.to_thread(snapshot.cleanup)
            raise
        self.event("queued", job=job.id, tool=tool, source_id=snapshot.source_id,
                   files=snapshot.files, bytes=snapshot.bytes)
        job.task = asyncio.create_task(source_jobs.run_source(self, job, snapshot, timeout))
        return job.view()

    async def run_urls(self, tool: str, urls: list[str], options: dict | None = None) -> dict:
        from .adapters.registry import get

        adapter = get(tool)
        if adapter is None or getattr(adapter, "stdin_kind", "host") != "url":
            raise Rejected("tool must declare URL stdin support")
        if not isinstance(urls, list) or not 1 <= len(urls) <= 100:
            raise Rejected("URL-list jobs require 1 to 100 explicit URLs")
        if options is not None and not isinstance(options, dict):
            raise Rejected("URL-list options must be an object")
        if any(not isinstance(url, str) or "://" not in url for url in urls):
            raise Rejected("URL-list entries must be HTTP(S) URLs")
        unique = list(dict.fromkeys(urls))
        nodes = [{"id": f"url_{index}", "tool": tool, "target": url,
                  "options": dict(options or {}), "after": []} for index, url in enumerate(unique)]
        result = await self.run_dag(nodes, kind="url-list")
        self.runs[result["id"]].update(url_count=len(unique))
        return self._run_view(self.runs[result["id"]])

    async def _run(self, job: Job, timeout, deadline_at: float | None = None):
        # A collector runs until the operator stops it: a job budget would kill a
        # healthy listener, so it is exempt from the deadline like the stall timer.
        collector = (job.adapter.spec.long_running if hasattr(job.adapter, 'definition') else self._long_running(job.tool))
        deadline = (time.monotonic() + timeout if deadline_at is None else deadline_at)
        if collector:
            deadline = float("inf")
        attempt_cap = min(timeout, job.options.get("attempt_timeout", timeout))

        def exhausted() -> bool:
            return time.monotonic() >= deadline

        def fail_deadline() -> None:
            job.state, job.reason = "failed", "total job deadline exceeded"
            job.cause, job.remediation = "timeout", REMEDIATIONS["timeout"]
            self.event("deadline_exhausted", job=job.id, attempts=job.attempts,
                       budget=timeout)

        try:
            local_input = (job.options.get('exact_args') or job.adapter is not None and hasattr(job.adapter, 'definition') and
                           job.adapter.definition['input']['kind'] in {'path', 'text'})
            host = ('input:' + hashlib.sha256(job.target.encode()).hexdigest()[:24] if local_input else host_of(job.target))
            for attempt in range(1, 4):
                if exhausted():
                    fail_deadline()
                    break
                job.attempts = attempt
                job.state = "queued" if attempt > 1 else job.state
                admission = contextlib.AsyncExitStack()
                try:
                    # Admission waits under the same absolute deadline: a paused
                    # scheduler expires the job instead of parking it until resume.
                    async with asyncio.timeout(None if collector else
                                               max(0.1, deadline - time.monotonic())):
                        await admission.enter_async_context(self.slot(0 if self.native_mode else self._reservation(job.tool, {'rate': job.rate}), host))
                except TimeoutError:
                    fail_deadline()
                    break
                try:
                    if exhausted():
                        fail_deadline()
                        break
                    job.state = "running"
                    job.started = job.started or time.time()
                    job.attempt_started = time.time()
                    self.event("running", job=job.id, attempt=attempt, rate=job.rate)
                    try:
                        remaining = None if collector else min(attempt_cap, max(0.0, deadline - time.monotonic()))
                        async with asyncio.timeout(remaining):
                            await self._run_once(
                                job, attempt_cap if collector else min(attempt_cap, remaining))
                    except StallError:
                        job.returncode = -1
                        job.stderr.append(STALL_MARKER)
                    except TimeoutError:
                        job.returncode = -1
                        job.stderr.append(TIMEOUT_MARKER)
                finally:
                    await admission.aclose()
                if job.output_capped:
                    # The reader stopped the producer at its total output cap.
                    # Keep the discoveries already ingested and do not retry a
                    # job whose remaining output was intentionally discarded.
                    job.state, job.reason, job.cause, job.remediation = (
                        "succeeded", job.reason, "", "")
                    break
                tolerated = job.adapter.spec.nonzero_ok if hasattr(job.adapter, 'definition') else _tolerated_exits(job.tool)
                # A tool that died in its own pre-flight tested nothing on this
                # target, so its crash is an empty result rather than a stage
                # failure.  Only a measured signature counts (arjun on a base
                # URL that answers 4xx/5xx), and the event keeps it visible.
                upstream = tolerated_crash(list(job.stderr), job.tool)
                if upstream and job.returncode != 0:
                    # The job counts as an empty result, and its reason keeps the
                    # measured note so ``why`` and the job card still say why the
                    # tool quit instead of showing a bare success.
                    job.state, job.reason, job.cause, job.remediation = (
                        "succeeded", upstream, "", "")
                    self.event("tolerated_crash", job=job.id, tool=job.tool,
                               code=job.returncode, note=upstream)
                    self._cleared(job, host)
                    break
                # A findings-only scanner that reaches its no-output window or
                # its own wall-clock budget without a line has a complete
                # negative, not a broken run: arjun reports discovered
                # parameters and sstimap reports a confirmed injection, so
                # nothing printed is nothing found. Retrying spends the stage
                # budget to learn the same thing, and failing the job marked the
                # stage and the whole run partial. The job is an empty success;
                # its note and the stage note keep the outcome visible.
                bounded = bounded_negative(list(job.stderr), job.tool)
                if bounded and job.returncode == -1:
                    job.bounded_negative = bounded
                    job.state, job.reason, job.cause, job.remediation = (
                        "succeeded", "", "", "")
                    self.event("bounded_negative", job=job.id, tool=job.tool,
                               note=bounded)
                    self._cleared(job, host)
                    break
                # A job stopped by its own wall-clock budget is a shortened scan,
                # not a broken tool: it was alive and reporting until the budget
                # ran out, and every record it printed was kept. One dirsearch job
                # that used its 900 s on a slow endpoint marked the dirs stage and
                # the whole deep recon run partial. A hang is still a failure, and
                # the stall watchdog is what detects it: a job that goes silent
                # gets the stall marker instead of this one.
                if (job.returncode == -1 and job.lines
                        and list(job.stderr)[-1:] == [TIMEOUT_MARKER]):
                    budget_note = (f"{job.tool} used its whole configured budget; the "
                                   f"{job.lines} line(s) it printed are kept")
                    job.bounded_timeout = budget_note
                    job.state, job.reason, job.cause, job.remediation = (
                        "succeeded", budget_note, "", "")
                    self.event("bounded_timeout", job=job.id, tool=job.tool,
                               lines=job.lines)
                    self._cleared(job, host)
                    break
                # A content scanner that aborts on a wildcard host has not
                # broken: the abort names the response length it measured, and
                # excluding that length is how gobuster documents the fix. The
                # length comes from gobuster itself; a separate probe answered
                # 40961 where gobuster measured 41322 on app.coderabbit.ai, so
                # a probe-set filter cannot stop the abort. An operator-set
                # filter is left alone and the abort is reported.
                wildcard_size = _gobuster_wildcard_size(job.tool, list(job.stderr))
                if wildcard_size is not None and not job.options.get('filter_size'):
                    job.options['filter_size'] = str(wildcard_size)
                    # A metered job gets its argv rebuilt by _run_once with the
                    # meter proxy and its proxy route; only an unmetered job
                    # keeps the argv it was submitted with.
                    if not job.meter_url:
                        job.command = self._prepare(job.tool, job.target, job.options)[1]
                    self.event('wildcard_filter', job=job.id,
                               exclude_length=str(wildcard_size))
                    continue
                # A tolerated code still fails when the tool is rejecting its
                # own argv (dalfox exits 2 for both outcomes).
                if (job.returncode == 0 or job.returncode in tolerated and not _usage_error(job)
                        or job.returncode == 1 and job.clean_negative and not job.stderr and not job.rate_limit_hits):
                    if job.returncode != 0:
                        self.event("tolerated_exit", job=job.id, tool=job.tool,
                                   code=job.returncode)
                    job.state, job.reason, job.cause, job.remediation = "succeeded", "", "", ""
                    if job.lines == 0:
                        # A clean exit with no record is a valid negative, but a
                        # stage built on this job then reports "empty" with no
                        # cause. Name the tool that produced nothing, so a binary
                        # that quietly stopped working (a retired endpoint, a
                        # budget shorter than the origin needs) is distinguishable
                        # from a scan that genuinely found nothing.
                        self.event("job_note", job=job.id, tool=job.tool,
                                   produced="nothing", exit=job.returncode)
                    self._cleared(job, host)
                    break
                if collector:
                    job.reason = self._diagnose(job)
                    job.cause = self._classify(job)
                    job.remediation = REMEDIATIONS[job.cause]
                    job.state = "failed"
                    break
                cause = self._classify(job)
                key = (job.tool, host, cause)
                self.failures[key] = self.failures.get(key, 0) + 1
                job.reason = self._diagnose(job)
                job.cause = cause
                job.remediation = REMEDIATIONS[cause]
                if self.failures[key] >= 3:
                    job.state = "quarantined"
                    self.event("circuit_open", job=job.id, tool=job.tool, host=host, cause=cause)
                    break
                retryable = remediate.retryable(job.tool, job.options, cause)
                if cause == "rate_limit" and not self._rate_controlled(job.tool):
                    retryable = False
                    job.remediation = "Configure a metered route or native rate control before retrying"
                if not retryable or attempt == 3:
                    job.state = "failed"
                    break
                if cause in {"rate_limit", "waf"} and self._rate_controlled(job.tool):
                    job.rate = max(1, job.rate // 2)
                    job.options["rate"] = job.rate
                    job.command = self._prepare(job.tool, job.target, job.options)[1]
                    self._learn(job, host, -1)
                if cause == "stall":
                    job.options["stall_timeout"] = min(
                        86400, job.options.get("stall_timeout", 600) * 2)
                if cause == "resource":
                    self.parallel = max(1, self.parallel // 2)
                    self.event("parallel_reduced", job=job.id, parallel=self.parallel)
                    thread_flag = {"httpx": "-t", "ffuf": "-t", "dnsx": "-t",
                                   "naabu": "-c", "nuclei": "-c", "katana": "-c"}.get(job.tool)
                    if thread_flag and thread_flag in job.command:
                        index = job.command.index(thread_flag) + 1
                        threads = int(job.command[index])
                        if threads > 1:
                            job.options["threads"] = max(1, threads // 2)
                            job.command[index] = str(job.options["threads"])
                delay = remediate.backoff(self.backoff_base, attempt)
                if time.monotonic() + delay >= deadline:
                    # A retry that cannot start inside the budget is a deadline
                    # failure, not a shorter sleep followed by another timeout.
                    fail_deadline()
                    break
                self.event("retry", job=job.id, cause=cause, delay=delay, next_rate=job.rate)
                await asyncio.sleep(delay)
        except asyncio.CancelledError:
            job.state, job.reason = "killed", "cancelled by user"
            await self._terminate(job)
        except FileNotFoundError:
            job.state, job.reason = "failed", "tool executable is missing"
            job.cause, job.remediation = "missing", REMEDIATIONS["missing"]
            key = (job.tool, host, "missing")
            self.failures[key] = self.failures.get(key, 0) + 1
        except TimeoutError:
            job.state, job.reason = "failed", "wall clock timeout"
            job.cause, job.remediation = "timeout", REMEDIATIONS["timeout"]
        except Exception as exc:  # noqa: BLE001 - isolate external tool and runner failures
            job.state, job.reason = "failed", f"runner error: {type(exc).__name__}: {exc}"
            job.cause, job.remediation = "runner", REMEDIATIONS["runner"]
        finally:
            await self._cleanup_job(job)
            job.ended = time.time()
            self._checkpoint_job_finished(job)
            self.record_tool_coverage(job)
            self.event(job.state, job=job.id, reason=job.reason)
            if job.state == "succeeded" and not self.closing:
                try:
                    self.osint.feed_job(job)
                except Exception as exc:  # noqa: BLE001 - OSINT must not affect job state
                    self.event("osint_feed_failed", job=job.id,
                               reason=f"{type(exc).__name__}: {exc}"[:300])
            proxy = job.options.get("proxy")
            if job.options.get("rotate_ip") and isinstance(proxy, str):
                self.rotator.report(proxy, job.state == "succeeded")
            # A successful HTTP probe is the first point where the inventory
            # can be separated into live hosts and dead names. A standalone
            # job is its own batch and prunes now; a job that belongs to a run
            # is covered by that run's finalizer, which turns a per-host probe
            # stage into one scan instead of one scan per host.
            if (self.auto_prune_dead and job.tool == "httpx"
                    and job.state == "succeeded" and not self.closing
                    and job.run_id is None):
                covered = _surface_host_of(job.target)
                if covered:
                    self._prune_hosts_pending.add(covered)
                    self._schedule_dead_prune()

    async def _cleanup_job(self, job: Job):
        """Release every resource even when one cleanup operation fails."""
        async def release():
            errors = []
            try:
                await self._terminate(job)
            except (OSError, TimeoutError) as exc:
                errors.append("process group: " + type(exc).__name__)
            if job.local_document is not None:
                try:
                    await job.local_document.close()
                except OSError as exc:
                    errors.append("local document: " + type(exc).__name__)
                job.local_document = None
            if job.meter is not None:
                meter, job.meter = job.meter, None
                job.requests_sent = meter.requests
                try:
                    await meter.close()
                except Exception as exc:  # noqa: BLE001 - finish all remaining cleanup
                    errors.append("request meter: " + type(exc).__name__)
            if job.template_bundle is not None:
                bundle, job.template_bundle = job.template_bundle, None
                try:
                    await asyncio.to_thread(bundle.cleanup)
                except OSError as exc:
                    errors.append("template bundle: " + type(exc).__name__)
            if job.tool_workspace is not None:
                workspace, job.tool_workspace = job.tool_workspace, None
                try:
                    await asyncio.to_thread(workspace.cleanup)
                except OSError as exc:
                    errors.append("tool workspace: " + type(exc).__name__)
            paths = [*job.secret_files, job.proxy_file, job.auth_file]
            for path in paths:
                if path is not None:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError as exc:
                        errors.append("private file: " + type(exc).__name__)
            job.secret_files.clear()
            job.proxy_file = job.auth_file = job.meter_url = None
            job.auth_headers = ()
            if errors:
                self.event("resource_cleanup_failed", job=job.id, reason="; ".join(errors))
                if job.state == "succeeded":
                    job.state, job.reason = "failed", "private resource cleanup failed; inspect events"
                    job.cause, job.remediation = "runner", REMEDIATIONS["runner"]
        cleanup = asyncio.create_task(release())
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            await cleanup

    async def _run_once(self, job: Job, timeout: int):
        if job.tool == 'naabu' and job.options.get('service_detection') and shutil.which('nmap') is None:
            raise FileNotFoundError('nmap is required for Naabu service detection')
        executable = shutil.which(job.command[0])
        if executable is None:
            raise FileNotFoundError(job.command[0])
        if job.tool == 'masscan' and not self.native_mode:
            from .install import _probe

            checked = await asyncio.to_thread(_probe, 'masscan', executable)
            if checked['state'] != 'ready':
                raise FileNotFoundError('reviewed nonblocking-capture Masscan build; run setup')
        job.stderr.clear()
        job.clean_negative = False
        job.rate_limit_hits = 0
        job.progress_current = job.progress_total = 0
        command = job.command
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        if job.checkpoint_token:
            env["WARDEN_RESUME_JOB"] = job.checkpoint_token
            if self.checkpoints is not None:
                env["WARDEN_RESUME_OWNER"] = self.checkpoints.owner_id
        if job.tool == 'asnmap':
            # The argv is never rewritten here: the adapter always passes
            # -auth=false, and the key only ever travels in the environment,
            # never in the plan, the options or a checkpoint.
            token = self.secrets.get('PDCP_API_KEY')
            if token:
                env['PDCP_API_KEY'] = token
        # Tools may write reports, session caches or default configuration even
        # without an output flag. Keep those side effects out of the checkout
        # and operator home; only explicit save/export persists scan state.
        if job.tool_workspace is None:
            job.tool_workspace = tempfile.TemporaryDirectory(prefix="warden-tool-", dir="/dev/shm")
        workdir = job.tool_workspace.name
        # A tool that reads staged files from its own $HOME declares that, so it
        # gets a private home under native execution too. Everything else keeps
        # the operator's home there, and exact-args runs always do.
        private_home = bool(getattr(getattr(job.adapter, 'spec', None), 'private_home', False))
        if not self.native_mode or (private_home and not job.options.get('exact_args')):
            env.update(HOME=workdir, XDG_DATA_HOME=workdir, XDG_CACHE_HOME=workdir,
                       XDG_CONFIG_HOME=workdir, TMPDIR=workdir)
        if job.tool == 'xss-chrome':
            # Playwright looks for its browsers under HOME, which the scratch
            # home above just moved. Keep it pointed at the installed ones, or
            # every metered run fails with "Executable doesn't exist".
            env['PLAYWRIGHT_BROWSERS_PATH'] = (
                os.environ.get('PLAYWRIGHT_BROWSERS_PATH')
                or str(Path.home() / '.cache' / 'ms-playwright'))
        custom = job.adapter if hasattr(job.adapter, 'definition') else None
        input_stream = None
        if custom is not None:
            runtime = dict(job.options)
            runtime['_output_file'] = str(Path(workdir) / 'tool-output')
            job.parser_state['output_path'] = Path(runtime['_output_file'])
            incoming = custom.definition['input']
            if incoming['mode'] == 'file':
                path = Path(job.target) if incoming['kind'] == 'path' else Path(workdir) / 'tool-input'
                if incoming['kind'] != 'path':
                    path.write_text(job.target + '\n')
                runtime['_input_file'] = str(path)
            if job.meter_url:
                runtime['proxy'] = job.meter_url
            command = custom.command(job.target, runtime)
            if custom.definition.get('cwd'):
                workdir = str(Path(custom.definition['cwd']).expanduser().absolute())
        elif job.options.get('exact_args'):
            # Exact native commands may explicitly request relative output files.
            # Honour the daemon's working directory instead of deleting them with
            # the per-job temporary staging directory.
            workdir = os.getcwd()
        if job.tool == 'subzy' and not job.options.get('exact_args'):
            from .config.subzy import stage_fingerprints

            staging = asyncio.create_task(asyncio.to_thread(stage_fingerprints, job.options['fingerprints'], workdir))
            try:
                fingerprint = await asyncio.shield(staging)
            except asyncio.CancelledError:
                await staging
                raise
            self.event('subzy_fingerprints', job=job.id, sha256=fingerprint)
        metered_job = job.use_meter if job.use_meter is not None else self._metered(job.tool, job.options)
        if metered_job:
            from .adapters.registry import get as adapter_for
            from .meter import RequestMeter, upstream_context
            from .routing import route_for, wrap, write_proxy_config

            if job.meter is None:
                from .rotation import load_rotation

                rotation = (await asyncio.to_thread(load_rotation, job.options["rotation"], self.scope, job.target)
                            if job.options.get("rotation") else None)
                if rotation is not None:
                    self.event("rotation_enabled", job=job.id, provider=rotation.provider,
                               client_signoff=rotation.client_signoff, binding_sha256=rotation.fingerprint)
                job.meter = RequestMeter(self.request_governor, self.scope, job.rate,
                                         lambda kind, **data: self._meter_event(job, kind, **data),
                                         allow_sensitive=bool(job.options.get("sensitive_approved")),
                                         upstream_proxy=job.options.get("proxy"),
                                         secure_upstream_proxy=job.options.get("secure_proxy"),
                                         seed_url=job.options.get('fuzz_url', job.target), rotation=rotation,
                                         fuzzing=job.tool in PAYLOAD_HTTP_TOOLS,
                                         virtual_hosts=job.tool == 'ffuf',
                                          auth_headers=job.auth_headers,
                                         capture=(lambda **data: self._capture_http(job, **data))
                                         if job.options.get("capture_evidence") else None,
                                         upstream_tls=await asyncio.to_thread(
                                             upstream_context, job.options.get("upstream_ca")))
                job.meter_url = await job.meter.start()
            job.meter.job_bucket.rate = job.rate
            job.meter.rate_limited = False
            command = (custom.command(job.target, {**runtime, 'proxy': job.meter_url}) if custom is not None else
                       self._prepare(job.tool, job.target, job.options, meter_proxy=job.meter_url)[1])
            spec = getattr(job.adapter or adapter_for(job.tool), "spec", None)
            native = "proxy" in TOOL_OPTIONS.get(job.tool, set()) or (
                spec is not None and ("proxy" in spec.options or spec.proxy_flag is not None))
            mode = route_for(job.tool, job.meter_url, native, spec)
            if mode == "proxychains":
                if job.proxy_file is None:
                    job.proxy_file = write_proxy_config(job.meter_url)
                command = wrap(command, job.proxy_file)
            job.proxy_route = "metered/" + mode
            if mode == "mediated-fetch":
                from .local_fetch import subjs_documents

                if job.local_document is not None:
                    await job.local_document.close()
                # A batched stage hands one job several URLs; each page is
                # fetched through this job's meter and served privately, so the
                # parser never reaches the network itself.
                targets = list(job.stdin_targets or [job.target])
                try:
                    # The fetch ceiling is the meter's own request allowance.
                    # The parser's native_timeout (-t) must never shorten it: a
                    # page that answers between that budget and the meter's
                    # allowance used to ReadTimeout on every target, and the
                    # retried batch then died at the job deadline.
                    job.local_document = await subjs_documents(
                        job.meter, job.meter_url, targets)
                except ValueError as exc:
                    if job.rate_limit_hits:
                        job.returncode = 1
                        return
                    raise Rejected(str(exc)) from exc
                if job.local_document.skipped:
                    # One unreachable page in a batch is reported, not fatal.
                    self.event('job_note', job=job.id, tool=job.tool,
                               skipped=len(job.local_document.skipped),
                               reason="; ".join(f"{target}: {why}" for target, why
                                                in job.local_document.skipped)[:500])
                job.stdin_data = "\n".join(await job.local_document.start()) + "\n"
            for key in list(env):
                if key.lower() in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}:
                    env.pop(key)
            env.update(job.meter.environment())
            if mode == "environment":
                env.update(http_proxy=job.meter_url, https_proxy=job.meter_url,
                           HTTP_PROXY=job.meter_url, HTTPS_PROXY=job.meter_url,
                           no_proxy="", NO_PROXY="")
        if custom is not None:
            if job.meter_url:
                runtime['proxy'] = job.meter_url
            command = custom.command(job.target, runtime)
        if job.tool == "nuclei" and not self.native_mode:
            from .config.templates import stage_http_templates
            from .environment import nuclei_default_templates

            selection = job.options["templates"]
            # The curated default spans directories that also hold a few
            # flow/DNS templates; skip them instead of refusing the run. An
            # explicit selection is still validated strictly.
            broad_default = bool(selection) and selection == nuclei_default_templates()
            if job.template_bundle is None:
                staging = asyncio.create_task(asyncio.to_thread(
                    stage_http_templates, selection, skip_non_http=broad_default))
                try:
                    job.template_bundle, job.staged_templates = await asyncio.shield(staging)
                except asyncio.CancelledError:
                    job.template_bundle, job.staged_templates = await staging
                    raise
            command[command.index("-t") + 1] = job.staged_templates
        if job.auth_headers and job.tool in {'katana', 'nuclei'}:
            if job.auth_file is None:
                descriptor, path = tempfile.mkstemp(prefix="warden-profile-", dir="/dev/shm")
                job.auth_file = Path(path)
                with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                    output.write("\n".join(job.auth_headers) + "\n")
                job.auth_file.chmod(0o600)
            command = [*command, "-H", str(job.auth_file)]
        providers = self.secrets.provider_config(job.tool) if not job.options.get('exact_args') else {}
        config_flag = '-pc'
        if job.tool == 'waymore' and not job.options.get('exact_args'):
            providers = self.secrets.tool_config(job.tool)
            config_flag = '-c'
        if providers:
            import yaml

            descriptor, name = tempfile.mkstemp(prefix="warden-providers-", suffix=".yaml", dir="/dev/shm")
            provider_file = Path(name)
            job.secret_files.append(provider_file)
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                yaml.safe_dump(providers, stream)
            provider_file.chmod(0o600)
            command = [*command, config_flag, str(provider_file)]
        if job.proxy_route == "proxychains":
            from .routing import wrap, write_proxy_config

            if job.proxy_file is None:
                job.proxy_file = write_proxy_config(job.options["proxy"])
            command = wrap(command, job.proxy_file)
        # A plugin can declare a relative executable path. Resolve it before
        # switching cwd to the private workspace.
        launch_executable = shutil.which(command[0])
        if launch_executable is None:
            raise FileNotFoundError(command[0])
        command = [str(Path(launch_executable).absolute()), *command[1:]]
        if custom is not None and custom.definition['input']['kind'] == 'path' and custom.definition['input']['mode'] == 'stdin':
            input_stream = os.open(job.target, os.O_RDONLY | os.O_NONBLOCK)
            if not stat.S_ISREG(os.fstat(input_stream).st_mode):
                os.close(input_stream)
                raise Rejected('stdin file input must be a regular file')
        spawn = asyncio.create_task(asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=input_stream if input_stream is not None else asyncio.subprocess.PIPE if job.stdin_data is not None else asyncio.subprocess.DEVNULL,
            start_new_session=True, limit=1_000_000, env=env, cwd=workdir))
        try:
            job.process = await asyncio.shield(spawn)
        except asyncio.CancelledError:
            try:
                job.process = await spawn
                await self._terminate(job)
            finally:
                raise
        finally:
            if input_stream is not None:
                os.close(input_stream)
        if job.stdin_data is not None:
            try:
                job.process.stdin.write(job.stdin_data.encode("utf-8"))
                await job.process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            except BaseException:
                await self._terminate(job)
                raise
            finally:
                job.process.stdin.close()

        self._process_started(job)

        from .adapters.registry import get as adapter_for

        adapter = job.adapter or adapter_for(job.tool)
        native_child_errors = []

        async def read(stream, is_error):
            from .health.streams import records

            tee = None
            if not is_error and hasattr(adapter, 'definition') and adapter.definition['output']['source'] == 'stdout':
                from .tool_reports import Tee

                tee = stream = Tee(stream)
                job.parser_state['_stdout_capture'] = tee
            async for line in records(stream):
                if not await self._admit_output_line(job):
                    break
                if line is None:
                    self._drop(job, "tool record exceeds 100 KB", "")
                    continue
                value = self.secrets.redact(line.decode("utf-8", "replace").rstrip())
                for header in job.auth_headers:
                    credential = header.partition(':')[2].strip()
                    if credential:
                        value = value.replace(credential, '[redacted]')
                if (job.tool == 'graphw00f' and not is_error
                        and re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', value).strip() == '[x] Could not find GraphQL anywhere.'):
                    job.clean_negative = True
                if not native_child_errors and job.tool == 'naabu' and job.options.get('service_detection') and any(
                        marker in value.lower() for marker in ('could not run nmap scan', 'could not create nmap scanner')):
                    native_child_errors.append('Naabu service-detection child scan failed')
                for header in job.auth_headers:
                    secret = header.partition(":")[2].strip()
                    if secret:
                        value = value.replace(secret, "[redacted]")
                progress = adapter.progress(value) if adapter else None
                if progress is not None:
                    job.progress_current, job.progress_total = progress.current, progress.total
                if not is_error:
                    from .health.taxonomy import signature, tolerated_crash

                    # Keep the line that proves an upstream failure. sqlmap
                    # prints "[CRITICAL] page not found (404)" on stdout, and
                    # the exit check can only classify what the tail holds.
                    if signature(value.lower(), job.tool) or tolerated_crash([value], job.tool):
                        job.stderr.append(value[:20000])
                if is_error:
                    if job.tool == "secretfinder":
                        missing = re.search(r"ModuleNotFoundError: No module named '[\w.-]+'", value)
                        job.stderr.append(missing[0] if missing else "SecretFinder diagnostic withheld to protect credentials")
                    else:
                        job.stderr.append(value[:20000])
                else:
                    if (job.tool != "secretfinder" or "\t->\t" in value) and not (
                            hasattr(adapter, 'definition') and adapter.definition['output']['source'] == 'file'):
                        self._candidate(job, value)
                    if self._response_status(value) == 429 and not job.native_mode:
                        job.rate_limit_hits += 1
                        job.stderr.append("HTTP status: 429 from tool output")
                        self.event("rate_limited", job=job.id, tool=job.tool)
                        self._stop_process(job)
                    visible = ((value.partition("\t->\t")[0] + " -> [redacted]"
                                if "\t->\t" in value else "[SecretFinder output withheld]")
                               if job.tool == "secretfinder" else value[:1000])
                    self.event("output", job=job.id, line=visible)
            if tee is not None:
                job.report = self.tool_reports.put(job.id, tee.data, tee.total, 'stdout')
            if not is_error and hasattr(adapter, 'definition'):
                output = adapter.definition['output']
                if output['format'] == 'csv' and job.parser_state.get('csv_pending'):
                    raise Rejected('CSV output ended inside a quoted field; see tool-output for the captured report')
                if output['source'] == 'stdout' and output['format'] == 'json':
                    records = await asyncio.to_thread(adapter.finish, job)
                    for record in records:
                        self._candidate(job, json.dumps(record.record), record)

        readers = [asyncio.create_task(read(job.process.stdout, False)),
                   asyncio.create_task(read(job.process.stderr, True))]
        supervisor = Supervisor(job.options.get("stall_timeout", 600))

        async def watchdog():
            while job.process.returncode is None:
                long_running = adapter.spec.long_running if hasattr(adapter, 'definition') else self._long_running(job.tool)
                if not long_running and supervisor.stalled(job.last_output, job.attempt_started):
                    raise StallError("no output from tool")
                await asyncio.sleep(supervisor.interval())
        watcher = asyncio.create_task(watchdog())
        try:
            await asyncio.wait_for(asyncio.gather(job.process.wait(), *readers, watcher),
                                   None if (adapter.spec.long_running if hasattr(adapter, 'definition') else self._long_running(job.tool)) else timeout)
            job.returncode = job.process.returncode
            if (job.tool == 'asnmap' and job.returncode != 0
                    and any('Could not read input from terminal' in text
                            or 'Enter PDCP API Key' in text or '/dev/tty' in text
                            for text in job.stderr)):
                # A rejected or missing key sends asnmap into its interactive
                # credential prompt. Name the cause here; without it the stage
                # only reports a fatal /dev/tty error from a tool that looks
                # like it was configured not to ask.
                job.stderr.append(
                    "asnmap could not authenticate with PDCP; store a working key "
                    "with 'warden key-set PDCP_API_KEY'")
            if (job.tool == 'asnmap' and job.returncode == 1
                    and not job.stderr and not job.candidates):
                # asnmap exits 1 when a lookup returns no mapping rows, and also
                # when the provider call fails. The silent, empty case is the
                # first: a provider error writes its own text to stderr, which
                # the exit check above still treats as a failure.
                job.clean_negative = True
            if hasattr(adapter, 'definition') and adapter.definition['output']['source'] == 'file':
                from .tool_reports import read_report

                path = job.parser_state['output_path']
                try:
                    content, total = await asyncio.to_thread(read_report, path)
                except FileNotFoundError as error:
                    raise Rejected(f'tool exited {job.returncode} without creating its configured report file; check output arguments and stderr') from error
                job.report = self.tool_reports.put(job.id, content, total, 'file')
                if total > len(content) and adapter.definition['output']['format'] != 'raw':
                    raise Rejected('structured tool report exceeds the 8 MB parser buffer; captured bytes are available with tool-output')
                records = ([] if adapter.definition['output']['format'] == 'raw' else
                           await asyncio.to_thread(adapter.finish, job, content.decode('utf-8')))
                for record in records:
                    self._candidate(job, json.dumps(record.record), record)
            if native_child_errors:
                job.returncode = 1
                job.stderr.append(native_child_errors[0])
            if job.rate_limit_hits:
                job.returncode = 1
        except BaseException:
            await self._terminate(job)
            raise
        finally:
            for reader in [*readers, watcher]:
                if not reader.done():
                    reader.cancel()
            await asyncio.gather(*readers, watcher, return_exceptions=True)
            capture = job.parser_state.pop('_stdout_capture', None)
            if capture is not None:
                job.report = self.tool_reports.put(job.id, capture.data, capture.total, 'stdout')

    def _process_started(self, job):
        if self._scheduler is not None:
            self._scheduler._process_started(job)
            return
        self._checkpoint_process_started(job)
        job.child_pids = ()
        self.event('process_started', job=job.id, tool=job.tool, pid=job.process.pid)
        if self._sampling_task is None or self._sampling_task.done():
            self._sampling_task = asyncio.create_task(self._sample_processes())

    async def _sample_processes(self):
        from .health.processes import sample_many

        while not self.closing:
            snapshot = [(job.id, job.process) for job in self.jobs.values()
                        if job.process is not None and job.process.returncode is None
                        and job.reaped_process is not job.process]
            if not snapshot:
                return
            samples = await asyncio.to_thread(sample_many, snapshot)
            for job_id, (process, sample) in samples.items():
                job = self.jobs.get(job_id)
                if (sample is not None and job is not None and job.process is process
                        and process.returncode is None and job.reaped_process is not process):
                    job.rss_bytes, job.cpu_seconds, job.child_pids = sample
            await asyncio.sleep(5 if len(snapshot) > 64 else 2 if len(snapshot) > 16 else .5)

    @asynccontextmanager
    async def slot(self, rate: int, host: str):
        if self._scheduler is not None:
            async with self._scheduler.slot(rate, host):
                yield
            return
        if type(rate) is not int or not 0 <= rate <= min(self.rate_cap, self.host_rate_cap):
            raise Rejected("rate reservation must be an integer within the configured caps")
        async with self.rate_condition:
            await self.rate_condition.wait_for(
                lambda: self.launch_gate.is_set() and
                self.running_jobs < self.parallel and
                self.host_running_jobs.get(host, 0) < self.host_parallel and
                self.reserved_rate + rate <= self.rate_cap and
                self.host_reserved_rate.get(host, 0) + rate <= self.host_rate_cap)
            self.running_jobs += 1
            self.host_running_jobs[host] = self.host_running_jobs.get(host, 0) + 1
            self.reserved_rate += rate
            self.host_reserved_rate[host] = self.host_reserved_rate.get(host, 0) + rate
        try:
            yield
        finally:
            async with self.rate_condition:
                self.running_jobs -= 1
                host_count = self.host_running_jobs[host] - 1
                if host_count:
                    self.host_running_jobs[host] = host_count
                else:
                    self.host_running_jobs.pop(host)
                self.reserved_rate -= rate
                remaining = self.host_reserved_rate.get(host, 0) - rate
                if remaining:
                    self.host_reserved_rate[host] = remaining
                else:
                    self.host_reserved_rate.pop(host, None)
                self.rate_condition.notify_all()

    @staticmethod
    def _long_running(tool: str) -> bool:
        """A collector runs until stopped: no stall verdict, no timeout, no retry."""
        from .adapters.registry import get as adapter_for

        spec = getattr(adapter_for(tool), "spec", None)
        return bool(spec is not None and spec.long_running)

    @staticmethod
    def _response_status(line: str) -> int | None:
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            return None
        candidates = [record.get(key) for key in ("status", "status_code", "status-code")]
        response = record.get("response")
        if isinstance(response, dict):
            candidates.extend(response.get(key) for key in ("status", "status_code", "status-code"))
        for value in candidates:
            if type(value) is int and 100 <= value <= 599:
                return value
        return None

    def _meter_event(self, job: Job, kind: str, **data):
        self.event(kind, job=job.id, **data)
        if kind == "request_admitted":
            job.last_output = time.time()
            job.held_urls.pop(data.get('uri_id'), None)
        elif kind == "response_rate_limited":
            job.rate_limit_hits += 1
            job.stderr.append("HTTP status: 429 from request meter")
            self._stop_process(job)
        elif kind == "request_blocked":
            job.requests_held += 1
            if data.get('uri_id'):
                job.held_urls[data['uri_id']] = None
                job.held_urls.move_to_end(data['uri_id'])
                while (self.max_candidates is not None
                       and len(job.held_urls) > self.max_candidates):
                    job.held_urls.popitem(last=False)
            for name in data.get("parameter_names", []):
                if len(job.blocked_parameters) >= 1000:
                    break
                job.blocked_parameters.add(name)

    def _capture_http(self, job: Job, **data):
        protected = [header.partition(":")[2].strip().encode() for header in job.auth_headers]
        def clean(raw):
            for value in protected:
                if value:
                    raw = raw.replace(value, b"[redacted]")
            return raw
        for section in ("request_headers", "response_headers"):
            data[section] = [(key, clean(value)) for key, value in data[section]]
        for section in ("request_body", "response_body"):
            data[section] = clean(data[section])
        record = self.evidence.add(job.id, **data)
        if record is None:
            self.event("http_evidence_dropped", job=job.id, reason="evidence capacity reached")
        else:
            self.event("http_evidence", job=job.id, evidence_id=record["id"], method=record["method"],
                       status=record["status"])

    def _cleared(self, job: Job, host: str) -> None:
        """Book a success on this host and forget the tool's failure streak."""
        self._learn(job, host, 1)
        for key in list(self.failures):
            if key[:2] == (job.tool, host):
                self.failures.pop(key)

    def _learn(self, job: Job, host: str, direction: int) -> None:
        """Additive increase on clean runs, multiplicative decrease on pushback.

        The learned value only seeds the default for the next job on that host; an
        explicit operator rate always wins, and every value stays inside the cap.
        """
        if not self._rate_controlled(job.tool):
            return
        from .adapters.registry import get as adapter_for

        spec = getattr(adapter_for(job.tool), "spec", None)
        if spec is not None and ("rate" not in spec.options or spec.rate_unit != "requests"):
            return
        key = (job.tool, host)
        current = self.adaptive.get(key, job.rate)
        if direction < 0:
            self.adaptive[key] = max(1, current // 2)
        else:
            self.adaptive[key] = max(1, min(self.rate_cap, current + 1))

    @staticmethod
    def _uses_meter(tool: str) -> bool:
        # TLS handshakes are a separate protocol. HTTP collectors must use the
        # meter, including mediated-fetch tools whose native client has no proxy.
        return tool in HTTP_TOOLS and tool not in (
            SERVICE_TOOLS | {"tlsx", "testssl", "sslyze", "sslscan"})

    def _metered(self, tool, options=None):
        options = options or {}
        if options.get('exact_args'):
            return False
        if tool in ALWAYS_METERED_TOOLS:
            # subjs fetches every page through the job's meter and serves the
            # parser a local document; linkfinder and secretfinder take the
            # meter as http_proxy from the environment. Native mode skipped
            # that, so they fetched outside the scope gate.
            return True
        from .adapters.registry import get

        adapter = get(tool)
        if hasattr(adapter, 'definition') and not adapter.definition.get('proxy_flag'):
            return False
        return self._uses_meter(tool) and (not self.native_mode or self.default_meter_http
            or options.get('meter_http') is True or options.get('capture_evidence') is True
            or options.get('rotation') is not None or options.get('upstream_ca') is not None
            or options.get('profile', 'unauth') != 'unauth')

    def _keeps_native_rate(self, tool, options=None, supplied_native_rate=False):
        """Keep a native tool's own rate switch unless the shared meter paces it.

        Native mode removed every rate switch as if the meter were pacing the
        requests. For a tool the meter does not carry, nothing else paces them:
        a live deep recon handed arjun an argv without --rate-limit, so the
        scan probed the target unthrottled, stopped 54 s in with zero
        parameters, and the same binary found two parameters on the same page
        when the flag was present at rate 1.
        """
        if supplied_native_rate or not self.native_mode:
            return True
        return not self._metered(tool, options)

    def _rate_controlled(self, tool: str) -> bool:
        from .adapters.registry import get as adapter_for

        spec = getattr(adapter_for(tool), "spec", None)
        if spec is not None:
            # A declarative adapter without a native rate option rejects any
            # value other than 1, so learned AIMD values must not seed it.
            return "rate" in spec.options and spec.rate_unit == "requests"
        if self._uses_meter(tool):
            return True
        return tool in {"subfinder", "dnsx", "httpx", "ffuf", "nuclei", "katana", "naabu"}

    async def _admit_output_line(self, job: Job) -> bool:
        """Count one native record and stop the producer at the total cap.

        The candidate buffer is a result limit, not an output limit: a tool can
        otherwise spend minutes printing rows that can never be retained. Stop
        at the process boundary so the tail cannot become an unbounded event
        stream, and mark the job truncated rather than retrying it.
        """
        if job.output_capped:
            return False
        if self.max_output_lines is not None and job.lines >= self.max_output_lines:
            job.output_capped = True
            job.reason = (f"total output cap reached ({self.max_output_lines} lines); "
                          "output truncated")
            self.event("output_cap_reached", job=job.id, tool=job.tool,
                       limit=self.max_output_lines)
            try:
                await self._terminate(job)
            except (OSError, TimeoutError):
                pass
            return False
        job.lines += 1
        job.last_output = time.time()
        return True

    async def _terminate(self, job: Job):
        process = job.process
        if process is None or job.reaped_process is process:
            return
        self._stop_process(job)
        try:
            if process.returncode is None:
                try:
                    await asyncio.wait_for(process.wait(), 5)
                except TimeoutError:
                    pass
        finally:
            # The leader can exit while descendants retain pipes or keep working.
            # Reap its group immediately, once, instead of signalling a stale PID
            # again when an old job is visited during daemon shutdown.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            job.reaped_process = process
            await asyncio.wait_for(process.wait(), 5)

    @staticmethod
    def _stop_process(job: Job):
        if job.process and job.reaped_process is not job.process:
            try:
                os.killpg(job.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    @staticmethod
    def _diagnose(job: Job) -> str:
        return diagnose(job.returncode, list(job.stderr), job.tool)

    @staticmethod
    def _classify(job: Job) -> str:
        return classify(job.returncode, list(job.stderr), job.tool)

    @staticmethod
    def _extract_value(data, depth: int = 0):
        if depth > 8:
            return ""
        if isinstance(data, str):
            if data.lstrip().startswith("{"):
                try:
                    nested = json.loads(data)
                except (ValueError, RecursionError):
                    return ""
                if isinstance(nested, dict):
                    return Controller._extract_value(nested, depth + 1)
            return data
        if isinstance(data, dict):
            for key in ("url", "matched-at", "data_json", "data", "host", "hostname",
                        "domain", "ip", "name", "input"):
                value = Controller._extract_value(data.get(key), depth + 1)
                if value:
                    return value
            request = data.get("request")
            if isinstance(request, dict):
                value = Controller._extract_value(request.get("endpoint"), depth + 1)
                if value:
                    return value
        return ""

    @classmethod
    def _finding_identity(cls, parsed) -> str:
        """Semantic identity of a finding record, used only for deduplication.

        The field walk is shared with canonical grouping.  An empty record keeps
        the historical empty-set hash so the exact-record key remains stable.
        """
        return semantic_finding_identity(parsed) or hashlib.sha256(b"[]").hexdigest()

    @staticmethod
    def _normalized_candidate_value(value: str) -> str:
        if "://" in value:
            parts = urlsplit(value.strip())
            try:
                canonical_host = host_of(value)
            except Rejected:
                # A URL-shaped line that does not parse (a space inside a
                # captured query, punctuation scraped from a page) is still an
                # observation worth keeping; normalise its text instead of
                # failing the whole job.
                return value.strip().lower()
            authority = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
            if parts.port is not None:
                authority += f":{parts.port}"
            return urlunsplit((parts.scheme.lower(), authority, parts.path,
                               parts.query, parts.fragment))
        return value.strip().lower()

    @classmethod
    def _candidate_key(cls, tool: str, profile: str, value: str,
                       identity: str = "", secret: str = "") -> tuple:
        return (tool, profile, cls._normalized_candidate_value(value), identity, secret)

    def _prepare_finding(self, candidate: dict, provenance: dict | None = None) -> dict:
        """Attach canonical identity, display signature and triage metadata."""
        if candidate.get("kind") != "finding_candidate":
            return candidate
        evidence = candidate.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}
            candidate["evidence"] = evidence
        record = evidence.get("record")
        finding_id = canonical_finding_id(candidate.get("tool", ""),
                                          candidate.get("value", ""),
                                          record, evidence)
        signature = finding_signature(record, evidence)
        severity = finding_severity(record, evidence)
        triage = normalize_triage(candidate.get("triage") or evidence.get("triage"))
        candidate["finding_id"] = finding_id
        candidate["signature"] = signature or evidence.get("signature", "")
        candidate["severity"] = severity
        candidate["triage"] = triage
        evidence["finding_id"] = finding_id
        evidence["triage"] = dict(triage)
        if signature:
            evidence.setdefault("signature", signature)
        if not evidence.get("severity"):
            evidence["severity"] = severity
        if provenance is not None:
            prior = evidence.get("provenance")
            value = dict(provenance)
            if isinstance(prior, dict) and prior:
                value["previous"] = prior
            candidate["provenance"] = value
            evidence["provenance"] = value
        return candidate

    def _finding_anchor(self, candidate: dict) -> dict | None:
        return self.candidates.find_finding(candidate.get("finding_id"))

    def _register_finding(self, candidate: dict) -> None:
        """Finding groups are derived from the durable candidate log.

        The log already carries every sighting and its triage/verification
        state. Retaining a second copy in a Python index is unnecessary; group
        reads and updates stream from CandidateStore instead.
        """
        return None

    def _record_restore_observation(self, candidate: dict, row: dict, parsed: dict) -> bool:
        """Link a restored duplicate to an existing canonical finding."""
        snapshot = parsed.get("sha256", "")
        observations = candidate.setdefault("observations", [])
        provenance = candidate.get("provenance")
        if (isinstance(provenance, dict) and provenance.get("snapshot_sha256") == snapshot
                and candidate.get("job") == row.get("job")):
            return False
        if any(item.get("job") == row.get("job") and
               item.get("snapshot_sha256") == snapshot for item in observations):
            return False
        entry = {"job": row.get("job"), "tool": row.get("tool"),
                 "profile": row.get("profile", "unauth"), "time": time.time(),
                 "source": "snapshot", "snapshot_sha256": snapshot}
        observations.append(entry)
        evidence = candidate.get("evidence")
        if isinstance(evidence, dict):
            mirrored = evidence.setdefault("observations", [])
            if not any(item.get("job") == row.get("job") and
                       item.get("snapshot_sha256") == snapshot for item in mirrored):
                mirrored.append(dict(entry))
        job = self.jobs.get(row.get("job"))
        if job is not None:
            job.candidates += 1
        current = normalize_triage(candidate.get("triage"))
        incoming = normalize_triage(row.get("triage"))
        if (incoming["state"] != "new" and
                (current["state"] == "new" or
                 incoming["updated"] > current["updated"])):
            candidate["triage"] = {key: incoming[key] for key in
                                   ("state", "reviewer", "note", "updated")}
            evidence = candidate.get("evidence")
            if isinstance(evidence, dict):
                evidence["triage"] = dict(candidate["triage"])
        self.candidates.persist(candidate)
        self.event("candidate_repeated", job=row.get("job"), tool=row.get("tool"),
                   value=str(candidate.get("value", ""))[:500], source="snapshot")
        return True

    def _record_observation(self, candidate: dict, job: Job, **details) -> None:
        """Attach a repeat sighting to the surviving candidate instead of discarding it.

        One path serves target, BBOT, source and ingest results, so a repeated
        result is still visible under the reporting job: the candidate keeps an
        ``observations`` list, the job's counter and its filtered view include it.
        """
        # Callers may have merged fresh metadata into the survivor before
        # handing it here; persist that change even when this sighting is a
        # same-job duplicate and no observation row is added.
        self.candidates.persist(candidate)
        if candidate.get("job") == job.id:
            # The same job reporting one result twice is a duplicate, not a
            # second observation, and must not inflate its own counters.
            return
        entry = {"job": job.id, "tool": job.tool, "profile": job.profile,
                 "time": time.time(), **{key: value for key, value in details.items()
                                         if value not in (None, "")}}
        observations = candidate.setdefault("observations", [])
        if any(row.get("job") == job.id for row in observations):
            return
        observations.append(entry)
        evidence = candidate.get("evidence")
        if isinstance(evidence, dict):
            mirrored = evidence.setdefault("observations", [])
            if not any(row.get("job") == job.id for row in mirrored):
                mirrored.append(dict(entry))
        job.candidates += 1
        self.candidates.persist(candidate)
        self.event("candidate_repeated", job=job.id, tool=job.tool,
                   value=str(candidate.get("value", ""))[:500])

    def _drop(self, job: Job, reason: str, value: str):
        self.dropped += 1
        job.dropped += 1
        job.drop_reasons[reason] = job.drop_reasons.get(reason, 0) + 1
        if reason == "out of scope" and (value in job.out_of_scope_names
                                         or len(job.out_of_scope_names) < DROP_NAME_LIMIT):
            job.out_of_scope_names[value] = job.out_of_scope_names.get(value, 0) + 1
        if reason == "candidate buffer full" and not job.reason:
            # A clean exit that retained nothing because the workspace was full
            # must not look like a healthy empty result in jobs/why output.
            job.reason = ("candidate buffer full; results were not retained; "
                          "raise --max-candidates or lower the upstream cap")
        self.event("candidate_dropped", job=job.id, reason=reason, value=value[:500])

    def _persist_screenshot(self, job: Job, parsed, value: str) -> str:
        """Copy a tool's screenshot out of the disposable job workspace.

        Tools run with a temporary cwd so their output cannot pollute the
        checkout. A screenshot must survive that cleanup to be useful, but only
        a regular image produced inside the job's own workspace is accepted.
        The returned path is relative to the private screenshots root and is
        served only through the authenticated console route.
        """
        if not isinstance(parsed, dict) or not job.tool_workspace:
            return ""
        raw = parsed.get("screenshot_path") or parsed.get("screenshot")
        if not isinstance(raw, str) or not raw or len(raw) > 4096:
            return ""
        workspace = Path(job.tool_workspace.name).resolve()
        source = Path(raw)
        if not source.is_absolute():
            source = workspace / source
        try:
            source = source.resolve(strict=True)
            info = source.stat()
        except OSError:
            return ""
        if (source == workspace or workspace not in source.parents or
                not stat.S_ISREG(info.st_mode) or info.st_size > 4_000_000):
            return ""
        extension = source.suffix.lower()
        if extension not in {".png", ".jpg", ".jpeg"}:
            extension = ".png"
        from .environment import data_root

        root = data_root() / "screenshots" / job.id
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        destination = root / (hashlib.sha256(value.encode("utf-8")).hexdigest()[:20] + extension)
        if not destination.is_file():
            temporary = destination.with_name(destination.name + ".tmp")
            try:
                shutil.copyfile(source, temporary)
                temporary.chmod(0o600)
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)
        return f"{job.id}/{destination.name}"

    def _candidate(self, job: Job, line: str, extracted_override=None):
        """Ingest one output line, dropping it when it cannot be parsed.

        Tools print banners, warnings and truncated records beside their
        results, so an unparseable line is a dropped observation rather than a
        failed job: raising here used to replace a whole job's candidates with
        ``runner error``.
        """
        try:
            self._ingest_candidate(job, line, extracted_override)
        except Rejected as exc:
            self._drop(job, f"rejected candidate: {exc}", line)

    def _ingest_candidate(self, job: Job, line: str, extracted_override=None):
        line = ANSI_ESCAPE.sub("", line)
        if len(line) > 100_000:
            self._drop(job, "candidate record exceeds 100 KB", line)
            return
        value = line.strip()
        event_type = ""
        parsed = None
        from .adapters.registry import get as adapter_for

        adapter = job.adapter or adapter_for(job.tool)
        if job.tool == "naabu":
            # Keep resolution-aware IP/hostname checks below; a standalone
            # line parser does not have the job's pinned resolution context.
            adapter = None
        if adapter is not None:
            if hasattr(adapter, 'definition') and extracted_override is None:
                for record in adapter.parse_many_for_job(job, line):
                    self._candidate(job, line, record)
                return
            if extracted_override is None:
                contextual = getattr(adapter, "parse_many_for_target", None)
                parse_many = getattr(adapter, "parse_many", None)
                records = (contextual(line, job.target) if contextual else
                           parse_many(line) if parse_many else None)
                if records is not None:
                    if len(records) > 1000:
                        self._drop(job, "service line exceeds 1000 ports", line)
                    elif not records:
                        self._drop(job, "no candidate field", line)
                    else:
                        for record in records:
                            self._candidate(job, line, record)
                    return
                parse_for_target = getattr(adapter, "parse_for_target", None)
                extracted = (parse_for_target(line, job.target) if parse_for_target
                             else adapter.parse_line(line))
            else:
                extracted = extracted_override
            if extracted is None:
                self._drop(job, "no candidate field", line)
                return
            value, parsed, event_type = extracted.value, extracted.record, extracted.event_type
            if job.tool in {"arjun", "x8"} and any(
                    name in job.blocked_parameters for name, _value in
                    parse_qsl(urlsplit(value).query, keep_blank_values=True)):
                self._drop(job, "parameter evidence came from a locally blocked request", value)
                return
        elif job.tool == "whatweb":
            value = value.split(" ", 1)[0]
            if not value.startswith(("http://", "https://")):
                self._drop(job, "no candidate field", line)
                return
        try:
            if adapter is None and job.tool != "whatweb":
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    event_type = str(parsed.get("type", "")).upper()
                if job.tool == "naabu":
                    if not isinstance(parsed, dict):
                        self._drop(job, "invalid service record", line)
                        return
                    port = parsed.get("port")
                    if type(port) is not int or not 1 <= port <= 65535:
                        self._drop(job, "invalid service port", line)
                        return
                    host = host_of(job.target)
                    reported_host = parsed.get("host")
                    if reported_host is not None:
                        try:
                            if not isinstance(reported_host, str):
                                raise Rejected("invalid service host")
                            output_host = host_of(reported_host)
                            if not is_bare_host(reported_host, output_host) or (output_host != host and output_host not in job.resolved_ips):
                                raise Rejected("service host differs from requested target")
                        except Rejected:
                            self._drop(job, "service host differs from requested target", line)
                            return
                    reported_ip = parsed.get("ip")
                    if reported_ip is not None:
                        if not isinstance(reported_ip, str):
                            self._drop(job, "invalid service IP", line)
                            return
                        try:
                            address = ipaddress.ip_address(reported_ip)
                            if getattr(address, "scope_id", None):
                                raise ValueError("scoped IPv6 address")
                        except ValueError:
                            self._drop(job, "invalid service IP", line)
                            return
                        try:
                            target_ip = ipaddress.ip_address(host)
                        except ValueError:
                            target_ip = None
                        if target_ip is not None and address != target_ip:
                            self._drop(job, "service IP differs from requested target", line)
                            return
                        if target_ip is None and str(address) not in job.resolved_ips:
                            self._drop(job, "service IP differs from resolved target", line)
                            return
                    value = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                else:
                    value = self._extract_value(parsed)
        except json.JSONDecodeError:
            pass
        if not value:
            self._drop(job, "no candidate field", line)
            return
        if len(value) > 4096:
            self._drop(job, "candidate value exceeds 4096 characters", value)
            return
        try:
            if any(ord(character) < 32 for character in value):
                raise Rejected("control character")
            if hasattr(adapter, 'definition') and adapter.definition['output']['kind'] == 'finding_candidate':
                value = value.strip()
            elif "://" in value:
                parts = urlsplit(value)
                if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password or parts.port == 0:
                    raise Rejected("unsupported URL")
                value = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
            elif event_type == "OPEN_TCP_PORT" or job.tool in SERVICE_TOOLS:
                service = urlsplit("//" + value)
                if service.path or service.query or service.fragment or not service.hostname or not service.port:
                    raise Rejected("invalid service")
                if job.tool in SERVICE_TOOLS:
                    expected_host = host_of(job.target)
                    if host_of(value) != expected_host:
                        try:
                            reported_ip = str(ipaddress.ip_address(service.hostname))
                        except ValueError:
                            raise Rejected("service host differs from requested target") from None
                        if reported_ip not in job.resolved_ips:
                            raise Rejected("service IP differs from resolved target")
                        value = (f"[{expected_host}]:{service.port}" if ":" in expected_host
                                 else f"{expected_host}:{service.port}")
            else:
                network = network_of(value)
                if network is None:
                    asset_host = host_of(value)
                    if not is_bare_host(value, asset_host):
                        raise Rejected("asset is not a bare hostname or IP address")
                    value = asset_host
                else:
                    value = str(network)
        except (ValueError, Rejected):
            self._drop(job, "invalid candidate shape", value)
            return
        extract_reference = getattr(getattr(adapter, 'spec', None), 'references', None)
        if extract_reference is not None and len(job.scope_references) < DROP_NAME_LIMIT:
            reference = extract_reference(line)
            if reference:
                job.scope_references.add(reference)
        try:
            local_custom = (hasattr(adapter, 'definition') and adapter.definition['output']['kind'] == 'finding_candidate'
                            and not value.startswith(('http://', 'https://')))
            if not local_custom and not self.scope.allows(value):
                self._drop(job, "out of scope", value)
                return
        except Rejected:
            self._drop(job, "invalid candidate", value)
            return
        if '://' in value:
            from .meter import request_identity

            if request_identity(value) in job.held_urls:
                self._drop(job, 'request held by scope or request policy; proxy response is not target evidence', value)
                return
        if job.tool == 'ffuf' and isinstance(parsed, dict):
            from .ffuf import candidate_allowed

            if not candidate_allowed(job, parsed, value, self.scope):
                self._drop(job, 'FFUF input held by scope or sensitive-path policy', value)
                return
        if hasattr(adapter, 'definition') and adapter.definition['output']['kind'] == 'finding_candidate':
            normalized = value
        else:
            normalized = self._normalized_candidate_value(value)
        if hasattr(adapter, 'definition') and adapter.definition['output']['kind'] != 'auto':
            kind = adapter.definition['output']['kind']
        elif job.tool == "nuclei" or event_type in {"FINDING", "VULNERABILITY"}:
            kind = "finding_candidate"
        elif job.tool in SERVICE_TOOLS or event_type == "OPEN_TCP_PORT":
            kind = "service"
        elif "://" in value:
            kind = "endpoint"
        else:
            kind = "asset"
        # Keep outputs separately from the capped shared buffer. Pipeline
        # stages read this set, so a full discovery buffer cannot starve them.
        if ((self.max_job_outputs is None or len(job.outputs) < self.max_job_outputs)
                and len(job.outputs) < 20_000):
            job.outputs.add((kind, normalized))
        secret_fingerprint = (parsed.get("sha256", "") if job.tool == "secretfinder"
                              and isinstance(parsed, dict) else "")
        # The URL alone is not a finding's identity: two nuclei templates, checks or
        # parameters reported against one endpoint are distinct findings. Only an
        # identical record is a duplicate.
        identity = self._finding_identity(parsed) if kind == "finding_candidate" else ""
        if job.tool == 'ffuf' and isinstance(parsed, dict):
            from .ffuf import input_identity

            identity = input_identity(parsed)
        from .tech import from_record as technology_records
        from .tech import normalise_many as merge_technologies

        technologies = technology_records(parsed, job.tool) if isinstance(parsed, dict) else []
        body_hash = _body_hash(parsed) if isinstance(parsed, dict) else ""
        asn = _body_asn(parsed) if isinstance(parsed, dict) else ""
        waf = _body_waf(parsed) if isinstance(parsed, dict) else ""
        screenshot = self._persist_screenshot(job, parsed, value) if isinstance(parsed, dict) else ""
        key = (job.tool, job.profile, normalized, identity, secret_fingerprint)
        if len(job.observed) < 20_000:
            job.observed.add(normalized)
        if isinstance(parsed, dict) and len(job.observed_status) < 20_000:
            try:
                code = int(parsed.get("status_code") or parsed.get("status") or 0)
            except (TypeError, ValueError):
                code = 0
            if 100 <= code <= 599:
                job.observed_status[normalized] = code
        existing = self.candidate_index.get(key)
        if existing is not None:
            if technologies:
                # Repeated 24/7 recon can see a changed stack on the same URL;
                # keep a bounded union instead of retaining only the first scan.
                merged = merge_technologies(
                    [*(existing.get("tech") or []), *technologies], job.tool, trusted=True)
                existing["tech"] = merged
                evidence = existing.get("evidence")
                if not isinstance(evidence, dict):
                    evidence = {}
                    existing["evidence"] = evidence
                evidence["tech"] = merged
                record = evidence.get("record")
                if isinstance(record, dict):
                    record["tech"] = merged
            if job.tool == "tracking-relations" and isinstance(parsed, dict):
                # The page is the candidate, so the IDs it carries share it.
                _merge_tracking_ids(existing, parsed)
            for name, value in (("body_hash", body_hash), ("asn", asn),
                                ("waf", waf), ("screenshot", screenshot)):
                if value:
                    existing[name] = value
                    existing.setdefault("evidence", {})[name] = value
            self._record_observation(existing, job)
            return
        anomalies = job.sswlr.observe(parsed) if job.tool == "ffuf" and isinstance(parsed, dict) else []
        safe_raw = (f"{parsed.get('name', 'secret')} -> [redacted] sha256:{parsed.get('sha256', '')}"
                    if job.tool == "secretfinder" and isinstance(parsed, dict) else line[:20000])
        evidence = {}
        if isinstance(parsed, dict):
            evidence = {"record": {k: ("[redacted]" if k in {"value", "secret"} else v)
                                   for k, v in parsed.items()
                                   if k not in {"secret", "screenshot_path", "screenshot_path_rel",
                                               "screenshot"}}}
        if technologies:
            evidence["tech"] = technologies
        candidate = {"job": job.id, "tool": job.tool, "profile": job.profile, "kind": kind,
                     "value": value, "raw": safe_raw, "tech": technologies,
                     "body_hash": body_hash, "asn": asn, "waf": waf, "screenshot": screenshot,
                     "anomalies": anomalies,
                     "verified": False, "proof": None, "evidence": evidence}
        if kind == "finding_candidate":
            self._prepare_finding(candidate)
            anchor = self._finding_anchor(candidate)
            if anchor is not None:
                self._record_observation(anchor, job, signature=candidate.get("signature"),
                                         severity=candidate.get("severity"),
                                         finding_id=candidate.get("finding_id"))
                self.candidate_index[key] = anchor
                self.seen_candidates.add(key)
                return
        if not self._make_candidate_room(kind):
            self._drop(job, "candidate buffer full", value)
            return
        self.seen_candidates.add(key)
        self.candidates.append(candidate, key=key, normalized=normalized,
                               run_id=job.checkpoint_run_id)
        self.candidate_index[key] = candidate
        if kind == "finding_candidate":
            self._register_finding(candidate)
        self.candidates.persist(candidate)
        if kind == "finding_candidate" and not (hasattr(adapter, 'definition') and not value.startswith(('http://', 'https://'))):
            self.coverage.observe(job.tool, value, job.id, finding=True, record=parsed)
        self.event("candidate", job=job.id, tool=job.tool, category=kind, value=value[:500])
        if anomalies:
            self.event("candidate_anomaly", job=job.id, tool=job.tool,
                       value=value[:500], fields=anomalies)
        if kind == "finding_candidate":
            self._chain_hint(candidate)
        # Finding URLs also become endpoints; CandidateStore derives the
        # endpoint/asset/service kinds itself, so only this broader live path
        # needs the explicit update.
        if kind == "service":
            self.services.add(value)
            self.assets.add(host_of(value))
        elif value.startswith(('http://', 'https://')):
            self.endpoints.add(normalized)
            self.assets.add(host_of(value))
            parsed_url = urlsplit(value)
            for name, _ in parse_qsl(parsed_url.query, keep_blank_values=True):
                self.parameters.add((normalized, name))
        elif kind == 'asset':
            self.assets.add(value.lower())
        job.candidates += 1
        if not job.osint_fed and self.osint.auto and not self.closing:
            # Start the crawler as soon as recon produces its first new
            # observation, not only after the whole job ends. Later success
            # feeds add the tool's discovered URLs.
            job.osint_fed = True
            try:
                self.osint.feed_job(job, include_observed=False)
            except Exception as exc:  # noqa: BLE001 - OSINT must not affect recon
                self.event("osint_feed_failed", job=job.id,
                           reason=f"{type(exc).__name__}: {exc}"[:300])

    def _filtered_candidates(self, kind: str | None = None, params_only: bool = False,
                             job: str | None = None, run: str | None = None,
                             scripts: bool = False) -> list[tuple[int, dict]]:
        if kind is not None and (not isinstance(kind, str) or kind not in
                                  {'asset', 'endpoint', 'service', 'finding_candidate'}):
            raise Rejected('invalid candidate kind')
        if type(params_only) is not bool:
            raise Rejected('params_only must be a boolean')
        if job is not None and (not isinstance(job, str) or job not in self.jobs):
            raise Rejected('unknown candidate job')
        jobs_in_run = None if run is None else self._run_job_ids(run)
        return CandidateSelection(self.candidates, kind=kind, params_only=params_only,
                                  job=job, run_jobs=jobs_in_run, scripts=scripts)

    def _run_job_ids(self, run: str) -> set[str]:
        """Every job id a run owns: its job list, its nodes and their jobs."""
        if not isinstance(run, str) or run not in self.runs:
            raise Rejected('unknown candidate run')
        record = self.runs[run]
        ids = set(record.get('job_ids', []))
        for identity, node in record['nodes'].items():
            if identity in self.jobs:
                ids.add(identity)
            if node.get('job'):
                ids.add(node['job'])
            ids.update(node.get('jobs', []))
        return ids

    def _dropped_for_run(self, run: str | None) -> tuple[int, dict[str, int]]:
        """Dropped-record total and bucket counts for one run, or the session.

        ``candidates_view`` used to report the session total even when filtered to
        one run, which made a single stage's exclusions look like the whole run's.
        """
        if run is None:
            return self.dropped, drop_buckets(self.jobs.values())
        ids = self._run_job_ids(run)
        jobs = [job for job_id, job in self.jobs.items() if job_id in ids]
        return sum(job.dropped for job in jobs), drop_buckets(jobs)

    def candidates_view(self, offset: int = 0, limit: int = 100,
                        kind: str | None = None, params_only: bool = False,
                        job: str | None = None, run: str | None = None,
                        scripts: bool = False) -> dict:
        if type(offset) is not int or offset < 0:
            raise Rejected("candidate offset must be a nonnegative integer")
        if type(scripts) is not bool:
            raise Rejected("candidate scripts filter must be a boolean")
        positive_int(limit, "candidate limit", 200)
        pool = self._filtered_candidates(kind, params_only, job, run, scripts)
        rows, size = [], 0
        for index, candidate in pool[offset:offset + limit]:
            evidence = dict(candidate.get("evidence", {}))
            if "http" in evidence:
                evidence["http"] = {key: evidence["http"][key] for key in
                                    ("id", "method", "url", "status", "request_truncated", "response_truncated")}
            if len(json.dumps(evidence)) > 2048:
                evidence = {"truncated": True, "keys": list(evidence)[:20]}
            row = {"index": index, **candidate, "raw": candidate["raw"][:1000],
                   "raw_truncated": len(candidate["raw"]) > 1000, "evidence": evidence}
            amount = len(json.dumps(row).encode())
            if rows and size + amount > 1_000_000:
                break
            rows.append(row)
            size += amount
        dropped, dropped_reasons = self._dropped_for_run(run)
        return {"total": len(pool), "overall_total": len(self.candidates), "offset": offset, "limit": limit,
                "rows": rows, "dropped": dropped, "dropped_reasons": dropped_reasons,
                "next_offset": offset + len(rows),
                "has_more": offset + len(rows) < len(pool),
                "filters": {"kind": kind, "params_only": params_only, "job": job,
                            "scripts": scripts,
                            **({'run': run} if run is not None else {})}}

    def surface_view(self, limit: int = 1000, search: str = "", *, _cache_all: bool = False) -> dict:
        """Read-only host relationship summary built from candidates only.

        ``search`` filters the subdomain rows by host, domain or technology
        before the limit is applied, so a campaign larger than one page stays
        reachable from the console.

        A strict child is only surface when it answered: a host with no 2xx-5xx
        HTTP status from a probe or crawl is counted in ``subdomains_hidden``
        and kept out of the inventory and its search entirely.

        ``_cache_all`` is for :meth:`surface_snapshot` alone: it keeps every
        matched subdomain row so a later search is never limited to whatever         a previous build happened to keep, but stores those rows as compact
        :class:`_SurfaceSubdomain` records (with shared, compact technology
        records) instead of response dicts. The host,
        endpoint, technology and domain lists are always capped at their
        response size, because caching all four in full is what let a 1.75M
        candidate campaign's snapshot grow to gigabytes.
        """
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise Rejected("surface limit must be from 1 to 10000")
        if not isinstance(search, str) or len(search) > 256:
            raise Rejected("surface search must be short text")
        from .domains import registrable_domain
        from .tech import from_candidate as candidate_technologies
        from .triage import normalize, parameters

        hosts: dict[str, _SurfaceHost] = {}

        def host_entry(name: str) -> _SurfaceHost:
            row = hosts.get(name)
            if row is None:
                row = hosts[name] = _SurfaceHost(host=name)
            return row

        # These values repeat across hundreds of thousands of rows, so one
        # object per distinct value is shared instead of copied per row.
        host_names: dict[str, str] = {}
        param_names: dict[str, str] = {}
        tech_text: dict[str, str] = {}
        tech_items: dict[tuple[str, str, str], dict] = {}
        # Endpoint identity map: the normalised URL is both the dedupe key and
        # the exact ``endpoints_total``. Query parameter names are re-read from
        # the URL for the 500 returned rows rather than stored per endpoint.
        endpoint_rows: dict[str, _SurfaceEndpoint] = {}
        technology_pairs = 0

        def shared_tech(item: dict) -> dict:
            key = (item["name"].casefold(), item["version"].casefold(),
                   str(item.get("source", "")).casefold())
            known = tech_items.get(key)
            if known is None:
                known = tech_items[key] = item
            return known

        def add_param(values, name: str):
            """Collect deduplicated parameter names, spilling to a set if needed."""
            if values is None:
                return [name]
            if isinstance(values, set):
                values.add(name)
                return values
            if name not in values:
                values.append(name)
                if len(values) > 32:
                    return set(values)
            return values

        def add_sample(values, value: str):
            if values is None:
                return [value]
            if len(values) < 5 and value not in values:
                values.append(value)
            return values

        for candidate in self.candidates:
            value = candidate.get("value")
            if not isinstance(value, str) or not value:
                continue
            host = _surface_host_of(value)
            if host is None:
                continue
            shared_host = host_names.get(host)
            if shared_host is None:
                shared_host = host_names[host] = host
            row = host_entry(shared_host)
            kind = candidate.get("kind")
            if kind == "asset":
                row.assets += 1
            elif kind == "service":
                row.services += 1
            elif kind == "endpoint":
                row.endpoints += 1
            elif kind == "finding_candidate":
                row.findings += 1
            else:
                continue
            if candidate.get("asn"):
                if row.asn is None:
                    row.asn = set()
                row.asn.add(candidate["asn"])
            if candidate.get("waf"):
                if row.waf is None:
                    row.waf = set()
                row.waf.add(candidate["waf"])
            technologies = candidate_technologies(candidate)
            if technologies:
                if row.technologies is None:
                    row.technologies = {}
                for item in technologies:
                    key = (item["name"].casefold(), item["version"].casefold())
                    row.technologies.setdefault(key, {**item, "url": value})
            if kind in {"endpoint", "finding_candidate"}:
                normalized = normalize(value)
                if normalized:
                    params = parameters(normalized)
                    if params:
                        for name in params:
                            shared_name = param_names.get(name)
                            if shared_name is None:
                                shared_name = param_names[name] = name
                            row.parameters = add_param(row.parameters, shared_name)
                    if kind == "endpoint":
                        entry = endpoint_rows.get(normalized)
                        if entry is None:
                            entry = endpoint_rows[normalized] = _SurfaceEndpoint(host=shared_host)
                        status, size = _surface_endpoint_probe(candidate)
                        if entry.size is None and size is not None:
                            entry.size = size
                        if status is not None:
                            row.status = _surface_preferred_status(row.status, status)
                            entry.status = _surface_preferred_status(entry.status, status)
                        if technologies:
                            if entry.technologies is None:
                                entry.technologies = []
                            for item in technologies:
                                shared_item = shared_tech(item)
                                if not any(existing["name"] == shared_item["name"]
                                           and existing["version"] == shared_item["version"]
                                           for existing in entry.technologies):
                                    entry.technologies.append(shared_item)
                                    technology_pairs += 1
            row.samples = add_sample(row.samples, value)
        # A page the OSINT crawler fetched is an HTTP observation even though it
        # never becomes a probe candidate. Fold those hosts in so the subdomain
        # inventory agrees with the hosts the crawler already reached. The copy
        # keeps this build from iterating a dict the event loop may extend.
        osint_hosts = dict(getattr(getattr(self, "osint", None), "host_status", {}) or {})
        if isinstance(osint_hosts, dict):
            for name, code in osint_hosts.items():
                if (not isinstance(name, str) or not name or type(code) is not int
                        or not 100 <= code <= 599):
                    continue
                row = host_entry(name.lower().rstrip("."))
                row.status = _surface_preferred_status(row.status, code)

        # Live hosts lead the inventory: an observed HTTP status is the only
        # reachability signal Warden has. Ties keep domain grouping so unprobed
        # inventory stays stable and scannable.
        ordered = sorted(hosts.items(),
                         key=lambda item: (-item[1].priority, -item[1].findings,
                                           -item[1].endpoints, item[0]))
        hosts_page = [row.as_response() for _name, row in ordered[:limit]]

        # Keep domain inventory separate from the host explorer.  A domain row
        # rolls up every observed host beneath it; a subdomain row is one strict
        # child host.  IPs and single-label hosts remain in the host explorer
        # only, because they are not DNS domain inventory entries.
        domains_by_name = {}
        subdomains = []
        hidden_subdomains = 0
        for name, row in ordered:
            domain = registrable_domain(name)
            if not domain:
                continue
            # The Domains page rolls up the same inventory the Subdomains page
            # lists: a host that never answered is not a domain observation, so
            # a domain with only dead children disappears from this list too.
            if row.status is None or not 200 <= row.status <= 599:
                if name != domain:
                    hidden_subdomains += 1
                continue
            aggregate = domains_by_name.get(domain)
            if aggregate is None:
                aggregate = domains_by_name[domain] = {
                    "domain": domain, "apex": None, "host_count": 0, "subdomains": 0,
                    "assets": 0, "services": 0, "endpoints": 0, "findings": 0,
                    "parameters": set(), "technologies": {}, "asn": set(), "waf": set(),
                    "priority": 0,
                }
            aggregate["host_count"] += 1
            aggregate["priority"] += row.priority
            aggregate["assets"] += row.assets
            aggregate["services"] += row.services
            aggregate["endpoints"] += row.endpoints
            aggregate["findings"] += row.findings
            if row.parameters:
                aggregate["parameters"].update(row.parameters)
            if row.technologies:
                for key, item in row.technologies.items():
                    aggregate["technologies"].setdefault(
                        key, {"name": item.get("name", ""), "version": item.get("version", "")})
            if row.asn:
                aggregate["asn"].update(row.asn)
            if row.waf:
                aggregate["waf"].update(row.waf)
            if name == domain:
                aggregate["apex"] = domain
                continue
            aggregate["subdomains"] += 1
            subdomains.append(_SurfaceSubdomain(
                host=name, domain=domain, assets=row.assets, services=row.services,
                endpoints=row.endpoints, findings=row.findings,
                parameters=tuple(sorted(row.parameters)[:20]) if row.parameters else (),
                technologies=_compact_technologies(row.technologies, 20, tech_text),
                asn=tuple(sorted(row.asn)[:5]) if row.asn else (),
                waf=tuple(sorted(row.waf)[:5]) if row.waf else (),
                priority=row.priority, status=row.status))
        domains = []
        for aggregate in domains_by_name.values():
            domains.append({
                "domain": aggregate["domain"], "apex": aggregate["apex"],
                "host_count": aggregate["host_count"], "subdomains": aggregate["subdomains"],
                "assets": aggregate["assets"], "services": aggregate["services"],
                "endpoints": aggregate["endpoints"], "findings": aggregate["findings"],
                "parameters": sorted(aggregate["parameters"])[:30],
                "technologies": sorted(aggregate["technologies"].values(),
                                       key=lambda item: (item["name"].casefold(),
                                                         item["version"].casefold()))[:30],
                "asn": sorted(aggregate["asn"])[:5],
                "waf": sorted(aggregate["waf"])[:5],
                "priority": aggregate["priority"],
            })
        domains.sort(key=lambda row: (-row["priority"], row["domain"]))
        needle = search.strip().casefold()
        matched = subdomains
        if needle:
            matched = [
                row for row in subdomains
                if needle in row.host.casefold() or needle in row.domain.casefold()
                or any(needle in item.name.casefold() for item in row.technologies)
            ]
        matched.sort(key=lambda row: (row.status is None, row.status or 0,
                                      row.domain, row.host))
        status_counts = {}
        for row in subdomains:
            if row.status is not None:
                bucket = str(row.status // 100)
                status_counts[bucket] = status_counts.get(bucket, 0) + 1
        # Sort endpoint identities only (cheap references), not a second copy of
        # every endpoint row; only the returned window becomes response dicts.
        endpoint_keys = sorted(endpoint_rows,
                               key=lambda key: (endpoint_rows[key].host, key))
        endpoint_page = []
        for key in endpoint_keys[:500]:
            entry = endpoint_rows[key]
            row = {"url": key, "host": entry.host,
                   "params": sorted(parameters(key))[:20],
                   "technologies": _sorted_technologies(entry.technologies, 20)}
            if entry.size is not None:
                row["size"] = entry.size
            if entry.status is not None:
                row["status"] = entry.status
            endpoint_page.append(row)
        technology_rows = []
        for key in endpoint_keys:
            if len(technology_rows) >= 1000:
                break
            entry = endpoint_rows[key]
            for item in _sorted_technologies(entry.technologies, 20):
                technology_rows.append({"host": entry.host, "url": key,
                                        "status": entry.status, **item})
        return {"total": len(hosts), "truncated": len(hosts) > limit,
                "hosts": hosts_page, "endpoints": endpoint_page,
                "endpoints_total": len(endpoint_rows),
                "endpoints_truncated": len(endpoint_rows) > 500,
                "technologies": technology_rows, "technologies_total": technology_pairs,
                "technologies_truncated": technology_pairs > 1000,
                "domains": domains[:500], "domains_total": len(domains_by_name),
                "domains_truncated": len(domains_by_name) > 500,
                "subdomains": (matched if _cache_all
                               else [row.as_response() for row in matched[:limit]]),
                "subdomains_total": len(subdomains),
                "subdomains_matched": len(matched),
                "subdomains_truncated": len(matched) > limit,
                "subdomains_live": sum(status_counts.values()),
                "subdomains_hidden": hidden_subdomains,
                "subdomain_status_counts": status_counts}

    @staticmethod
    def _surface_freshness(surface: dict, entry: tuple, max_age: float,
                           version, *, building: bool = False) -> dict:
        """Attach snapshot age so a client can show live rows or a countdown.

        ``stale`` is true when a rebuild is in flight, the candidate log moved
        on since the snapshot, or the cache entry outlived ``max_age``.
        ``expires_in`` is the remaining seconds until the timer rebuild.
        """
        age = max(0.0, time.monotonic() - float(entry[1]))
        return {
            **surface,
            "generated_at": round(float(entry[3]), 3),
            "age": round(age, 1),
            "max_age": float(max_age),
            "expires_in": round(max(0.0, float(max_age) - age), 1),
            "stale": bool(building or entry[0] != version or age >= max_age),
            "building": bool(building),
        }

    @staticmethod
    def _empty_surface(*, building: bool = False, error: str = "",
                       max_age: float | None = None) -> dict:
        """The surface envelope before a cold build has produced any rows."""
        surface = {
            "total": 0, "truncated": False, "hosts": [],
            "endpoints": [], "endpoints_total": 0, "endpoints_truncated": False,
            "technologies": [], "technologies_total": 0, "technologies_truncated": False,
            "domains": [], "domains_total": 0, "domains_truncated": False,
            "subdomains": [], "subdomains_total": 0, "subdomains_matched": 0,
            "subdomains_truncated": False, "subdomains_live": 0,
            "subdomains_hidden": 0, "subdomain_status_counts": {},
        }
        surface.update({"generated_at": None, "age": None,
                        "max_age": None if max_age is None else float(max_age),
                        "expires_in": None, "stale": False,
                        "building": bool(building)})
        if error:
            surface["error"] = error
        return surface

    @staticmethod
    def _surface_for_limit(surface: dict, limit: int, search: str = "") -> dict:
        """Project a cached unfiltered surface onto one page and search."""
        needle = search.strip().casefold()
        rows = [row for row in surface.get("subdomains") or []
                if isinstance(row, _SurfaceSubdomain)]
        if needle:
            matched = [
                row for row in rows
                if needle in row.host.casefold() or needle in row.domain.casefold()
                or any(needle in item.name.casefold() for item in row.technologies)
            ]
            matched_count = len(matched)
        else:
            matched = rows
            matched_count = int(surface.get("subdomains_matched")
                                or surface.get("subdomains_total") or len(rows))
        total = int(surface.get("subdomains_total") or len(rows))
        return {
            **surface,
            "hosts": list(surface.get("hosts") or [])[:limit],
            "subdomains": [row.as_response() for row in matched[:limit]],
            "subdomains_matched": matched_count,
            "subdomains_truncated": (len(matched) > limit if needle else total > limit),
            "truncated": int(surface.get("total") or 0) > limit,
        }

    def surface_snapshot(self, limit: int = 1000, search: str = "", *,
                         max_age: float = 60.0, background: bool = False,
                         refresh: bool = False) -> dict:
        """Return a cached surface view, rebuilding it at most every ``max_age``.

        One full walk over the candidate log takes tens of seconds on a large
        campaign.  The cache holds one unfiltered inventory and projects each
        request onto its page and search, so changing ``search`` never starts
        another full walk.  With ``background`` a cold or expired cache returns
        the previous snapshot (or an empty envelope marked ``building``) at
        once, and a worker thread fills the cache.  The daemon enables this so a
        cold surface cannot hold a web request open past its timeout.  The
        cached snapshot keeps every subdomain row (as compact records) but only
        the response-sized host, endpoint, technology and domain windows, so a
        search over the whole inventory stays exact without retaining a second
        full inventory in memory.
        """
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise Rejected("surface limit must be from 1 to 10000")
        if not isinstance(search, str) or len(search) > 256:
            raise Rejected("surface search must be short text")
        # The largest allowed page is also the cache window for the host,
        # endpoint, technology and domain lists; subdomain rows are kept in
        # full so a search never re-walks the candidate log per needle.
        cache_limit = 10_000
        key = ("surface",)
        version = self.candidates_version
        now = time.monotonic()
        with self._surface_lock:
            entry = self._surface_cache.get(key)
            if entry is not None and not refresh and now - entry[1] < max_age:
                # Rebuild on a timer, not on every append: a running crawl
                # changes the version every second, and rebuilding that often
                # would queue full walks back to back. The response carries the
                # snapshot age so the console never has to guess.
                result = self._surface_for_limit(entry[2], limit, search)
                return self._surface_freshness(result, entry, max_age, version)
            if key in self._surface_building:
                if entry is not None:
                    return self._surface_freshness(
                        self._surface_for_limit(entry[2], limit, search), entry,
                        max_age, version, building=True)
                return self._empty_surface(building=True, max_age=max_age)
            self._surface_building.add(key)

        if background:
            def build() -> None:
                try:
                    built = self.surface_view(cache_limit, "", _cache_all=True)
                except Exception as exc:  # keep a failed worker from wedging the cache
                    built = self._empty_surface(error=str(exc))
                with self._surface_lock:
                    # One key, so the cache holds exactly one snapshot.
                    self._surface_cache[key] = (version, time.monotonic(), built,
                                                time.time())
                    self._surface_building.discard(key)

            threading.Thread(target=build, name="warden-surface", daemon=True).start()
            if entry is not None:
                return self._surface_freshness(
                    self._surface_for_limit(entry[2], limit, search), entry,
                    max_age, version, building=True)
            return self._empty_surface(building=True, max_age=max_age)

        try:
            result = self.surface_view(cache_limit, "", _cache_all=True)
        finally:
            with self._surface_lock:
                self._surface_building.discard(key)
        built_entry = (version, time.monotonic(), result, time.time())
        with self._surface_lock:
            self._surface_cache[key] = built_entry
        return self._surface_freshness(
            self._surface_for_limit(result, limit, search), built_entry, max_age, version)

    def _invalidate_surface(self) -> None:
        """Drop the cached surface after the candidate log changed."""
        with self._surface_lock:
            self._surface_cache.clear()

    def _finish_run_probe_coverage(self, jobs) -> None:
        """Queue the hosts a finished run's successful HTTP probes covered.

        Coverage is read from the run's finished jobs, so nothing has to be
        tracked while it runs. Failed and killed probes contribute nothing,
        and a run with no successful probe queues no scan. Called once from
        each run finalizer, after its jobs are done or killed.
        """
        if not self.auto_prune_dead or self.closing:
            return
        hosts = set()
        for job in jobs:
            if job.tool != "httpx" or job.state != "succeeded":
                continue
            host = _surface_host_of(job.target)
            if host:
                hosts.add(host)
        if not hosts:
            return
        self._prune_hosts_pending.update(hosts)
        self._schedule_dead_prune()

    def _schedule_dead_prune(self) -> None:
        """Scan once for every covered host queued so far.

        One scan drains the queue, so concurrent runs finishing while a scan
        runs produce at most one follow-up pass.
        """
        if not self._prune_hosts_pending:
            return
        task = self._prune_task
        if task is not None and not task.done():
            return

        async def prune() -> None:
            try:
                while True:
                    hosts, self._prune_hosts_pending = self._prune_hosts_pending, set()
                    if not hosts:
                        break
                    epoch = self._prune_epoch
                    result = await asyncio.to_thread(self.prune_dead_candidates, hosts)
                    if epoch != self._prune_epoch:
                        # Delete-all ran while this scan was in flight; its
                        # count describes rows that are already gone.
                        continue
                    record = {"time": time.time(),
                              "removed": result.get("removed", 0),
                              "covered_hosts": result.get("covered_hosts")}
                    self._last_auto_prune = record
                    try:
                        await asyncio.to_thread(self._candidate_store.set_meta,
                                                "last_auto_prune", record)
                    except Exception as exc:  # noqa: BLE001 - the scan already happened
                        self.event("auto_prune_record_failed",
                                   error=f"{type(exc).__name__}: {exc}"[:300])
                    self.event("dead_candidates_pruned", auto=True, **result)
                    # A probe may have finished while this scan ran; drain its
                    # coverage before letting the wave end.
                    if not self._prune_hosts_pending:
                        break
            except Exception as exc:  # noqa: BLE001 - cleanup must not fail a run
                self.event("dead_prune_failed",
                           error=f"{type(exc).__name__}: {exc}"[:300])
            finally:
                self._prune_task = None

        self._prune_task = asyncio.create_task(prune())

    def _forget_candidate_indexes(self) -> None:
        """Forget dedupe state so a pruned value can be discovered again."""
        if hasattr(self, "candidate_index"):
            self.candidate_index.clear()
        if hasattr(self, "seen_candidates"):
            self.seen_candidates.clear()

    def database_view(self) -> dict:
        """Storage the console can inspect and manage from Warden itself."""
        store = self._candidate_store
        archive = dict(self.results_db_status)
        archive["bytes"] = None
        path = archive.get("path")
        if isinstance(path, str) and path:
            try:
                archive["bytes"] = Path(path).stat().st_size
            except OSError:
                pass
        return {"candidates": store.stats(), "kinds": store.kind_counts(),
                "archive": archive,
                "auto_prune": dict(self._last_auto_prune) if self._last_auto_prune else None,
                "surface": {"assets": len(self.assets),
                            "endpoints": len(self.endpoints),
                            "parameters": len(self.parameters),
                            "services": len(self.services)}}

    def prune_dead_candidates(self, hosts: set[str] | None = None) -> dict:
        """Delete inventory whose host never answered with an HTTP status.

        Passive discovery stores every name it sees, including hosts that no
        longer resolve. Those rows are needed until the probe stage runs and
        are dead weight afterwards: nothing can be tested on them. A host is
        kept when an endpoint probe or the OSINT crawler observed a 2xx-5xx
        status.

        Findings are never deleted by this pass, verified or not. A finding is
        only produced by a validation stage that reached a responding target,
        so a live engagement does not accumulate findings on dead hosts; the
        exemption simply guarantees that a purge can never destroy evidence an
        operator still has to triage.

        ``hosts`` restricts deletion to the coverage of one probe wave; a host
        the probe never targeted is left alone even when it has no status.
        ``None`` keeps the operator's manual purge global.
        """
        covered = ({host for host in hosts if isinstance(host, str) and host}
                   if hosts is not None else None)
        # ``copy`` is atomic under the GIL: the crawler may add a host from the
        # event loop while this worker thread reads the mapping.
        live = {host for host, code in dict(self.osint.host_status or {}).items()
                if (covered is None or host in covered)
                and type(code) is int and 200 <= code <= 599}
        for candidate in self.candidates:
            if candidate.get("kind") not in {"endpoint", "finding_candidate"}:
                continue
            value = candidate.get("value")
            if not isinstance(value, str) or not value:
                continue
            host = _surface_host_of(value)
            if host is None or (covered is not None and host not in covered):
                continue
            status, _size = _surface_endpoint_probe(candidate)
            if status is not None and 200 <= status <= 599:
                live.add(host)

        def dead(candidate: dict) -> bool:
            if candidate.get("kind") not in {"asset", "service", "endpoint"}:
                return False
            value = candidate.get("value")
            host = _surface_host_of(value) if isinstance(value, str) else None
            if not host or (covered is not None and host not in covered):
                return False
            return host not in live

        result = self._candidate_store.prune(dead)
        self._forget_candidate_indexes()
        self._invalidate_surface()
        self._archive_dirty = True
        return {**result, "live_hosts": len(live),
                "covered_hosts": len(covered) if covered is not None else None,
                "candidates": len(self._candidate_store),
                "assets": len(self.assets)}

    def active_jobs(self) -> list[Job]:
        """Jobs still queued, running or in a running fallback attempt."""
        return [job for job in self.jobs.values()
                if job.state in {"queued", "running"}
                or job.options.get("fallback_state") == "running"]

    async def stop_jobs(self) -> dict:
        """Cancel every active job so a destructive database action can run.

        Delete-all refuses to run while the log is being appended. This gives
        the console a single path to a quiet workspace instead of asking an
        operator to find each job page.
        """
        stopped = [job.id for job in self.active_jobs()]
        for job_id in stopped:
            await self.kill(job_id)
        remaining = [job.id for job in self.active_jobs()]
        self.event("jobs_stopped", stopped=len(stopped), remaining=len(remaining))
        return {"stopped": len(stopped), "remaining": len(remaining),
                "jobs": stopped}

    def clear_database(self) -> dict:
        """Delete every candidate and OSINT record in this workspace log.

        A running job would keep appending rows to a log the operator just
        deleted, so deletion is refused while work is queued or running rather
        than leaving a half-cleared database behind.
        """
        active = self.active_jobs()
        if active:
            raise Rejected(f"delete all data is blocked while {len(active)} job(s) are "
                           "queued or running; stop the jobs first")
        removed = len(self._candidate_store)
        self._candidate_store.clear()
        # The record describes a scan of rows that no longer exist, so a later
        # restart must not resurrect a stale count on the Database page.
        self._last_auto_prune = None
        self._prune_hosts_pending.clear()
        self._prune_epoch += 1
        self._candidate_store.delete_meta("last_auto_prune")
        self.osint.clear()
        self._forget_candidate_indexes()
        self._invalidate_surface()
        self._archive_dirty = True
        return {"removed": removed, "candidates": len(self._candidate_store),
                "assets": len(self.assets), "endpoints": len(self.endpoints)}

    def _candidate_at(self, index: int) -> dict:
        """Resolve a console index, which is a row identity, not a list offset.

        ``db-prune`` deletes rows without renumbering the survivors. A row that
        moves from position 1 to position 0 must keep index 1 so console links,
        triage and verification still point at the candidate the operator
        selected instead of a different row (or an out-of-range error).
        """
        getter = getattr(self.candidates, "candidate_at", None)
        if getter is not None:
            candidate = getter(index)
            if candidate is None:
                raise Rejected("unknown candidate index")
            return candidate
        if type(index) is not int or not 0 <= index < len(self.candidates):
            raise Rejected("unknown candidate index")
        return self.candidates[index]

    def candidate_get(self, index: int) -> dict:
        return {"index": index, **self._candidate_at(index)}

    def candidate_handoff(self, index: int) -> dict:
        candidate = self._candidate_at(index)
        url = candidate["value"]
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise Rejected("only HTTP(S) endpoint candidates can be handed to Repeater")
        if not self.scope.allows(url):
            raise Rejected("candidate is no longer in scope")
        selected = candidate.get("evidence", {}).get("http")
        if selected is not None:
            import base64

            if selected.get("request_body_withheld"):
                raise Rejected("encoded/binary captured request body was withheld; reconstruct it manually")
            if selected["request_truncated"]:
                raise Rejected("captured request is truncated and requires manual reconstruction")
            if not self.scope.allows(selected["url"]):
                raise Rejected("selected request is no longer in scope")
            try:
                captured = base64.b64decode(selected["request_base64"]).decode("utf-8")
            except UnicodeError as exc:
                raise Rejected("binary captured request requires manual handling") from exc
            return {"index": index, "candidate": candidate, "url": selected["url"], "request": captured,
                    "evidence_id": selected["id"],
                    "note": "Operator-selected captured HTTP request; restore redacted auth and verify manually"}
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        request = f"GET {path} HTTP/1.1\r\nHost: {parts.netloc}\r\nConnection: close\r\n\r\n"
        return {"index": index, "candidate": candidate, "url": url,
                "request": request, "note": "Manual Repeater review required; request method and auth may need editing"}

    def candidate_evidence(self, index: int, identity: str):
        candidate = self._candidate_at(index)
        previous = candidate.get("evidence", {}).get("http", {}).get("id")
        record = self.evidence.get(identity)
        jobs = {candidate['job'], *(row['job'] for row in candidate.get('observations', []))}
        if record['job'] not in jobs:
            raise Rejected("HTTP evidence must belong to the candidate's job or a recorded observation")
        if not self.scope.allows(record["url"]):
            raise Rejected("HTTP evidence is out of scope")
        self.evidence.select(identity, record['job'])
        candidate.setdefault("evidence", {})["http"] = record
        if previous and previous != identity and not any(
                row.get("evidence", {}).get("http", {}).get("id") == previous for row in self.candidates):
            self.evidence.unpin(previous)
        candidate["evidence"]["http_association"] = "operator-selected; vulnerability remains unverified"
        self.candidates.persist(candidate)
        self.event("candidate_evidence_selected", index=index, evidence_id=identity)
        return {"index": index, "evidence_id": identity, "verified": candidate["verified"]}

    def candidate_verify(self, index: int, proof: str) -> dict:
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not isinstance(proof, str) or not 3 <= len(proof.strip()) <= 2000:
            raise Rejected("verification requires a proof reference of 3 to 2000 characters")
        candidate = self._candidate_at(index)
        if candidate["kind"] != "finding_candidate":
            raise Rejected("only finding candidates can be marked verified")
        self._prepare_finding(candidate)
        candidate["verified"] = True
        candidate["proof"] = proof.strip()
        proof_text = candidate["proof"]

        def mark(row):
            row["verified"] = True
            row["proof"] = proof_text
            return True

        self.candidates.update_finding_group(candidate.get("finding_id"), mark)
        self.event("candidate_verified", index=index, job=candidate["job"],
                   proof_attached=True)
        return {"index": index, "verified": True, "proof": proof_text}

    def candidate_triage(self, index: int, state: str, note: str = "",
                         reviewer: str = "operator") -> dict:
        """Record a review decision without changing manual verification."""
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not isinstance(state, str) or state not in TRIAGE_STATES:
            raise Rejected("unknown triage state")
        if not isinstance(note, str) or len(note) > 2000:
            raise Rejected("triage note must be text up to 2000 characters")
        note = note.strip()
        if state in TRIAGE_NOTE_REQUIRED and len(note) < 3:
            raise Rejected(f"triage state {state} requires a note of at least 3 characters")
        if not isinstance(reviewer, str) or not 1 <= len(reviewer.strip()) <= 80:
            raise Rejected("triage reviewer must be 1 to 80 characters")
        candidate = self._candidate_at(index)
        if candidate["kind"] != "finding_candidate":
            raise Rejected("only finding candidates can be triaged")
        self._prepare_finding(candidate)
        triage = {"state": state, "reviewer": reviewer.strip(), "note": note,
                  "updated": time.time()}

        def mark(row):
            row["triage"] = dict(triage)
            evidence = row.get("evidence")
            if isinstance(evidence, dict):
                evidence["triage"] = dict(triage)
            return True

        self.candidates.update_finding_group(candidate.get("finding_id"), mark)
        self.event("candidate_triaged", index=index, job=candidate["job"],
                   finding_id=candidate["finding_id"], state=state,
                   reviewer=triage["reviewer"], verified=candidate["verified"])
        return {"index": index, "finding_id": candidate["finding_id"], "triage": triage,
                "verified": bool(candidate["verified"]),
                "manual_verification_required": not bool(candidate["verified"])}

    def _finding_group_summaries(self):
        """Stream one bounded summary at a time from the candidate log."""
        current_id = None
        group = None
        for candidate in self.candidates.finding_rows():
            finding_id = candidate.get("finding_id")
            if not finding_id:
                continue
            if finding_id != current_id:
                if group is not None:
                    yield group
                triage = normalize_triage(candidate.get("triage"))
                group = {
                    "finding_id": finding_id,
                    "signature": candidate.get("signature", ""),
                    "severity": candidate.get("severity", "unknown"),
                    "value": candidate.get("value", ""),
                    "triage": triage,
                    "candidates": 0,
                    "sightings": 0,
                    "tools": set(),
                    "verified": 0,
                    "updated": triage["updated"],
                }
                current_id = finding_id
            group["candidates"] += 1
            group["sightings"] += 1
            tool = candidate.get("tool")
            if tool:
                group["tools"].add(str(tool))
            observations = candidate.get("observations")
            if isinstance(observations, list):
                for observation in observations:
                    if not isinstance(observation, dict):
                        continue
                    group["sightings"] += 1
                    tool = observation.get("tool")
                    if tool:
                        group["tools"].add(str(tool))
            if candidate.get("verified"):
                group["verified"] += 1
            triage = normalize_triage(candidate.get("triage"))
            if triage["updated"] > group["updated"]:
                group["triage"] = triage
                group["updated"] = triage["updated"]
        if group is not None:
            yield group

    def finding_groups_view(self, state: str | None = None, limit: int = 200) -> dict:
        """Read canonical finding groups from the durable candidate log."""
        if state is not None and state not in TRIAGE_STATES:
            raise Rejected("unknown triage state")
        if type(limit) is not int or not 1 <= limit <= 500:
            raise Rejected("finding group limit must be from 1 to 500")
        counts = {name: 0 for name in TRIAGE_STATES}
        total = matched = 0

        def selected():
            nonlocal total, matched
            for group in self._finding_group_summaries():
                total += 1
                triage = group["triage"]
                counts[triage["state"]] += 1
                if state is not None and triage["state"] != state:
                    continue
                matched += 1
                group["tools"] = sorted(group["tools"])
                yield group

        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
        groups = heapq.nsmallest(limit, selected(), key=lambda row: (
            rank.get(row["severity"], 5), -row["updated"],
            str(row["signature"]).casefold(), row["finding_id"]))
        return {"total": total, "matched": matched, "states": counts,
                "groups": groups, "truncated": matched > len(groups)}

    def tracking_view(self, limit: int = 200, shared_only: bool = False) -> dict:
        """Hosts that share a tracking ID, read from the local candidate log."""
        from .tracking import shared_tracking_ids

        if type(limit) is not int or not 1 <= limit <= 1000:
            raise Rejected("tracking limit must be from 1 to 1000")
        if type(shared_only) is not bool:
            raise Rejected("shared_only must be true or false")
        return shared_tracking_ids(self.candidates, limit=limit, shared_only=shared_only)

    async def monitor_start(self, tool: str, target: str, options: dict, interval: int = 3600) -> dict:
        positive_int(interval, "monitor interval", 86400)
        if tool not in (TOOLS if self.native_mode else MONITOR_TOOLS):
            raise Rejected("unknown scheduled tool")
        if not isinstance(options, dict):
            raise Rejected("monitor options must be an object")
        options, _command = self._prepare(tool, target, options)
        monitor_id = uuid.uuid4().hex[:12]
        monitor = {"id": monitor_id, "tool": tool, "target": target,
                   "options": dict(options), "interval": interval, "state": "running",
                   "last_job": None, "last_diff": None}
        self._check_state_room("monitors")
        self.monitors[monitor_id] = monitor
        monitor["task"] = asyncio.create_task(self._monitor_loop(monitor))
        self.event("monitor_started", monitor=monitor_id, tool=tool, target=target)
        return self._monitor_view(monitor)

    def _monitor_metadata(self, job: Job) -> dict[str, dict]:
        """Bounded same-URL metadata used to detect JS/ASN/WAF changes.

        The candidate set already answers "did a new URL appear?". This second
        dimension compares a reviewed body digest and ASN/WAF labels for the
        same URL. It never fetches anything outside the tool job.
        """
        from .triage import normalize

        values = set(job.observed)
        metadata = {}
        for candidate in self.candidates:
            value = candidate.get("value")
            if not value or normalize(value) not in values:
                continue
            metadata[value] = {key: candidate[key] for key in ("body_hash", "asn", "waf")
                               if candidate.get(key)}
        return metadata

    @staticmethod
    def _metadata_changes(current: dict, previous: dict) -> list[str]:
        changed = []
        for value in current.keys() & previous.keys():
            before, after = previous[value], current[value]
            if any(before.get(key) != after.get(key) for key in ("body_hash", "asn", "waf")):
                changed.append(value)
        return sorted(changed)

    async def _monitor_loop(self, monitor: dict):
        previous = None
        previous_metadata = {}
        previous_incomplete = False
        try:
            while True:
                submitted = await self.submit(monitor["tool"], monitor["target"], monitor["options"])
                monitor["last_job"] = submitted["id"]
                job = self.jobs[submitted["id"]]
                # Runner tasks consume cancellation after recording a killed
                # job. Shield keeps that from swallowing the monitor's own
                # cancellation and starting another scheduled iteration.
                await asyncio.shield(job.task)
                if job.state == "succeeded":
                    current = set(job.observed)
                    current_metadata = self._monitor_metadata(job)
                    incomplete = (job.dropped > 0 or
                                  (self.max_candidates is not None
                                   and len(current) >= self.max_candidates))
                    if previous is None:
                        self.event("monitor_baseline", monitor=monitor["id"],
                                   count=len(current),
                                   hashed=sum(1 for row in current_metadata.values() if row),
                                   incomplete=incomplete)
                    else:
                        added, removed = sorted(current - previous), sorted(previous - current)
                        changed = self._metadata_changes(current_metadata, previous_metadata)
                        diff_incomplete = incomplete or previous_incomplete
                        monitor["last_diff"] = {"added": len(added), "removed": len(removed),
                                                "changed": len(changed), "incomplete": diff_incomplete}
                        self.event("monitor_diff", monitor=monitor["id"],
                                   added=added[:100], removed=removed[:100],
                                   changed=changed[:100],
                                   added_count=len(added), removed_count=len(removed),
                                   changed_count=len(changed),
                                   incomplete=diff_incomplete)
                    previous = current
                    previous_metadata = current_metadata
                    previous_incomplete = incomplete
                else:
                    self.event("monitor_job_failed", monitor=monitor["id"], job=job.id,
                               reason=job.reason)
                await asyncio.sleep(monitor["interval"])
        except asyncio.CancelledError:
            if monitor["last_job"]:
                await self.kill(monitor["last_job"])
            monitor["state"] = "stopped"
            raise
        except Exception as exc:  # noqa: BLE001 - monitoring must not stop the daemon
            monitor["state"] = "failed"
            self.event("monitor_failed", monitor=monitor["id"], reason=str(exc))

    @staticmethod
    def _monitor_view(monitor: dict) -> dict:
        return {key: value for key, value in monitor.items() if key != "task"}

    async def monitor_stop(self, monitor_id: str) -> dict:
        monitor = self.monitors.get(monitor_id)
        if not monitor:
            raise Rejected("unknown monitor")
        if monitor["state"] == "running":
            monitor["task"].cancel()
            await asyncio.gather(monitor["task"], return_exceptions=True)
            self.event("monitor_stopped", monitor=monitor_id)
        return self._monitor_view(monitor)

    async def pipeline_schedule(self, specification: dict, interval: int = 3600,
                                name: str | None = None) -> dict:
        """Validate and keep a recurring local pipeline under the daemon.

        A schedule is deliberately not a new execution path: each tick calls the
        same run_pipeline() used by the CLI, so scope, tool and job checks still
        apply. Schedules live for the daemon's lifetime, like monitors.
        """
        from .pipelines import validate

        positive_int(interval, "pipeline schedule interval", 86400)
        if name is not None and (not isinstance(name, str) or not name.strip()
                                 or len(name) > 120):
            raise Rejected("pipeline schedule name must be short text")
        spec = validate(self, specification)
        self._check_state_room("schedules")
        schedule = {"id": uuid.uuid4().hex[:12], "name": name or spec.get("name", "pipeline"),
                    "target": spec["target"], "interval": interval, "state": "running",
                    "last_run": None, "last_state": None, "last_error": None,
                    "last_started": None, "last_finished": None, "last_diff": None,
                    "next_run": time.time() + interval, "spec": spec, "_snapshot": None}
        self.schedules[schedule["id"]] = schedule
        schedule["task"] = asyncio.create_task(self._schedule_loop(schedule))
        self.event("pipeline_schedule_started", schedule=schedule["id"],
                   name=schedule["name"], target=schedule["target"], interval=interval)
        return self._schedule_view(schedule)

    async def _schedule_loop(self, schedule: dict):
        try:
            while True:
                delay = max(0.0, schedule["next_run"] - time.time())
                await asyncio.sleep(delay)
                schedule["last_started"] = time.time()
                schedule["last_error"] = None
                try:
                    result = await self.run_pipeline(copy.deepcopy(schedule["spec"]))
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - one bad tick must not stop the schedule
                    schedule["last_state"] = "failed"
                    schedule["last_error"] = f"{type(exc).__name__}: {exc}"[:1000]
                    schedule["last_finished"] = time.time()
                    schedule["next_run"] = time.time() + schedule["interval"]
                    self.event("pipeline_schedule_failed", schedule=schedule["id"],
                               reason=schedule["last_error"])
                    continue
                run_id = result.get("id")
                schedule["last_run"] = run_id
                run = self.runs.get(run_id)
                if run is None:
                    schedule["last_state"] = "failed"
                    schedule["last_error"] = "scheduled run was not registered"
                    schedule["last_finished"] = time.time()
                    schedule["next_run"] = time.time() + schedule["interval"]
                    continue
                self.event("pipeline_schedule_launched", schedule=schedule["id"], run=run_id)
                try:
                    await asyncio.shield(run["task"])
                except asyncio.CancelledError:
                    if run["task"] is not None and not run["task"].done():
                        run["task"].cancel()
                        await asyncio.gather(run["task"], return_exceptions=True)
                    raise
                self._record_schedule_diff(schedule, run_id)
                schedule["last_state"] = run["state"]
                schedule["last_finished"] = time.time()
                schedule["next_run"] = time.time() + schedule["interval"]
                self.event("pipeline_schedule_finished", schedule=schedule["id"],
                           run=run_id, state=run["state"])
        except asyncio.CancelledError:
            schedule["state"] = "stopped"
            self.event("pipeline_schedule_stopped", schedule=schedule["id"])
            raise
        except Exception as exc:  # noqa: BLE001 - isolate the scheduler loop
            schedule["state"] = "failed"
            schedule["last_error"] = f"{type(exc).__name__}: {exc}"[:1000]
            self.event("pipeline_schedule_failed", schedule=schedule["id"],
                       reason=schedule["last_error"])

    def _schedule_metadata(self, job_ids: set[str]) -> dict[str, dict]:
        metadata = {}
        for candidate in self.candidates:
            # A repeated URL keeps the job that first created its candidate and
            # records later sightings as observations. Include both so a
            # continuous run can compare the same URL's hash/ASN again.
            related = (candidate.get("job") in job_ids or
                       any(isinstance(row, dict) and row.get("job") in job_ids
                           for row in candidate.get("observations") or []))
            if not related:
                continue
            metadata[candidate["value"]] = {
                key: candidate[key] for key in ("body_hash", "asn", "waf")
                if candidate.get(key)}
        return metadata

    def _record_schedule_diff(self, schedule: dict, run_id: str) -> None:
        """Compare candidate values and same-URL metadata across scheduled runs.

        The value set catches new subdomains, endpoints and JavaScript URLs. The
        hash/ASN/WAF map catches a changed body at the same URL and a changed
        network owner, but only when the workflow enabled HTTPX ``body_hash`` or
        ASN output. No content is fetched here: the scheduled job is the only
        source of the digest.
        """
        run = self.runs.get(run_id) or {}
        if run.get("state") not in {"succeeded", "partial"}:
            return
        job_ids = set(run.get("job_ids") or [])
        current = set()
        for candidate in self.candidates:
            related = (candidate.get("job") in job_ids or
                       any(isinstance(row, dict) and row.get("job") in job_ids
                           for row in candidate.get("observations") or []))
            if related:
                current.add(candidate["value"])
        for job_id in job_ids:
            job = self.jobs.get(job_id)
            if job is not None:
                # Observation values cover a URL seen again by a job whose
                # original candidate was deduplicated; they also expose a
                # truncated snapshot instead of hiding it.
                current.update(job.observed)
        if not current:
            # Fixtures and imported run summaries may not carry live Job rows;
            # retain the creator-job fallback without weakening normal runs.
            current = {candidate["value"] for candidate in self.candidates
                       if candidate.get("job") in job_ids}
        current_metadata = self._schedule_metadata(job_ids)
        summary = run.get("summary") or {}
        incomplete = bool(run.get("state") == "partial" or summary.get("truncated")
                          or summary.get("held"))
        previous = schedule.get("_snapshot")
        previous_metadata = schedule.get("_hash_snapshot") or {}
        if previous is not None:
            added = sorted(current - previous)
            removed = sorted(previous - current)
            changed = self._metadata_changes(current_metadata, previous_metadata)
            schedule["last_diff"] = {
                "added": len(added), "removed": len(removed), "changed": len(changed),
                "added_samples": added[:10], "removed_samples": removed[:10],
                "changed_samples": changed[:10], "incomplete": incomplete,
            }
            if added or removed or changed:
                self.event("pipeline_schedule_diff", schedule=schedule["id"],
                           name=schedule.get("name", schedule["id"]),
                           added=len(added), removed=len(removed), changed=len(changed),
                           added_count=len(added), removed_count=len(removed),
                           changed_count=len(changed),
                           added_samples=added[:10], removed_samples=removed[:10],
                           changed_samples=changed[:10], incomplete=incomplete)
        # Both snapshots are bounded with the same order of magnitude as the
        # candidate store; no unbounded per-schedule history is retained.
        schedule["_snapshot"] = set(sorted(current)[:10000])
        schedule["_hash_snapshot"] = dict(sorted(current_metadata.items())[:10000])

    @staticmethod
    def _schedule_view(schedule: dict) -> dict:
        view = {key: value for key, value in schedule.items()
                if key not in {"task", "spec", "_snapshot", "_hash_snapshot"}}
        view["node_count"] = len(schedule["spec"].get("nodes", []))
        return view

    def pipeline_schedules(self) -> list[dict]:
        return [self._schedule_view(schedule) for schedule in self.schedules.values()]

    async def pipeline_unschedule(self, schedule_id: str) -> dict:
        schedule = self.schedules.get(schedule_id)
        if not schedule:
            raise Rejected("unknown pipeline schedule")
        task = schedule.get("task")
        if task is not None and not task.done():
            # Set the terminal state here as well as in the loop: cancelling a
            # task that has not started yet never enters the loop's except block.
            schedule["state"] = "stopped"
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self.event("pipeline_schedule_removed", schedule=schedule_id)
        return self._schedule_view(schedule)

    @staticmethod
    def _recipe_checkpoint_nodes(recipe, host: str, options: dict) -> list[dict]:
        nodes = [{
            "node_id": "seed", "tool": recipe.seed, "target": host,
            "options": options.get(recipe.seed, {}), "dependencies": [],
        }]
        if recipe.probe:
            nodes.append({
                "node_id": "probe", "tool": recipe.probe, "target": host,
                "options": options.get(recipe.probe, {}), "dependencies": ["seed"],
            })
        nodes.append({
            "node_id": "final", "tool": recipe.final, "target": host,
            "options": options.get(recipe.final, {}),
            "dependencies": ["probe" if recipe.probe else "seed"],
        })
        return nodes

    def _checkpoint_start_run(self, run: dict, spec: dict, *, kind: str = "pipeline",
                              nodes: list[dict] | None = None):
        """Persist a run plan before any node or job is launched.

        Pipeline runs derive their durable nodes from the pipeline spec.  DAG,
        URL-list and recipe runs pass an explicit node list because their
        runtime node identity and dependencies are not expressed in the same
        spec shape.
        """
        if self.checkpoints is None:
            return None
        from .resume import scope_fingerprint
        from .store.checkpoints import CheckpointError, sanitize_options

        safe_spec = copy.deepcopy(spec)
        safe_spec.pop("_deadline_at", None)
        for node in safe_spec.get("nodes", []):
            if isinstance(node, dict) and isinstance(node.get("options"), dict):
                node["options"] = sanitize_options(node["options"])
        if nodes is None:
            persisted_nodes = []
            for node in spec.get("nodes", []):
                source = node.get("input", "target")
                dependencies = ([] if source == "target" or not isinstance(source, dict)
                                else list(source.get("from") or []))
                persisted_nodes.append({
                    "node_id": node["id"], "tool": node["tool"],
                    "target": spec["target"], "options": node.get("options", {}),
                    "dependencies": dependencies, "resume_mode": "restart",
                })
        else:
            persisted_nodes = []
            for node in nodes:
                persisted_nodes.append({
                    "node_id": node["node_id"], "tool": node["tool"],
                    "target": node.get("target", spec["target"]),
                    "options": node.get("options", {}),
                    "dependencies": list(node.get("dependencies") or []),
                    "resume_mode": "restart",
                })
        deadline_at = None
        deadline = spec.get("_deadline_at")
        if isinstance(deadline, (int, float)):
            deadline_at = time.time() + max(0.0, float(deadline) - time.monotonic())
        try:
            return self.checkpoints.create_run(
                run_id=run["id"], kind=kind, target=spec["target"],
                spec=safe_spec, scope_sha256=scope_fingerprint(self.scope),
                authorization_required=True, deadline_at=deadline_at,
                nodes=persisted_nodes, resume_of=run.get("resume_of"))
        except CheckpointError as exc:
            self.event("checkpoint_error", action="run-start", run=run.get("id"),
                       error=f"{type(exc).__name__}: {exc}"[:300])
            raise Rejected("checkpoint store unavailable for this run") from exc

    def _checkpoint_inputs(self, run_id: str, node_id: str, values, *,
                           kind: str = "endpoint") -> dict[str, str]:
        """Materialize per-target inputs and return value-to-input-id mappings."""
        if self.checkpoints is None:
            return {}
        from .store.checkpoints import CheckpointError

        try:
            return self.checkpoints.materialize_inputs(run_id, node_id, list(values), kind=kind)
        except CheckpointError as exc:
            self.event("checkpoint_error", action="inputs", run=run_id, node=node_id,
                       error=f"{type(exc).__name__}: {exc}"[:300])
            raise Rejected("checkpoint store unavailable while recording stage inputs") from exc

    async def _checkpoint_inputs_async(self, run_id: str, node_id: str, values, *,
                                       kind: str = "endpoint") -> dict[str, str]:
        """Materialize stage inputs without writing them on the event loop.

        A stage can carry tens of thousands of inputs, and materializing them
        used to run one insert per row on the loop thread. The store's atomic
        write (and its single mapping read on a resume) runs in a worker thread,
        so IPC and the owner lease heartbeat keep running.
        """
        if self.checkpoints is None:
            return {}
        from .store.checkpoints import CheckpointError

        try:
            mapping = await asyncio.to_thread(
                self.checkpoints.materialize_inputs, run_id, node_id, list(values), kind=kind)
        except CheckpointError as exc:
            self.event("checkpoint_error", action="inputs", run=run_id, node=node_id,
                       error=f"{type(exc).__name__}: {exc}"[:300])
            raise Rejected("checkpoint store unavailable while recording stage inputs") from exc
        await asyncio.sleep(0)
        return mapping

    def _checkpoint_node_state(self, run_id: str, node_id: str, state: str,
                               reason: str = "") -> None:
        if self.checkpoints is None:
            return
        from .store.checkpoints import CheckpointError

        try:
            existing = self.checkpoints.get_node(run_id, node_id)
            if existing is not None and existing["state"] == "blocked" and state == "running":
                raise Rejected(existing.get("reason") or "checkpoint node is blocked")
            self.checkpoints.set_node_state(run_id, node_id, state, reason=reason)
        except CheckpointError as exc:
            self.event("checkpoint_error", action="node-state", run=run_id, node=node_id,
                       error=f"{type(exc).__name__}: {exc}"[:300])
            raise Rejected("checkpoint store unavailable while updating a stage") from exc

    @staticmethod
    def _node_output_items(outputs) -> list[tuple[str, str]]:
        return [(kind, value) for kind, value in outputs or ()
                if isinstance(kind, str) and isinstance(value, str)]

    def _write_node_outputs(self, run_id: str, node_id: str, items, producer_job: str):
        """Write one bounded batch; return an error string instead of raising."""
        from .store.checkpoints import CheckpointError

        try:
            self.checkpoints.add_node_outputs(run_id=run_id, node_id=node_id,
                                              items=items, producer_job=producer_job)
        except CheckpointError as exc:
            return f"{type(exc).__name__}: {exc}"[:300]
        return None

    def _report_node_output_error(self, run_id: str, node_id: str, error: str) -> None:
        self.event("checkpoint_error", action="node-output", run=run_id,
                   node=node_id, error=error)

    def _checkpoint_node_outputs(self, run_id: str, node_id: str, outputs,
                                 producer_job: str) -> None:
        from .store.checkpoints import NODE_OUTPUT_BATCH

        items = self._node_output_items(outputs)
        for start in range(0, len(items), NODE_OUTPUT_BATCH):
            error = self._write_node_outputs(
                run_id, node_id, items[start:start + NODE_OUTPUT_BATCH], producer_job)
            if error:
                self._report_node_output_error(run_id, node_id, error)
                return

    async def _checkpoint_node_outputs_async(self, run_id: str, node_id: str, outputs,
                                             producer_job: str) -> None:
        """Persist stage outputs without holding the event loop.

        A stage can carry tens of thousands of values. Iterating them on the
        loop thread froze IPC and the owner lease heartbeat for hours, so each
        batch runs in a worker thread and the loop is handed back in between.
        """
        from .store.checkpoints import NODE_OUTPUT_BATCH

        items = self._node_output_items(outputs)
        for start in range(0, len(items), NODE_OUTPUT_BATCH):
            error = await asyncio.to_thread(
                self._write_node_outputs, run_id, node_id,
                items[start:start + NODE_OUTPUT_BATCH], producer_job)
            if error:
                self._report_node_output_error(run_id, node_id, error)
                return
            await asyncio.sleep(0)

    def _checkpoint_node_finished(self, run_id: str, node_id: str, state: str, outputs=(),
                                  *, producer_job: str = "stage", reason: str = "") -> None:
        if self.checkpoints is None:
            return
        self._checkpoint_node_outputs(run_id, node_id, outputs, producer_job)
        self._set_checkpoint_node_state(run_id, node_id, state, reason)

    async def _checkpoint_node_finished_async(self, run_id: str, node_id: str, state: str,
                                              outputs=(), *, producer_job: str = "stage",
                                              reason: str = "") -> None:
        if self.checkpoints is None:
            return
        await self._checkpoint_node_outputs_async(run_id, node_id, outputs, producer_job)
        self._set_checkpoint_node_state(run_id, node_id, state, reason)

    def _set_checkpoint_node_state(self, run_id: str, node_id: str, state: str,
                                   reason: str = "") -> None:
        from .store.checkpoints import CheckpointError

        try:
            self.checkpoints.set_node_state(run_id, node_id, state, reason=reason)
        except CheckpointError as exc:
            self.event("checkpoint_error", action="node-finish", run=run_id,
                       node=node_id, error=f"{type(exc).__name__}: {exc}"[:300])

    def _checkpoint_finish_run(self, run: dict) -> None:
        if self.checkpoints is None:
            return
        from .store.checkpoints import CheckpointError

        state = run.get("state")
        if state not in {"succeeded", "partial", "failed", "killed"}:
            state = "failed"
        try:
            self.checkpoints.finish_run(run["id"], state, reason=run.get("reason", ""))
        except CheckpointError as exc:
            self.event("checkpoint_error", action="run-finish", run=run.get("id"),
                       error=f"{type(exc).__name__}: {exc}"[:300])

    def _checkpoint_start_job(self, job: Job, run_id: str, node_id: str,
                              input_id: str | None) -> None:
        if self.checkpoints is None:
            return
        from .store.checkpoints import CheckpointError

        try:
            stored = self.checkpoints.start_job(
                job_id=job.id, run_id=run_id, node_id=node_id, tool=job.tool,
                target=job.target, options=job.options, command=job.command,
                profile=job.profile, input_id=input_id)
        except CheckpointError as exc:
            job.state, job.reason = "failed", "checkpoint store rejected launch"
            self.event("checkpoint_error", action="job-start", run=run_id, node=node_id,
                       job=job.id, error=f"{type(exc).__name__}: {exc}"[:300])
            raise Rejected("checkpoint store rejected the job launch") from exc
        if stored["state"] == "blocked":
            job.state, job.reason = "failed", stored.get("reason") or "checkpoint blocked launch"
            raise Rejected(job.reason)
        job.checkpoint_token = stored["launch_token"]
        job.checkpoint_run_id = run_id
        job.checkpoint_node_id = node_id

    def _checkpoint_process_started(self, job: Job) -> None:
        if self.checkpoints is None or not job.checkpoint_token or job.process is None:
            return
        from .health.processes import process_identity
        from .store.checkpoints import CheckpointError

        try:
            self.checkpoints.mark_job_running(
                job.id, pid=job.process.pid, pid_start_ticks=process_identity(job.process.pid),
                pgid=job.process.pid)
        except (CheckpointError, OSError) as exc:
            self.event("checkpoint_error", action="job-process", job=job.id,
                       error=f"{type(exc).__name__}: {exc}"[:300])

    def _checkpoint_job_finished(self, job: Job) -> None:
        if self.checkpoints is None or not job.checkpoint_token:
            return
        from .store.checkpoints import CheckpointError

        try:
            if job.state in {"succeeded", "failed", "killed", "quarantined"}:
                self.checkpoints.finish_job(
                    job.id, job.state, returncode=job.returncode, reason=job.reason,
                    cause=job.cause, remediation=job.remediation)
            elif job.state in {"queued", "running"}:
                self.checkpoints.interrupt_job(job.id, "job ended without a terminal state")
        except CheckpointError as exc:
            self.event("checkpoint_error", action="job-finish", job=job.id,
                       error=f"{type(exc).__name__}: {exc}"[:300])

    def checkpoint_runs(self, limit: int = 100) -> list[dict]:
        """Return durable run rows without touching live execution state."""
        if self.checkpoints is None:
            return []
        return self.checkpoints.list_runs(limit=limit)

    async def delete_checkpoint_run(self, run_id: str) -> dict:
        """Delete one durable run record and its terminal live-history entry.

        A live run must be stopped first: deleting checkpoint rows while its
        jobs still report would turn later checkpoint writes into errors.  The
        candidate log, evidence and reports are separate stores and survive.
        Only the SQLite cascade runs in a worker thread; ``self.runs`` is
        changed on the caller's event loop after the worker returns.
        """
        if self.checkpoints is None:
            raise Rejected("checkpoint store is not enabled for this daemon")
        run = self.runs.get(run_id)
        if run is not None and run.get("state") in {"running", "queued"}:
            raise Rejected("stop the run before deleting its record")
        from .store.checkpoints import CheckpointError

        try:
            removed = await asyncio.to_thread(self.checkpoints.delete_run, run_id)
        except CheckpointError as exc:
            raise Rejected(str(exc)) from exc
        if run is None and not removed:
            raise Rejected("unknown run")
        self.runs.pop(run_id, None)
        self.event("run_deleted", run=run_id, checkpoint=removed)
        return {"deleted": run_id, "checkpoint": removed,
                "live_history": run is not None}

    def resume_plan(self, run_id: str, *, fresh_budget: bool = False,
                    retry_failed: bool = False, timeout: int | None = None,
                    max_jobs: int | None = None, now: float | None = None) -> dict:
        """Return the side-effect-free Phase 1 resume plan for a run."""
        if self.checkpoints is None:
            raise Rejected("checkpoint store is not enabled for this daemon")
        from .resume import build_resume_plan
        from .store.checkpoints import CheckpointError

        try:
            return build_resume_plan(
                self.checkpoints, run_id, scope=self.scope, authorized=self.authorized,
                profile_exists=lambda name: any(row["name"] == name
                                                for row in self.profiles.names()),
                fresh_budget=fresh_budget, retry_failed=retry_failed, now=now,
                timeout=timeout, max_jobs=max_jobs)
        except CheckpointError as exc:
            raise Rejected(str(exc)) from exc

    async def resume_run(self, run_id: str, *, fresh_budget: bool = False,
                         timeout: int | None = None,
                         max_jobs: int | None = None) -> dict:
        """Relaunch a failed run, preserving its successful stage subtree.

        The new run gets the original timeout, or an explicit larger override,
        as a fresh budget, and the original job budget or an explicit
        ``max_jobs`` override (0 = no limit).  Only stages whose complete
        upstream subtree succeeded are copied forward; failed, blocked and
        killed stages (and their descendants) are rerun.
        """
        if self.checkpoints is None:
            raise Rejected("checkpoint store is not enabled for this daemon")
        from .pipelines import start
        from .resume import build_resume_execution
        from .store.checkpoints import CheckpointError

        try:
            # A run can hold hundreds of thousands of durable rows; reading them
            # in a worker thread keeps the owner lease and IPC alive.
            context = await asyncio.to_thread(
                build_resume_execution,
                self.checkpoints, run_id, scope=self.scope,
                authorized=self.authorized, fresh_budget=fresh_budget,
                timeout=timeout, max_jobs=max_jobs)
        except CheckpointError as exc:
            raise Rejected(str(exc)) from exc
        spec = copy.deepcopy(context["spec"])
        spec["timeout"] = context["timeout"]
        spec["max_jobs"] = context["max_jobs"]
        base = str(spec.get("name") or "pipeline")
        spec["name"] = (base[:96] + f" (resume {run_id[:6]})")[:120]
        return await start(self, spec, resume=context["preserved"], resume_of=run_id)

    async def run_pipeline(self, specification: dict) -> dict:
        from .pipelines import start

        return await start(self, specification)

    async def run_recipe(self, name: str, target: str, options: dict | None = None,
                         max_hosts: int = 0, selected_tools: list[str] | None = None,
                         timeout: int = 3600) -> dict:
        if name == 'url-params':
            from .pipelines import url_params

            return await self.run_pipeline(url_params(target, selected_tools, options, max_hosts, timeout))
        from .config.recipes import RECIPES

        if name not in RECIPES:
            raise Rejected("unknown recipe")
        recipe = RECIPES[name]
        if recipe.blocked_reason:
            raise Rejected(recipe.blocked_reason)
        final_tool = recipe.final
        if options is None:
            options = {}
        if not isinstance(options, dict) or set(options) - set(recipe.stages):
            raise Rejected(f"recipe options must contain only "
                           f"{', '.join(recipe.stages)} stages")
        if any(not isinstance(stage, dict) for stage in options.values()):
            raise Rejected("each recipe stage must have an options object")
        limit_int(max_hosts, "max hosts", 10**9)
        host = host_of(target)
        if not is_bare_host(target, host):
            raise Rejected("recipe requires a bare hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise Rejected("recipe requires a DNS domain")
        if not self.scope.allows(host):
            raise Rejected("recipe target is out of scope")
        if recipe.requires_wildcard and not self.scope.allows("warden-recipe-probe." + host):
            raise Rejected("recipe needs authorized apex and wildcard subdomain scope")
        self._prepare(recipe.seed, host, options.get(recipe.seed, {}))
        if recipe.probe:
            self._prepare(recipe.probe, host, options.get(recipe.probe, {}))
        self._prepare(final_tool, "https://" + host, options.get(final_tool, {}))
        run_id = uuid.uuid4().hex[:12]
        run = {"id": run_id, "kind": "recipe", "recipe": name, "target": host,
               "state": "running", "started": time.time(), "ended": None,
               "max_hosts": max_hosts, "nodes": {},
               "summary": {"hosts": 0, "live": 0,
                           "final_tool": final_tool, "final_jobs": 0}}
        checkpoint_spec = {
            "recipe": name, "target": host, "options": options,
            "max_hosts": max_hosts, "timeout": timeout,
        }
        self._checkpoint_start_run(
            run, checkpoint_spec, kind="recipe",
            nodes=self._recipe_checkpoint_nodes(recipe, host, options))
        self._check_state_room("runs")
        self.runs[run_id] = run
        run["task"] = asyncio.create_task(self._run_recipe(run, options))
        self.event("run_started", run=run_id, recipe=name, target=host)
        return self._run_view(run)

    async def _run_recipe(self, run: dict, options: dict):
        active_jobs: set[str] = set()
        recipe = None
        try:
            async def stage(tool: str, target: str, node_id: str, *,
                            input_kind: str = "endpoint",
                            input_id: str | None = None) -> Job:
                if input_id is None:
                    input_id = self._checkpoint_inputs(
                        run["id"], node_id, [target], kind=input_kind).get(target)
                self._checkpoint_node_state(run["id"], node_id, "running")
                submitted = await self.submit(
                    tool, target, options.get(tool, {}),
                    checkpoint_run_id=run["id"], checkpoint_node_id=node_id,
                    checkpoint_input_id=input_id, run_id=run["id"])
                job_id = submitted["id"]
                active_jobs.add(job_id)
                run["nodes"][job_id] = {"tool": tool, "target": target,
                                         "state": "running", "reason": ""}
                job = self.jobs[job_id]
                try:
                    await asyncio.shield(job.task)
                finally:
                    if job.task.done():
                        active_jobs.discard(job_id)
                    run["nodes"][job_id]["state"] = job.state
                    run["nodes"][job_id]["reason"] = job.reason
                return job

            from .config.recipes import RECIPES

            recipe = RECIPES[run["recipe"]]

            def finish_node(node_id: str, jobs: list[Job], errors=(), *,
                            empty: bool = False) -> None:
                if empty and not jobs:
                    state = "empty"
                elif errors or any(job.state != "succeeded" for job in jobs):
                    state = "partial"
                else:
                    state = "succeeded"
                self._checkpoint_node_finished(
                    run["id"], node_id, state,
                    reason="; ".join(str(error) for error in errors)[:4000])

            seed = await stage(recipe.seed, run["target"], "seed", input_kind="asset")
            finish_node("seed", [seed])
            if seed.state != "succeeded":
                run["state"] = "failed"
                return
            errors = []
            probes: list[Job] = []
            if recipe.probe:
                hosts = [run["target"], *sorted(host for host in seed.observed
                                                if host != run["target"]
                                                and network_of(host) is None
                                                and self.scope.allows(host))]
                if run["max_hosts"] and len(hosts) > run["max_hosts"]:
                    self.event("recipe_truncated", run=run["id"], stage="hosts",
                               total=len(hosts), limit=run["max_hosts"])
                    hosts = hosts[:run["max_hosts"]]
                run["summary"]["hosts"] = len(hosts)
                probe_inputs = await self._checkpoint_inputs_async(
                    run["id"], "probe", hosts, kind="asset")
                from .pipelines import bounded_gather, stage_width

                probe_results = await bounded_gather(
                    lambda host: stage(recipe.probe, host, "probe",
                                       input_id=probe_inputs.get(host)),
                    hosts, stage_width(self), return_exceptions=True)
                probes = [item for item in probe_results if isinstance(item, Job)]
                errors = [item for item in probe_results if isinstance(item, BaseException)]
                for error in errors:
                    self.event("recipe_stage_error", run=run["id"], stage=recipe.probe,
                               reason=f"{type(error).__name__}: {error}")
                discovered_urls = {url for job in probes if job.state == "succeeded"
                                   for url in job.observed
                                   if url.startswith(("http://", "https://"))
                                   and self.scope.allows(url)}
                finish_node("probe", probes, errors)
            else:
                discovered_urls = {url for url in seed.observed
                                   if url.startswith(("http://", "https://"))
                                   and self.scope.allows(url)}
                run["summary"]["hosts"] = len({host_of(url) for url in discovered_urls})
            urls = sorted(discovered_urls)
            final_tool = run["summary"]["final_tool"]
            if final_tool == "katana" and probes:
                # A wildcard DNS or CDN error page answers a name that has no
                # real site, and crawling it yields nothing while holding a
                # stage slot. Only crawl URLs whose probe served 2xx/3xx.
                from .pipelines import crawlable_urls

                crawlable = crawlable_urls(probes)
                skipped = [url for url in urls if url not in crawlable]
                if skipped:
                    self.event("recipe_skipped_unresponsive", run=run["id"],
                               stage=final_tool, total=len(skipped), sample=skipped[:5])
                    urls = [url for url in urls if url in crawlable]
            if run["max_hosts"] and len(urls) > run["max_hosts"]:
                self.event("recipe_truncated", run=run["id"], stage="urls",
                           total=len(urls), limit=run["max_hosts"])
                urls = urls[:run["max_hosts"]]
            run["summary"]["live"] = len(urls)
            final_inputs = await self._checkpoint_inputs_async(
                run["id"], "final", urls, kind="endpoint")
            from .pipelines import bounded_gather, stage_width

            final_results = await bounded_gather(
                lambda url: stage(final_tool, url, "final",
                                  input_id=final_inputs.get(url)),
                urls, stage_width(self), return_exceptions=True)
            final_jobs = [item for item in final_results if isinstance(item, Job)]
            for error in final_results:
                if isinstance(error, BaseException):
                    errors.append(error)
                    self.event("recipe_stage_error", run=run["id"], stage=final_tool,
                               reason=f"{type(error).__name__}: {error}")
            run["summary"]["final_jobs"] = len(final_jobs)
            finish_node("final", final_jobs, [item for item in final_results
                                               if isinstance(item, BaseException)],
                        empty=not urls)
            all_jobs = [seed, *probes, *final_jobs]
            run["state"] = "succeeded" if not errors and all(job.state == "succeeded" for job in all_jobs) else "partial"
        except asyncio.CancelledError:
            run["state"] = "killed"
            pending = tuple(active_jobs)
            await asyncio.gather(*(self.kill(job_id) for job_id in pending),
                                 return_exceptions=True)
            for job_id in pending:
                job = self.jobs[job_id]
                run["nodes"][job_id].update(state=job.state, reason=job.reason)
            raise
        except Exception as exc:  # noqa: BLE001 - one recipe cannot stop the daemon
            run["state"] = "failed"
            pending = tuple(active_jobs)
            await asyncio.gather(*(self.kill(job_id) for job_id in pending),
                                 return_exceptions=True)
            for job_id in pending:
                job = self.jobs[job_id]
                run["nodes"][job_id].update(state=job.state, reason=job.reason)
            self.event("run_error", run=run["id"], reason=f"{type(exc).__name__}: {exc}")
        finally:
            run["ended"] = time.time()
            if recipe is not None:
                terminal = "killed" if run["state"] == "killed" else "failed"
                for node in self._recipe_checkpoint_nodes(recipe, run["target"], options):
                    existing = (self.checkpoints.get_node(run["id"], node["node_id"])
                                if self.checkpoints is not None else None)
                    if existing is not None and existing["state"] in {"queued", "running"}:
                        self._checkpoint_node_finished(
                            run["id"], node["node_id"], terminal,
                            reason=run.get("reason", "recipe stopped before completion"))
            # Recipe nodes are keyed by job id; only finished jobs count.
            self._finish_run_probe_coverage(
                self.jobs[job_id] for job_id in run["nodes"] if job_id in self.jobs)
            self._checkpoint_finish_run(run)
            self.event("run_finished", run=run["id"], state=run["state"])

    async def run_dag(self, nodes: list[dict], *, kind: str = "dag") -> dict:
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not isinstance(nodes, list) or not 1 <= len(nodes) <= 100:
            raise Rejected("DAG needs 1 to 100 nodes")
        nodes = copy.deepcopy(nodes)
        names = set()
        for node in nodes:
            if not isinstance(node, dict) or set(node) != {"id", "tool", "target", "options", "after"}:
                raise Rejected("each DAG node needs id, tool, target, options, after")
            name = node["id"]
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name) or name in names:
                raise Rejected("DAG node IDs must be unique short names")
            names.add(name)
            if (not isinstance(node["after"], list) or
                    any(not isinstance(dep, str) for dep in node["after"]) or
                    len(node["after"]) != len(set(node["after"]))):
                raise Rejected("DAG dependencies must be a list without duplicates")
            if not isinstance(node["target"], str):
                raise Rejected("DAG target must be a string")
            options = node["options"]
            prepared_options, _command, _addresses = await self._prepare_target(
                node["tool"], node["target"], options)
            node["options"] = prepared_options
            await self._check_wordlist(node['tool'], prepared_options)
        graph = {node["id"]: node["after"] for node in nodes}
        for name, deps in graph.items():
            if any(dep not in names for dep in deps):
                raise Rejected(f"unknown dependency in node {name}")
        visiting, done = set(), set()
        def visit(name):
            if name in visiting:
                raise Rejected("DAG contains a cycle")
            if name in done:
                return
            visiting.add(name)
            for dep in graph[name]:
                visit(dep)
            visiting.remove(name)
            done.add(name)
        for name in names:
            visit(name)
        run_id = uuid.uuid4().hex[:12]
        run = {"id": run_id, "kind": kind, "target": nodes[0]["target"],
               "state": "running", "started": time.time(), "ended": None,
               "nodes": {node["id"]: {"state": "queued", "job": None, "reason": ""} for node in nodes}}
        checkpoint_nodes = [{
            "node_id": node["id"], "tool": node["tool"], "target": node["target"],
            "options": node["options"], "dependencies": list(node["after"]),
        } for node in nodes]
        self._checkpoint_start_run(
            run, {"target": nodes[0]["target"], "nodes": nodes}, kind=kind,
            nodes=checkpoint_nodes)
        for node in checkpoint_nodes:
            self._checkpoint_inputs(run["id"], node["node_id"], [node["target"]])
        self._check_state_room("runs")
        self.runs[run_id] = run
        run["task"] = asyncio.create_task(self._run_dag(run, nodes))
        self.event("run_started", run=run_id, count=len(nodes))
        return self._run_view(run)

    async def _run_dag(self, run: dict, nodes: list[dict]):
        tasks = {}

        def finish_checkpoint(name: str, state: str, reason: str = ""):
            mapped = state if state in {"succeeded", "failed", "killed", "blocked", "partial"} else "failed"
            self._checkpoint_node_finished(run["id"], name, mapped, reason=reason)

        async def run_node(node):
            name = node["id"]
            record = run["nodes"][name]
            for dep in node["after"]:
                await tasks[dep]
                if run["nodes"][dep]["state"] != "succeeded":
                    record["state"], record["reason"] = "blocked", f"dependency {dep} did not succeed"
                    self.event("dependency_blocked", run=run["id"], node=name, reason=record["reason"])
                    finish_checkpoint(name, "blocked", record["reason"])
                    return
            try:
                input_ids = self._checkpoint_inputs(run["id"], name, [node["target"]])
                self._checkpoint_node_state(run["id"], name, "running")
                submitted = await self.submit(
                    node["tool"], node["target"], node["options"],
                    checkpoint_run_id=run["id"], checkpoint_node_id=name,
                    checkpoint_input_id=input_ids.get(node["target"]),
                    run_id=run["id"])
                record["job"] = submitted["id"]
                await asyncio.shield(self.jobs[submitted["id"]].task)
                job = self.jobs[submitted["id"]]
                record["state"] = job.state
                record["reason"] = job.reason
                finish_checkpoint(name, job.state, job.reason)
            except asyncio.CancelledError:
                if record["job"]:
                    await self.kill(record["job"])
                record["state"], record["reason"] = "killed", "run stopped"
                finish_checkpoint(name, "killed", record["reason"])
                raise
            except Rejected as exc:
                record["state"], record["reason"] = "blocked", str(exc)
                self.event("dependency_blocked", run=run["id"], node=name, reason=str(exc))
                finish_checkpoint(name, "blocked", record["reason"])
            except Exception as exc:  # noqa: BLE001 - one DAG node cannot stop its siblings
                record["state"], record["reason"] = "failed", f"node error: {type(exc).__name__}: {exc}"
                self.event("node_failed", run=run["id"], node=name, reason=record["reason"])
                finish_checkpoint(name, "failed", record["reason"])
        try:
            for node in nodes:
                tasks[node["id"]] = asyncio.create_task(run_node(node))
            await asyncio.gather(*tasks.values())
            run["state"] = "succeeded" if all(item["state"] == "succeeded" for item in run["nodes"].values()) else "partial"
        except asyncio.CancelledError:
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
            for name, record in run["nodes"].items():
                if record["state"] == "queued":
                    record["state"], record["reason"] = "killed", "run stopped"
                    finish_checkpoint(name, "killed", record["reason"])
            run["state"] = "killed"
            raise
        finally:
            run["ended"] = time.time()
            self._finish_run_probe_coverage(
                self.jobs[record["job"]] for record in run["nodes"].values()
                if record.get("job") in self.jobs)
            self._checkpoint_finish_run(run)
            self.event("run_finished", run=run["id"], state=run["state"])

    @staticmethod
    def _run_view(run: dict, detail: bool = True) -> dict:
        view = {key: value for key, value in run.items() if key != "task"}
        if not detail:
            view["node_count"] = len(view.pop("nodes"))
        return view

    async def stop_run(self, run_id: str) -> dict:
        run = self.runs.get(run_id)
        if not run:
            raise Rejected("unknown run")
        if run["state"] == "running":
            run["task"].cancel()
            await asyncio.gather(run["task"], return_exceptions=True)
        return self._run_view(run)

    async def kill(self, job_id: str) -> dict:
        job = self.jobs.get(job_id)
        if not job:
            raise Rejected("unknown job")
        if (job.state in {"queued", "running"} or job.options.get("fallback_state") == "running") and job.task:
            job.task.cancel()
            await asyncio.gather(job.task, return_exceptions=True)
        if job.state == "queued":
            # A queued job may have no task to cancel (never admitted, or the
            # task never started). Record the operator's decision either way so
            # it cannot be admitted after this call.
            job.state, job.reason, job.ended = "killed", "cancelled by user", time.time()
            self.event("killed", job=job.id, reason=job.reason)
        return job.view()

    async def fix(self, job_id: str) -> dict:
        job = self.jobs.get(job_id)
        if not job:
            raise Rejected("unknown job")
        if job.options.get("source_job"):
            if job.state not in {"failed", "quarantined"}:
                raise Rejected("only failed source jobs can be fixed")
            if job.cause == "missing":
                from .install import ensure_tools
                repair = await asyncio.to_thread(ensure_tools, [job.tool])
                if repair.get("degraded"):
                    raise Rejected("source scanner installation is still degraded")
            return await self.submit_source(job.tool, job.target, job.options["source_root"], job.options["timeout"])
        if job.state not in {"failed", "quarantined"} or job.tool not in TOOLS | {"bbot"}:
            raise Rejected("only failed launch jobs can be fixed and relaunched")
        if job.cause == "missing":
            from .install import ensure_tools

            installation = await asyncio.to_thread(ensure_tools, [job.tool])
            if installation.get("degraded"):
                raise Rejected(f"tool repair failed: {installation.get('tools', {}).get(job.tool)}")
            self.event("tool_repaired", job=job.id, tool=job.tool)
        for key in list(self.failures):
            if key[:2] == (job.tool, host_of(job.target)):
                self.failures.pop(key)
        self.event("manual_fix", job=job.id, action="relaunch requested")
        if job.tool == "bbot":
            return await self.launch_bbot(job.target, job.options.get("timeout", 3600),
                                          job.options.get("profile", "passive-subdomains"),
                                          job.options.get("rate"),
                                          job.options.get("keep_raw", False),
                                          job.options.get("skip_keyless", True))
        if job.cause == "stall":
            job.options["stall_timeout"] = min(
                86400, job.options.get("stall_timeout", 600) * 2)
        return await self.submit(job.tool, job.target, job.options)

    async def smoke(self, tool: str, target: str, options: dict,
                    expected_kind: str = "asset") -> dict:
        """Run one adapter against an authorised lab target and record the verdict."""
        from .adapters.registry import get as adapter_for
        from .adapters.registry import record_smoke
        from .environment import data_root

        adapter = adapter_for(tool)
        if adapter is None:
            # Say which launch path actually covers this tool instead of
            # claiming nothing is implemented for one inventory calls ready.
            from .planning import INTEGRATIONS
            from .source_jobs import TOOLS as _source_tools

            if tool in _source_tools:
                raise Rejected(f"{tool} scans a local source snapshot, not a target; "
                               f"verify it with run-source")
            for name, (_binary, command) in INTEGRATIONS.items():
                if tool in {name, _binary}:
                    raise Rejected(f"{name} is launched with {command}, not a spec "
                                   f"adapter; a target smoke does not apply")
            raise Rejected(f"no adapter is implemented for {tool}")
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not isinstance(options, dict):
            raise Rejected("smoke options must be an object")
        if expected_kind not in {"asset", "endpoint", "service", "finding_candidate"}:
            raise Rejected("invalid expected candidate kind")
        if self._long_running(tool):
            raise Rejected("continuous collectors require an explicit run and cannot use a finite smoke")
        isolated = Controller(self.scope, True, 1, min(self.rate_cap, self.host_rate_cap, 5), 1,
                              checklist_index=self.coverage.index_path, scheduler=self)
        # Isolate engagement buffers, not the operator's selected credentials.
        # Session-only provider keys and named profiles must work in a smoke
        # exactly as they do in the normal runner.
        isolated.secrets = self.secrets
        isolated.profiles = self.profiles
        try:
            result = await adapter.smoke_test(isolated, target, options or {}, expected_kind)
        finally:
            await isolated.close()
        result['scenario'] = {
            'target_sha256': hashlib.sha256(target.encode()).hexdigest(),
            'options_sha256': hashlib.sha256(self.secrets.redact(json.dumps(options, sort_keys=True)).encode()).hexdigest(),
            'profile': options.get('profile', 'unauth'),
        }
        await asyncio.to_thread(record_smoke, data_root() / "smoke.json", [result])
        self.event("smoke", tool=tool, compatible=result["compatible"],
                   expected=expected_kind)
        return result

    async def launch_trickest(self, binding_path: str, seeds: list[str],
                              cloud_approved: bool, client_signoff: str,
                              timeout: int = 7200) -> dict:
        """Run one reviewed hosted workflow; its inputs and outputs are scope gated."""
        from .trickest_hosted import checked_seeds, load_binding

        if not self.authorized or not self.native_mode and cloud_approved is not True:
            raise Rejected("hosted execution requires authorization and cloud_approved=true")
        if self.native_mode and not client_signoff:
            client_signoff = 'operator-requested'
        if not isinstance(client_signoff, str) or not 3 <= len(client_signoff.strip()) <= 200:
            raise Rejected("client sign-off reference is required for cloud execution")
        positive_int(timeout, "timeout", 86400)
        if shutil.which("trickest-cli") is None:
            raise Rejected("Trickest CLI executable is missing")
        if not self.secrets.get("TRICKEST_TOKEN"):
            raise Rejected("store TRICKEST_TOKEN in the daemon session before cloud execution")
        binding = load_binding(binding_path, enforce_review=False) if self.native_mode else load_binding(binding_path)
        checked = checked_seeds(self.scope, seeds)
        if len(checked) > 1 and not binding.accepts_list:
            raise Rejected("Trickest binding must declare accepts_list=true for multiple seeds")
        job = Job(uuid.uuid4().hex[:12], "trickest", checked[0], ["trickest-cli", "execute"],
                  options={"timeout": timeout, "seeds": checked,
                           "client_signoff": client_signoff.strip()})
        self._insert_job(job)
        self.event("queued", job=job.id, tool="trickest", target=checked[0],
                   cloud=True, seeds=len(checked),
                   client_signoff=client_signoff.strip(),
                   workflow_reference=list(binding.reference))
        job.task = asyncio.create_task(self._run_trickest(job, binding, checked, timeout))
        return job.view()

    async def inspect_trickest(self, workflow: str | None = None,
                               space: str | None = None, project: str | None = None,
                               url: str | None = None) -> dict:
        """Read workflow help and parameter names without submitting targets."""
        from .trickest_hosted import reference_for

        reference = reference_for(workflow, space, project, url)
        token = self.secrets.get("TRICKEST_TOKEN")
        if not token or shutil.which("trickest-cli") is None:
            raise Rejected("Trickest CLI and session TRICKEST_TOKEN are required")
        with tempfile.TemporaryDirectory(prefix="warden-trickest-inspect-", dir="/dev/shm") as temporary:
            env = os.environ.copy()
            env.update(TRICKEST_TOKEN=token, HOME=temporary, XDG_CACHE_HOME=temporary)
            output = {}
            async def bounded_read(stream, limit: int) -> bytes:
                chunks = []
                size = 0
                while chunk := await stream.read(4096):
                    size += len(chunk)
                    if size > limit:
                        raise Rejected("Trickest contract output exceeded its size limit")
                    chunks.append(chunk)
                return b"".join(chunks)

            for name, flags in (("help", ()), ("get", ("--show-params",))):
                process = await asyncio.create_subprocess_exec(
                    "trickest-cli", name, *reference, *flags,
                    stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, env=env, start_new_session=True)
                readers = [asyncio.create_task(process.wait()),
                           asyncio.create_task(bounded_read(process.stdout, 20_000)),
                           asyncio.create_task(bounded_read(process.stderr, 2_000))]
                try:
                    _returncode, stdout, stderr = await asyncio.wait_for(
                        asyncio.gather(*readers), 30)
                except BaseException:
                    if process.returncode is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        await process.wait()
                    for reader in readers:
                        if not reader.done():
                            reader.cancel()
                    await asyncio.gather(*readers, return_exceptions=True)
                    raise
                if process.returncode != 0:
                    raise Rejected(f"Trickest {name} failed: " +
                                   self.secrets.redact(stderr.decode('utf-8', 'replace'))[:1000])
                output[name] = self.secrets.redact(stdout.decode("utf-8", "replace"))[:20_000]
        return {"reference": list(reference), "contract": output,
                "note": "Inspect input names and verify nonrecursive behavior before creating a binding"}

    async def _run_trickest(self, job: Job, binding, seeds: list[str], timeout: int):
        from .trickest_hosted import config_for

        try:
            with tempfile.TemporaryDirectory(prefix="warden-trickest-", dir="/dev/shm") as temporary:
                root = Path(temporary)
                config = root / "config.yaml"
                config.write_text(config_for(binding, seeds), encoding="utf-8")
                config.chmod(0o600)
                output_dir = root / "outputs"
                output_dir.mkdir(mode=0o700)
                command = ["trickest-cli", "execute", *binding.reference, "--config", str(config),
                           "--watch", "--ci", "--output-all", "--output-dir", str(output_dir)]
                token = self.secrets.get("TRICKEST_TOKEN")
                if token is None:
                    raise Rejected("Trickest token was removed before launch")
                env = os.environ.copy()
                env.update(TRICKEST_TOKEN=token, HOME=str(root), XDG_CACHE_HOME=str(root))
                async with self.slot(0, host_of(job.target)):
                    job.state, job.started, job.attempt_started = "running", time.time(), time.time()
                    job.attempts = 1
                    self.event("running", job=job.id, cloud=True, seeds=len(seeds))
                    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                        *command, stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                        env=env, start_new_session=True, limit=1_000_000))
                    try:
                        job.process = await asyncio.shield(spawn)
                    except asyncio.CancelledError:
                        job.process = await spawn
                        await self._terminate(job)
                        raise

                    self._process_started(job)

                    async def consume(stream, is_error):
                        while line := await stream.readline():
                            value = self.secrets.redact(line.decode("utf-8", "replace").rstrip())[:20000]
                            job.lines += 1
                            job.last_output = time.time()
                            if is_error:
                                job.stderr.append(value)

                    readers = [asyncio.create_task(consume(job.process.stdout, False)),
                               asyncio.create_task(consume(job.process.stderr, True))]
                    try:
                        await asyncio.wait_for(asyncio.gather(job.process.wait(), *readers), timeout)
                        job.returncode = job.process.returncode
                    except BaseException:
                        await self._terminate(job)
                        raise
                    finally:
                        for reader in readers:
                            if not reader.done():
                                reader.cancel()
                        await asyncio.gather(*readers, return_exceptions=True)
                if job.returncode == 0:
                    await self._ingest_trickest_outputs(job, output_dir)
            job.state = "succeeded" if job.returncode == 0 else "failed"
            if job.state == "failed":
                job.reason = self._diagnose(job)
                job.cause = self._classify(job)
                job.remediation = REMEDIATIONS[job.cause]
        except asyncio.CancelledError:
            job.state, job.reason = "killed", "cancelled by user; inspect the Trickest run for remote status"
            await self._terminate(job)
        except TimeoutError:
            job.state, job.reason = "failed", "Trickest wall clock timeout; inspect remote run status"
            job.cause, job.remediation = "timeout", REMEDIATIONS["timeout"]
        except Exception as exc:  # noqa: BLE001 - isolate hosted execution from the daemon
            job.state, job.reason = "failed", f"Trickest runner error: {type(exc).__name__}: {exc}"
            job.cause, job.remediation = "runner", REMEDIATIONS["runner"]
        finally:
            job.ended = time.time()
            for seed in seeds:
                self.record_tool_coverage(job, seed)
            self.event(job.state, job=job.id, reason=job.reason)
        if job.state == "failed" and job.cause in {"network", "rate_limit"} and binding.local_fallback:
            await self._trickest_local_fallback(job, binding.local_fallback, seeds, timeout)

    async def _trickest_local_fallback(self, job: Job, binding: dict, seeds: list[str], timeout: int):
        """Continue with a separately reviewed local recipe, preserving cloud failure evidence."""
        active = []
        job.options["fallback_runs"] = active
        job.options["fallback_state"] = "running"
        try:
            async with asyncio.timeout(timeout):
                for seed in seeds:
                    view = await self.run_recipe(binding["recipe"], seed, binding["options"], binding["max_hosts"])
                    active.append(view["id"])
                    self.event("trickest_local_fallback", job=job.id, run=view["id"], target=seed,
                               cause=job.cause)
                await asyncio.gather(*(self.runs[run_id]["task"] for run_id in active))
            job.options["fallback_state"] = ("succeeded" if all(self.runs[run_id]["state"] == "succeeded"
                                                              for run_id in active) else "partial")
            self.event("trickest_local_fallback_finished", job=job.id,
                       states={run_id: self.runs[run_id]["state"] for run_id in active})
        except asyncio.CancelledError:
            await asyncio.gather(*(self.stop_run(run_id) for run_id in active), return_exceptions=True)
            self.event("trickest_local_fallback_stopped", job=job.id)
            job.options["fallback_state"] = "stopped"
            raise
        except Exception as exc:  # noqa: BLE001 - a local fallback cannot stop the daemon
            await asyncio.gather(*(self.stop_run(run_id) for run_id in active), return_exceptions=True)
            self.event("trickest_local_fallback_failed", job=job.id,
                       reason=f"{type(exc).__name__}: {exc}")
            job.options["fallback_state"] = "failed"

    @staticmethod
    def _discover_trickest_files(output_dir: Path) -> list[tuple[Path, int]]:
        root = output_dir.resolve()
        files = []
        for path in output_dir.rglob("*"):
            if path.is_file():
                if path.is_symlink() or not path.resolve().is_relative_to(root):
                    raise Rejected("Trickest output contains a link outside its temporary directory")
                size = path.stat().st_size
                if size > 8_000_000:
                    raise Rejected("Trickest output file exceeds the 8 MB parse limit")
                files.append((path, size))
                if len(files) > 500:
                    raise Rejected("Trickest output exceeds the 500 file ingest limit")
        if sum(size for _, size in files) > 64_000_000:
            raise Rejected("Trickest output exceeds the 64 MB ingest limit")
        return sorted(files)

    @staticmethod
    def _read_trickest_file(path: Path) -> str:
        with path.open("rb") as stream:
            data = stream.read(8_000_001)
        if len(data) > 8_000_000:
            raise Rejected("Trickest output file grew beyond the 8 MB parse limit")
        return data.decode("utf-8", "replace")

    @staticmethod
    def _trickest_records(value, depth: int = 0):
        if depth > 8:
            raise Rejected("Trickest JSON report nesting exceeds the parse limit")
        if isinstance(value, list):
            for item in value:
                yield from Controller._trickest_records(item, depth + 1)
        elif isinstance(value, dict):
            container_keys = ("results", "items", "records", "data", "output", "assets",
                              "hosts", "domains", "urls", "endpoints", "findings", "services")
            containers = [value[key] for key in container_keys
                          if isinstance(value.get(key), (list, dict))]
            if containers:
                if any(isinstance(value.get(key), str) for key in
                       ("url", "matched-at", "host", "hostname", "domain", "ip", "input")):
                    yield value
                for container in containers:
                    yield from Controller._trickest_records(container, depth + 1)
            else:
                yield value
        else:
            yield value

    async def _ingest_trickest_outputs(self, job: Job, output_dir: Path):
        files = await asyncio.to_thread(self._discover_trickest_files, output_dir)
        if not files:
            self.event("trickest_output_empty", job=job.id)
            return
        lines = 0
        processed_files = 0
        for path, _size in files:
            if path.suffix.lower() not in {".txt", ".json", ".jsonl", ".ndjson", ".csv"}:
                self.event("trickest_output_skipped", job=job.id, file=path.name)
                continue
            processed_files += 1
            content = await asyncio.to_thread(self._read_trickest_file, path)
            if path.suffix.lower() == ".json":
                try:
                    parsed = json.loads(content)
                except json.JSONDecodeError as exc:
                    raise Rejected(f"invalid Trickest JSON output: {path.name}") from exc
                for record in self._trickest_records(parsed):
                    lines += 1
                    if lines > 100_000:
                        raise Rejected("Trickest output exceeds the 100,000 row ingest limit")
                    self._candidate(job, record if isinstance(record, str) else
                                    json.dumps(record, ensure_ascii=False))
                    if lines % 100 == 0:
                        await asyncio.sleep(0)
                continue
            if path.suffix.lower() == ".csv":
                records = csv.DictReader(io.StringIO(content))
                rows = (next((row[key] for key in ("url", "host", "hostname", "domain", "ip")
                              if row.get(key)), "") for row in records)
            else:
                rows = content.splitlines()
            for row in rows:
                lines += 1
                if lines > 100_000:
                    raise Rejected("Trickest output exceeds the 100,000 row ingest limit")
                self._candidate(job, str(row).rstrip())
                if lines % 100 == 0:
                    await asyncio.sleep(0)
        if processed_files == 0:
            raise Rejected("Trickest returned no supported text output files")
        self.event("trickest_ingested", job=job.id, files=processed_files, lines=lines,
                   candidates=job.candidates, dropped=job.dropped)

    async def attach(self, tool: str, path: str, target: str) -> dict:
        """Tail an externally produced output file as a read-only job.

        This is the same mechanism :meth:`attach_bbot` uses, generalised to
        any registered adapter. A tool that cannot be launched inside Warden
        today -- not installed, or deliberately guarded with a
        ``blocked_reason`` such as kiterunner or smuggler -- can still be run
        by the operator outside Warden, with its own output file attached
        here. Every line is parsed through the exact same adapter the tool's
        own subprocess output would use, so it becomes a normal, scope-gated
        candidate; nothing here executes the file's content or the tool
        itself.
        """
        from .adapters.registry import get as adapter_for

        if not isinstance(tool, str) or adapter_for(tool) is None:
            raise Rejected("attach requires a tool Warden already has an adapter for")
        return await self._attach_tail(tool, path, target)

    async def attach_bbot(self, path: str, target: str) -> dict:
        # BBOT's attach flow predates the generic command; keep its historical
        # event name so an operator's existing event filters keep matching.
        return await self._attach_tail("bbot-attach", path, target,
                                       reopened_event="bbot_reopened")

    async def _attach_tail(self, tool: str, path: str, target: str, *,
                           reopened_event: str = "attach_reopened") -> dict:
        if not self.authorized or not self.scope.allows(target):
            raise Rejected("authorization or scope gate failed")
        file = Path(path).expanduser().resolve()
        if not file.is_file():
            raise Rejected("attach requires an existing output file")
        job = Job(uuid.uuid4().hex[:12], tool, target, [])
        job.state, job.started = "running", time.time()
        self._insert_job(job)
        async def tail():
            position = 0
            identity = None
            discarding_long_line = False
            try:
                while True:
                    try:
                        stat = file.stat()
                    except FileNotFoundError:
                        await asyncio.sleep(0.5)
                        continue
                    current_identity = (stat.st_dev, stat.st_ino)
                    if identity != current_identity or stat.st_size < position:
                        position = 0
                        identity = current_identity
                        discarding_long_line = False
                        self.event(reopened_event, job=job.id, tool=tool)
                    with file.open("rb") as stream:
                        stream.seek(position)
                        batch = 0
                        while True:
                            checkpoint = stream.tell()
                            line = stream.readline(100_002)
                            if not line:
                                break
                            if discarding_long_line:
                                position = stream.tell()
                                if line.endswith(b"\n"):
                                    discarding_long_line = False
                                batch += 1
                                if batch % 100 == 0:
                                    await asyncio.sleep(0)
                                continue
                            if len(line) > 100_000:
                                position = stream.tell()
                                discarding_long_line = not line.endswith(b"\n")
                                job.lines += 1
                                job.last_output = time.time()
                                self._drop(job, "attached output line exceeds 100 KB", "")
                                batch += 1
                                continue
                            if not line.endswith(b"\n"):
                                position = checkpoint
                                break
                            position = stream.tell()
                            job.lines += 1
                            job.last_output = time.time()
                            self._candidate(job, line.decode("utf-8", "replace").rstrip())
                            batch += 1
                            if batch % 100 == 0:
                                await asyncio.sleep(0)
                    await asyncio.sleep(0.5)
            except asyncio.CancelledError:
                job.state, job.ended = "killed", time.time()
                raise
            except Exception as exc:  # noqa: BLE001 - BBOT attachment is isolated
                job.state, job.reason, job.ended = "failed", str(exc), time.time()
                job.cause, job.remediation = "runner", REMEDIATIONS["runner"]
            finally:
                self.record_tool_coverage(job)
                if job.state in {"failed", "killed"}:
                    self.event(job.state, job=job.id, reason=job.reason)
        job.task = asyncio.create_task(tail())
        return job.view()

    async def launch_bbot(self, target: str, timeout: int = 3600,
                          profile: str = "passive-subdomains", rate: int | None = None,
                          keep_raw: bool = False, skip_keyless: bool = True) -> dict:
        """Run a constrained stock BBOT profile and stream its JSON lines.

        Output is temporary unless ``keep_raw`` keeps BBOT's own NDJSON under
        the private data root, where bounded retention prunes old runs.  With
        ``skip_keyless`` the launcher excludes modules that need no API key but
        consume an unbounded shared quota or address space (``shodan_idb``,
        ``ipneighbor``); those hold a wide passive run past its wall clock
        without producing unique in-scope results.
        """
        from .integrations import bbot as bbot_integration

        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if not self.scope.allows(target):
            raise Rejected("target is out of scope")
        if type(keep_raw) is not bool or type(skip_keyless) is not bool:
            raise Rejected("keep_raw and skip_keyless must be true or false")
        positive_int(timeout, "timeout", 86400)
        host = host_of(target)
        bare = is_bare_host(target, host)
        if profile == "passive-subdomains" and not bare:
            raise Rejected("passive BBOT launch requires a bare hostname or IP address")
        if profile == "active-http" and not bare:
            parts = urlsplit(target)
            if (parts.scheme not in {"http", "https"} or parts.path not in {"", "/"}
                    or parts.query or parts.fragment or parts.username or parts.password):
                raise Rejected("active BBOT URL seed must be an HTTP(S) origin")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            strict = not self.scope.allows("warden-scope-probe." + host)
        else:
            strict = True
        if profile == "passive-subdomains":
            if rate is not None:
                raise Rejected("passive BBOT does not accept an active request rate")
            declared_rate = 0
            command = ["bbot", "-t", host, "-f", "subdomain-enum", "-rf", "passive",
                       "--no-deps", "--json", "-y"]
        elif profile == "active-http":
            declared_rate = positive_int(rate if rate is not None else 1, "rate",
                                         min(self.rate_cap, self.host_rate_cap))
            command = ["bbot", "-t", target, "-m", "httpx", "-rf", "active", "safe",
                       "--no-deps", "--json", "-y", "-c",
                       "web.spider_distance=0", "web.http_max_redirects=0",
                       "modules.httpx.threads=1", "modules.httpx.in_scope_only=true",
                       "modules.httpx.max_response_size=1048576",
                       "scope.search_distance=0",
                       "speculate=false", "excavate=false"]
        else:
            raise Rejected("BBOT profile must be passive-subdomains or active-http")
        if strict:
            command.append("--strict-scope")
        excluded = bbot_integration.KEYLESS_THROTTLED if skip_keyless else ()
        if excluded:
            command.extend(["-em", *excluded])
        job = Job(uuid.uuid4().hex[:12], "bbot", target, command,
                  options={"timeout": timeout, "profile": profile,
                           "keep_raw": keep_raw, "skip_keyless": skip_keyless,
                           **({"rate": declared_rate} if declared_rate else {})},
                  rate=declared_rate)
        if keep_raw:
            try:
                job.raw_output = str(bbot_integration.output_path(job.id))
            except OSError as exc:
                raise Rejected(f"cannot prepare the BBOT raw output root: {exc}") from exc
        self._insert_job(job)
        self.event("queued", job=job.id, tool="bbot", target=target, profile=profile,
                   keep_raw=keep_raw, excluded_modules=list(excluded))
        job.task = asyncio.create_task(self._run_bbot(job, timeout))
        return job.view()

    async def _run_bbot(self, job: Job, timeout: int):
        try:
            if shutil.which("bbot") is None:
                raise FileNotFoundError("bbot")
            with tempfile.TemporaryDirectory(prefix="warden-bbot-", dir="/dev/shm") as temp:
                output_dir = temp
                if job.options.get("keep_raw"):
                    from .integrations import bbot as bbot_integration

                    output_dir = str(bbot_integration.output_root())
                command = [*job.command, "-n", f"warden_{job.id}", "-o", output_dir]
                env = os.environ.copy()
                env.update(HOME=temp, XDG_CACHE_HOME=temp, TMPDIR=temp)
                if job.rate:
                    from .meter import RequestMeter

                    job.meter = RequestMeter(self.request_governor, self.scope, job.rate,
                                             lambda kind, **data: self._meter_event(job, kind, **data),
                                             seed_url=job.target if "://" in job.target else "https://" + job.target)
                    job.meter_url = await job.meter.start()
                    job.proxy_route = "metered/native"
                    env.update(job.meter.environment())
                    httpx_binary = shutil.which("httpx")
                    if httpx_binary is None:
                        raise Rejected("BBOT active profile requires a native httpx binary")
                    # BBOT prepends its own tools directory ahead of its venv,
                    # whose `httpx` entry point is the unrelated Python CLI.
                    wrapper_dir = Path(temp) / ".bbot" / "tools"
                    wrapper_dir.mkdir(mode=0o700, parents=True)
                    wrapper = wrapper_dir / "httpx"
                    wrapper.write_text("#!/bin/sh\nexec " + shlex.quote(httpx_binary) +
                                       f' -rl {job.rate} -proxy {shlex.quote(job.meter_url)} "$@"\n')
                    wrapper.chmod(0o700)
                    env["PATH"] = str(wrapper_dir) + os.pathsep + env.get("PATH", "")
                # BBOT 2.7.1 exits after initializing a fresh HOME. Prime that
                # home before the actual scan so an empty init is not success.
                warmup = await asyncio.create_subprocess_exec(
                    "bbot", "--help", stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
                    env=env, start_new_session=True)
                try:
                    warmup_code = await asyncio.wait_for(warmup.wait(), 20)
                except BaseException:
                    if warmup.returncode is None:
                        try:
                            os.killpg(warmup.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        await warmup.wait()
                    raise
                if warmup_code != 0:
                    raise Rejected("BBOT initialization failed")
                async with self.slot(job.rate, host_of(job.target)):
                    job.state, job.started, job.attempts = "running", time.time(), 1
                    self.event("running", job=job.id, attempt=1)
                    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                        *command, stdin=asyncio.subprocess.DEVNULL,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                        start_new_session=True, limit=1_000_000, env=env))
                    try:
                        job.process = await asyncio.shield(spawn)
                    except asyncio.CancelledError:
                        job.process = await spawn
                        await self._terminate(job)
                        raise

                    self._process_started(job)

                    async def consume(stream, is_error):
                        while line := await stream.readline():
                            if not await self._admit_output_line(job):
                                break
                            value = line.decode("utf-8", "replace").rstrip()
                            if is_error:
                                job.stderr.append(value[:20000])
                            else:
                                self._candidate(job, value)
                                self.event("output", job=job.id, line=value[:1000])

                    readers = [asyncio.create_task(consume(job.process.stdout, False)),
                               asyncio.create_task(consume(job.process.stderr, True))]
                    try:
                        await asyncio.wait_for(asyncio.gather(job.process.wait(), *readers), timeout)
                        job.returncode = job.process.returncode
                    except BaseException:
                        await self._terminate(job)
                        raise
                    finally:
                        for reader in readers:
                            if not reader.done():
                                reader.cancel()
                        await asyncio.gather(*readers, return_exceptions=True)
            if job.output_capped:
                job.state = "succeeded"
            else:
                job.state = "succeeded" if job.returncode == 0 else "failed"
            if job.rate_limit_hits:
                job.state = "failed"
            if job.state == "failed":
                job.reason = self._diagnose(job)
                job.cause = self._classify(job)
                job.remediation = REMEDIATIONS[job.cause]
        except asyncio.CancelledError:
            job.state, job.reason = "killed", "cancelled by user"
            await self._terminate(job)
        except FileNotFoundError:
            job.state, job.reason = "failed", "BBOT executable is missing"
            job.cause, job.remediation = "missing", REMEDIATIONS["missing"]
        except TimeoutError:
            job.state, job.reason = "failed", "BBOT wall clock timeout"
            job.cause, job.remediation = "timeout", REMEDIATIONS["timeout"]
        except Exception as exc:  # noqa: BLE001 - BBOT subprocess is isolated
            job.state, job.reason = "failed", f"BBOT runner error: {type(exc).__name__}: {exc}"
            job.cause, job.remediation = "runner", REMEDIATIONS["runner"]
        finally:
            await self._cleanup_job(job)
            job.ended = time.time()
            self._checkpoint_job_finished(job)
            self.record_tool_coverage(job)
            await self._finalize_bbot_raw(job)
            self.event(job.state, job=job.id, reason=job.reason)
            if job.state == "succeeded" and not self.closing:
                try:
                    self.osint.feed_job(job)
                except Exception as exc:  # noqa: BLE001 - OSINT must not affect job state
                    self.event("osint_feed_failed", job=job.id,
                               reason=f"{type(exc).__name__}: {exc}"[:300])
            proxy = job.options.get("proxy")
            if job.options.get("rotate_ip") and isinstance(proxy, str):
                self.rotator.report(proxy, job.state == "succeeded")

    async def _finalize_bbot_raw(self, job: Job) -> None:
        """Keep a keep-raw launch's scan directory unless it holds no files.

        A run can fail before BBOT writes ``output.json`` while still leaving
        presets and logs behind; those artifacts are kept and reported, so only
        a directory with no files at all is removed.  ``raw_output`` stays the
        NDJSON path, so it is cleared when that file is missing; the retained
        directory is reported in the activity event instead.
        """
        if not job.options.get("keep_raw"):
            return
        from .integrations import bbot as bbot_integration

        if not job.raw_output:
            return
        output = Path(job.raw_output)
        kept, size, missing_output = output, None, False
        try:
            size = output.stat().st_size if output.is_file() else None
        except OSError:
            size = None
        if size is None:
            directory = output.parent
            if not bbot_integration.has_files(directory):
                shutil.rmtree(directory, ignore_errors=True)
                job.raw_output = None
                return
            kept, missing_output = directory, True
            job.raw_output = None
            size = bbot_integration.directory_bytes(directory)
        protected = {other.id for other in self.jobs.values()
                     if other.id != job.id and other.state in {"queued", "running"}}
        try:
            pruned = await asyncio.to_thread(bbot_integration.prune, protect=protected)
        except OSError as exc:
            pruned = {"removed": 0, "kept": 1, "error": f"{type(exc).__name__}: {exc}"[:200]}
        event = {"job": job.id, "path": str(kept), "bytes": size,
                 "pruned": pruned.get("removed", 0), "retained": pruned.get("kept", 0)}
        if missing_output:
            event["output_missing"] = True
        if pruned.get("error"):
            event["error"] = pruned["error"]
        self.event("bbot_raw_kept", **event)

    async def prune_bbot_raw(self) -> dict:
        """Apply raw NDJSON retention now, sparing runs that are still active."""
        from .integrations import bbot as bbot_integration

        protected = {job.id for job in self.jobs.values() if job.state in {"queued", "running"}}
        result = await asyncio.to_thread(bbot_integration.prune, protect=protected)
        self.event("bbot_raw_pruned", removed=result["removed"], retained=result["kept"],
                   bytes=result["bytes"], root=result["root"])
        return result

    async def save_async(self, path: str, force: bool = False) -> dict:
        from .persistence import write

        return await write(self, "save", path, force)

    async def export_async(self, path: str, format_name: str, kind: str | None = None,
                           params_only: bool = False, job: str | None = None, run: str | None = None) -> dict:
        from .persistence import write

        return await write(self, "export", path, format_name, kind, params_only, job, run)

    async def session_import(self, path: str) -> dict:
        """Reopen an archived results session in this live workspace.

        The archive is the daemon's own results database. Candidates stream in
        batches so a large session never materializes as one list; the archived
        OSINT records are merged once the candidate rows have landed. Reopening
        replaces the live candidate log, so importing the same archive twice is
        idempotent instead of doubling every row.
        """
        if not self.authorized or self.closing:
            raise Rejected("authorization gate is closed or daemon is shutting down")
        if not isinstance(path, str) or not path.strip():
            raise Rejected("session archive path is required")
        from .store import archive

        resolved = await asyncio.to_thread(archive.open_archive, path)
        if self.jobs:
            raise Rejected("cannot reopen a session while jobs exist; start a new session first")
        added = {"candidates": 0, "osint": 0, "osint_hosts": 0}
        stats: dict = {}
        # Hold the archive writer: a snapshot of a half-imported store would
        # checkpoint thousands of rows into the results database.
        self._archive_dirty = False
        # Reopening is a replace, not a merge: a second import of the same
        # archive must leave the same number of candidates behind. A prune
        # record from the previous log no longer describes any imported row.
        self.candidates = []
        self._last_auto_prune = None
        self._candidate_store.delete_meta("last_auto_prune")

        def load_candidates():
            batch = []
            for row in archive.stream_candidates(resolved, self.scope, stats=stats):
                batch.append(row)
                if len(batch) >= archive.BATCH:
                    self.candidates.extend(batch)
                    added["candidates"] += len(batch)
                    batch.clear()
            if batch:
                self.candidates.extend(batch)
                added["candidates"] += len(batch)

        try:
            await asyncio.to_thread(load_candidates)
            records = await asyncio.to_thread(archive.read_osint, resolved, self.scope, stats=stats)
            hosts = await asyncio.to_thread(archive.read_osint_hosts, resolved, self.scope,
                                            stats=stats)
            added["osint"] = self.osint.restore(records, hosts=hosts)
            added["osint_hosts"] = len(hosts)
        finally:
            # A failed import still leaves a partial log that must be archived.
            self._archive_dirty = True
        self._invalidate_surface()
        self.event("session_imported", archive=str(resolved),
                   candidates=added["candidates"], osint=added["osint"],
                   osint_hosts=added["osint_hosts"])
        return {"path": str(resolved), "candidates": added["candidates"],
                "osint": added["osint"], "osint_hosts": added["osint_hosts"],
                "candidates_total": len(self.candidates),
                "osint_total": len(self.osint.records),
                "skipped": stats.get("skipped", 0),
                "truncated": bool(stats.get("truncated"))}

    async def restore_async(self, path: str, dry_run: bool = False) -> dict:
        """Merge an explicitly saved snapshot into this daemon.

        The snapshot is read and verified off the event loop. Its own scope
        rules, monitors, runs, keys and events are never imported; every kept
        row must match the running daemon's current scope.
        """
        if not self.authorized:
            raise Rejected("authorization gate is closed")
        if type(dry_run) is not bool:
            raise Rejected("dry run must be true or false")
        if self.closing:
            raise Rejected("daemon is closing")
        from .store.restore import read_snapshot

        parsed = await asyncio.to_thread(read_snapshot, path, self.scope)
        return self._apply_restore(parsed, dry_run)

    @staticmethod
    def _restore_candidate_key(candidate: dict) -> tuple:
        """Exact restore identity for non-findings, including kind and raw."""
        raw = candidate.get("raw") or ""
        return (candidate.get("tool"), candidate.get("profile", "unauth"),
                candidate.get("kind"), candidate.get("value"),
                hashlib.sha256(raw.encode()).hexdigest())

    def _restore_candidate_surface(self, candidate: dict) -> None:
        kind, value = candidate["kind"], candidate["value"]
        if kind == "service":
            self.services.add(value)
            self.assets.add(host_of(value))
        elif value.startswith(("http://", "https://")):
            self.endpoints.add(value)
            self.assets.add(host_of(value))
            for name, _ in parse_qsl(urlsplit(value).query, keep_blank_values=True):
                self.parameters.add((value, name))
        elif kind == "asset":
            self.assets.add(value.lower())

    def _apply_restore(self, parsed: dict, dry_run: bool) -> dict:
        added = {name: 0 for name in
                 ("jobs", "candidates", "assets", "endpoints", "parameters", "services")}
        skipped = {**parsed["skipped"], "duplicate": 0, "capacity": 0}
        snapshot_sha = parsed.get("sha256", "")
        restored_at = time.time()
        provenance = {"origin": "restored", "snapshot_sha256": snapshot_sha,
                      "snapshot_path": parsed["path"], "restored_at": restored_at}
        jobs_remaining = (None if not self.state_limits["jobs"]
                          else self.state_limits["jobs"] - len(self.jobs))
        for row in parsed["jobs"]:
            identity = row["id"]
            if identity in self.jobs:
                continue
            if jobs_remaining is not None and added["jobs"] >= jobs_remaining:
                skipped["capacity"] += 1
                continue
            added["jobs"] += 1
            if dry_run:
                continue
            job = Job(identity, row["tool"], row["target"], [],
                      profile=row["profile"], state=row["state"], started=row["started"],
                      ended=row["ended"], last_output=row["last_output"],
                      returncode=row["returncode"], lines=row["lines"], candidates=0,
                      dropped=row["dropped"], attempts=row["attempts"],
                      rss_bytes=row["rss_bytes"], cpu_seconds=row["cpu_seconds"],
                      reason=row["reason"], cause=row["cause"],
                      remediation=row["remediation"], requests_sent=row["requests_sent"],
                      rate=row["rate"])
            job.native_mode = self.native_mode
            self.jobs[identity] = job

        for name in ("assets", "endpoints", "services"):
            incoming = set(parsed[name])
            target = getattr(self, name)
            added[name] = len(incoming - target)
            if not dry_run:
                target.update(incoming)
        incoming = {tuple(pair) for pair in parsed["parameters"]}
        added["parameters"] = len(incoming - self.parameters)
        if not dry_run:
            self.parameters.update(incoming)

        candidates_remaining = (None if self.max_candidates is None
                                else self.max_candidates - len(self.candidates))
        seen_findings = set()
        seen_restore = {self._restore_candidate_key(candidate) for candidate in self.candidates}
        merged = 0
        for candidate in parsed["candidates"]:
            finding = candidate["kind"] == "finding_candidate"
            if finding:
                self._prepare_finding(candidate, provenance=provenance)
                marker = candidate["finding_id"]
                anchor = self._finding_anchor(candidate)
                if marker in seen_findings or anchor is not None:
                    skipped["duplicate"] += 1
                    if not dry_run and anchor is not None:
                        if self._record_restore_observation(anchor, candidate, parsed):
                            merged += 1
                    continue
            else:
                marker = self._restore_candidate_key(candidate)
                if marker in seen_restore:
                    skipped["duplicate"] += 1
                    continue
            if (candidates_remaining is not None
                    and added["candidates"] >= candidates_remaining):
                skipped["capacity"] += 1
                continue
            if finding:
                seen_findings.add(marker)
            else:
                seen_restore.add(marker)
            added["candidates"] += 1
            if dry_run:
                continue
            self.candidates.append(candidate)
            job = self.jobs.get(candidate["job"])
            if job is not None:
                job.candidates += 1
            if finding:
                self._register_finding(candidate)
                self.candidates.persist(candidate)
            else:
                key = self._candidate_key(candidate["tool"], candidate.get("profile", "unauth"),
                                          candidate["value"])
                self.candidate_index[key] = candidate
                self.seen_candidates.add(key)
            self._restore_candidate_surface(candidate)

        if not dry_run and (any(added.values()) or merged):
            self._archive_dirty = True
            self._invalidate_surface()
            self.event("restore", path=parsed["path"], snapshot_sha256=snapshot_sha,
                       merged=merged, **added)
        return {"path": parsed["path"], "dry_run": dry_run, "restored": added,
                "skipped": skipped, "merged": merged,
                "truncated": parsed.get("truncated", False),
                "candidates_total": len(self.candidates) + (added["candidates"] if dry_run else 0),
                "jobs_total": len(self.jobs) + (added["jobs"] if dry_run else 0)}

    def save(self, path: str, force: bool = False) -> dict:
        if type(force) is not bool:
            raise Rejected("force must be true or false")
        from .store.model import open_database

        db, write_path, destination = open_database(path, force)
        try:
            db.executescript(SCHEMA)
            db.execute(TOOL_COVERAGE_SCHEMA)
            db.executemany("INSERT INTO targets VALUES(?)", [(str(rule),) for rule in self.scope.rules])
            db.executemany("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
                (j.id, j.tool, j.target, j.profile, j.state, j.started, j.ended, j.last_output,
                 j.returncode, j.lines, j.candidates, j.dropped, j.attempts,
                 j.rss_bytes, j.cpu_seconds, j.reason, j.cause, j.remediation)
                for j in self.jobs.values()])
            db.executemany("INSERT INTO job_metrics VALUES(?,?,?,?,?,?)", [
                (job.id, job.view()["requests_sent"], job.progress_current, job.progress_total,
                 job.proxy_route, job.rate) for job in self.jobs.values()])
            db.executemany("INSERT INTO http_evidence VALUES(?,?,?,?,?,?)", [
                (record["id"], record["job"], record["url"], record["method"], record["status"], json.dumps(record))
                for record in self.evidence.records.values()])
            db.executemany("INSERT INTO job_context VALUES(?,?,?)", [
                (job.id, "source" if job.options.get("source_job") else "target",
                 json.dumps({**{key: job.options[key] for key in
                             ("source_id", "source_root", "snapshot_sha256", "capture_evidence") if key in job.options},
                     **({'custom_tool': job.adapter.definition, 'report': self.tool_reports.saved(job.id)}
                        if hasattr(job.adapter, 'definition') else {})}))
                for job in self.jobs.values()])
            # Stream rows from the candidate log into the snapshot instead of
            # materialising one tuple per result in memory.
            db.executemany("INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?)", (
                (c["job"], c["tool"], c.get("profile", "unauth"), c["kind"], c["value"],
                 c["raw"], json.dumps(c.get("anomalies", [])), int(c["verified"]), c.get("proof"),
                 json.dumps(c.get("evidence", {})))
                for c in self.candidates))
            db.executemany("INSERT INTO assets VALUES(?)",
                           ((value,) for value in self.assets))
            db.executemany("INSERT INTO endpoints VALUES(?)",
                           ((value,) for value in self.endpoints))
            db.executemany("INSERT INTO parameters VALUES(?,?)", iter(self.parameters))
            db.executemany("INSERT INTO services VALUES(?)",
                           ((value,) for value in self.services))
            db.executemany("INSERT INTO events VALUES(?,?,?,?)", [(e["seq"], e["time"], e["kind"], json.dumps(e)) for e in self.events])
            db.executemany("INSERT INTO categories VALUES(?,?,?,?,?,?)", [(c.number, c.label, c.severity, c.first_line, c.last_line, c.title) for c in self.coverage.categories])
            db.executemany("INSERT INTO coverage VALUES(?,?,?,?,?)", [(r["target"], r["number"], r["status"], r["note"], r["updated"]) for r in self.coverage.records.values()])
            db.executemany("INSERT INTO tool_health VALUES(?,?,?,?,?)", [
                (tool, host, cause, count, int(count >= remediate.CIRCUIT_THRESHOLD))
                for (tool, host, cause), count in self.failures.items()])
            db.executemany("INSERT INTO tool_coverage VALUES(?,?,?,?,?,?,?,?,?)", [
                (r["target"], r["tool"], r["profile"], r["mode"], r["status"], r["job"], r["updated"],
                 r["candidates"], r["dropped"]) for r in self.tool_coverage.values()])
            db.executemany("INSERT INTO monitors VALUES(?,?,?,?,?,?,?,?)", [(m["id"], m["tool"], m["target"], json.dumps(m["options"]), m["interval"], m["state"], m["last_job"], json.dumps(m["last_diff"])) for m in self.monitors.values()])
            db.executemany("INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?)", [
                (r["id"], r["state"], r["started"], r["ended"], r.get("recipe"),
                 r.get("target"), r.get("max_hosts"), json.dumps(r.get("summary")),
                 json.dumps(r["nodes"])) for r in self.runs.values()])
            db.commit()
            db.close()
            db = None
            if force:
                os.replace(write_path, destination)
        except BaseException:
            if db is not None:
                db.close()
            write_path.unlink(missing_ok=True)
            raise
        finally:
            if db is not None:
                db.close()
        return {"path": str(destination), "jobs": len(self.jobs), "candidates": len(self.candidates), "dropped": self.dropped}

    def export(self, path: str, format_name: str, kind: str | None = None,
               params_only: bool = False, job: str | None = None, run: str | None = None) -> dict:
        if format_name not in {"ndjson", "csv", "markdown", "html", "sarif"}:
            raise Rejected("export format must be ndjson, csv, markdown, html or sarif")
        pool = self._filtered_candidates(kind, params_only, job, run)
        requested = Path(path).expanduser()
        # Same policy as a database save: a symlink is never followed, so an export
        # cannot be redirected to a different destination by a pre-planted link.
        if requested.is_symlink():
            raise Rejected("export destination must not be a symlink")
        destination = requested.resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise Rejected("export destination already exists") from exc
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as output:
                if format_name == "ndjson":
                    for _index, candidate in pool:
                        output.write(json.dumps(candidate, ensure_ascii=False) + "\n")
                elif format_name == "csv":
                    writer = csv.writer(output)
                    writer.writerow(["job", "tool", "profile", "kind", "value", "anomalies", "verified", "proof"])
                    for _index, candidate in pool:
                        value = candidate["value"]
                        if value.lstrip().startswith(("=", "+", "-", "@")):
                            value = "'" + value
                        proof = candidate.get("proof") or ""
                        if proof.lstrip().startswith(("=", "+", "-", "@")):
                            proof = "'" + proof
                        writer.writerow([candidate["job"], candidate["tool"], candidate.get("profile", "unauth"), candidate["kind"],
                                         value, ",".join(candidate.get("anomalies", [])),
                                         str(bool(candidate["verified"])).lower(), proof])
                elif format_name == "markdown":
                    output.write("# Warden candidate export\n\nAll entries require manual verification.\n\n")
                    output.write("| Tool | Profile | Kind | Candidate | SSWLR | Verified |\n|---|---|---|---|---|---|\n")
                    for _index, candidate in pool:
                        value = html.escape(candidate["value"]).replace("|", "\\|").replace("\n", " ")
                        anomaly_text = ", ".join(candidate.get("anomalies", []))
                        output.write(f"| {candidate['tool']} | {candidate.get('profile', 'unauth')} | {candidate['kind']} | {value} | {anomaly_text} | {candidate['verified']} |\n")
                elif format_name == "sarif":
                    _write_sarif(output, pool, kind, params_only, job, run)
                else:
                    _write_html(output, pool, self, kind, params_only, job, run)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        return {"path": str(destination), "format": format_name,
                "candidates": len(pool), "dropped": self.dropped,
                "filters": {"kind": kind, "params_only": params_only, "job": job,
                            **({'run': run} if run is not None else {})}}


def _write_sarif(output, pool, kind, params_only, job, run) -> None:
    """Write SARIF 2.1.0 without promoting candidates to findings.

    Results are informational notes, not scanner findings. The stable partial
    fingerprint lets an external viewer correlate repeat sightings without
    changing the manual-verification contract.
    """
    rule_kinds = ("asset", "endpoint", "service", "finding_candidate")
    rules = [{"id": f"warden/{name}",
              "name": f"Warden{name.replace('_', ' ').title().replace(' ', '')}",
              "shortDescription": {"text": f"Warden {name.replace('_', ' ')} candidate"},
              "fullDescription": {"text": "Tool-observed candidate. Manual verification is required "
                                            "before treating this as a finding."},
              "defaultConfiguration": {"level": "note"}}
             for name in rule_kinds]
    results = []
    for index, candidate in pool:
        value = str(candidate.get("value", ""))
        tool = str(candidate.get("tool", ""))
        kind_name = str(candidate.get("kind", ""))
        message = f"{tool} observed {kind_name}: {value}. Manual verification is required."
        result = {"ruleId": f"warden/{kind_name}", "level": "note",
                  "message": {"text": message},
                  "partialFingerprints": {"wardenIdentity/v1": hashlib.sha256(
                      f"{kind_name}\0{value}".encode()).hexdigest()},
                  "properties": {"candidate_index": index, "tool": tool,
                                 "profile": candidate.get("profile", "unauth"),
                                 "kind": kind_name, "verified": bool(candidate.get("verified")),
                                 "proof": candidate.get("proof"), "job": candidate.get("job"),
                                 "signals": candidate.get("anomalies", [])}}
        if candidate.get("job") is None and run is not None:
            result["properties"]["run"] = run
        if value.startswith(("http://", "https://")) and not any(
                character.isspace() or ord(character) < 32 for character in value):
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": value}}}]
        results.append(result)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Warden", "rules": rules}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}],
            "results": results,
            "properties": {"filters": {"kind": kind, "params_only": params_only,
                                         "job": job, "run": run},
                           "manual_verification_required": True},
        }],
    }
    json.dump(document, output, ensure_ascii=False, indent=2)
    output.write("\n")


def _write_html(output, pool, controller, kind, params_only, job, run) -> None:
    """Write a self-contained HTML report with no scripts or external assets."""
    generated = time.strftime("%Y-%m-%d %H:%M:%S")
    rules = ", ".join(str(rule) for rule in controller.scope.rules) or "unrestricted"
    filters = {"kind": kind, "params_only": params_only, "job": job, "run": run}
    active = ", ".join(f"{key}={value}" for key, value in filters.items() if value not in (None, False)) or "none"
    rows = []
    verified = 0
    for index, candidate in pool:
        if candidate.get("verified"):
            verified += 1
        value = html.escape(str(candidate["value"]))
        proof = html.escape(str(candidate.get("proof") or ""))
        anomalies = html.escape(", ".join(candidate.get("anomalies", [])))
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"value\">{}</td>"
            "<td>{}</td><td>{}</td><td>{}</td></tr>".format(
                index, html.escape(str(candidate.get("tool", ""))),
                html.escape(str(candidate.get("profile", "unauth"))),
                html.escape(str(candidate.get("kind", ""))), value, anomalies,
                "yes" if candidate.get("verified") else "no", proof))
    css = (
        "body{margin:0;background:#f6f7f9;color:#1c2430;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}"
        "header{padding:28px 32px;background:#101820;color:#eef3f8}"
        "header h1{margin:0 0 6px;font-size:22px;letter-spacing:.04em}"
        "header p{margin:0;color:#9fb0c2;font-size:13px}"
        "main{padding:22px 32px;display:grid;gap:18px}"
        ".cards{display:flex;flex-wrap:wrap;gap:12px}"
        ".card{background:#fff;border:1px solid #dbe1e8;border-radius:8px;padding:12px 16px;min-width:120px}"
        ".card b{display:block;font-size:22px}.card span{color:#5d6b7a;font-size:12px}"
        "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dbe1e8;border-radius:8px;overflow:hidden}"
        "th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #edf0f4;vertical-align:top;font-size:13px}"
        "th{background:#f0f3f7;color:#48586a;text-transform:uppercase;font-size:11px;letter-spacing:.06em}"
        "td.value{word-break:break-all;font-family:ui-monospace,Menlo,Consolas,monospace}"
        "footer{padding:0 32px 28px;color:#5d6b7a;font-size:12px}"
        "tr:last-child td{border-bottom:0}"
    )
    output.write(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>Warden candidate report</title><style>" + css + "</style></head><body>"
        "<header><h1>Warden candidate report</h1>"
        f"<p>Generated {html.escape(generated)}. Scope: {html.escape(rules)}. "
        "Candidates require manual verification.</p></header><main>"
        "<div class=\"cards\">"
        f"<div class=\"card\"><b>{len(pool)}</b><span>candidates</span></div>"
        f"<div class=\"card\"><b>{verified}</b><span>operator verified</span></div>"
        f"<div class=\"card\"><b>{controller.dropped}</b><span>dropped</span></div>"
        f"<div class=\"card\"><b>{len(controller.jobs)}</b><span>jobs in snapshot</span></div>"
        "</div><p style=\"color:#5d6b7a;font-size:12px\">Filters: " + html.escape(active) + "</p>"
        "<table><thead><tr><th>#</th><th>tool</th><th>profile</th><th>kind</th><th>candidate</th>"
        "<th>signals</th><th>verified</th><th>proof</th></tr></thead><tbody>"
        + ("".join(rows) or "<tr><td colspan=\"8\">No candidates match these filters.</td></tr>")
        + "</tbody></table></main><footer>Warden never promotes tool output to a verified finding "
        "automatically. This report contains no scripts and no external resources.</footer>"
        "</body></html>\n")
