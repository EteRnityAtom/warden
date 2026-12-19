"""Surface inventory building and cached snapshot projection.

The controller owns the candidate log and OSINT host state. This module turns
that state into the host, domain, endpoint, service and technology views shown
by the console, and caches the expensive full walk.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import Rejected

LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class _SurfaceTechnology:
    """One fingerprint in a cached surface snapshot."""

    name: str
    version: str
    source: str
    url: str

    def as_response(self) -> dict:
        return {"name": self.name, "version": self.version,
                "source": self.source, "url": self.url}


@dataclass(slots=True)
class _SurfaceSubdomain:
    """One strict child host in a cached surface snapshot."""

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
    """Bounded per-host accumulator for one surface build."""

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
    first_seen: float | None = None
    last_seen: float | None = None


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
    """One host's fingerprints as compact records, sorted and capped."""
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
        record = {}
    evidence = candidate.get("evidence")
    stored = evidence.get("record") if isinstance(evidence, dict) else None
    if not isinstance(stored, dict):
        stored = {}

    def pick(name):
        value = record.get(name)
        return value if value is not None else stored.get(name)

    size = pick("content_length")
    if isinstance(size, str) and size.isdigit():
        size = int(size)
    size = size if type(size) is int and size >= 0 else None
    status = pick("status_code")
    if status is None:
        status = pick("status")
    if isinstance(status, str) and status.isdigit():
        status = int(status)
    status = status if type(status) is int and 200 <= status <= 500 else None
    return status, size


def _candidate_seen_times(candidate: dict, jobs: dict) -> tuple[float | None, float | None]:
    """First and last time a candidate was seen from its jobs and observations."""
    values: list[float] = []
    for key in ("first_seen", "last_seen"):
        amount = candidate.get(key)
        if isinstance(amount, (int, float)) and not isinstance(amount, bool) and amount > 0:
            values.append(float(amount))
    observations = candidate.get("observations")
    if isinstance(observations, list):
        for row in observations:
            if not isinstance(row, dict):
                continue
            amount = row.get("time")
            if isinstance(amount, (int, float)) and not isinstance(amount, bool) and amount > 0:
                values.append(float(amount))
    job = jobs.get(candidate.get("job")) if isinstance(candidate.get("job"), str) else None
    if job is not None:
        for amount in (job.started, job.ended):
            if isinstance(amount, (int, float)) and not isinstance(amount, bool) and amount > 0:
                values.append(float(amount))
    return (min(values), max(values)) if values else (None, None)


def _surface_naabu_port(candidate: dict, jobs: dict) -> dict | None:
    """One open-port row from a stored Naabu service candidate."""
    if candidate.get("tool") != "naabu" or candidate.get("kind") != "service":
        return None
    value = candidate.get("value")
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit("//" + value)
        host = parsed.hostname
        port = parsed.port
    except (ValueError, UnicodeError):
        return None
    if not host or type(port) is not int or not 1 <= port <= 65535:
        return None
    host = host.lower().rstrip(".")
    record = {}
    evidence = candidate.get("evidence")
    if isinstance(evidence, dict) and isinstance(evidence.get("record"), dict):
        record = evidence["record"]
    else:
        raw = candidate.get("raw")
        if isinstance(raw, str):
            try:
                decoded = json.loads(raw)
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, dict):
                record = decoded
    protocol = record.get("protocol")
    protocol = (protocol.strip().lower()
                if isinstance(protocol, str) and protocol.strip() else "tcp")
    state = record.get("state")
    state = (state.strip().lower()
             if isinstance(state, str) and state.strip() else "open")
    service_name = version = ""
    service_value = record.get("service")
    if isinstance(service_value, dict):
        service_name = str(service_value.get("name") or service_value.get("product")
                           or service_value.get("service") or "").strip()
        version = str(service_value.get("version")
                      or service_value.get("product_version") or "").strip()
    elif isinstance(service_value, str):
        service_name = service_value.strip()
    if not service_name:
        for key in ("service_name", "service"):
            item = record.get(key)
            if isinstance(item, str) and item.strip():
                service_name = item.strip()
                break
    if not version:
        for key in ("service_version", "version", "product_version"):
            item = record.get(key)
            if isinstance(item, str) and item.strip():
                version = item.strip()
                break
    row = {"host": host, "port": port, "protocol": protocol, "state": state,
           "service": service_name[:120], "version": version[:120]}
    ip = record.get("ip")
    if isinstance(ip, str) and ip.strip():
        row["ip"] = ip.strip()[:120]
    first_seen, last_seen = _candidate_seen_times(candidate, jobs)
    if first_seen is not None:
        row["first_seen"] = round(first_seen, 3)
    if last_seen is not None:
        row["last_seen"] = round(last_seen, 3)
    return row


def _surface_host_of(value: str) -> str | None:
    """Lower-case host a candidate value belongs to, or ``None`` without one."""
    from .core import network_of

    if network_of(value) is not None:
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


class SurfaceMixin:
    """Controller surface view and snapshot cache."""

    def surface_view(self, limit: int = 1000, search: str = "", *, _cache_all: bool = False,
                     endpoint_limit: int | None = None, endpoint_offset: int = 0,
                     endpoint_search: str = "", parameter_limit: int | None = None) -> dict:
        """Read-only host relationship summary built from candidates only."""
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise Rejected("surface limit must be from 1 to 10000")
        if not isinstance(search, str) or len(search) > 256:
            raise Rejected("surface search must be short text")
        if endpoint_limit is not None and (type(endpoint_limit) is not int
                                           or not 0 <= endpoint_limit <= 100_000):
            raise Rejected("surface endpoint_limit must be from 0 to 100000")
        if type(endpoint_offset) is not int or not 0 <= endpoint_offset <= 10_000_000:
            raise Rejected("surface endpoint_offset must be a nonnegative integer")
        if not isinstance(endpoint_search, str) or len(endpoint_search) > 256:
            raise Rejected("surface endpoint_search must be short text")
        if parameter_limit is not None and (type(parameter_limit) is not int
                                            or not 0 <= parameter_limit <= 1_000_000):
            raise Rejected("surface parameter_limit must be from 0 to 1000000")
        if endpoint_limit is None:
            endpoint_limit = limit
        if parameter_limit is None:
            parameter_limit = 0
        from .domains import registrable_domain
        from .tech import from_candidate as candidate_technologies
        from .triage import normalize, parameters

        hosts: dict[str, _SurfaceHost] = {}
        open_ports: dict[tuple[str, int, str], dict] = {}

        def host_entry(name: str) -> _SurfaceHost:
            row = hosts.get(name)
            if row is None:
                row = hosts[name] = _SurfaceHost(host=name)
            return row

        host_names: dict[str, str] = {}
        param_names: dict[str, str] = {}
        tech_text: dict[str, str] = {}
        tech_items: dict[tuple[str, str, str], dict] = {}
        endpoint_rows: dict[str, _SurfaceEndpoint] = {}
        parameter_index: dict[str, dict] = {}
        parameter_pairs: set[tuple[str, str]] = set()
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
                if candidate.get("tool") == "naabu":
                    port_row = _surface_naabu_port(candidate, self.jobs)
                    if port_row is not None:
                        port_key = (port_row["host"], port_row["port"],
                                    port_row["protocol"])
                        known = open_ports.get(port_key)
                        if known is None:
                            open_ports[port_key] = port_row
                        else:
                            for key in ("ip", "service", "version"):
                                if port_row.get(key) and not known.get(key):
                                    known[key] = port_row[key]
                            for key in ("first_seen", "last_seen"):
                                amount = port_row.get(key)
                                if amount is None:
                                    continue
                                current = known.get(key)
                                known[key] = (amount if current is None else
                                              min(current, amount) if key == "first_seen"
                                              else max(current, amount))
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
                            # Every URL-bearing candidate feeds the parameter
                            # index, not only endpoint rows: otherwise a name
                            # shown on a host row from a finding URL vanished
                            # from the Parameters page.
                            pair = (normalized, shared_name)
                            if pair not in parameter_pairs:
                                parameter_pairs.add(pair)
                                stat = parameter_index.get(shared_name)
                                if stat is None:
                                    stat = parameter_index[shared_name] = {
                                        "name": shared_name, "endpoints": 0,
                                        "hosts": set(), "examples": []}
                                stat["endpoints"] += 1
                                if len(stat["hosts"]) < 25:
                                    stat["hosts"].add(shared_host)
                                if len(stat["examples"]) < 3:
                                    stat["examples"].append(normalized)
                    if kind == "endpoint":
                        entry = endpoint_rows.get(normalized)
                        if entry is None:
                            entry = endpoint_rows[normalized] = _SurfaceEndpoint(host=shared_host)
                        first_seen, last_seen = _candidate_seen_times(candidate, self.jobs)
                        if first_seen is not None:
                            entry.first_seen = (first_seen if entry.first_seen is None
                                                else min(entry.first_seen, first_seen))
                        if last_seen is not None:
                            entry.last_seen = (last_seen if entry.last_seen is None
                                               else max(entry.last_seen, last_seen))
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
        osint_hosts = dict(getattr(getattr(self, "osint", None), "host_status", {}) or {})
        if isinstance(osint_hosts, dict):
            for name, code in osint_hosts.items():
                if (not isinstance(name, str) or not name or type(code) is not int
                        or not 200 <= code <= 500):
                    continue
                row = host_entry(name.lower().rstrip("."))
                row.status = _surface_preferred_status(row.status, code)

        ordered = sorted(hosts.items(),
                         key=lambda item: (-item[1].priority, -item[1].findings,
                                           -item[1].endpoints, item[0]))
        hosts_page = [row.as_response() for _name, row in ordered[:limit]]

        domains_by_name = {}
        subdomains = []
        hidden_subdomains = 0
        for name, row in ordered:
            domain = registrable_domain(name)
            if not domain:
                continue
            if row.status is None or not 200 <= row.status <= 500:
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
        def endpoint_active(entry: _SurfaceEndpoint) -> bool:
            return entry.status is not None and 200 <= entry.status <= 500

        params_cache = {key: parameters(key) for key in endpoint_rows}
        all_endpoint_keys = sorted(endpoint_rows,
                                   key=lambda key: (
                                       not endpoint_active(endpoint_rows[key]),
                                       0 if params_cache[key] else 1,
                                       (_surface_status_key(endpoint_rows[key].status)
                                        if endpoint_rows[key].status is not None else (9, 0)),
                                       endpoint_rows[key].host, key))
        endpoint_needle = endpoint_search.strip().casefold()
        if endpoint_needle:
            endpoint_keys = [
                key for key in all_endpoint_keys
                if endpoint_needle in key.casefold()
                or endpoint_needle in endpoint_rows[key].host.casefold()
                or any(endpoint_needle in name.casefold() for name in params_cache[key])]
        else:
            endpoint_keys = all_endpoint_keys
        endpoints_active = sum(1 for entry in endpoint_rows.values() if endpoint_active(entry))
        endpoints_active_with_params = sum(
            1 for key, entry in endpoint_rows.items()
            if endpoint_active(entry) and params_cache[key])
        active_examples: dict[str, list[str]] = {}
        for key in all_endpoint_keys:
            if not endpoint_active(endpoint_rows[key]):
                continue
            for name in params_cache[key]:
                shared_name = param_names.get(name)
                if shared_name is None or shared_name not in parameter_index:
                    continue
                bucket = active_examples.setdefault(shared_name, [])
                if len(bucket) < 3 and key not in bucket:
                    bucket.append(key)
        if endpoint_limit == 0:
            page_keys = endpoint_keys[endpoint_offset:]
            applied_limit = len(page_keys)
        else:
            page_keys = endpoint_keys[endpoint_offset:endpoint_offset + endpoint_limit]
            applied_limit = endpoint_limit
        endpoint_page = []
        for key in page_keys:
            entry = endpoint_rows[key]
            row = {"url": key, "host": entry.host,
                   "params": sorted(params_cache[key])[:20],
                   "technologies": _sorted_technologies(entry.technologies, 20)}
            if entry.size is not None:
                row["size"] = entry.size
            if entry.status is not None:
                row["status"] = entry.status
            if entry.first_seen is not None:
                row["first_seen"] = round(entry.first_seen, 3)
            if entry.last_seen is not None:
                row["last_seen"] = round(entry.last_seen, 3)
            endpoint_page.append(row)
        technology_rows = []
        for key in all_endpoint_keys:
            if len(technology_rows) >= 1000:
                break
            entry = endpoint_rows[key]
            for item in _sorted_technologies(entry.technologies, 20):
                technology_rows.append({"host": entry.host, "url": key,
                                        "status": entry.status, **item})
        parameter_rows = []
        for item in sorted(parameter_index.values(),
                           key=lambda row: (-row["endpoints"], row["name"].casefold())):
            examples = list(active_examples.get(item["name"], []))
            if len(examples) < 3:
                examples.extend(example for example in item["examples"]
                                if example not in examples)
            parameter_rows.append({
                "name": item["name"], "endpoints": item["endpoints"],
                "hosts": sorted(item["hosts"]), "examples": examples[:3]})
        parameters_total = len(parameter_rows)
        if parameter_limit:
            parameter_page = parameter_rows[:parameter_limit]
        else:
            parameter_page = parameter_rows
        open_port_rows = sorted(
            open_ports.values(),
            key=lambda item: (item["host"], item["port"], item["protocol"]))
        open_ports_page = open_port_rows[:1000]
        return {"total": len(hosts), "truncated": len(hosts) > limit,
                "hosts": hosts_page, "endpoints": endpoint_page,
                "endpoints_total": len(endpoint_rows),
                "endpoints_active": endpoints_active,
                "endpoints_active_with_params": endpoints_active_with_params,
                "endpoints_matched": len(endpoint_keys),
                "endpoints_offset": endpoint_offset,
                "endpoints_limit": applied_limit,
                "endpoints_truncated": endpoint_offset + len(page_keys) < len(endpoint_keys),
                "parameters": parameter_page,
                "parameters_total": parameters_total,
                "parameters_truncated": parameters_total > len(parameter_page),
                "open_ports": open_ports_page,
                "open_ports_total": len(open_port_rows),
                "open_ports_truncated": len(open_port_rows) > len(open_ports_page),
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
        """Attach snapshot age so a client can show live rows or a countdown."""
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
            "endpoints": [], "endpoints_total": 0, "endpoints_active": 0,
            "endpoints_active_with_params": 0,
            "endpoints_matched": 0, "endpoints_offset": 0, "endpoints_limit": 0,
            "endpoints_truncated": False,
            "parameters": [], "parameters_total": 0, "parameters_truncated": False,
            "technologies": [], "technologies_total": 0, "technologies_truncated": False,
            "domains": [], "domains_total": 0, "domains_truncated": False,
            "open_ports": [], "open_ports_total": 0, "open_ports_truncated": False,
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
    def _surface_for_limit(surface: dict, limit: int, search: str = "", *,
                           endpoint_limit: int = 1000, endpoint_offset: int = 0,
                           endpoint_search: str = "", parameter_limit: int = 0) -> dict:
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
        endpoints = list(surface.get("endpoints") or [])
        endpoint_needle = endpoint_search.strip().casefold()
        if endpoint_needle:
            endpoints = [
                row for row in endpoints if isinstance(row, dict)
                and (endpoint_needle in str(row.get("url", "")).casefold()
                     or endpoint_needle in str(row.get("host", "")).casefold()
                     or any(endpoint_needle in str(name).casefold()
                            for name in row.get("params") or ()))]
        endpoint_total = int(surface.get("endpoints_total") or len(endpoints))
        endpoint_page = (endpoints[endpoint_offset:endpoint_offset + endpoint_limit]
                         if endpoint_limit else endpoints[endpoint_offset:])
        parameters = list(surface.get("parameters") or [])
        parameter_total = int(surface.get("parameters_total") or len(parameters))
        if parameter_limit:
            parameters = parameters[:parameter_limit]
        return {
            **surface,
            "hosts": list(surface.get("hosts") or [])[:limit],
            "endpoints": endpoint_page,
            "endpoints_total": endpoint_total,
            "endpoints_active": int(surface.get("endpoints_active") or 0),
            "endpoints_matched": len(endpoints),
            "endpoints_offset": endpoint_offset,
            "endpoints_limit": endpoint_limit,
            "endpoints_truncated": endpoint_offset + len(endpoint_page) < len(endpoints),
            "parameters": parameters,
            "parameters_total": parameter_total,
            "parameters_truncated": parameter_total > len(parameters),
            "subdomains": [row.as_response() for row in matched[:limit]],
            "subdomains_matched": matched_count,
            "subdomains_truncated": (len(matched) > limit if needle else total > limit),
            "truncated": int(surface.get("total") or 0) > limit,
        }

    def surface_snapshot(self, limit: int = 1000, search: str = "", *,
                         max_age: float = 60.0, background: bool = False,
                         refresh: bool = False, endpoint_limit: int = 200,
                         endpoint_offset: int = 0, endpoint_search: str = "",
                         parameter_limit: int = 0) -> dict:
        """Return a cached surface view, rebuilding it at most every ``max_age``."""
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise Rejected("surface limit must be from 1 to 10000")
        if not isinstance(search, str) or len(search) > 256:
            raise Rejected("surface search must be short text")
        if type(endpoint_limit) is not int or not 1 <= endpoint_limit <= 10_000:
            raise Rejected("surface endpoint_limit must be from 1 to 10000")
        if type(endpoint_offset) is not int or not 0 <= endpoint_offset <= 10_000_000:
            raise Rejected("surface endpoint_offset must be a nonnegative integer")
        if not isinstance(endpoint_search, str) or len(endpoint_search) > 256:
            raise Rejected("surface endpoint_search must be short text")
        if type(parameter_limit) is not int or not 0 <= parameter_limit <= 1_000_000:
            raise Rejected("surface parameter_limit must be from 0 to 1000000")
        cache_limit = 10_000
        key = ("surface",)
        version = self.candidates_version
        now = time.monotonic()
        with self._surface_lock:
            entry = self._surface_cache.get(key)
            fresh_age = entry is not None and now - entry[1] < max_age
            changed_recent = entry is not None and entry[0] != version and now - entry[1] < 2.0
            if entry is not None and not refresh and fresh_age and (entry[0] == version or changed_recent):
                result = self._surface_for_limit(
                    entry[2], limit, search, endpoint_limit=endpoint_limit,
                    endpoint_offset=endpoint_offset, endpoint_search=endpoint_search,
                    parameter_limit=parameter_limit)
                return self._surface_freshness(result, entry, max_age, version)
            if key in self._surface_building:
                if entry is not None:
                    return self._surface_freshness(
                        self._surface_for_limit(
                            entry[2], limit, search, endpoint_limit=endpoint_limit,
                            endpoint_offset=endpoint_offset, endpoint_search=endpoint_search,
                            parameter_limit=parameter_limit), entry,
                        max_age, version, building=True)
                return self._empty_surface(building=True, max_age=max_age)
            self._surface_building.add(key)

        if background:
            def build() -> None:
                try:
                    built = self.surface_view(cache_limit, "", _cache_all=True,
                                              endpoint_limit=0, parameter_limit=0)
                except Exception as exc:  # keep a failed worker from wedging the cache
                    LOGGER.warning("background surface build failed", exc_info=True)
                    built = self._empty_surface(error=str(exc))
                with self._surface_lock:
                    self._surface_cache[key] = (version, time.monotonic(), built,
                                                time.time())
                    self._surface_building.discard(key)

            threading.Thread(target=build, name="warden-surface", daemon=True).start()
            if entry is not None:
                return self._surface_freshness(
                    self._surface_for_limit(
                        entry[2], limit, search, endpoint_limit=endpoint_limit,
                        endpoint_offset=endpoint_offset, endpoint_search=endpoint_search,
                        parameter_limit=parameter_limit), entry,
                    max_age, version, building=True)
            return self._empty_surface(building=True, max_age=max_age)

        try:
            result = self.surface_view(cache_limit, "", _cache_all=True,
                                       endpoint_limit=0, parameter_limit=0)
        finally:
            with self._surface_lock:
                self._surface_building.discard(key)
        built_entry = (version, time.monotonic(), result, time.time())
        with self._surface_lock:
            self._surface_cache[key] = built_entry
        return self._surface_freshness(
            self._surface_for_limit(
                result, limit, search, endpoint_limit=endpoint_limit,
                endpoint_offset=endpoint_offset, endpoint_search=endpoint_search,
                parameter_limit=parameter_limit), built_entry, max_age, version)

    def _invalidate_surface(self, *, drop: bool = False) -> None:
        """Mark the cached surface stale after the candidate log changed.

        Keep the last built rows available while the background rebuild runs so
        the UI does not flash zero rows on every prune or eviction. A full drop
        is reserved for operations that delete all data.
        """
        with self._surface_lock:
            if drop:
                self._surface_cache.clear()
                return
            now = time.monotonic()
            for key, entry in list(self._surface_cache.items()):
                self._surface_cache[key] = (
                    None, min(entry[1], now - 3.0), entry[2], entry[3])
