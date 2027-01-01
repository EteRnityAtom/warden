"""Candidate and finding ingestion shared by tools, reports and restores.

This module owns parsing, normalization, deduplication, finding preparation and
the candidate drop path. The controller calls these methods on itself; all
persistent state stays on the controller and CandidateStore.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import shutil
import stat
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .errors import Rejected
from .findings import (canonical_finding_id, finding_confidence, finding_severity,
                       finding_signature, normalize_triage, semantic_finding_identity)
from .triage import DEFAULT_PORTS

LOGGER = logging.getLogger(__name__)


def _body_hash(record) -> str:
    """Return a reviewed body digest from a tool record, if one is present."""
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
                 if isinstance(value, str) and len(value) == 64
                 and all(character in "0123456789abcdefABCDEF" for character in value)), "")


def _http_status(record) -> int | None:
    """Read an HTTP status, including Katana's nested response.status_code."""
    if not isinstance(record, dict):
        return None
    values = [record.get(key) for key in ("status", "status_code", "status-code")]
    response = record.get("response")
    if isinstance(response, dict):
        values.extend(response.get(key) for key in
                      ("status", "status_code", "status-code"))
    for value in values:
        if type(value) is bool:
            continue
        try:
            code = int(value)
        except (TypeError, ValueError):
            continue
        if 100 <= code <= 599:
            return code
    return None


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
    kept["tracking_ids"] = merged


def _body_waf(record) -> str:
    """A WAF/CDN name is display metadata, not a vulnerability claim."""
    if not isinstance(record, dict):
        return ""
    value = next((record.get(key) for key in ("waf", "waf_name", "cdn_name")
                  if isinstance(record.get(key), str) and record[key].strip()
                  and record[key].strip().lower() != "app"), "")
    return value.strip()[:120] if value else ""


class CandidateIngestionMixin:
    """Candidate ingestion, finding preparation and report import."""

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

    def _store_finding_candidate(self, candidate: dict, job, key,
                                 *, normalized=None, run_id=None) -> str:
        """Store or merge one prepared finding through a shared path."""
        anchor = self._finding_anchor(candidate)
        if anchor is not None:
            self._record_observation(anchor, job, signature=candidate.get("signature"),
                                     severity=candidate.get("severity"),
                                     finding_id=candidate.get("finding_id"))
            self.candidate_index[key] = anchor
            self.seen_candidates.add(key)
            return "anchor"
        if not self._make_candidate_room("finding_candidate"):
            return "full"
        self.seen_candidates.add(key)
        self.candidates.append(candidate, key=key, normalized=normalized,
                               run_id=run_id)
        self.candidate_index[key] = candidate
        self._register_finding(candidate)
        self.candidates.persist(candidate)
        return "added"

    def _apply_ingest(self, path: str, report: dict, resource_scope) -> dict:
        from .core import Job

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
            key = self._candidate_key(job.tool, "unauth", value,
                                      str(row.get("check", "")), "")
            existing = self.candidate_index.get(key)
            if existing is not None:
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
            outcome = self._store_finding_candidate(candidate, job, key=key)
            if outcome == "anchor":
                continue
            if outcome == "full":
                self._drop(job, "candidate buffer full", value)
                continue
            self.coverage.observe(job.tool, value, job.id, finding=True,
                                  authorized_resource=not allowed_host or not self.scope.enforce)
            job.candidates += 1
            added += 1
            self.event("candidate", job=job.id, tool=job.tool, category="finding_candidate",
                       value=value[:500])
        record = {"target": Path(path).name, "tool": job.tool, "profile": "unauth",
                  "mode": "ingest", "status": job.state,
                  "job": job.id, "updated": time.time(),
                  "candidates": job.candidates, "dropped": job.dropped}
        self.tool_coverage[(record["target"], job.tool, "unauth", "ingest")] = record
        self.event("ingest_complete", job=job.id, format=report["format"],
                   findings=len(rows), added=added)
        return {"job": job.id, "format": report["format"], "findings": len(rows),
                "added": added, "dropped": job.dropped, "path": path}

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
                    return CandidateIngestionMixin._extract_value(nested, depth + 1)
            return data
        if isinstance(data, dict):
            for key in ("url", "matched-at", "data_json", "data", "host", "hostname",
                        "domain", "ip", "name", "input"):
                value = CandidateIngestionMixin._extract_value(data.get(key), depth + 1)
                if value:
                    return value
            request = data.get("request")
            if isinstance(request, dict):
                value = CandidateIngestionMixin._extract_value(request.get("endpoint"), depth + 1)
                if value:
                    return value
        return ""

    @classmethod
    def _finding_identity(cls, parsed) -> str:
        """Semantic identity of a finding record, used only for deduplication."""
        return semantic_finding_identity(parsed) or hashlib.sha256(b"[]").hexdigest()

    @staticmethod
    def _canonical_url_value(value: str) -> str:
        """Canonical URL form shared by candidate display and deduplication."""
        from .triage import _split

        split = _split(value)
        if split is None:
            raise Rejected("unsupported URL")
        scheme, netloc, path, query = split
        return urlunsplit((scheme, netloc, path, query, ""))

    @staticmethod
    def _normalized_candidate_value(value: str) -> str:
        from .core import host_of
        from .triage import normalize as triage_normalize

        text = str(value).strip()
        try:
            if "://" in text:
                normalized = triage_normalize(text)
                if normalized is not None:
                    return normalized
                try:
                    canonical_host = host_of(text)
                except Rejected:
                    return text.lower()
                parts = urlsplit(text)
                authority = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
                scheme = parts.scheme.lower()
                port = parts.port
                if port is not None and port != DEFAULT_PORTS[scheme]:
                    authority += f":{port}"
                return urlunsplit((scheme, authority, parts.path or "/", parts.query, ""))
        except Exception:  # noqa: BLE001 - normalization must not drop a line
            pass
        return text.lower()

    @classmethod
    def _candidate_key(cls, tool: str, profile: str, value: str,
                       identity: str = "", secret: str = "") -> tuple:
        # Endpoints, assets and services are shared across tools: the same
        # URL discovered by httpx, katana and urlfinder is one row with
        # observations, not three rows. Findings and ffuf records keep the tool
        # in their identity because their tool-specific evidence differs.
        owner = tool if (identity or secret) else ""
        return (owner, profile, cls._normalized_candidate_value(value), identity, secret)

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
        confidence, confidence_score = finding_confidence(
            record, evidence, candidate.get("tool", ""))
        candidate["finding_id"] = finding_id
        candidate["signature"] = signature or evidence.get("signature", "")
        candidate["severity"] = severity
        candidate["confidence"] = confidence
        candidate["confidence_score"] = confidence_score
        candidate["verification_state"] = (
            "verified" if candidate.get("verified") else "unverified")
        candidate["manual_verification_required"] = not bool(candidate.get("verified"))
        candidate["triage"] = triage
        evidence["finding_id"] = finding_id
        evidence["triage"] = dict(triage)
        evidence.setdefault("confidence", confidence)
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
            job.observations += 1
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

    def _record_observation(self, candidate: dict, job, **details) -> None:
        """Attach a repeat sighting to the surviving candidate."""
        job.observations += 1
        now = time.time()
        extra = {key: value for key, value in details.items()
                 if value not in (None, "")}
        entry = {"job": job.id, "tool": job.tool, "profile": job.profile,
                 "time": now, "count": 1, "last_time": now, **extra}
        observations = candidate.get("observations")
        if not isinstance(observations, list):
            observations = []
            candidate["observations"] = observations
        existing = next((row for row in observations if isinstance(row, dict)
                         and row.get("job") == job.id), None)
        if existing is None:
            observations.append(entry)
        else:
            existing["count"] = int(existing.get("count") or 0) + 1
            existing["last_time"] = now
            existing.update(extra)
            entry = existing
        candidate["repeat_count"] = int(candidate.get("repeat_count") or 0) + 1
        evidence = candidate.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}
            candidate["evidence"] = evidence
        evidence["repeat_count"] = candidate["repeat_count"]
        mirrored = evidence.get("observations")
        if not isinstance(mirrored, list):
            mirrored = []
            evidence["observations"] = mirrored
        mirror = next((row for row in mirrored if isinstance(row, dict)
                       and row.get("job") == job.id), None)
        if mirror is None:
            mirrored.append(dict(entry))
        else:
            mirror["count"] = entry["count"]
            mirror["last_time"] = now
            mirror.update(extra)
        self.candidates.persist(candidate)
        self.event("candidate_repeated", job=job.id, tool=job.tool,
                   value=str(candidate.get("value", ""))[:500],
                   count=candidate["repeat_count"])

    def _drop(self, job, reason: str, value: str):
        from .core import DROP_ADVICE, drop_category

        self.dropped += 1
        job.dropped += 1
        job.drop_reasons[reason] = job.drop_reasons.get(reason, 0) + 1
        category = drop_category(reason)
        if category == "parse_failed":
            job.parse_failed += 1
            if value and len(job.unparsed_samples) < 5:
                sample = value[:300]
                if sample not in job.unparsed_samples:
                    job.unparsed_samples.append(sample)
        cause, remediation = DROP_ADVICE.get(category, DROP_ADVICE["other"])
        record_drop = getattr(self.candidates, "record_drop", None)
        if record_drop is not None:
            try:
                record_drop(job.id, job.tool, reason, category, cause, remediation,
                            value[:500])
            except Exception:  # noqa: BLE001 - diagnostics must not stop a scan
                LOGGER.warning("failed to persist dropped record for job %s",
                               job.id, exc_info=True)
        if reason == "out of scope":
            job.out_of_scope_names[value] = job.out_of_scope_names.get(value, 0) + 1
        if reason == "candidate buffer full" and not job.reason:
            job.reason = ("candidate buffer full; results were not retained; "
                          "raise --max-candidates or lower the upstream cap")
        self.event("candidate_dropped", job=job.id, reason=reason,
                   category=category, cause=cause, remediation=remediation,
                   value=value[:500])

    def _persist_screenshot(self, job, parsed, value: str) -> str:
        """Copy a tool's screenshot out of the disposable job workspace."""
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

    def _candidate(self, job, line: str, extracted_override=None, *, wildcard_checked=False):
        """Ingest one output line, dropping it when it cannot be parsed."""
        try:
            self._ingest_candidate(job, line, extracted_override,
                                   wildcard_checked=wildcard_checked)
        except Rejected as exc:
            self._drop(job, f"rejected candidate: {exc}", line)
        except Exception as exc:  # noqa: BLE001 - one bad line must not fail the job
            detail = " ".join(str(exc).split()) or type(exc).__name__
            self._drop(job, f"rejected candidate: {detail}"[:300], line)

    def _flush_deferred_candidates(self, job):
        """Ingest FFUF results held back until the wildcard filter finished."""
        if job.tool != 'ffuf':
            return
        from .ffuf import flush_deferred_wildcards

        for line in flush_deferred_wildcards(job):
            self._candidate(job, line, wildcard_checked=True)

    def _ingest_candidate(self, job, line: str, extracted_override=None, *, wildcard_checked=False):
        from .core import (ANSI_ESCAPE, SERVICE_TOOLS, URL_PREFIXES,
                           URL_SCHEMES, host_of, is_bare_host, network_of)

        line = ANSI_ESCAPE.sub("", line)
        # Blank padding is not a malformed record. Some tools print a trailing
        # newline or whitespace-only progress line; counting those as parse
        # failures turned clean empty results (waybackurls) into failed jobs.
        if not line.strip() and extracted_override is None:
            job.ignored += 1
            return
        if len(line) > 100_000:
            self._drop(job, "candidate record exceeds 100 KB", line)
            return
        value = line.strip()
        event_type = ""
        parsed = None
        from .adapters.registry import get as adapter_for

        adapter = job.adapter or adapter_for(job.tool)
        if job.tool == "naabu":
            adapter = None
        if adapter is not None:
            if hasattr(adapter, 'definition') and extracted_override is None:
                parsed_any = False
                for record in adapter.parse_many_for_job(job, line):
                    parsed_any = True
                    self._candidate(job, line, record)
                if not parsed_any:
                    job.ignored += 1
                return
            if extracted_override is None:
                contextual = getattr(adapter, "parse_many_for_target", None)
                parse_many = getattr(adapter, "parse_many", None)
                records = (contextual(line, job.target) if contextual else
                           parse_many(line) if parse_many else None)
                if records is not None:
                    if not records:
                        ignored_line = getattr(getattr(adapter, "spec", None), "ignored_line", None)
                        if ignored_line is None:
                            ignored_line = getattr(adapter, "ignored_line", None)
                        if ignored_line is not None and ignored_line(line):
                            job.ignored += 1
                        else:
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
                ignored_line = getattr(getattr(adapter, "spec", None), "ignored_line", None)
                if ignored_line is None:
                    ignored_line = getattr(adapter, "ignored_line", None)
                if ignored_line is not None and ignored_line(line):
                    job.ignored += 1
                    return
                self._drop(job, "no candidate field", line)
                return
            job.valid_records += 1
            value, parsed, event_type = extracted.value, extracted.record, extracted.event_type
            ignored_target = getattr(getattr(adapter, "spec", None), "ignored_target", None)
            if ignored_target is not None and ignored_target(line, job.target):
                job.ignored += 1
                return
            if job.tool in {"arjun", "x8"} and any(
                    name in job.blocked_parameters for name, _value in
                    parse_qsl(urlsplit(value).query, keep_blank_values=True)):
                self._drop(job, "parameter evidence came from a locally blocked request", value)
                return
        elif job.tool == "whatweb":
            value = value.split(" ", 1)[0]
            if not value.startswith(URL_PREFIXES):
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
                    default_host = host_of(job.target)
                    batch = getattr(job, "batch_resolutions", None) or {}
                    if batch:
                        allowed = dict(batch)
                    else:
                        pinned = job.resolved_ips
                        if not pinned:
                            try:
                                ipaddress.ip_address(default_host)
                            except ValueError:
                                pass
                            else:
                                pinned = frozenset({default_host})
                        allowed = {default_host: pinned}
                    reported_host = parsed.get("host")
                    reported_ip = parsed.get("ip")
                    chosen = None
                    if reported_host is not None:
                        try:
                            if not isinstance(reported_host, str):
                                raise Rejected("invalid service host")
                            output_host = host_of(reported_host)
                            if not is_bare_host(reported_host, output_host):
                                raise Rejected("invalid service host")
                        except Rejected:
                            self._drop(job, "service host differs from requested target", line)
                            return
                        if output_host in allowed:
                            chosen = output_host
                        else:
                            matches = [name for name, ips in allowed.items() if output_host in ips]
                            if matches:
                                chosen = matches[0]
                        if chosen is None:
                            self._drop(job, "service host differs from requested target", line)
                            return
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
                        if chosen is None:
                            if reported_ip in allowed:
                                chosen = reported_ip
                            else:
                                matches = [name for name, ips in allowed.items() if reported_ip in ips]
                                chosen = matches[0] if matches else None
                        if chosen is None:
                            self._drop(job, "service IP differs from requested target", line)
                            return
                        if reported_ip not in allowed.get(chosen, frozenset()):
                            # Batch naabu resolves each stdin hostname itself; a
                            # round-robin/anycast answer can differ from the
                            # address sampled at submission. When naabu names a
                            # requested batch hostname, keep the port on that
                            # host instead of dropping a real open service.
                            rotated = False
                            if (batch and reported_host is not None and
                                    chosen == output_host and chosen in batch):
                                try:
                                    ipaddress.ip_address(chosen)
                                except ValueError:
                                    rotated = True
                            if rotated:
                                pass
                            elif chosen == default_host and reported_ip not in job.resolved_ips:
                                self._drop(job, "service IP differs from resolved target", line)
                                return
                            else:
                                self._drop(job, "service IP differs from requested target", line)
                                return
                    if chosen is None:
                        chosen = default_host
                    host = chosen
                    value = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
                else:
                    value = self._extract_value(parsed)
        except json.JSONDecodeError:
            pass
        if job.tool == "ffuf" and isinstance(parsed, dict):
            status_value = parsed.get("status", parsed.get("status_code"))
            bad_status = False
            try:
                bad_status = status_value is not None and int(status_value) <= 0
            except (TypeError, ValueError):
                pass
            if parsed.get("error") or bad_status:
                detail = str(parsed.get("error") or f"HTTP status {status_value}")[:200]
                self._drop(job, f"rejected candidate: ffuf request failed: {detail}", line)
                return
        if not value:
            self._drop(job, "no candidate field", line)
            return
        if len(value) > 4096:
            self._drop(job, "candidate value exceeds 4096 characters", value)
            return
        try:
            if any(ord(character) < 32 for character in value):
                raise Rejected("control character")
            if value.startswith("//"):
                # Protocol-relative links from crawlers belong to the same
                # scoped host; default them to HTTPS instead of rejecting them
                # as malformed asset values.
                value = "https:" + value
            if hasattr(adapter, 'definition') and adapter.definition['output']['kind'] == 'finding_candidate':
                value = value.strip()
            elif "://" in value:
                # Archive tools print spaces in query values verbatim (for
                # example "?q=Web Developer"). Browsers encode them as %20;
                # do the same before scope and host validation so the URL is
                # kept instead of dropped as a malformed target.
                if " " in value:
                    value = value.replace(" ", "%20")
                value = value.replace("&amp;", "&")
                parts = urlsplit(value)
                if parts.scheme not in URL_SCHEMES or not parts.hostname or parts.username or parts.password or parts.port == 0:
                    raise Rejected("unsupported URL")
                value = self._canonical_url_value(value)
            elif event_type == "OPEN_TCP_PORT" or job.tool in SERVICE_TOOLS:
                service = urlsplit("//" + value)
                if service.path or service.query or service.fragment or not service.hostname or not service.port:
                    raise Rejected("invalid service")
                if job.tool in SERVICE_TOOLS:
                    expected_host = host_of(job.target)
                    batch_hosts = getattr(job, "batch_resolutions", None) or {}
                    if host_of(value) != expected_host and host_of(value) not in batch_hosts:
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
        if extract_reference is not None:
            reference = extract_reference(line)
            if reference:
                job.scope_references.add(reference)
        try:
            local_custom = (hasattr(adapter, 'definition') and adapter.definition['output']['kind'] == 'finding_candidate'
                            and not value.startswith(URL_PREFIXES))
            allowed = self.scope.allows(value)
            if not allowed and job.tool == "asnmap" and network_of(value) is not None:
                # A CIDR belongs to the in-scope domain target that asnmap
                # mapped. Scope.allows intentionally refuses to authorise a
                # network through a domain rule; retain the range as an
                # observation when the job target itself is in scope. Downstream
                # stage input selection filters ranges out before probing.
                try:
                    target_allowed = self.scope.allows(job.target) or self.scope.allows(host_of(job.target))
                except (Rejected, ValueError):
                    target_allowed = False
                allowed = target_allowed
            if not local_custom and not allowed:
                self._drop(job, "out of scope", value)
                return
        except Rejected:
            self._drop(job, "invalid candidate", value)
            return
        if (job.tool in {"httpx", "httpx-waf"}
                and job.options.get("rotate_ip") is True
                and isinstance(parsed, dict)):
            from .adapters.mvp import proxy_error_response

            if proxy_error_response(parsed):
                self._drop(job, "rotated proxy response is not target evidence", value)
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
            if not wildcard_checked:
                from .ffuf import defer_wildcard

                handled, dropped_lines = defer_wildcard(job, parsed, line)
                if handled:
                    for dropped_line in dropped_lines:
                        self._drop(job, 'FFUF wildcard response repeated', dropped_line)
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
        if self.max_job_outputs is None or len(job.outputs) < self.max_job_outputs:
            job.outputs.add((kind, normalized))
        if job.generated:
            job.generated_count += 1
            return
        secret_fingerprint = (parsed.get("sha256", "") if job.tool == "secretfinder"
                              and isinstance(parsed, dict) else "")
        identity = self._finding_identity(parsed) if kind == "finding_candidate" else ""
        if job.tool == 'ffuf' and isinstance(parsed, dict):
            from .ffuf import KEYWORD, input_identity

            options = job.options if isinstance(job.options, dict) else {}
            template_url = str(options.get('fuzz_url', job.target) or '')
            url_fuzzed = (KEYWORD in template_url or (
                KEYWORD not in str(options.get('request_body') or '')
                and KEYWORD not in str(options.get('headers', '[]'))))
            identity = input_identity(parsed, value, url_fuzzed=url_fuzzed)
        from .tech import from_record as technology_records
        from .tech import normalise_many as merge_technologies

        technologies = technology_records(parsed, job.tool) if isinstance(parsed, dict) else []
        body_hash = _body_hash(parsed) if isinstance(parsed, dict) else ""
        asn = _body_asn(parsed) if isinstance(parsed, dict) else ""
        waf = _body_waf(parsed) if isinstance(parsed, dict) else ""
        screenshot = self._persist_screenshot(job, parsed, value) if isinstance(parsed, dict) else ""
        screenshot_sha256 = ""
        if screenshot:
            from .screenshots import screenshot_digest

            screenshot_sha256 = screenshot_digest(screenshot)
        key = self._candidate_key(job.tool, job.profile, normalized, identity, secret_fingerprint)
        incoming_status = _http_status(parsed)
        if self.max_job_outputs is None or len(job.observed) < self.max_job_outputs:
            job.observed.add(normalized)
        if isinstance(parsed, dict) and incoming_status is not None and (self.max_job_outputs is None
                or len(job.observed_status) < self.max_job_outputs):
            if 200 <= incoming_status <= 500:
                job.observed_status[normalized] = incoming_status
        existing = self.candidate_index.get(key)
        if existing is not None:
            if isinstance(parsed, dict):
                # A later probe of the same normalized URL (for example the
                # pre-params and final verify batches) must update the stored
                # HTTP status and evidence instead of leaving the original
                # archive row with no status forever.
                evidence = existing.get("evidence")
                if not isinstance(evidence, dict):
                    evidence = {}
                    existing["evidence"] = evidence
                record = evidence.get("record")
                if not isinstance(record, dict):
                    record = {}
                for name in ("status_code", "status", "content_length", "title",
                             "webserver", "url", "host", "port", "scheme", "final_url"):
                    if parsed.get(name) is not None:
                        record[name] = parsed[name]
                # Crawlers often emit a URL again without an HTTP status. That
                # sighting must not erase a status stored by an earlier probe.
                if incoming_status is not None:
                    if 200 <= incoming_status <= 500:
                        record["status_code"] = incoming_status
                    else:
                        # A re-probe that now answers outside 200-500 must not
                        # keep the previous live status on the record. Store an
                        # explicit non-live code so the frozen raw line cannot
                        # revive it.
                        record["status_code"] = 0
                        record["status"] = 0
                evidence["record"] = record
            if technologies:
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
                _merge_tracking_ids(existing, parsed)
            for name, value in (("body_hash", body_hash), ("asn", asn),
                                ("waf", waf), ("screenshot", screenshot),
                                ("screenshot_sha256", screenshot_sha256)):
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
            stored_record = {k: ("[redacted]" if k in {"value", "secret"} else v)
                             for k, v in parsed.items()
                             if k not in {"secret", "screenshot_path", "screenshot_path_rel",
                                         "screenshot"}}
            if incoming_status is not None and stored_record.get("status_code") is None:
                stored_record["status_code"] = incoming_status
            evidence = {"record": stored_record}
        if technologies:
            evidence["tech"] = technologies
        if screenshot_sha256:
            evidence["screenshot_sha256"] = screenshot_sha256
        candidate = {"job": job.id, "tool": job.tool, "profile": job.profile, "kind": kind,
                     "value": value, "raw": safe_raw, "tech": technologies,
                     "body_hash": body_hash, "asn": asn, "waf": waf, "screenshot": screenshot,
                     "screenshot_sha256": screenshot_sha256,
                     "anomalies": anomalies,
                     "verified": False, "proof": None, "evidence": evidence}
        if kind == "finding_candidate":
            self._prepare_finding(candidate)
            outcome = self._store_finding_candidate(
                candidate, job, key=key, normalized=normalized,
                run_id=job.checkpoint_run_id)
            if outcome == "anchor":
                return
            if outcome == "full":
                self._drop(job, "candidate buffer full", value)
                return
        else:
            if not self._make_candidate_room(kind):
                self._drop(job, "candidate buffer full", value)
                return
            self.seen_candidates.add(key)
            self.candidates.append(candidate, key=key, normalized=normalized,
                                   run_id=job.checkpoint_run_id)
            self.candidate_index[key] = candidate
            self.candidates.persist(candidate)
        if kind == "finding_candidate" and not (hasattr(adapter, 'definition') and not value.startswith(URL_PREFIXES)):
            self.coverage.observe(job.tool, value, job.id, finding=True, record=parsed)
        self.event("candidate", job=job.id, tool=job.tool, category=kind, value=value[:500])
        if anomalies:
            self.event("candidate_anomaly", job=job.id, tool=job.tool,
                       value=value[:500], fields=anomalies)
        if kind == "finding_candidate":
            self._chain_hint(candidate)
        if kind == "service":
            self.services.add(value)
            self.assets.add(host_of(value))
        elif value.startswith(URL_PREFIXES):
            self.endpoints.add(normalized)
            self.assets.add(host_of(value))
            parsed_url = urlsplit(value)
            for name, _ in parse_qsl(parsed_url.query, keep_blank_values=True):
                self.parameters.add((normalized, name))
        elif kind == 'asset':
            self.assets.add(value.lower())
        job.candidates += 1
        if not job.osint_fed and self.osint.auto and not self.closing:
            job.osint_fed = True
            try:
                self.osint.feed_job(job, include_observed=False)
            except Exception as exc:  # noqa: BLE001 - OSINT must not affect recon
                self.event("osint_feed_failed", job=job.id,
                           reason=f"{type(exc).__name__}: {exc}"[:300])
