"""Ingest hosted posture reports instead of running them against a target.

Prowler, ScoutSuite and Pacu authenticate an account and audit a cloud estate;
they take no target URL, so they are deliberately not target adapters. Their
exported reports are brought in here, out of band, and mapped onto the same
``finding_candidate`` shape a local tool produces - with the report line kept as
evidence - so posture findings can be verified and exported like everything else.

Nothing here contacts a network, and nothing here scans: it reads a file the
operator already produced.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .config.inputs import read_text
from .core import Rejected

MAX_BYTES = 20_000_000
MAX_FINDINGS = 5_000
FAILED = {"FAIL", "FAILED", "FAILURE"}
URL_PREFIXES = ("http://", "https://")


@dataclass(frozen=True)
class ResourceScope:
    """An explicit allowlist for cloud identifiers that are not DNS targets."""

    rules: tuple[str, ...] = ()

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256("\n".join(sorted(self.rules)).encode()).hexdigest()

    def allows(self, value: str) -> bool:
        return any(value.startswith(rule[:-1]) if rule.endswith("*") else value == rule
                   for rule in self.rules)


def load_resource_scope(path: str | None) -> ResourceScope:
    if path is None:
        return ResourceScope()
    lines = read_text(path).splitlines()
    rules = []
    for line in lines:
        rule = line.strip()
        if not rule or rule.startswith("#"):
            continue
        if (len(rule) > 4096 or any(ord(char) < 32 for char in rule) or
                "*" in rule[:-1] or rule == "*"):
            raise Rejected("resource scope requires exact identifiers or a trailing ARN prefix wildcard")
        if rule.endswith("*"):
            arn = rule[:-1].split(":", 5)
            if (len(arn) != 6 or arn[0] != "arn" or not arn[1] or not arn[2]
                    or not arn[5].strip("/:") or any(char.isspace() for char in rule)):
                raise Rejected("resource wildcard must identify an ARN resource prefix")
        rules.append(rule)
        if len(rules) > 1000:
            raise Rejected("resource scope exceeds 1000 rules")
    if not rules:
        raise Rejected("resource scope is empty")
    return ResourceScope(tuple(dict.fromkeys(rules)))


def _load(path: str):
    source = Path(path).expanduser()
    if not source.is_file():
        raise Rejected("report file is missing")
    if source.stat().st_size > MAX_BYTES:
        raise Rejected("report exceeds 20 MB; export a smaller report")
    with source.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Rejected("report grew beyond 20 MB while reading")
    try:
        return json.loads(data.decode("utf-8")), hashlib.sha256(data).hexdigest()
    except UnicodeError as exc:
        raise Rejected("report must be UTF-8 JSON") from exc
    except json.JSONDecodeError as exc:
        raise Rejected(f"report is not JSON: {exc.msg} (line {exc.lineno})") from exc


def detect(payload) -> str:
    if isinstance(payload, list):
        return "prowler"
    if isinstance(payload, dict):
        if payload.get('schema') == 'warden.cloud-findings/v1' and payload.get('tool') == 'pacu':
            return 'pacu'
        if isinstance(payload.get("services"), dict):
            return "scoutsuite"
        if isinstance(payload.get("findings"), list):
            return "prowler"
    raise Rejected("cannot detect the report format; pass --format prowler|scoutsuite")


def _row(tool: str, check: str, value: str, severity: str, record: dict) -> dict:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise Rejected("report resource identifier is empty or exceeds 4096 characters")
    raw = json.dumps(record, ensure_ascii=False, sort_keys=True)
    return {"tool": tool, "kind": "finding_candidate", "check": check,
            "value": value, "severity": severity, "source": tool,
            "raw": raw[:20000], "record_sha256": hashlib.sha256(raw.encode()).hexdigest(),
            "raw_truncated": len(raw) > 20000}


def _prowler(payload) -> list[dict]:
    if not isinstance(payload, (list, dict)):
        raise Rejected("Prowler report must contain a findings list")
    records = payload if isinstance(payload, list) else payload.get("findings")
    if not isinstance(records, list):
        raise Rejected("Prowler findings must be a list")
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        status = str(record.get("status_code") or record.get("StatusCode")
                     or record.get("status") or record.get("Status") or "").upper()
        if status not in FAILED:
            continue
        metadata = record.get("metadata") or record.get("check_metadata") or {}
        metadata = metadata if isinstance(metadata, dict) else {}
        finding = record.get("finding_info") or {}
        finding = finding if isinstance(finding, dict) else {}
        check = str(record.get("check_id") or record.get("CheckID")
                    or record.get("check") or metadata.get("CheckID")
                    or finding.get("uid") or "unknown-check")
        severity = str(record.get("severity") or record.get("Severity") or metadata.get("Severity") or "").lower()
        value = (record.get("resource_arn") or record.get("ResourceArn")
                 or record.get("resource_uid") or record.get("ResourceId")
                 or record.get("resource_id") or "")
        resources = record.get("resources")
        values = ([value] if value else [resource.get("uid") for resource in resources
                                       if isinstance(resource, dict) and resource.get("uid")]
                  if isinstance(resources, list) else [])
        if not values:
            raise Rejected("failed Prowler finding lacks a resource identifier")
        for value in values:
            if len(rows) >= MAX_FINDINGS:
                raise Rejected("report exceeds 5000 findings; export a smaller report")
            rows.append(_row("prowler", check, str(value), severity, record))
    return rows


def _scoutsuite(payload) -> list[dict]:
    services = payload.get("services") if isinstance(payload, dict) else None
    if not isinstance(services, dict):
        return []
    rows = []
    for service, body in services.items():
        findings = body.get("findings") if isinstance(body, dict) else None
        if not isinstance(findings, dict):
            continue
        for key, finding in findings.items():
            if not isinstance(finding, dict):
                continue
            flagged = finding.get("flagged_items") or 0
            if not isinstance(flagged, int) or flagged <= 0:
                continue
            label = f"{service}/{key}"
            severity = str(finding.get("level") or finding.get("severity") or "").lower()
            items = finding.get("items") if isinstance(finding.get("items"), list) else []
            if items:
                for item in items:
                    if len(rows) >= MAX_FINDINGS:
                        raise Rejected("report exceeds 5000 findings; export a smaller report")
                    value = (item if isinstance(item, str)
                             else json.dumps(item, sort_keys=True)[:4096])
                    rows.append(_row("scoutsuite", label, value, severity,
                                     {"check": finding, "resource": item, "service": service}))
            else:
                if len(rows) >= MAX_FINDINGS:
                    raise Rejected("report exceeds 5000 findings; export a smaller report")
                rows.append(_row("scoutsuite", label, label, severity,
                                 {"check": finding, "service": service}))
    return rows


def _pacu(payload) -> list[dict]:
    if (not isinstance(payload, dict) or payload.get('schema') != 'warden.cloud-findings/v1'
            or payload.get('tool') != 'pacu' or not isinstance(payload.get('findings'), list)):
        raise Rejected('Pacu needs a reviewed warden.cloud-findings/v1 export, not a raw session database')
    if len(payload['findings']) > MAX_FINDINGS:
        raise Rejected('report exceeds 5000 findings; export a smaller report')
    private = {'password', 'secret', 'secretaccesskey', 'aws_secret_access_key',
               'sessiontoken', 'aws_session_token', 'token', 'access_token',
               'authorization', 'cookie', 'private_key'}

    def redact(value, depth=0):
        if depth > 32:
            return '[depth limited]'
        if isinstance(value, dict):
            return {key: '[redacted]' if key.lower() in private else redact(child, depth + 1)
                    for key, child in value.items()}
        if isinstance(value, list):
            return [redact(child, depth + 1) for child in value]
        return value

    rows = []
    for finding in payload['findings']:
        if not isinstance(finding, dict):
            raise Rejected('Pacu findings must be objects')
        status = str(finding.get('status', 'CANDIDATE')).upper()
        if status in {'PASS', 'CLEAN', 'TESTED-CLEAN'}:
            continue
        if status not in FAILED | {'CANDIDATE', 'ALERT'}:
            raise Rejected('Pacu finding has an unknown status')
        check, resource = finding.get('check'), finding.get('resource')
        if not isinstance(check, str) or not 1 <= len(check) <= 256:
            raise Rejected('Pacu finding needs a check identifier')
        severity = str(finding.get('severity', 'unknown')).lower()
        if severity not in {'critical', 'high', 'medium', 'low', 'info', 'unknown'}:
            raise Rejected('Pacu finding has an invalid severity')
        row = _row('pacu', check, resource, severity, redact(finding))
        row['record_sha256'] = hashlib.sha256(json.dumps(finding, sort_keys=True).encode()).hexdigest()
        rows.append(row)
    return rows


def normalize(payload, fmt: str = "auto") -> list[dict]:
    fmt = detect(payload) if fmt in {"", "auto"} else fmt
    if fmt == "prowler":
        return _prowler(payload)
    if fmt == "scoutsuite":
        return _scoutsuite(payload)
    if fmt == 'pacu':
        return _pacu(payload)
    raise Rejected(f"unsupported report format: {fmt}")


def ingest_file(path: str, fmt: str = "auto") -> dict:
    payload, digest = _load(path)
    rows = normalize(payload, fmt)
    return {"format": detect(payload) if fmt in {"", "auto"} else fmt,
            "count": len(rows), "findings": rows, "source_sha256": digest}


__all__ = ["MAX_FINDINGS", "detect", "ingest_file", "normalize"]
