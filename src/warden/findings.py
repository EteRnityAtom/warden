"""Canonical finding identity and manual triage vocabulary.

Canonicalisation is a review aid, never a verification claim.  Two records
that share a resource and semantic record are grouped so the same issue is not
reviewed twice; a triage state records an operator's routing decision, while
``verified`` still requires the separate manual proof boundary.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .triage import TRACKING_KEYS, normalize

TRIAGE_STATES = ("new", "triaged", "retest", "accepted", "rejected", "duplicate")
TRIAGE_NOTE_REQUIRED = frozenset({"accepted", "rejected", "duplicate"})
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
CONFIDENCE_LEVELS = ("high", "medium", "low", "unknown")
CONFIDENCE_SCORES = {"high": 3, "medium": 2, "low": 1, "unknown": 0}
# Tools whose positive output is a direct vulnerability/secret confirmation
# signal. Their records still remain candidates, but rank above generic hints.
STRONG_EVIDENCE_TOOLS = frozenset({
    "nuclei", "dalfox", "sqlmap", "ghauri", "commix", "sstimap", "xss-chrome",
    "crlfuzz", "subzy", "nomore403", "trufflehog", "gitleaks", "smuggler",
})
WEAK_EVIDENCE_TOOLS = frozenset({
    "secretfinder", "githack", "git-dumper", "js-analyze", "linkfinder",
})

# Keep this list in step with the semantic fields scanners actually use.  It is
# deliberately broader than the display signature so two records with the same
# title but different descriptions remain distinct.
FINDING_IDENTITY_KEYS = ("template-id", "template_id", "templateID", "template",
                         "matcher-name", "matcher_name", "name", "severity",
                         "finding_type", "check", "check_id", "check_name", "cwe",
                         "parameter", "payload", "vulnerability", "title",
                         "description", "type", "confidence", "rule", "rule_id",
                         "module", "product", "detector")
SIGNATURE_KEYS = ("template-id", "template_id", "templateID", "template",
                  "matcher-name", "matcher_name", "check", "check_id", "rule",
                  "rule_id", "detector", "signature", "vulnerability", "title",
                  "name", "finding_type", "type")
_GENERIC_SIGNATURES = frozenset({"finding", "vulnerability", "http", "info",
                                 "unknown", "secret", "open port"})
def _nested(record: dict, prefix: str = "", depth: int = 0):
    """Yield ``(path, record)`` for the record and scanner detail objects."""
    if not isinstance(record, dict) or depth > 2:
        return
    yield prefix, record
    for key in ("data", "info", "details", "metadata", "data_json"):
        nested = record.get(key)
        if isinstance(nested, str) and nested.lstrip().startswith("{"):
            try:
                nested = json.loads(nested)
            except (TypeError, ValueError, RecursionError):
                continue
        if isinstance(nested, dict):
            label = "data" if key == "data_json" else key
            yield from _nested(nested, f"{prefix}{label}.", depth + 1)


def semantic_finding_identity(record) -> str:
    """Stable hash of the scanner's identity fields, or an empty string.

    This is intentionally the same material used by the existing exact-record
    dedupe path.  It makes canonical grouping no broader than the record the
    scanner supplied: a changed description or template remains a new finding.
    """
    parts: set[tuple[str, str]] = set()
    for prefix, nested in _nested(record):
        for name in FINDING_IDENTITY_KEYS:
            value = nested.get(name)
            if isinstance(value, (str, int, float)) and str(value).strip():
                parts.add((f"{prefix}{name}", str(value).strip()))
    if not parts:
        return ""
    return hashlib.sha256(json.dumps(sorted(parts), ensure_ascii=True,
                                     separators=(",", ":")).encode()).hexdigest()


def finding_signature(record=None, evidence=None) -> str:
    """Compact operator-facing signature selected from the richest record."""
    for source in (record, evidence):
        for _prefix, nested in _nested(source):
            for name in SIGNATURE_KEYS:
                value = nested.get(name)
                if not isinstance(value, (str, int, float)):
                    continue
                text = str(value).strip()
                if text and text.casefold() not in _GENERIC_SIGNATURES:
                    return re.sub(r"\s+", " ", text)[:200]
    return ""


def finding_severity(record=None, evidence=None) -> str:
    for source in (evidence, record):
        for _prefix, nested in _nested(source):
            value = nested.get("severity")
            if isinstance(value, str) and value.strip():
                value = value.strip().casefold()
                return value if value in SEVERITIES else "unknown"
    return "unknown"


def finding_confidence(record=None, evidence=None, tool: str = "") -> tuple[str, int]:
    """Evidence-based confidence label and score for prioritising review.

    Confidence is never verification. It only ranks candidates for the
    operator: captured request/response evidence or a direct scanner match is
    stronger than a signature returned without supporting evidence.
    """
    evidence = evidence if isinstance(evidence, dict) else {}
    explicit = None
    for source in (record, evidence):
        if isinstance(source, dict):
            value = source.get("confidence")
            if isinstance(value, str) and value.strip().casefold() in CONFIDENCE_SCORES:
                explicit = value.strip().casefold()
                break
    if explicit:
        return explicit, CONFIDENCE_SCORES[explicit]
    has_http = isinstance(evidence.get("http"), dict) and bool(evidence["http"])
    has_match = any(isinstance(evidence.get(key), str) and evidence.get(key)
                    for key in ("match_sha256", "scanner_fingerprint_sha256", "record_sha256"))
    structured = False
    for _prefix, nested in _nested(record):
        if any(nested.get(key) not in (None, "", [], {}) for key in
               ("proof", "request", "response", "matched-at", "trace", "evidence")):
            structured = True
            break
    name = str(tool or "").casefold()
    if name in STRONG_EVIDENCE_TOOLS and (has_http or structured):
        return "high", CONFIDENCE_SCORES["high"]
    if name in STRONG_EVIDENCE_TOOLS or has_http or has_match or structured:
        return "medium", CONFIDENCE_SCORES["medium"]
    if name in WEAK_EVIDENCE_TOOLS or finding_signature(record, evidence):
        return "low", CONFIDENCE_SCORES["low"]
    return "unknown", CONFIDENCE_SCORES["unknown"]


def _resource_key(value: str) -> str:
    """Normalize a URL while dropping query values, not parameter names."""
    if not isinstance(value, str):
        return ""
    normalized = normalize(value, drop_tracking=True)
    if normalized is not None:
        parts = urlsplit(normalized)
        names = sorted({name.casefold() for name, _ in
                        parse_qsl(parts.query, keep_blank_values=True)})
        return urlunsplit((parts.scheme, parts.netloc.lower(), parts.path,
                           "&".join(names), ""))
    return " ".join(value.split()).casefold()[:4096]


def _parameter(record=None, evidence=None, value: str = "") -> str:
    for source in (record, evidence):
        for _prefix, nested in _nested(source):
            for name in ("parameter", "param", "parameter_name", "parameterName",
                         "query_parameter"):
                item = nested.get(name)
                if isinstance(item, str) and item.strip():
                    return item.strip().casefold()[:128]
    try:
        normalized = normalize(value, drop_tracking=True)
        query = urlsplit(normalized if normalized is not None else value).query
        names = sorted({name.casefold() for name, _ in
                        parse_qsl(query, keep_blank_values=True)
                        if name.casefold() not in TRACKING_KEYS
                        and not name.casefold().startswith("utm_")})
    except ValueError:
        names = []
    return ",".join(names)[:512]


def canonical_finding_id(tool: str, value: str, record=None, evidence=None) -> str:
    """Return the review key for one issue on one resource.

    The semantic record is mandatory.  If a tool supplied no identity fields we
    keep the tool and raw value in the fallback, so unrelated unnamed records
    are never collapsed merely because they share a URL.
    """
    evidence = evidence if isinstance(evidence, dict) else {}
    semantic = semantic_finding_identity(record)
    if not semantic:
        semantic = "tool:" + str(tool) + ":" + hashlib.sha256(str(value).encode()).hexdigest()
    material = {
        "resource": _resource_key(value),
        "semantic": semantic,
        "parameter": _parameter(record, evidence, value),
    }
    # A source-scanner match is distinct even when two secrets share a rule and
    # line.  Keep the scanner's own match fingerprint in that case.
    fingerprint = evidence.get("match_sha256") or evidence.get("scanner_fingerprint_sha256")
    if isinstance(fingerprint, str) and fingerprint:
        material["fingerprint"] = fingerprint
    return hashlib.sha256(json.dumps(material, sort_keys=True,
                                     ensure_ascii=True).encode()).hexdigest()


def default_triage() -> dict:
    return {"state": "new", "reviewer": "", "note": "", "updated": 0.0}


def normalize_triage(value) -> dict:
    """Bound persisted triage text so a snapshot cannot inject arbitrary data."""
    if not isinstance(value, dict):
        return default_triage()
    state = value.get("state")
    if state not in TRIAGE_STATES:
        state = "new"
    reviewer = value.get("reviewer")
    note = value.get("note")
    updated = value.get("updated")
    return {
        "state": state,
        "reviewer": reviewer.strip()[:80] if isinstance(reviewer, str) else "",
        "note": note.strip()[:2000] if isinstance(note, str) else "",
        "updated": updated if isinstance(updated, (int, float)) and not isinstance(updated, bool)
        and math.isfinite(updated) and updated >= 0 else 0.0,
    }


__all__ = ["CONFIDENCE_LEVELS", "CONFIDENCE_SCORES", "FINDING_IDENTITY_KEYS",
           "SEVERITIES", "TRIAGE_NOTE_REQUIRED", "TRIAGE_STATES",
           "canonical_finding_id", "default_triage", "finding_confidence",
           "finding_severity", "finding_signature", "normalize_triage",
           "semantic_finding_identity"]