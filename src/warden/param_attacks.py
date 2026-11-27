"""PortSwigger-derived parameter-attack playbooks.

The shipped JSON is deliberately a *verification aid*, not an exploit program:
it records which input shapes a class needs, the signals an authorized tester
should look for, the official Academy lab/topic, the reviewed Warden tool (if
any), and the manual boundary before a candidate becomes a finding.  Loading
this module performs no network or process activity.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from .triage import BUCKETS

ATTACKS_PATH = Path(__file__).with_name("data") / "param-attacks.json"
_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")
_SHAPE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")


class AttackCatalogError(ValueError):
    """The packaged attack playbook is malformed; fail closed."""


def _text(value, field: str, *, limit: int = 500) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise AttackCatalogError(f"{field} must be short non-empty text")
    return value.strip()


def _url(value, field: str) -> str:
    text = _text(value, field, limit=800)
    try:
        parsed = urlsplit(text)
    except ValueError as exc:
        raise AttackCatalogError(f"{field} must be an HTTP(S) URL") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise AttackCatalogError(f"{field} must be an HTTP(S) URL")
    return text


def _items(value, field: str, *, limit: int = 40, item_limit: int = 500) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > limit:
        raise AttackCatalogError(f"{field} must be a bounded list")
    result = []
    for item in value:
        text = _text(item, f"{field} item", limit=item_limit)
        if text not in result:
            result.append(text)
    return tuple(result)


def _labs(value) -> tuple[dict, ...]:
    if not isinstance(value, list) or len(value) > 20:
        raise AttackCatalogError("labs must be a bounded list")
    result = []
    for lab in value:
        if not isinstance(lab, dict):
            raise AttackCatalogError("lab entries must be objects")
        result.append({
            "level": _text(lab.get("level", "UNKNOWN"), "lab level", limit=32).upper(),
            "title": _text(lab.get("title"), "lab title", limit=240),
            "url": _url(lab.get("url"), "lab URL"),
        })
    return tuple(result)


@lru_cache(maxsize=1)
def _attacks():
    try:
        data = json.loads(ATTACKS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AttackCatalogError(f"cannot read parameter attack catalog: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise AttackCatalogError("parameter attack catalog schema must be 1")
    sources = []
    for source in data.get("sources", []):
        if not isinstance(source, dict):
            raise AttackCatalogError("attack sources must be objects")
        entry = {"name": _text(source.get("name"), "source name", limit=120),
                 "url": _url(source.get("url"), "source URL")}
        if source.get("all_labs") is not None:
            entry["all_labs"] = _url(source["all_labs"], "all-labs URL")
        if source.get("note") is not None:
            entry["note"] = _text(source["note"], "source note", limit=500)
        sources.append(entry)
    attacks = data.get("attacks")
    if not isinstance(attacks, list) or not attacks or len(attacks) > 100:
        raise AttackCatalogError("attacks must be a non-empty bounded list")
    clean = {}
    for attack in attacks:
        if not isinstance(attack, dict):
            raise AttackCatalogError("attack entries must be objects")
        identity = _text(attack.get("id"), "attack id", limit=64).lower()
        if not _ID.fullmatch(identity) or identity in clean:
            raise AttackCatalogError("attack IDs must be unique short names")
        bucket = _text(attack.get("bucket"), "attack bucket", limit=32).lower()
        if bucket not in BUCKETS:
            raise AttackCatalogError(f"unknown triage bucket: {bucket}")
        shapes = _items(attack.get("input_shapes"), f"{identity}.input_shapes", limit=20, item_limit=40)
        if not shapes or any(not _SHAPE.fullmatch(shape) for shape in shapes):
            raise AttackCatalogError(f"{identity}.input_shapes contains an invalid shape")
        clean[identity] = {
            "id": identity,
            "label": _text(attack.get("label"), f"{identity}.label", limit=160),
            "bucket": bucket,
            "topic": _url(attack.get("topic"), f"{identity}.topic"),
            "input_shapes": shapes,
            "parameter_examples": _items(attack.get("parameter_examples"),
                                          f"{identity}.parameter_examples", limit=80, item_limit=128),
            "labs": _labs(attack.get("labs", [])),
            "detection": _items(attack.get("detection"), f"{identity}.detection", limit=20, item_limit=800),
            "signals": _items(attack.get("signals"), f"{identity}.signals", limit=30, item_limit=300),
            "safe_validation": _text(attack.get("safe_validation"), f"{identity}.safe_validation", limit=800),
            "false_positives": _items(attack.get("false_positives"), f"{identity}.false_positives",
                                       limit=30, item_limit=300),
            "validation_tools": _items(attack.get("validation_tools"), f"{identity}.validation_tools",
                                        limit=20, item_limit=64),
            "exploit_intent": _text(attack.get("exploit_intent"), f"{identity}.exploit_intent", limit=800),
            "manual_review": _text(attack.get("manual_review"), f"{identity}.manual_review", limit=800),
        }
    return {"schema": 1,
            "description": _text(data.get("description"), "description", limit=1000),
            "sources": sources, "attacks": clean}


def attack_view() -> dict:
    """JSON-safe read-only view used by the local backend API."""
    catalog = _attacks()
    attacks = [dict(value) for value in catalog["attacks"].values()]
    buckets = {}
    for attack in attacks:
        buckets.setdefault(attack["bucket"], []).append(attack["id"])
    return {
        "schema": 1,
        "description": catalog["description"],
        "sources": catalog["sources"],
        "attack_count": len(attacks),
        "attacks": attacks,
        "buckets": {name: sorted(ids) for name, ids in sorted(buckets.items())},
        "note": ("Detection and verification guidance only. A bucket match is a routing hint; "
                 "no payload is launched and no candidate is promoted without authorized proof."),
    }


def attack_for_id(identity: str) -> dict | None:
    """Return one playbook by ID, or ``None`` for an unknown ID."""
    if not isinstance(identity, str):
        return None
    value = _attacks()["attacks"].get(identity.strip().lower())
    return dict(value) if value is not None else None


__all__ = ["ATTACKS_PATH", "AttackCatalogError", "attack_for_id", "attack_view"]
