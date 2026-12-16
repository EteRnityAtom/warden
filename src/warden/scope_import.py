"""Convert a local HackerOne structured-scopes JSON export into a scope file.

This module never calls the HackerOne API and never starts a scan. It only
normalizes program metadata the operator already exported, skips assets that
are not eligible for submission, and leaves final authorization review to the
operator.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from urllib.parse import urlsplit

from .config.inputs import read_json

MAX_SCOPE_RULES = 10_000


def _reject(message: str):
    from .core import Rejected

    return Rejected(message)


def _eligible(attributes: dict) -> bool:
    # HackerOne exports may omit this field on older exports; only an explicit
    # false removes an asset. Bounty eligibility is not required: submission
    # eligibility is the safer scope boundary. JSON booleans are normal, but
    # accept the string form used by some hand-edited exports too.
    value = attributes.get("eligible_for_submission", True)
    if value is False or value == 0:
        return False
    return not (isinstance(value, str) and value.strip().lower() in {"false", "0", "no"})


def _host_rule(identifier: str) -> str | None:
    value = identifier.strip()
    if not value:
        return None
    if "://" in value:
        try:
            host = urlsplit(value).hostname
        except ValueError:
            return None
        if not host:
            return None
        value = host
    else:
        value = value.split("/", 1)[0]
    value = value.lower().rstrip(".")
    if not value:
        return None
    if value.startswith("*."):
        name = value[2:]
        if not name or "*" in name:
            return None
        return "*." + name
    if "*" in value:
        return None
    return value


def _normalize_identifier(identifier: str, asset_type: str) -> str | None:
    if not isinstance(identifier, str):
        return None
    asset_type = asset_type.upper() if isinstance(asset_type, str) else ""
    value = identifier.strip()
    if not value or value == "*":
        return None
    if asset_type in {"WILDCARD", "DOMAIN"}:
        return _host_rule(value)
    if asset_type in {"URL", "WEBSITE"}:
        return _host_rule(value)
    if asset_type == "IP_ADDRESS":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None
    if asset_type == "CIDR":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return None
    if asset_type in {"GOOGLE_PLAY_APP_ID", "APPLE_STORE_APP_ID", "SOURCE_CODE",
                      "EXECUTABLE", "DOWNLOADABLE_EXECUTABLE", "SMART_CONTRACT",
                      "HARDWARE", "OTHER", "NETWORK"}:
        return None
    # An unknown non-empty type is not safe to reinterpret. Older exports may
    # omit asset_type; infer only forms that map cleanly to Warden's host/network
    # rules, and never turn a bare app identifier into DNS scope.
    if asset_type:
        return None
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        pass
    if any(marker in value for marker in ("://", "/", ".", ":")):
        return _host_rule(value)
    return None


def normalize_hackerone(document) -> tuple[list[str], int]:
    """Return normalized rules and the number of skipped ineligible/unsupported rows."""
    if isinstance(document, list):
        rows = document
    elif isinstance(document, dict):
        rows = document.get("data", document.get("scopes"))
        if isinstance(rows, dict):
            rows = [rows]
        elif rows is None:
            rows = [document]
    else:
        raise _reject("HackerOne scope input must be a JSON object or array")
    if not isinstance(rows, list):
        raise _reject("HackerOne scope data must be an array")
    if len(rows) > MAX_SCOPE_RULES * 4:
        raise _reject("HackerOne scope input has too many rows")
    from .core import Rejected, Scope

    rules: list[str] = []
    skipped = 0
    supported = 0
    for row in rows:
        if not isinstance(row, dict):
            skipped += 1
            continue
        attributes = row.get("attributes", row)
        if not isinstance(attributes, dict):
            skipped += 1
            continue
        if not _eligible(attributes):
            skipped += 1
            continue
        identifier = attributes.get("asset_identifier", attributes.get("identifier"))
        rule = _normalize_identifier(identifier, attributes.get("asset_type", ""))
        if rule is None:
            skipped += 1
            continue
        try:
            normalized = Scope([rule])
        except Rejected:
            skipped += 1
            continue
        rules.extend(str(entry) for entry in normalized.rules)
        supported += 1
        if supported > MAX_SCOPE_RULES:
            raise _reject("HackerOne scope input has too many supported rules")
    return list(dict.fromkeys(rules)), skipped


def import_hackerone_scope(source: str | Path, destination: str | Path) -> dict:
    """Read a local HackerOne JSON export and write an exclusive scope file."""
    document = read_json(source)
    rules, skipped = normalize_hackerone(document)
    if not rules:
        raise _reject("no eligible HackerOne assets could be converted to scope rules")
    requested = Path(destination).expanduser()
    if requested.is_symlink():
        raise _reject("scope destination must not be a symlink")
    destination_path = requested.resolve()
    source_path = Path(source).expanduser().resolve()
    if destination_path == source_path:
        raise _reject("scope destination must differ from the HackerOne export")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(destination_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise _reject("scope destination already exists") from exc
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as output:
            output.write("# Warden scope generated from HackerOne structured scopes.\n")
            output.write("# Review every rule against the program policy before scanning.\n")
            for rule in rules:
                output.write(rule + "\n")
    except BaseException:
        destination_path.unlink(missing_ok=True)
        raise
    from .core import Scope

    scope = Scope(rules)
    return {"source": str(source_path), "path": str(destination_path),
            "rules": len(rules), "skipped": skipped, "warnings": scope.warnings(),
            "authorization": "review the generated file and pass it to daemon --scope --authorized"}


__all__ = ["import_hackerone_scope", "normalize_hackerone"]
