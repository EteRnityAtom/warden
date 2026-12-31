"""Secret redaction for logs, audit rows and error telemetry.

Warden must never write authentication tokens or credentials into logs. This
helper removes common URL/query, header and key-value secret shapes while
leaving ordinary diagnostic text readable. Callers can also pass exact secret
values (for example the active dashboard token) to redact even when they are
not in a recognisable field.
"""

from __future__ import annotations

import re

REDACTED = "[redacted]"

_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:access_token|token|api[_-]?key|key|secret|password|passwd|"
    r"auth|session(?:_id)?|sig|signature)=)([^&#\s'\"<>]+)")
_ASSIGNMENT_SECRET = re.compile(
    r"(?i)\b(access_token|token|api[_-]?key|apikey|secret|password|passwd|"
    r"warden_token|auth|session(?:_id)?)\s*([:=])\s*([^\s&;,'\"<>]+)")
_HEADER_SECRET = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-warden-token|cookie)\s*([:=])\s*"
    r"([^\r\n]+)")
_BEARER = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{4,}")
_URL_USERINFO = re.compile(r"(?i)(://)([^/\s:@]+):([^/\s@]+)@")


def redact(text, *secret_values: str) -> str:
    """Return *text* with tokens, credentials and explicit secrets removed."""
    value = str(text)
    for secret in secret_values:
        if isinstance(secret, str) and len(secret) >= 4:
            value = value.replace(secret, REDACTED)
    value = _QUERY_SECRET.sub(lambda match: match.group(1) + REDACTED, value)
    value = _ASSIGNMENT_SECRET.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}", value)
    value = _HEADER_SECRET.sub(
        lambda match: f"{match.group(1)}{match.group(2)} {REDACTED}", value)
    value = _BEARER.sub(lambda match: f"{match.group(1)} {REDACTED}", value)
    value = _URL_USERINFO.sub(
        lambda match: f"{match.group(1)}{match.group(2)}:{REDACTED}@", value)
    return value


__all__ = ["REDACTED", "redact"]
