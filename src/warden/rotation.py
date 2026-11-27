"""Use reviewed, already-provisioned FireProx or FlareProx endpoints.

The operator owns the deployment and its cloud-processing approval. This module
never creates cloud resources or guesses an account's credentials.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import yaml

from .config.inputs import read_text


def origin_of(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)


@dataclass(frozen=True)
class RotationBinding:
    provider: str
    origin: str
    endpoints: tuple[str, ...]
    client_signoff: str
    fingerprint: str

    def request(self, url: str, index: int) -> tuple[str, list[tuple[bytes, bytes]]]:
        if origin_of(url) != origin_of(self.origin):
            raise ValueError("rotation binding is restricted to its reviewed origin")
        endpoint = self.endpoints[index % len(self.endpoints)]
        if self.provider == "flareprox":
            return endpoint, [(b"x-target-url", url.encode("ascii"))]
        parts, gateway = urlsplit(url), urlsplit(endpoint)
        return urlunsplit(gateway._replace(path=gateway.path.rstrip("/") + (parts.path or "/"),
                                          query=parts.query)), []


def load_rotation(path: str, scope, target: str, *, enforce_review=True) -> RotationBinding:
    from .core import Rejected, host_of

    raw = read_text(path, 32768)
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise Rejected("invalid rotation binding YAML") from exc
    required = {"provider", "origin", "endpoints", "cloud_approved", "client_signoff",
                "redirects_disabled", "upstream_tls_verified", "headers_preserved"}
    if (not isinstance(data, dict) or set(data) - required or
            (set(data) != required if enforce_review else not {'provider', 'origin', 'endpoints'} <= set(data))):
        raise Rejected("rotation binding requires exactly the documented deployment contract fields")
    if (not isinstance(data["provider"], str) or data["provider"] not in {"fireprox", "flareprox"} or
            enforce_review and any(data[name] is not True for name in ("cloud_approved", "redirects_disabled",
                                                  "upstream_tls_verified", "headers_preserved"))):
        raise Rejected("reviewed routing, header preservation, TLS and cloud approval are required")
    signoff = data.get('client_signoff') if enforce_review else data.get('client_signoff') or 'operator-requested'
    if (not isinstance(signoff, str) or not 3 <= len(signoff) <= 200 or
            any(ord(char) < 32 for char in signoff)):
        raise Rejected("rotation binding needs a client sign-off reference")
    origin = data["origin"]
    host_of(origin)
    parts = urlsplit(origin)
    if (parts.scheme not in {"http", "https"} or parts.path not in {"", "/"} or
            parts.query or parts.fragment or not scope.allows(origin) or
            origin_of(origin) != origin_of(target)):
        raise Rejected("rotation origin must be an in-scope HTTP(S) origin matching the job")
    endpoints = data["endpoints"]
    if (not isinstance(endpoints, list) or not 1 <= len(endpoints) <= 32 or
            any(not isinstance(value, str) for value in endpoints) or len(set(endpoints)) != len(endpoints)):
        raise Rejected("rotation endpoints must contain 1 to 32 distinct gateway URLs")
    for endpoint in endpoints:
        host_of(endpoint)
        gateway = urlsplit(endpoint)
        if (gateway.scheme != "https" or gateway.port not in {None, 443} or gateway.query or gateway.fragment
                or "%" in gateway.path or "\\" in gateway.path or ".." in gateway.path.split("/")):
            raise Rejected("rotation endpoints require clean HTTPS gateway URLs")
        host = gateway.hostname or ""
        if data["provider"] == "fireprox":
            if (not re.fullmatch(r"[a-z0-9]+\.execute-api\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?", host)
                    or gateway.path.rstrip("/") != "/fireprox"):
                raise Rejected("FireProx endpoint must be its regional API Gateway /fireprox stage")
        elif not host.endswith(".workers.dev") or gateway.path not in {"", "/"}:
            raise Rejected("FlareProx endpoint must be a reviewed workers.dev root URL")
    fingerprint = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    return RotationBinding(data["provider"], origin, tuple(endpoints), signoff, fingerprint)
