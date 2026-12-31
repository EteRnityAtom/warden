"""Shared Host-header and private authentication-file guards for web consoles."""

from __future__ import annotations

import ipaddress
import os
import stat
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_HOSTS = 32
_MAX_AUTH_BYTES = 4096


def normalize_hostname(value) -> str:
    if not isinstance(value, str):
        raise ValueError("allowed host must be text")
    text = value.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text or len(text) > 253 or text.endswith("."):
        raise ValueError(f"invalid allowed host: {value!r}")
    if ":" in text:
        try:
            return str(ipaddress.ip_address(text))
        except ValueError as exc:
            raise ValueError(f"invalid IP literal in allowed host: {value!r}") from exc
    labels = text.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           or not all(character.isalnum() or character == "-" for character in label)
           for label in labels):
        raise ValueError(f"invalid allowed host: {value!r}")
    return text


def allowed_host_set(extra=None, environ=None) -> frozenset[str]:
    """Loopback names plus explicitly configured console hostnames.

    ``WARDEN_WEB_ALLOWED_HOSTS`` is a comma/whitespace-separated list for
    service units; ``--allow-host`` supplies the same names on the command line.
    Invalid entries fail startup instead of silently widening the allowlist.
    """
    environment = os.environ if environ is None else environ
    configured: list[str] = []
    if extra:
        if isinstance(extra, str):
            configured.extend(extra.replace(",", " ").split())
        else:
            configured.extend(extra)
    raw_env = environment.get("WARDEN_WEB_ALLOWED_HOSTS", "")
    if raw_env:
        if len(raw_env) > 4096:
            raise ValueError("WARDEN_WEB_ALLOWED_HOSTS is too long")
        configured.extend(raw_env.replace(",", " ").split())
    result = set(LOOPBACK_HOSTS)
    extras = []
    for item in configured:
        host = normalize_hostname(item)
        if host not in result:
            extras.append(host)
    if len(set(extras)) > MAX_HOSTS:
        raise ValueError(f"at most {MAX_HOSTS} extra console hosts are allowed")
    result.update(extras)
    return frozenset(result)


def single_host_header(headers):
    """Return exactly one Host header value, or ``None`` when absent/repeated."""
    if hasattr(headers, "get_all"):
        values = headers.get_all("Host") or []
        if len(values) != 1:
            return None
        return values[0]
    value = headers.get("Host")
    return value if isinstance(value, str) else None


def host_header_allowed(header, allowed: frozenset[str], port: int) -> bool:
    """Strict Host allowlist parser for loopback and configured console names.

    Rejects missing/repeated Host headers, userinfo, paths, queries, fragments,
    whitespace/control characters, unlisted names, malformed ports and a host
    port that differs from the console's actual listening port.
    """
    if not isinstance(header, str) or not header or len(header) > 512:
        return False
    if any(ord(character) < 33 or ord(character) == 127 for character in header):
        return False
    if "\\" in header or "@" in header or header.endswith(":"):
        return False
    try:
        parts = urlsplit("//" + header)
        hostname = parts.hostname
        host_port = parts.port
    except ValueError:
        return False
    if (not hostname or hostname not in allowed or parts.username is not None
            or parts.password is not None or parts.path or parts.query or parts.fragment):
        return False
    if host_port is not None and host_port != port:
        return False
    return True


def write_private_auth_file(path, url: str) -> Path:
    """Atomically write the token-bearing console URL with mode 0600."""
    destination = Path(path)
    if destination.is_symlink():
        raise ValueError("console authentication file must not be a symlink")
    directory = destination.parent
    if directory.is_symlink():
        raise ValueError("console authentication directory must not be a symlink")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=".web-auth-", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(url.rstrip("\n") + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return destination


def remove_private_auth_file(path, expected_url: str | None = None) -> bool:
    """Remove this console's private URL file if it still holds our URL."""
    target = Path(path)
    try:
        info = target.lstat()
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    if expected_url is not None:
        try:
            data = target.read_text(encoding="utf-8")[: _MAX_AUTH_BYTES + 1]
        except OSError:
            return False
        if data.rstrip("\n") != expected_url.rstrip("\n"):
            return False
    try:
        target.unlink()
        return True
    except OSError:
        return False


__all__ = ["LOOPBACK_HOSTS", "allowed_host_set", "host_header_allowed",
           "normalize_hostname", "remove_private_auth_file", "single_host_header",
           "write_private_auth_file"]
