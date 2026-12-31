"""Persistent standalone daemon configuration beside the daemon socket.

A managed workspace already stores its launch settings in the workspace
registry, but a daemon started directly from a shell or startup script used to
lose ``--meter-http`` and every execution limit on restart. This module stores
the non-secret daemon settings in a private ``daemon.json`` file next to the
Unix socket. The config is written atomically with mode 0600, validated on
load, and never stores scope credentials, tokens or API keys.
"""

from __future__ import annotations

import json
import math
import os
import stat
import tempfile
from pathlib import Path

from .core import Rejected

FILENAME = "daemon.json"
VERSION = 1
MAX_BYTES = 65_536
_INT_FIELDS = ("parallel", "rate_cap", "host_rate_cap", "host_parallel",
               "max_candidates", "max_output_lines")
_OPTIONAL_INT_FIELDS = {"host_rate_cap", "max_candidates", "max_output_lines"}
DEFAULTS = {
    "meter_http": False,
    "parallel": 0,
    "rate_cap": 0,
    "host_rate_cap": None,
    "host_parallel": 0,
    "max_candidates": None,
    "max_output_lines": None,
    "max_attempts": 3,
    "backoff_base": 1.0,
}
FIELDS = frozenset(DEFAULTS)
SETTINGS = FIELDS | {"version"}


def config_path(socket: Path) -> Path:
    return Path(socket).parent / FILENAME


def _private_directory(directory: Path) -> None:
    if directory.is_symlink():
        raise Rejected("daemon socket directory must not be a symlink")
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise Rejected(f"cannot create daemon socket directory: {exc}") from exc
    info = directory.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Rejected("socket directory must be owned by this user and private")


def _validate_int(name: str, value, *, required: bool = True) -> int | None:
    if value is None and not required:
        return None
    if type(value) is not int or value < 0:
        raise Rejected(f"daemon configuration {name} must be a non-negative integer")
    return value


def validate_settings(values: dict) -> dict:
    if not isinstance(values, dict):
        raise Rejected("daemon configuration must be a JSON object")
    unknown = set(values) - SETTINGS
    if unknown:
        raise Rejected(f"daemon configuration has unknown fields: {', '.join(sorted(unknown))}")
    if "version" in values and (type(values["version"]) is not int or values["version"] != VERSION):
        raise Rejected("daemon configuration version is unsupported")
    if type(values.get("meter_http")) is not bool:
        raise Rejected("daemon configuration meter_http must be true or false")
    result = {"version": VERSION, "meter_http": values["meter_http"]}
    for name in _INT_FIELDS:
        result[name] = _validate_int(name, values.get(name),
                                     required=name not in _OPTIONAL_INT_FIELDS)
    result["max_attempts"] = _validate_int("max_attempts", values.get("max_attempts"))
    if result["max_attempts"] < 1:
        raise Rejected("daemon configuration max_attempts must be at least 1")
    backoff = values.get("backoff_base")
    if (isinstance(backoff, bool) or not isinstance(backoff, (int, float))
            or not math.isfinite(backoff) or backoff < 0):
        raise Rejected("daemon configuration backoff_base must be a finite non-negative number")
    result["backoff_base"] = float(backoff)
    return result


def load_settings(socket: Path) -> dict | None:
    """Load and validate the private config next to *socket*, or ``None``."""
    path = config_path(socket)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Rejected(f"daemon configuration is unreadable: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise Rejected("daemon configuration must be a private regular file")
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Rejected("daemon configuration must be owned by this user and private")
    if info.st_size > MAX_BYTES:
        raise Rejected("daemon configuration exceeds 64 KB")
    try:
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise Rejected(f"daemon configuration is invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise Rejected("daemon configuration must be a JSON object")
    parsed.setdefault("version", VERSION)
    return validate_settings(parsed)


def save_settings(socket: Path, settings: dict) -> Path:
    """Validate and atomically write the private daemon configuration."""
    values = validate_settings({**settings, "version": VERSION})
    directory = Path(socket).parent
    _private_directory(directory)
    path = directory / FILENAME
    descriptor, temporary = tempfile.mkstemp(prefix=".daemon-config-", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(values, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return path


def explicit_daemon_options(argv: list[str] | tuple[str, ...]) -> frozenset[str]:
    """Names of daemon settings explicitly present in the CLI argv."""
    values = list(argv)
    try:
        start = values.index("daemon") + 1
    except ValueError:
        return frozenset()
    names = {
        "--meter-http": "meter_http", "--no-meter-http": "meter_http",
        "--parallel": "parallel", "--rate-cap": "rate_cap",
        "--host-rate-cap": "host_rate_cap", "--host-parallel": "host_parallel",
        "--max-candidates": "max_candidates", "--max-output-lines": "max_output_lines",
        "--max-attempts": "max_attempts", "--backoff-base": "backoff_base",
    }
    explicit = set()
    for token in values[start:]:
        option = token.split("=", 1)[0]
        if option in names:
            explicit.add(names[option])
    return frozenset(explicit)


def resolve_settings(socket: Path, args, explicit) -> dict:
    """Apply persisted values unless this invocation supplied an override."""
    stored = load_settings(socket)
    supplied = set(explicit or ())
    if getattr(args, "meter_http", None) is not None:
        supplied.add("meter_http")
    values = {}
    for name, default in DEFAULTS.items():
        if name in supplied:
            values[name] = getattr(args, name)
        elif stored is not None and name in stored:
            values[name] = stored[name]
        else:
            fallback = getattr(args, name, default)
            if name == "meter_http" and fallback is None:
                fallback = default
            values[name] = fallback
    return validate_settings({**values, "version": VERSION})


__all__ = ["DEFAULTS", "FILENAME", "config_path", "explicit_daemon_options",
           "load_settings", "resolve_settings", "save_settings", "validate_settings"]
