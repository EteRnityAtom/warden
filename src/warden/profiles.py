"""Private, session-scoped HTTP header profiles for supported adapters."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from .core import Rejected

PROFILE = re.compile(r"(?:low-priv|role-[a-z][a-z0-9_-]{0,31})\Z")
HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}\Z")
FORBIDDEN = {"host", "content-length", "transfer-encoding", "connection",
             "proxy-authorization", "proxy-connection", "upgrade"}


class ProfileStore:
    def __init__(self):
        self._headers: dict[str, tuple[str, ...]] = {"unauth": ()}

    def add(self, name: str, path: str) -> dict:
        if not isinstance(name, str) or not PROFILE.fullmatch(name):
            raise Rejected("profile name must be low-priv or role-NAME")
        source = Path(path).expanduser().resolve()
        if not source.is_file() or source.stat().st_size > 16_384:
            raise Rejected("profile header file must exist and be at most 16 KiB")
        info = source.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise Rejected("profile header file must be owned by this user and mode 0600")
        try:
            with source.open("r", encoding="utf-8") as stream:
                content = stream.read(16_385)
        except (OSError, UnicodeError) as exc:
            raise Rejected(f"cannot read profile header file: {exc}") from exc
        if len(content.encode("utf-8")) > 16_384:
            raise Rejected("profile header file grew beyond 16 KiB while reading")
        lines = content.splitlines()
        if not 1 <= len(lines) <= 100:
            raise Rejected("profile needs 1 to 100 header lines")
        parsed = []
        seen = set()
        for line in lines:
            key, separator, value = line.partition(":")
            if (not separator or not HEADER.fullmatch(key) or key.lower() in FORBIDDEN or
                    key.lower() in seen or not value.strip() or "#" in value or
                    any(ord(character) < 32 for character in value)):
                raise Rejected("profile contains an invalid, duplicate, or unsupported header")
            seen.add(key.lower())
            parsed.append(f"{key}: {value.strip()}")
        self._headers[name] = tuple(parsed)
        return {"name": name, "headers": len(parsed), "stored": True}

    def remove(self, name: str) -> dict:
        if name == "unauth" or name not in self._headers:
            raise Rejected("unknown removable profile")
        del self._headers[name]
        return {"name": name, "stored": False}

    def names(self) -> list[dict]:
        return [{"name": name, "headers": len(headers)}
                for name, headers in sorted(self._headers.items())]

    def headers(self, name: str) -> tuple[str, ...]:
        try:
            return self._headers[name]
        except (KeyError, TypeError) as exc:
            raise Rejected("unknown auth profile") from exc
