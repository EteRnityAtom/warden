"""Private profile-to-workflow bindings for the local web console.

A binding is metadata, not an execution grant.  It records which saved preset
the operator considers the current workflow for a profile, plus whether that
profile is one-shot or continuous.  The daemon still revalidates scope, tools
and the preset on every preview, run or scheduled tick.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .errors import Rejected

MAX_BINDINGS = 256
MAX_BYTES = 64 * 1024
PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
PRESET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
MODES = frozenset({"oneshot", "continuous"})


def _normalise(profile, preset, mode, interval):
    if not isinstance(profile, str) or not PROFILE_NAME.fullmatch(profile):
        raise Rejected("profile name must be 1 to 32 letters, digits, underscores or hyphens")
    if not isinstance(preset, str) or not PRESET_NAME.fullmatch(preset):
        raise Rejected("preset name must be 1 to 64 letters, digits, underscores or hyphens")
    if not isinstance(mode, str) or mode not in MODES:
        raise Rejected("workflow mode must be oneshot or continuous")
    if type(interval) is not int or not 60 <= interval <= 86400:
        raise Rejected("workflow interval must be 60 to 86400 seconds")
    return {"profile": profile, "preset": preset, "mode": mode, "interval": interval}


class WorkflowBindingStore:
    """One private JSON file, with the same ownership and atomicity rules as presets."""

    def __init__(self, root: Path | None = None):
        from .environment import data_root

        self.root = Path(root) if root is not None else data_root()
        self.path = self.root / "workflow-bindings.json"

    def _private_root(self, create=False):
        if create:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.root.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected("workflow binding directory must be owned and private")
        return True

    @contextmanager
    def _lock(self):
        self._private_root(create=True)
        descriptor = os.open(self.root / ".workflow-bindings.lock",
                             os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "a") as lock:
            info = os.fstat(lock.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                raise Rejected("workflow binding lock must be owned and private")
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def _load(self):
        if not self._private_root():
            return {}
        try:
            descriptor = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > MAX_BYTES):
                raise Rejected("workflow bindings must be an owned private file up to 64 KB")
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise Rejected("workflow bindings exceed 64 KB")
        try:
            document = json.loads(content)
        except (UnicodeError, ValueError, RecursionError) as error:
            raise Rejected(f"invalid workflow bindings: {error}") from error
        if not isinstance(document, dict) or document.get("version") != 1:
            raise Rejected("workflow bindings must use version 1")
        rows = document.get("bindings")
        if not isinstance(rows, dict) or len(rows) > MAX_BINDINGS:
            raise Rejected("workflow bindings exceed their capacity")
        result = {}
        for profile, record in rows.items():
            if not isinstance(record, dict):
                raise Rejected("workflow binding entries must be objects")
            checked = _normalise(profile, record.get("preset"), record.get("mode"),
                                 record.get("interval"))
            result[profile] = checked
        return result

    def _write(self, rows):
        content = (json.dumps({"version": 1, "bindings": rows}, indent=2,
                              sort_keys=True) + "\n").encode()
        if len(content) > MAX_BYTES:
            raise Rejected("workflow bindings exceed 64 KB")
        descriptor, temporary = tempfile.mkstemp(prefix=".bindings-", dir=self.root)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            Path(temporary).unlink(missing_ok=True)

    def get(self, profile):
        if not isinstance(profile, str) or not PROFILE_NAME.fullmatch(profile):
            raise Rejected("invalid profile name")
        return self._load().get(profile)

    def list(self):
        rows = self._load()
        return [rows[profile] for profile in sorted(rows)]

    def save(self, profile, preset, mode="oneshot", interval=3600):
        record = _normalise(profile, preset, mode, interval)
        with self._lock():
            rows = self._load()
            if profile not in rows and len(rows) >= MAX_BINDINGS:
                raise Rejected(f"workflow binding capacity is {MAX_BINDINGS}")
            rows[profile] = record
            self._write(rows)
        return record

    def remove(self, profile):
        if not isinstance(profile, str) or not PROFILE_NAME.fullmatch(profile):
            raise Rejected("invalid profile name")
        with self._lock():
            rows = self._load()
            if profile not in rows:
                raise Rejected("unknown workflow binding")
            del rows[profile]
            self._write(rows)
        return {"profile": profile, "removed": True}


__all__ = ["MAX_BINDINGS", "MAX_BYTES", "MODES", "WorkflowBindingStore"]
