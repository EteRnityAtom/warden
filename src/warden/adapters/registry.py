"""Adapter registry: the five proof adapters plus every declared tool spec.

``compatibility()`` never claims a tool works merely because it has an adapter
or resolves on PATH. A tool stays ``unverified`` until a smoke result is
recorded for it, which only happens after the tool actually ran against an
authorised lab target and produced the expected candidate kind.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import shlex
import shutil
import tempfile
import time
from functools import lru_cache
from pathlib import Path

from ..source_jobs import TOOLS as SOURCE_TOOLS
from ..verification import file_hash as _file_hash
from . import attack, cloud, deep_crawler, enum, extra, framework_playbooks, git_exposure, js_analyzer, plugins, recon, ws_fuzzer
from .base import Adapter
from .legacy import ADAPTERS as LEGACY_ADAPTERS
from .mvp import ADAPTERS as MVP_ADAPTERS
from .spec import SpecAdapter, ToolSpec

BUILTIN_SPECS: tuple[ToolSpec, ...] = (*recon.SPECS, *enum.SPECS, *attack.SPECS,
                                       *cloud.SPECS, *extra.SPECS, *deep_crawler.SPECS,
                                       *js_analyzer.SPECS, *framework_playbooks.SPECS,
                                       *git_exposure.SPECS, *ws_fuzzer.SPECS)
# Drop-in specs load after the built-ins and may not reuse their names, so a
# plugin can extend the toolkit but never silently replace a reviewed adapter.
RESERVED_NAMES = ({spec.name for spec in BUILTIN_SPECS} | set(MVP_ADAPTERS) | SOURCE_TOOLS |
                  {"assetfinder", "dnsx", "gau", "naabu", "waybackurls", "whatweb",
                   "bbot", "trickest", "notify", "massdns", "proxychains4", "testssl-openssl",
                   "warden-testssl-openssl"})
PLUGIN_SPECS, PLUGIN_LOADED, PLUGIN_PROBLEMS = plugins.load(reserved=RESERVED_NAMES)
SPECS: tuple[ToolSpec, ...] = (*BUILTIN_SPECS, *PLUGIN_SPECS)
ADAPTERS: dict[str, Adapter] = {**MVP_ADAPTERS, **LEGACY_ADAPTERS,
                                **{spec.name: SpecAdapter(spec) for spec in SPECS}}
from ..custom_tools import load as _load_custom_tools

_CUSTOM_ADAPTERS, CUSTOM_PROBLEMS = _load_custom_tools(set(ADAPTERS) | RESERVED_NAMES)
ADAPTERS.update({adapter.name: adapter for adapter in _CUSTOM_ADAPTERS})
SPEC_BY_NAME = {spec.name: spec for spec in SPECS}
SPEC_BY_NAME.update({adapter.name: adapter.spec for adapter in _CUSTOM_ADAPTERS})
_FINGERPRINT_CACHE: dict[tuple, dict] = {}
# Modules that cannot change a tool verdict: presentation, daemon, CLI, workspaces.


@lru_cache(maxsize=1)
def _capability_groups() -> dict[str, dict[str, set[Path]]]:
    """Each adapter's capability inputs, resolved once for this process."""
    from ..verification import capability_paths

    package = Path(__file__).resolve().parents[1]
    # Reuse shared path checks within this inventory only. /mnt/c stat/resolve
    # calls are costly; a process-wide existence cache would hide later edits.
    existing_cache = {}
    return {name: capability_paths(package, name, ADAPTERS.get(name), existing_cache)
            for name in set(ADAPTERS) | SOURCE_TOOLS}


@lru_cache(maxsize=1)
def _code_paths() -> frozenset[Path]:
    """Files that can change an adapter's command or its parsed output.

    UI, daemon and storage modules are excluded on purpose: editing the TUI must
    not invalidate a recorded tool verdict. Anything that builds argv (adapters,
    tool/native catalogs, the shipped native-flag data) or interprets output
    (core) is included, so a real behaviour change still invalidates the pass.
    """
    return frozenset(path for groups in _capability_groups().values()
                     for paths in groups.values() for path in paths)


_FINGERPRINT_PATHS = _code_paths()
_LOADED_SOURCE_HASHES = {path: _file_hash(path) for path in _FINGERPRINT_PATHS}

def _package_digest(hashes=None):
    from ..verification import path_label

    package = Path(__file__).resolve().parents[1]
    hashes = _LOADED_SOURCE_HASHES if hashes is None else hashes
    digest = hashlib.sha256()
    for path in sorted(hashes, key=lambda value: path_label(value, package)):
        digest.update(path_label(path, package).encode())
        digest.update(hashes[path].encode())
    return digest.hexdigest()


_LOADED_PACKAGE_SHA256 = _package_digest()
_STARTUP_ATTESTATION = _LOADED_PACKAGE_SHA256


def _fingerprint(name: str) -> dict | None:
    """Bind a verdict to the executable bytes and the code that interprets them."""
    adapter = ADAPTERS.get(name)
    if adapter is None and name not in SOURCE_TOOLS:
        return None
    spec = getattr(adapter, "spec", None)
    executable = shutil.which(spec.binary if spec else name)
    if executable is None:
        return None
    try:
        binary = Path(executable).resolve(strict=True)
        stat = binary.stat()
        code = hashlib.sha256()
        from ..verification import (
            backend_paths,
            capability_paths,
            digest_paths,
            path_label,
            related_backends,
        )

        package = Path(__file__).resolve().parents[1]
        groups = capability_paths(package, name, adapter)
        package_paths = set().union(*groups.values())
        paths = set(package_paths)
        paths.update(backend_paths(binary) - {binary})
        paths.update(related_backends(name))
        # Private Python tool launchers are tiny shell scripts. A changed
        # backend script must invalidate their smoke even if the launcher stays
        # byte-for-byte identical. Parse argv; never execute launcher text.
        if stat.st_size <= 16_384:
            launcher = binary.read_text(encoding="utf-8", errors="replace")
            if launcher.startswith("#!/bin/sh\nexec "):
                for token in shlex.split(launcher.splitlines()[1])[1:]:
                    reference = Path(token)
                    if reference.is_absolute() and reference.suffix == ".py":
                        if not reference.is_file() or reference.stat().st_size > 8_000_000:
                            return None
                        paths.add(reference.resolve())
        if name == "testssl":
            runtime = shutil.which("warden-testssl-openssl")
            if runtime is None:
                return None
            paths.add(Path(runtime).resolve())
        if spec is not None:
            from ..verification import _source_path

            for callback in (spec.argv, spec.parse, spec.parse_target, spec.parse_many, spec.parse_many_target):
                if callback is not None:
                    # _source_path understands compiled callbacks, where
                    # inspect.getsourcefile raises TypeError and the whole
                    # fingerprint would be lost.
                    source = _source_path(callback)
                    if source:
                        paths.add(source)
        for path in sorted(paths, key=lambda value: path_label(value, package)):
            content_hash = _file_hash(path)
            code.update(path_label(path, package).encode())
            code.update(content_hash.encode())
            if path in package_paths and _LOADED_SOURCE_HASHES.get(path) != content_hash:
                return None
        if _LOADED_PACKAGE_SHA256 != _STARTUP_ATTESTATION:
            return None  # Restart before attesting to code edited under this process.
        key = (str(binary), stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, code.hexdigest())
        if key in _FINGERPRINT_CACHE:
            return _FINGERPRINT_CACHE[key]
        digest = hashlib.sha256()
        with binary.open("rb") as stream:
            while chunk := stream.read(1_048_576):
                digest.update(chunk)
        result = {"binary": str(binary), "binary_sha256": digest.hexdigest(),
                  "code_sha256": code.hexdigest(),
                  "capabilities": {kind: digest_paths(values, package) for kind, values in groups.items()}}
        if len(_FINGERPRINT_CACHE) >= 1024:
            _FINGERPRINT_CACHE.clear()
        _FINGERPRINT_CACHE[key] = result
        return result
    except (OSError, TypeError, ValueError):
        return None


def get(name: str) -> Adapter | None:
    return ADAPTERS.get(name)


def register(spec: ToolSpec) -> None:
    """Install one more spec into a running process.

    Used by tests and by tooling that resolves specs itself; the CLI and daemon
    only ever see what :func:`plugins.load` found at import.
    """
    reason = plugins.rejection(spec, set(ADAPTERS) | RESERVED_NAMES)
    if reason:
        raise ValueError(reason)
    ADAPTERS[spec.name] = SpecAdapter(spec)
    SPEC_BY_NAME[spec.name] = spec
    from warden import core

    core.TOOLS.add(spec.name)
    if spec.http:
        core.HTTP_TOOLS.add(spec.name)
    _capability_groups.cache_clear()
    _code_paths.cache_clear()
    for path in _code_paths():
        if path not in _LOADED_SOURCE_HASHES:
            _LOADED_SOURCE_HASHES[path] = _file_hash(path)
    from ..planning import schema_id

    schema_id.cache_clear()


def plugin_report() -> dict:
    """Where plugins came from, what loaded, and why anything was skipped."""
    return {"directories": [str(directory) for directory in plugins.directories()],
            "loaded": PLUGIN_LOADED, "problems": PLUGIN_PROBLEMS,
            'custom_tools': custom_report(), 'custom_problems': CUSTOM_PROBLEMS}


def custom_report():
    return [adapter.report() for adapter in ADAPTERS.values() if hasattr(adapter, 'definition')]


def read_custom():
    snapshot = ADAPTERS.copy()
    old = {name for name, adapter in snapshot.items() if hasattr(adapter, 'definition')}
    return _load_custom_tools((set(snapshot) - old) | RESERVED_NAMES)


def reload_custom(loaded=None):
    global CUSTOM_PROBLEMS
    from warden import core

    old = {name for name, adapter in ADAPTERS.items() if hasattr(adapter, 'definition')}
    incoming, CUSTOM_PROBLEMS = read_custom() if loaded is None else loaded
    for name in old:
        ADAPTERS.pop(name, None)
        SPEC_BY_NAME.pop(name, None)
        core.TOOLS.discard(name)
        core.HTTP_TOOLS.discard(name)
    for adapter in incoming:
        ADAPTERS[adapter.name] = adapter
        SPEC_BY_NAME[adapter.name] = adapter.spec
        core.TOOLS.add(adapter.name)
        if adapter.http:
            core.HTTP_TOOLS.add(adapter.name)
    definitions = {adapter.definition_path for adapter in incoming}
    _capability_groups.cache_clear()
    _code_paths.cache_clear()
    for path in _code_paths():
        if path not in _LOADED_SOURCE_HASHES or path in definitions:
            _LOADED_SOURCE_HASHES[path] = _file_hash(path)
    from ..planning import schema_id

    schema_id.cache_clear()
    return {'tools': custom_report(), 'problems': CUSTOM_PROBLEMS}


def names() -> tuple[str, ...]:
    return tuple(sorted(ADAPTERS))


def http_tools() -> set[str]:
    return {name for name, adapter in ADAPTERS.items() if getattr(adapter, "http", False)}


def stdin_tools() -> set[str]:
    return {name for name, adapter in ADAPTERS.items() if getattr(adapter, "stdin", False)}


def specs(*, native_mode=False) -> list[dict]:
    from ..tool_options import tool_schema

    return [{"name": spec.name, "binary": spec.binary, "stdin": spec.stdin,
             "http": spec.http, "options": sorted(tool_schema(spec.name)), "notes": spec.notes,
             'launchable': native_mode or not bool(spec.blocked_reason), 'blocked_reason': '' if native_mode else spec.blocked_reason}
            for spec in sorted(SPEC_BY_NAME.values(), key=lambda item: item.name)]


def smoke_results(path: Path | str) -> dict:
    """Read recorded smoke results; a missing or unreadable file means none."""
    try:
        with Path(path).open("r", encoding="utf-8") as stream:
            raw = stream.read(1_000_001)
        if len(raw) > 1_000_000:
            return {}
        data = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return {name: row for name, row in data.items() if isinstance(row, dict)} if isinstance(data, dict) else {}


SMOKE_KINDS = frozenset({"asset", "endpoint", "service", "finding_candidate"})


def _smoke_verdict(result: dict | None, blocked: str) -> bool:
    """The recorded verdict itself, before asking which build it describes."""
    if not result or blocked or result.get("schema") != 2:
        return False
    if result.get("state") != "succeeded" or result.get("produced_expected_output") is not True:
        return False
    if result.get("expected_kind") not in SMOKE_KINDS:
        return False
    return not result.get("meter_required") or bool(result.get("requests_sent", 0))


def _smoke_passed(name: str, result: dict | None, blocked: str) -> bool:
    """A recorded smoke counts only for the build installed right now."""
    if not _smoke_verdict(result, blocked):
        return False
    current = _fingerprint(name)
    return current is not None and result.get("fingerprint") == current


def _tool_code_matches(name: str, result: dict) -> bool:
    """Whether the recorded code digests describe this tool on this build.

    Each tool is compared with its own capability files, so an edit to one
    adapter leaves the other tools' cards alone. Hashes come from the code this
    process loaded at startup, so a card costs no disk reads.
    """
    groups = _capability_groups().get(name)
    recorded = (result.get("fingerprint") or {}).get("capabilities")
    if not groups or not isinstance(recorded, dict):
        return False
    from ..verification import digest_paths

    package = Path(__file__).resolve().parents[1]
    for kind, paths in groups.items():
        loaded = {path: _LOADED_SOURCE_HASHES.get(path) for path in paths}
        if None in loaded.values() or recorded.get(kind) != digest_paths(paths, package, loaded):
            return False
    return True


def _build_matches(name: str, result: dict) -> bool:
    """The cheap build check a card can afford to run.

    Compares the recorded executable bytes with the installed ones, and the
    recorded capability digests for this tool's own files. The full adapter
    fingerprint is left to :func:`compatibility`, which a card cannot pay for
    once per tool.
    """
    recorded = result.get("fingerprint") or {}
    binary = recorded.get("binary")
    if not isinstance(binary, str) or not binary:
        return False
    spec = SPEC_BY_NAME.get(name)
    executable = shutil.which(spec.binary if spec is not None else name)
    if executable is None:
        return False
    try:
        installed = Path(executable).resolve(strict=True)
        recorded_path = Path(binary).resolve(strict=True)
    except OSError:
        return False
    return (recorded_path == installed
            and _file_hash(installed) == recorded.get("binary_sha256")
            and _tool_code_matches(name, result))


def execution_state(name: str, path: Path | str | None = None, *, native_mode=False) -> str:
    """``verified`` only after a smoke run on this build passed.

    ``path`` is the smoke evidence file; ``None`` means no evidence is
    readable, so the answer is ``unverified``. A recorded smoke for another
    build, or one without a recorded build identity, stays ``unverified``.
    """
    result = smoke_results(path).get(name) if path is not None else None
    blocked = SPEC_BY_NAME[name].blocked_reason if name in SPEC_BY_NAME and not native_mode else ''
    verified = _smoke_verdict(result, blocked) and _build_matches(name, result)
    return "verified" if verified else "unverified"


def compatibility(path: Path | None = None, *, native_mode=False) -> list[dict]:
    """Adapter coverage with the evidence behind each verdict."""
    recorded = smoke_results(path) if path is not None else {}
    rows = []
    for name in sorted(set(names()) | SOURCE_TOOLS):
        result = recorded.get(name)
        reason = SPEC_BY_NAME[name].blocked_reason if name in SPEC_BY_NAME and not native_mode else ''
        compatible = _smoke_passed(name, result, reason)
        rows.append({"name": name, "adapter": "implemented",
                     "job_kind": "source" if name in SOURCE_TOOLS else "target",
                     "compatibility": "verified" if compatible else "unverified",
                      'verification_reason': ('expected output observed for these execution inputs' if compatible else
                          reason or 'no current positive smoke; inspect evidence and rerun an authorized smoke'),
                     'launchable': not bool(reason), 'blocked_reason': reason,
                     "smoke": result or None,
                      'verified_capabilities': {'launch': compatible, 'parse': compatible,
                          'http_meter': bool(compatible and result.get('meter_required') and result.get('requests_sent', 0) > 0),
                          'progress': bool(compatible and result.get('progress_observed'))},
                     "notes": SPEC_BY_NAME[name].notes if name in SPEC_BY_NAME else
                     "Local source snapshot scanner" if name in SOURCE_TOOLS else "Phase 1 proof adapter"})
    return rows


def record_smoke(path: Path, results: list[dict]) -> dict:
    """Keep concurrent CLI/daemon smokes from overwriting one another's evidence."""
    from warden.core import Rejected

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise Rejected("smoke evidence directory must be owned by this user and private")
    descriptor = os.open(path.with_name("." + path.name + ".lock"),
                         os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a") as lock:
        info = os.fstat(lock.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected("smoke lock must be owned by this user and private")
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _record_smoke(path, results)


def _record_smoke(path: Path, results: list[dict]) -> dict:
    """Persist smoke verdicts so compatibility survives a daemon restart."""
    from warden.core import Rejected

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise Rejected("smoke evidence directory must be owned by this user and private")
    if path.is_symlink():
        raise Rejected("smoke evidence must not be a symlink")
    merged = smoke_results(path)
    for result in results:
        name = result.get("tool")
        if isinstance(name, str) and name in set(ADAPTERS) | SOURCE_TOOLS:
            fingerprint = _fingerprint(name)
            passed = (result.get("compatible") is True and result.get("state") == "succeeded"
                      and result.get("produced_expected_output") is True and fingerprint is not None
                      and result.get("execution_fingerprint", fingerprint) == fingerprint)
            previous = merged.get(name)
            history = list(previous.get('history', [])) if previous else []
            if previous:
                history.append({key: previous.get(key) for key in
                    ('recorded_at', 'compatible', 'expected_kind', 'progress_observed', 'requests_sent', 'state', 'scenario')})
            merged[name] = {"schema": 2, "compatible": passed, "recorded_at": time.time(),
                            "fingerprint": fingerprint, "package_sha256": _LOADED_PACKAGE_SHA256,
                            "expected_kind": result.get("expected_kind"),
                            "progress_observed": result.get("progress_observed", False),
                            "meter_required": result.get("meter_required", False),
                            "requests_sent": result.get("requests_sent", 0),
                            "state": result.get("state"),
                            'scenario': result.get('scenario'), 'history': history[-3:],
                            "produced_expected_output": result.get("produced_expected_output")}
    serialized = json.dumps(merged, indent=2, sort_keys=True)
    if len(serialized.encode()) > 900_000:
        raise Rejected('smoke evidence capacity reached; archive old technical evidence before recording more')
    descriptor, temporary = tempfile.mkstemp(prefix=".smoke-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(serialized)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return merged


__all__ = [
    "ADAPTERS",
    "PLUGIN_LOADED",
    "PLUGIN_PROBLEMS",
    "PLUGIN_SPECS",
    "SPECS",
    "SPEC_BY_NAME",
    "compatibility",
    "execution_state",
    "get",
    "http_tools",
    "names",
    "plugin_report",
    "record_smoke",
    "register",
    "smoke_results",
    "specs",
    "stdin_tools",
]
