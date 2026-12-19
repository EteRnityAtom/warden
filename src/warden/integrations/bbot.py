"""BBOT launch profiles, module exclusions and raw-output retention.

Warden never edits BBOT's own configuration. It passes an explicit, bounded
argument vector and consumes BBOT's NDJSON read-only, so a BBOT upgrade changes
only this file.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

PASSIVE = "passive-subdomains"
ACTIVE = "active-http"
PROFILES = (PASSIVE, ACTIVE)

BASE = ("--no-deps", "--json", "-y")

# Modules that need no API key, so setup does not drop them, but consume an
# unbounded shared quota or address space.  ``shodan_idb`` returned HTTP 429
# from internetdb.shodan.io on a wide passive seed and built a multi-hour
# backlog.  ``ipneighbor`` walks every neighbour of every discovered host: on a
# wide seed it emitted thousands of IP_ADDRESS records and zero DNS names, all
# outside a host-scoped engagement, while holding the run past its wall clock.
# A launcher
# skips both by default; the operator can still ask for them explicitly.
KEYLESS_THROTTLED = ("ipneighbor", "shodan_idb")

# Raw NDJSON retention under the data root.  Both caps are applied after every
# kept launch and by an explicit prune; the newest run and any run still active
# are always preserved.
RAW_RUN_LIMIT = 10
RAW_BYTE_LIMIT = 2 * 1024 ** 3


def argv(profile: str, host: str, rate: int | None = None, *,
         exclude_modules=()) -> list[str]:
    """Build the stock-BBOT argument vector for one reviewed profile."""
    if profile == PASSIVE:
        if rate is not None:
            raise ValueError("passive BBOT does not accept an active request rate")
        command = ["bbot", "-t", host, "-f", "subdomain-enum", "-rf", "passive", *BASE]
    elif profile == ACTIVE:
        if not isinstance(rate, int) or rate < 1:
            raise ValueError("active BBOT requires a positive request rate")
        command = ["bbot", "-t", host, "-m", "httpx", "-rf", "active", "safe", *BASE, "-c",
                   "web.spider_distance=0", "web.http_max_redirects=0",
                   "modules.httpx.threads=1", "modules.httpx.in_scope_only=true",
                   "modules.httpx.max_response_size=1048576",
                   "scope.search_distance=0", "speculate=false", "excavate=false"]
    else:
        raise ValueError(f"BBOT profile must be one of {', '.join(PROFILES)}")
    return [*command, "-em", *exclude_modules] if exclude_modules else command


def requires_rate(profile: str) -> bool:
    return profile == ACTIVE


def prime_deps_status(home: str | Path) -> Path:
    """Pre-seed BBOT's dependency cache for an isolated HOME.

    BBOT 2.7.1 runs ``install_core_deps`` before it checks ``--no-deps``.
    In a fresh HOME that invokes ``ansible-galaxy collection install``
    and hangs the launch.  The core CLI dependencies are already present,
    so record the Ansible collection as installed and keep launch offline.
    """
    path = Path(home) / ".bbot" / "cache" / "depsinstaller" / "setup_status.json"
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    status = {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            status = loaded
    except (OSError, ValueError):
        pass
    status.setdefault("ansible:community.general", True)
    path.write_text(json.dumps(status), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def output_root() -> Path:
    """Private directory that holds kept BBOT scan directories."""
    from ..environment import data_root

    root = data_root() / "bbot"
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)
    except OSError:
        pass
    return root


def scan_name(job_id: str) -> str:
    """BBOT scan name used for one Warden job; also its directory name."""
    if not job_id or any(character not in "0123456789abcdef" for character in job_id):
        raise ValueError("BBOT job id must be lowercase hexadecimal")
    return f"warden_{job_id}"


def output_path(job_id: str) -> Path:
    """Where BBOT writes its NDJSON for this job when raw output is kept."""
    return output_root() / scan_name(job_id) / "output.json"


def directory_bytes(path: Path) -> int:
    """Bytes held by the files below one kept scan directory."""
    total = 0
    for item in path.rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def has_files(path: Path) -> bool:
    """True when a scan directory still holds at least one file.

    A directory that cannot be inspected is reported as non-empty, so a
    finalizer never deletes artifacts it could not list.
    """
    try:
        return any(item.is_file() and not item.is_symlink() for item in path.rglob("*"))
    except OSError:
        return True


def prune(*, keep: int = RAW_RUN_LIMIT, max_bytes: int = RAW_BYTE_LIMIT,
          protect=frozenset()) -> dict:
    """Bound kept raw NDJSON by run count, then by total bytes.

    ``protect`` holds JOB ids whose run is still active; their directories are
    never removed.  Only ``warden_<hex>`` directories below :func:`output_root`
    are considered, so an operator's own files beside them are left alone.
    """
    if keep < 1:
        raise ValueError("keep must be at least one run")
    root = output_root()
    protected = {scan_name(job_id) for job_id in protect}
    scans = []
    for entry in root.iterdir():
        if entry.is_symlink() or not entry.is_dir() or not entry.name.startswith("warden_"):
            continue
        try:
            scans.append((entry.stat().st_mtime, entry.name, entry))
        except OSError:
            continue
    scans.sort(key=lambda item: (item[0], item[1]), reverse=True)
    removed = 0
    retained: list[Path] = []
    for index, (_, name, path) in enumerate(scans):
        if name in protected or index < keep:
            retained.append(path)
            continue
        try:
            shutil.rmtree(path)
        except OSError:
            retained.append(path)
        else:
            removed += 1
    total = sum(directory_bytes(path) for path in retained)
    newest = retained[0] if retained else None
    index = len(retained) - 1
    while total > max_bytes and index >= 0:
        path = retained[index]
        if path is newest or path.name in protected:
            index -= 1
            continue
        size = directory_bytes(path)
        try:
            shutil.rmtree(path)
        except OSError:
            index -= 1
            continue
        total -= size
        removed += 1
        del retained[index]
        index -= 1
    return {"root": str(root), "removed": removed, "kept": len(retained),
            "bytes": total, "run_limit": keep, "byte_limit": max_bytes}


__all__ = ["ACTIVE", "BASE", "KEYLESS_THROTTLED", "PASSIVE", "PROFILES",
           "RAW_BYTE_LIMIT", "RAW_RUN_LIMIT", "argv", "directory_bytes", "has_files",
           "output_path", "output_root", "prime_deps_status", "prune", "requires_rate",
           "scan_name"]
