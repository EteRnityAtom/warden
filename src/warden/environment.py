"""Paths and platform checks that follow the current WSL installation."""

from __future__ import annotations

import os
import shutil
import time
import uuid
from importlib import resources
from pathlib import Path

from .core import Rejected


def data_root() -> Path:
    """``<XDG_DATA_HOME>/warden``; a relative value is refused, not ignored.

    ``warden.sh`` and ``install.sh`` already reject a relative value. Falling
    back here made the same mistake select ``~/.local/share`` instead of
    failing, so the data root depended on which entry point ran.
    """
    configured = os.environ.get("XDG_DATA_HOME")
    if not configured:
        return Path.home() / ".local" / "share" / "warden"
    if not Path(configured).is_absolute():
        raise Rejected(f"XDG_DATA_HOME must be an absolute path: {configured}")
    return Path(configured).expanduser() / "warden"


def ensure_data_root() -> Path:
    """Create the private state root, repairing a permissive existing directory."""
    root = data_root()
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)
    except OSError:
        pass
    return root


def results_db_path() -> Path:
    """Per-session SQLite archive; timestamp and entropy keep sessions separate."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    return ensure_data_root() / "results" / f"warden-{stamp}-{uuid.uuid4().hex[:6]}.sqlite"


def resume_db_path() -> Path:
    """Durable Phase 1 checkpoint store, separate from session snapshots."""
    return ensure_data_root() / "resume" / "checkpoints.sqlite"


def managed_bin() -> Path:
    return data_root() / "bin"


def installed_binary(name: str) -> str | None:
    """Locate a managed tool even when setup has not exported its bin dir yet."""
    found = shutil.which(name)
    if found:
        return found
    candidate = managed_bin() / name
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def configure_path() -> None:
    """Make Warden-installed executables visible without shell startup files.

    ``$HOME/go/bin`` is included as well: tools installed outside Warden's own
    GOBIN would otherwise be shadowed by unrelated executables earlier on PATH
    (the Python ``httpx`` client, for example, ships an ``httpx`` command that
    rejects ProjectDiscovery's ``-u``).

    Every launcher and script calls this before it does work, and the managed
    bin lives in the data root, so an unusable ``XDG_DATA_HOME`` is reported
    here as one line instead of a traceback from the PATH setup.
    """
    try:
        directory = str(managed_bin())
    except Rejected as exc:
        raise SystemExit(str(exc)) from exc
    gopath_bin = Path.home() / "go" / "bin"
    entries = os.environ.get("PATH", "").split(os.pathsep)
    prefix = [directory]
    if gopath_bin.is_dir():
        prefix.append(str(gopath_bin))
    os.environ["PATH"] = os.pathsep.join(prefix + [entry for entry in entries if entry not in prefix])


def checklist_index() -> Path:
    override = os.environ.get("WARDEN_CHECKLIST_INDEX")
    if override:
        return Path(override).expanduser()
    return Path(str(resources.files("warden").joinpath("data/checklist_v32_index.md")))


def kit_root() -> Path:
    override = os.environ.get("WARDEN_KIT_ROOT")
    if override:
        return Path(override).expanduser()
    original = Path("/mnt/c/PentestTools")
    return original if original.is_dir() else data_root() / "kit"


def platform_info() -> dict:
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
        lines = Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise Rejected(f"cannot identify the WSL distribution: {exc}") from exc
    fields = dict(line.split("=", 1) for line in lines if "=" in line)
    distro = fields.get("ID", "").strip('"').lower()
    is_wsl = "microsoft" in release or bool(os.environ.get("WSL_INTEROP"))
    return {"wsl": is_wsl, "distro": distro, "supported": is_wsl and distro == "kali"}


def require_kali_wsl() -> dict:
    info = platform_info()
    if not info["supported"]:
        raise Rejected("Warden setup and daemon require a Kali WSL distribution")
    return info
