"""Paths and platform checks for the current Linux installation."""

from __future__ import annotations

import os
import shutil
import sys
import time
import uuid
from importlib import resources
from pathlib import Path

from .core import Rejected


def data_root() -> Path:
    """``~/warden`` by default; explicit roots remain available for isolation.

    ``WARDEN_HOME`` selects the root directly. ``XDG_DATA_HOME`` keeps its
    historical ``<XDG_DATA_HOME>/warden`` meaning for tests. A relative value
    is refused, never silently ignored.
    """
    warden_home = os.environ.get("WARDEN_HOME")
    if warden_home:
        if not Path(warden_home).is_absolute():
            raise Rejected(f"WARDEN_HOME must be an absolute path: {warden_home}")
        return Path(warden_home)
    configured = os.environ.get("XDG_DATA_HOME")
    if not configured:
        return Path.home() / "warden"
    if not Path(configured).is_absolute():
        raise Rejected(f"XDG_DATA_HOME must be an absolute path: {configured}")
    return Path(configured) / "warden"


def ensure_data_root() -> Path:
    """Create the private state root, repairing a permissive existing directory."""
    root = data_root()
    if root.is_symlink():
        raise Rejected("Warden data directory must not be a symlink")
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)
    except OSError:
        pass
    return root


LAYOUT_DIRS = (
    "bin", "cache/pip", "cache/uv", "cargo", "config/go", "custom-tools",
    "go/bin", "go/pkg/mod", "logs", "pipx", "plugins", "presets", "reports",
    "resources", "results/archive", "run", "targets", "templates", "tmp",
    "wordlists", "workspaces",
)


def ensure_data_layout() -> Path:
    """Create every Warden-managed subfolder inside the private data root.

    All installs, caches, plugin paths, reports, target state and session
    archives live under this one folder, so moving or deleting it moves or
    deletes the complete Warden installation data.
    """
    root = ensure_data_root()
    for relative in LAYOUT_DIRS:
        path = root
        for part in Path(relative).parts:
            path = path / part
            if path.is_symlink():
                raise Rejected(f"Warden data path must not be a symlink: {path.relative_to(root)}")
            path.mkdir(mode=0o700, exist_ok=True)
            try:
                if path.stat().st_mode & 0o077:
                    path.chmod(0o700)
            except OSError:
                pass
    return root


def targets_root() -> Path:
    """Root that holds one persistent folder per target."""
    return data_root() / "targets"


def ensure_targets_root() -> Path:
    """Create the private per-target folder root."""
    root = ensure_data_root() / "targets"
    if root.is_symlink():
        raise Rejected("targets directory must not be a symlink")
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if root.stat().st_mode & 0o077:
            root.chmod(0o700)
    except OSError:
        pass
    return root


def results_dir() -> Path:
    """Directory holding this data root's SQLite session archives."""
    return ensure_data_root() / "results"


def results_db_path() -> Path:
    """Stable live session archive inside this folder (``results/current.sqlite``).

    A clean startup moves the previous file into ``results/archive/`` and
    restores its candidates into the new live session by default. The stable
    filename lets every startup, the console and the CLI find the same data
    folder without guessing a timestamp.
    """
    return results_dir() / "current.sqlite"


def seclists_dir() -> Path:
    """Optional operator-managed SecLists tree inside the Warden folder."""
    return data_root() / "wordlists" / "seclists"


def archive_previous_results(path: Path) -> Path | None:
    """Move a stable session archive into ``results/archive/`` before a new one.

    Overwriting ``current.sqlite`` is what made earlier sessions unreachable:
    after the next launch nothing could name the file that had just been
    replaced. Rotation keeps every session under a name the console can list.
    """
    path = Path(path)
    if path.name != "current.sqlite" or not path.is_file():
        return None
    archive = path.parent / "archive"
    archive.mkdir(parents=True, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(path.stat().st_mtime))
    target = archive / f"warden-{stamp}-{uuid.uuid4().hex[:6]}.sqlite"
    for suffix in ("", "-wal", "-shm"):
        try:
            os.replace(f"{path}{suffix}", f"{target}{suffix}")
        except FileNotFoundError:
            pass
    for old_name, new_name in (
        (f"{path.stem}.manifest.json", f"{target.stem}.manifest.json"),
        (f"{path.stem}.report.html", f"{target.stem}.report.html"),
    ):
        try:
            os.replace(path.with_name(old_name), target.with_name(new_name))
        except FileNotFoundError:
            pass
    return target


def resume_db_path() -> Path:
    """Durable Phase 1 checkpoint store, separate from session snapshots."""
    return ensure_data_root() / "resume" / "checkpoints.sqlite"


def managed_bin() -> Path:
    return data_root() / "bin"


def toolchain_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Environment that keeps installer and toolchain caches inside the folder."""
    root = data_root()
    result = dict(os.environ if env is None else env)
    result.update({
        "GOBIN": str(root / "bin"),
        "GOPATH": str(root / "go"),
        "GOMODCACHE": str(root / "go" / "pkg" / "mod"),
        "GOCACHE": str(root / "go" / "cache-build"),
        "GOENV": str(root / "config" / "go" / "env"),
        "GOTMPDIR": str(root / "tmp"),
        "GOTELEMETRY": "off",
        "CARGO_HOME": str(root / "cargo"),
        "CARGO_TARGET_DIR": str(root / "cargo" / "target"),
        "PIP_CACHE_DIR": str(root / "cache" / "pip"),
        "UV_CACHE_DIR": str(root / "cache" / "uv"),
        "XDG_CACHE_HOME": str(root / "cache"),
        "PIPX_HOME": str(root / "pipx"),
        "PIPX_BIN_DIR": str(root / "bin"),
        "TMPDIR": str(root / "tmp"),
    })
    return result


def nuclei_templates_dir() -> Path:
    """Pinned template checkout provisioned by setup, not by a scan."""
    return data_root() / "templates" / "nuclei"


# The pinned checkout holds the full template tree. The complete HTTP tree
# (~14.5k templates) cannot finish inside a bounded job, so the default is the
# reviewed curated subset. Operators can still pass --templates, --severity or
# --tags explicitly.
NUCLEI_DEFAULT_TEMPLATE_DIRS = (
    "http/takeovers",
    "http/exposures",
    "http/default-logins",
    "http/iot",
    "http/miscellaneous",
)


def nuclei_default_templates(root: Path | None = None) -> str:
    """Comma-separated curated selection inside a provisioned checkout.

    Empty when none of the curated directories exist, so the caller reports the
    actionable setup error instead of falling back to the whole HTTP tree.
    """
    base = nuclei_templates_dir() if root is None else Path(root)
    return ",".join(str(base / name) for name in NUCLEI_DEFAULT_TEMPLATE_DIRS
                    if (base / name).is_dir())


def installed_binary(name: str) -> str | None:
    """Locate a managed tool even when setup has not exported its bin dir yet."""
    found = shutil.which(name)
    if found:
        return found
    candidate = managed_bin() / name
    return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None


def configure_path() -> None:
    """Make Warden-installed executables visible without shell startup files.

    Warden's own ``bin`` folder comes first, so tools installed inside the
    folder always win over older copies elsewhere. ``$HOME/go/bin`` and
    ``$HOME/.local/bin`` stay as read-only legacy fallbacks for installations
    made before self-contained setup; new installs always target the folder.

    Every launcher and script calls this before it does work, and the managed
    bin lives in the data root, so an unusable ``XDG_DATA_HOME`` is reported
    here as one line instead of a traceback from the PATH setup.
    """
    try:
        directory = str(managed_bin())
    except Rejected as exc:
        raise SystemExit(str(exc)) from exc
    gopath_bin = Path.home() / "go" / "bin"
    local_bin = Path.home() / ".local" / "bin"
    entries = os.environ.get("PATH", "").split(os.pathsep)
    prefix = [directory]
    for extra in (gopath_bin, local_bin):
        if extra.is_dir():
            prefix.append(str(extra))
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


OS_RELEASE_PATHS = ("/etc/os-release", "/usr/lib/os-release")


def _kernel_release() -> str:
    """Kernel release string, or empty when /proc is unavailable."""
    try:
        return Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
    except OSError:
        return ""


def _parse_os_release(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        fields[key.strip()] = value
    return fields


def _read_os_release() -> dict[str, str]:
    last_error: OSError | None = None
    for candidate in OS_RELEASE_PATHS:
        try:
            text = Path(candidate).read_text(encoding="utf-8")
        except OSError as exc:
            last_error = exc
            continue
        fields = _parse_os_release(text)
        if fields:
            return fields
        last_error = OSError(f"{candidate} has no os-release fields")
    raise OSError(f"no readable os-release file: {last_error}")


def platform_info() -> dict:
    """Identify the Linux distribution and optional WSL environment.

    Warden runs on Linux. WSL is reported for the optional Windows-kit
    integration, but it is not required for setup or the daemon.
    """
    if not sys.platform.startswith("linux"):
        raise Rejected("Warden setup and daemon require Linux")
    try:
        fields = _read_os_release()
    except OSError as exc:
        raise Rejected(f"cannot identify the Linux distribution: {exc}") from exc
    release = _kernel_release()
    is_wsl = ("microsoft" in release or bool(os.environ.get("WSL_INTEROP"))
              or bool(os.environ.get("WSL_DISTRO_NAME")))
    distro = fields.get("ID", "").strip().lower() or "linux"
    id_like = fields.get("ID_LIKE", "").strip().lower().split()
    name = fields.get("PRETTY_NAME") or fields.get("NAME") or distro
    return {"linux": True, "wsl": is_wsl, "distro": distro, "id_like": id_like,
            "name": name, "supported": True}


def require_linux() -> dict:
    return platform_info()
