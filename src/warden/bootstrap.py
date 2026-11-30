"""Install missing Warden runtime tools into this Kali WSL installation.

Setup never executes the Windows-side kit's broad install scripts. It installs
only declared runtime dependencies and verifies their CLI contracts afterward.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .core import Rejected
from .doctor import FLAGS, check_tool
from .environment import configure_path, data_root, managed_bin, require_kali_wsl


@dataclass(frozen=True)
class InstallSpec:
    name: str
    method: str
    source: str
    built_name: str = ""


# The first profile matches the Phase 1 MVP. Additional implemented adapters
# can be installed explicitly while their runtime compatibility is evaluated.
# Pinned to the tagged release reviewed on 2026-11-11 (resolved with
# ``go list -m <module>@latest``). A floating ``@latest`` would let a later
# ``warden setup`` pull unreviewed code into a tool that runs against live targets.
MVP_REQUIRED = (
    InstallSpec("subfinder", "go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0"),
    InstallSpec("httpx", "go", "github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0"),
    InstallSpec("ffuf", "go", "github.com/ffuf/ffuf/v2@v2.3.0"),
    InstallSpec("nuclei", "go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1"),
    InstallSpec("katana", "go", "github.com/projectdiscovery/katana/cmd/katana@v1.8.0"),
    # BBOT 3 changes its CLI and config contract. Keep the reviewed 2.x
    # launcher stable until the 3.x adapter has its own compatibility gate.
    InstallSpec("bbot", "pipx", "bbot==2.7.1"),
)
EXTENDED_REQUIRED = MVP_REQUIRED + (
    InstallSpec("assetfinder", "go", "github.com/tomnomnom/assetfinder@v0.1.1"),
    InstallSpec("gau", "go", "github.com/lc/gau/v2/cmd/gau@v2.2.4"),
    InstallSpec("waybackurls", "go", "github.com/tomnomnom/waybackurls@v0.1.0"),
    InstallSpec("dnsx", "go", "github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1"),
    InstallSpec("naabu", "go", "github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.7.0"),
    InstallSpec("whatweb", "apt", "whatweb"),
    InstallSpec("trickest", "go", "github.com/trickest/trickest-cli@v1.9.4", "trickest-cli"),
    InstallSpec("notify", "go", "github.com/projectdiscovery/notify/cmd/notify@v1.0.7"),
    # Reviewed 2026-11-18; the rotator pins this engine for its loopback proxy.
    InstallSpec("mubeng", "go", "github.com/mubeng/mubeng@v0.23.0"),
    # Kali packages the reviewed 1.4 release under the lowercase binary name the
    # adapter resolves first.
    InstallSpec("sstimap", "apt", "sstimap"),
    # Published from the reviewed tree so a Warden download can build it without
    # a local checkout. The tag is pinned for the same reason as every other
    # module here; raise it only together with a review of the new tag.
    InstallSpec("deep-crawler", "go", "github.com/EteRnityAtom/deep_crawler@v0.1.0",
                "deep_crawler"),
)

HELP_FLAGS = {**FLAGS, "notify": {"-pc", "-rl", "-silent"},
              "bbot": {"-t", "-f", "-rf", "--no-deps", "--json", "-y",
                       "--strict-scope", "-c"}}

# The scan modules BBOT 2.7.1 loads for the reviewed passive launch
# (``-f subdomain-enum -rf passive``). Pinned with the launcher because the
# launcher's own checks lie about a half-built venv: ``--help`` and
# ``--version`` pass while a module's import fails (an interrupted pipx
# install left ``crt_db`` without ``asyncpg``), which then kills the scan at
# startup. Importing this exact set in BBOT's own interpreter is fast, offline
# and fails where the launch failed. Re-derive it if the pinned version moves.
BBOT_PASSIVE_MODULES = (
    "anubisdb", "asn", "azure_realm", "azure_tenant", "bevigil", "bufferoverrun",
    "builtwith", "c99", "censys", "certspotter", "chaos", "crt", "crt_db",
    "digitorus", "dnsbimi", "dnscaa", "dnsdumpster", "dnstlsrpt", "fullhunt",
    "github_codesearch", "github_org", "hackertarget", "hunterio", "ipneighbor",
    "leakix", "myssl", "otx", "passivetotal", "postman", "postman_download",
    "rapiddns", "securitytrails", "shodan_dns", "shodan_idb", "sitedossier",
    "social", "subdomaincenter", "subdomainradar", "trickest", "urlscan",
    "virustotal", "wayback", "zoomeye",
)

# Run with BBOT's interpreter: ``</path/venv/python> -c BBOT_IMPORT_CHECK <module>...``
# Modules live in nested packages (``bbot/modules/report/asn.py``), so the file
# is located first and imported by its real dotted path.
BBOT_IMPORT_CHECK = """
import importlib, json, pathlib, sys, bbot
root = pathlib.Path(bbot.__file__).parent / "modules"
index = {}
for path in root.rglob("*.py"):
    if path.name.startswith("_"):
        continue
    relative = path.relative_to(root).with_suffix("")
    index.setdefault(relative.name, []).append("bbot.modules." + ".".join(relative.parts))
failed = []
for name in sys.argv[1:]:
    targets = index.get(name)
    if not targets:
        failed.append([name, "LookupError", "no module file under bbot/modules"])
        continue
    try:
        importlib.import_module(targets[0])
    except Exception as exc:
        failed.append([name, type(exc).__name__, str(exc)[:160]])
print(json.dumps(failed))
"""


def _wordlists_ready() -> bool:
    return Path("/usr/share/seclists/Discovery/Web-Content/common.txt").is_file()


def _private_root() -> Path:
    root = data_root()
    if root.is_symlink():
        raise Rejected("Warden data directory must not be a symlink")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = root.stat()
    if info.st_uid != os.getuid():
        raise Rejected("Warden data directory must be owned by the current user")
    if stat.S_IMODE(info.st_mode) & 0o077:
        root.chmod(0o700)
        if stat.S_IMODE(root.stat().st_mode) & 0o077:
            raise Rejected("Warden data directory must be private; use the WSL filesystem")
    return root


def _command(command: list[str], *, env: dict[str, str] | None = None,
             timeout: int = 1800, cwd: Path | None = None) -> None:
    """Run a fixed argument vector and keep only a bounded error tail."""
    directory = _private_root()
    with tempfile.TemporaryFile(mode="w+b", dir=directory) as log:
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT,
                                    env=env, timeout=timeout, check=False, cwd=cwd)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Rejected(f"setup command failed: {command[0]}: {exc}") from exc
        if result.returncode:
            log.seek(0, os.SEEK_END)
            log.seek(max(0, log.tell() - 2000))
            tail = log.read().decode("utf-8", "replace").strip()
            raise Rejected(f"setup command failed: {command[0]} exited {result.returncode}: {tail}")


def _privileged(command: list[str]) -> list[str]:
    if os.geteuid() == 0:
        return command
    if shutil.which("sudo") is None:
        raise Rejected("system package installation requires root or passwordless sudo")
    return ["sudo", "-n", *command]


def _go_compatible() -> bool:
    binary = shutil.which("go")
    if not binary:
        return False
    try:
        result = subprocess.run([binary, "version"], capture_output=True,
                                text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    match = re.search(r"\bgo(\d+)\.(\d+)", result.stdout)
    return bool(result.returncode == 0 and match and
                (int(match[1]), int(match[2])) >= (1, 21))


def _bbot_interpreter(binary: str) -> str | None:
    """The interpreter BBOT's console script actually runs, from its shebang."""
    try:
        with open(binary, "rb") as stream:
            first = stream.readline(512).decode("utf-8", "replace").strip()
    except OSError:
        return None
    if not first.startswith("#!"):
        return None
    parts = first[2:].split()
    interpreter = parts[0] if parts else ""
    return interpreter if interpreter and os.access(interpreter, os.X_OK) else None


def _bbot_modules_ready(binary: str) -> tuple[bool | None, str]:
    """Import the reviewed passive modules in BBOT's interpreter.

    ``None`` means the launcher exposed no interpreter to check against, so the
    probe keeps its older, weaker answer instead of inventing a failure.
    """
    interpreter = _bbot_interpreter(binary)
    if interpreter is None:
        return None, ""
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        result = subprocess.run([interpreter, "-c", BBOT_IMPORT_CHECK, *BBOT_PASSIVE_MODULES],
                                capture_output=True, text=True, timeout=120, check=False,
                                env=env)
    except (OSError, subprocess.TimeoutExpired):
        return False, "the reviewed passive modules could not be imported in BBOT's interpreter"
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    try:
        failed = json.loads(lines[-1]) if lines else []
    except ValueError:
        failed = None
    if not isinstance(failed, list) or (result.returncode != 0 and not failed):
        tail = [line.strip() for line in result.stderr.splitlines() if line.strip()]
        detail = f": {tail[-1][:160]}" if tail else ""
        return False, "BBOT's interpreter did not report on the reviewed passive modules" + detail
    if failed:
        name, kind, message = (list(failed[0]) + ["", "", ""])[:3]
        more = f" (and {len(failed) - 1} more)" if len(failed) > 1 else ""
        # The pipx venv has no pip (uv builds it), so BBOT's own --install-all-deps
        # cannot repair itself; only BBOT's interpreter is a usable installer.
        missing = re.match(r"No module named '([^'.]+)", str(message))
        hint = (f"; install '{missing.group(1)}' into that venv with "
                f"'uv pip install --python {interpreter} {missing.group(1)}'"
                if kind == "ModuleNotFoundError" and missing else "")
        return False, (f"{name} cannot be imported: {kind}: {message}{more}{hint}")
    return True, ""


def _uv_binary() -> str | None:
    """uv installs into a pipx venv that has no pip of its own."""
    found = shutil.which("uv")
    if found:
        return found
    for candidate in (Path.home() / ".local" / "bin" / "uv", Path("/usr/local/bin/uv"),
                      Path("/usr/bin/uv")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def ensure_bbot_dependencies(progress=None) -> None:
    """Install the module dependencies a pipx-installed BBOT cannot fetch itself.

    BBOT keeps its scan modules' pip requirements outside the wheel metadata
    (``crt_db`` needs ``asyncpg``), installs them lazily at scan time, and the
    uv-built pipx venv has no ``pip`` for its own ``--install-all-deps``. Warden
    launches with ``--no-deps``, so setup has to place them up front; otherwise a
    fresh or interrupted install sits there looking ready and dies on launch.
    """
    binary = shutil.which("bbot") or str(managed_bin() / "bbot")
    for _ in range(5):
        intact, detail = _bbot_modules_ready(binary)
        if intact is not False:
            return
        missing = re.search(r"No module named '([^'.]+)", detail)
        interpreter = _bbot_interpreter(binary)
        if missing is None or interpreter is None:
            raise Rejected(detail)
        uv = _uv_binary()
        if uv is None:
            raise Rejected(detail + "; uv is missing, so the module dependency cannot be installed")
        package = missing.group(1)
        if progress:
            progress(f"Installing BBOT module dependency: {package}")
        env = os.environ.copy()
        env["UV_VENV_CLEAR"] = "0"
        _command([uv, "pip", "install", "--python", interpreter, package], env=env, timeout=900)
    intact, detail = _bbot_modules_ready(binary)
    if intact is False:
        raise Rejected(detail)


def _probe(spec: InstallSpec) -> dict:
    binary = shutil.which(spec.built_name or spec.name)
    if not binary:
        return {"state": "missing", "path": None}
    if spec.name in HELP_FLAGS:
        checked = check_tool(spec.name, HELP_FLAGS[spec.name])
        good = checked.get("flags") == "ok" and checked.get("launch") != "broken"
        if spec.name == "bbot" and good:
            try:
                version = subprocess.run([binary, "--version"], capture_output=True,
                                         text=True, timeout=10, check=False)
                good = (version.returncode == 0 and
                        re.search(r"(?<![\d.])2\.7\.1(?![\d.])",
                                  version.stdout + version.stderr) is not None)
            except (OSError, subprocess.TimeoutExpired):
                good = False
        if spec.name == "bbot" and good:
            intact, detail = _bbot_modules_ready(binary)
            if intact is False:
                return {"state": "incompatible", "path": binary, "help": checked,
                        "detail": detail}
        return {"state": "ready" if good else "incompatible", "path": binary,
                "help": checked}
    try:
        result = subprocess.run([binary, "--help"], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=10, check=False)
        good = result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        good = False
    return {"state": "ready" if good else "incompatible", "path": binary}


def _specs(profile: str) -> tuple[InstallSpec, ...]:
    if profile == "mvp":
        return MVP_REQUIRED
    if profile == "extended":
        return EXTENDED_REQUIRED
    raise Rejected("setup profile must be mvp or extended")


def inspect_required(profile: str = "mvp") -> dict:
    configure_path()
    return {"platform": require_kali_wsl(), "profile": profile,
            "tools": {spec.name: _probe(spec) for spec in _specs(profile)},
            "resources": {"seclists": {"state": "ready" if _wordlists_ready() else "missing",
                                     "path": "/usr/share/seclists"}}}


def _link_managed(name: str, source: Path) -> None:
    destination = managed_bin() / name
    if not source.is_file():
        raise Rejected(f"installer did not produce {name}: {source}")
    if destination.is_symlink():
        if destination.resolve() == source.resolve():
            return
        raise Rejected(f"managed launcher already points elsewhere: {destination}")
    if destination.exists():
        raise Rejected(f"managed launcher already exists and is not a symlink: {destination}")
    destination.symlink_to(source)


def _apt(packages: list[str]) -> None:
    if not packages:
        return
    _command(_privileged(["apt-get", "update"]), timeout=900)
    _command(_privileged(["apt-get", "install", "-y", "--no-install-recommends", *packages]))


def _install_one(spec: InstallSpec) -> None:
    if spec.method == "go":
        env = os.environ.copy()
        env["GOBIN"] = str(managed_bin())
        env["GOTOOLCHAIN"] = "auto"
        _command(["go", "install", spec.source], env=env)
        if spec.built_name:
            _link_managed(spec.name, managed_bin() / spec.built_name)
    elif spec.method == "apt":
        _apt([spec.source])
    elif spec.method == "pipx":
        env = os.environ.copy()
        env["PIPX_HOME"] = str(data_root() / "pipx")
        env["PIPX_BIN_DIR"] = str(managed_bin())
        # A venv left behind by an interrupted install makes uv refuse to create
        # another one, so --force has to clear it instead of failing.
        env["UV_VENV_CLEAR"] = "1"
        _command(["pipx", "install", "--force", spec.source], env=env)
        if spec.name == "bbot":
            ensure_bbot_dependencies()
    else:
        raise Rejected(f"unknown setup method for {spec.name}")


def install_required(profile: str = "mvp", progress=None) -> dict:
    """Check first, install only absent/incompatible tools, then check again."""
    platform = require_kali_wsl()
    specs = _specs(profile)
    configure_path()
    os.umask(0o077)
    root = _private_root()
    managed_bin().mkdir(parents=True, exist_ok=True, mode=0o700)
    result = {"platform": platform, "profile": profile, "tools": {},
              "resources": {}, "ok": True}
    with (root / "setup.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Rejected("another Warden setup is already running") from exc
        go_needed = any(spec.method == "go" and _probe(spec)["state"] != "ready"
                        for spec in specs)
        pipx_needed = any(spec.method == "pipx" and _probe(spec)["state"] != "ready"
                          for spec in specs)
        apt_prerequisites = []
        if not _wordlists_ready():
            apt_prerequisites.append("seclists")
        if pipx_needed and shutil.which("pipx") is None:
            apt_prerequisites.append("pipx")
        if go_needed:
            if not _go_compatible():
                apt_prerequisites.append("golang-go")
            if shutil.which("git") is None:
                apt_prerequisites.append("git")
            if shutil.which("gcc") is None:
                apt_prerequisites.append("build-essential")
            if not Path("/usr/include/pcap/pcap.h").exists():
                apt_prerequisites.append("libpcap-dev")
        if apt_prerequisites:
            if progress:
                progress("Installing build prerequisites")
            _apt(apt_prerequisites)
        result["resources"]["seclists"] = {
            "state": "ready" if _wordlists_ready() else "missing",
            "path": "/usr/share/seclists"}
        if result["resources"]["seclists"]["state"] != "ready":
            result["ok"] = False
        if go_needed and not _go_compatible():
            raise Rejected("Go 1.21 or newer is required; the Kali package did not provide it")
        for spec in specs:
            before = _probe(spec)
            if before["state"] == "ready":
                result["tools"][spec.name] = {"state": "ready", "action": "kept",
                                              "path": before["path"]}
                continue
            if progress:
                progress(f"Installing {spec.name}")
            try:
                _install_one(spec)
                after = _probe(spec)
                if after["state"] != "ready":
                    raise Rejected(f"{spec.name} is still {after['state']} after installation")
                result["tools"][spec.name] = {"state": "ready", "action": "installed",
                                              "path": after["path"]}
            except Rejected as exc:
                result["tools"][spec.name] = {"state": "failed", "action": "attempted",
                                              "reason": str(exc)}
                result["ok"] = False
    return result
