"""Install missing Warden runtime tools into this Linux installation.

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
import time
from dataclasses import dataclass
from pathlib import Path

from . import package_manager
from .core import Rejected
from .doctor import FLAGS, check_tool
from .environment import (configure_path, data_root, managed_bin, nuclei_templates_dir,
                          require_linux, seclists_dir, toolchain_env)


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
    # 8.9 is the release whose stdout/-oU and stderr provider-status contract
    # the adapter parses; pinned like every other module here.
    InstallSpec("waymore", "pipx", "waymore==8.9"),
    InstallSpec("waybackurls", "go", "github.com/tomnomnom/waybackurls@v0.1.0"),
    InstallSpec("dnsx", "go", "github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1"),
    InstallSpec("naabu", "go", "github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.7.0"),
    InstallSpec("whatweb", "package", "whatweb"),
    InstallSpec("trickest", "go", "github.com/trickest/trickest-cli@v1.9.4", "trickest-cli"),
    InstallSpec("notify", "go", "github.com/projectdiscovery/notify/cmd/notify@v1.0.7"),
    # Reviewed 2026-11-18; the rotator pins this engine for its loopback proxy.
    InstallSpec("mubeng", "go", "github.com/mubeng/mubeng@v0.23.0"),
    # Kali packages the reviewed 1.4 release under the lowercase binary name the
    # adapter resolves first.
    InstallSpec("sstimap", "package", "sstimap"),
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

# BBOT modules import a distribution under a different name often enough that
# installing the import name is how a repair used to fail: ``uv pip install dns``
# reports "no versions of dns", and ``bs4``/``jwt``/``Crypto`` resolve to
# unrelated shims. Map the import name to the distribution that provides it.
BBOT_MODULE_PACKAGES = {
    "asyncpg": "asyncpg",
    "dns": "dnspython",
    "yaml": "PyYAML",
    "bs4": "beautifulsoup4",
    "socks": "PySocks",
    "jwt": "PyJWT",
    "Crypto": "pycryptodome",
    "dateutil": "python-dateutil",
    "OpenSSL": "pyopenssl",
    "xmltodict": "xmltodict",
    "tldextract": "tldextract",
    "unidecode": "Unidecode",
    "aiodns": "aiodns",
    "IPy": "IPy",
    "charset_normalizer": "charset-normalizer",
}

# Module requirements BBOT keeps outside its wheel metadata. ``crt_db`` imports
# asyncpg only at scan time, so an interrupted install leaves it behind while
# both ``--help`` and the passive-module import check still pass. Installed
# explicitly after every BBOT (re)install instead of waiting for the first
# failed scan.
BBOT_REQUIRED_MODULES = ("asyncpg",)


SYSTEM_SECLISTS = Path("/usr/share/seclists")
SECLISTS_MARKER = Path("Discovery/Web-Content/common.txt")


def _wordlists_root() -> Path | None:
    """Return the SecLists tree in use: managed copy, then system package."""
    for root in (seclists_dir(), SYSTEM_SECLISTS):
        if (root / SECLISTS_MARKER).is_file():
            return root
    return None


def _wordlists_ready() -> bool:
    return _wordlists_root() is not None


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
            raise Rejected("Warden data directory must be private; use a filesystem that supports owner-only permissions")
    return root


TRANSIENT_SETUP_MARKERS = re.compile(
    r"connection reset|connection refused|timed out|timeout|temporary failure|"
    r"network is unreachable|no route to host|tls handshake timeout|unexpected eof|"
    r"early eof|server closed idle connection|i/o timeout|\beof\b|could not resolve host|"
    r"failed to connect|try again|temporarily unavailable|remote end hung up unexpectedly|"
    r"rpc failed|fetch-pack|http 5\d\d|status code 5\d\d|too many requests|status code 429|"
    r"unexpected http status|proxy connect|name resolution",
    re.IGNORECASE,
)


def _command(command: list[str], *, env: dict[str, str] | None = None,
             timeout: int = 1800, cwd: Path | None = None) -> None:
    """Run a fixed argument vector, retrying transient network failures.

    A fresh install used to stop the whole setup when one Go module download,
    git clone or pipx fetch hit a reset connection. Transient transport errors
    are retried with a short exponential pause; permanent errors still fail on
    the first attempt.
    """
    directory = _private_root()
    env = toolchain_env(env)
    attempts = 3
    for attempt in range(1, attempts + 1):
        with tempfile.TemporaryFile(mode="w+b", dir=directory) as log:
            try:
                result = subprocess.run(command, stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT,
                                        env=env, timeout=timeout, check=False, cwd=cwd)
            except subprocess.TimeoutExpired as exc:
                if attempt < attempts:
                    time.sleep(min(2 ** (attempt - 1), 4))
                    continue
                raise Rejected(f"setup command failed: {command[0]} timed out after {timeout} s") from exc
            except OSError as exc:
                if attempt < attempts and isinstance(exc, (TimeoutError, ConnectionError)):
                    time.sleep(min(2 ** (attempt - 1), 4))
                    continue
                raise Rejected(f"setup command failed: {command[0]}: {exc}") from exc
            if not result.returncode:
                return
            log.seek(0, os.SEEK_END)
            log.seek(max(0, log.tell() - 4000))
            tail = log.read().decode("utf-8", "replace").strip()
        if not tail:
            # A mocked subprocess in tests may return captured output instead of
            # writing to the log file; include it for classification too.
            for field in (getattr(result, "stdout", None), getattr(result, "stderr", None)):
                if isinstance(field, bytes):
                    field = field.decode("utf-8", "replace")
                if isinstance(field, str) and field.strip():
                    tail = field.strip()[-4000:]
                    break
        transient = bool(TRANSIENT_SETUP_MARKERS.search(tail)) or result.returncode in {124, 137}
        if transient and attempt < attempts:
            time.sleep(min(2 ** (attempt - 1), 4))
            continue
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
        result = subprocess.run([binary, "version"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10, check=False)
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
        # The pipx venv may have no pip (uv builds it), so BBOT's own
        # --install-all-deps cannot repair itself; only BBOT's interpreter is a
        # usable installer. Name the distribution, not the import name.
        missing = re.match(r"No module named '([^'.]+)", str(message))
        package = BBOT_MODULE_PACKAGES.get(missing.group(1), missing.group(1)) if missing else ""
        hint = (f"; install '{package}' into that venv with "
                f"'uv pip install --python {interpreter} {package}' or "
                f"'{interpreter} -m pip install {package}'"
                if kind == "ModuleNotFoundError" and missing else "")
        return False, (f"{name} cannot be imported: {kind}: {message}{more}{hint}")
    return True, ""


def _uv_binary() -> str | None:
    """uv installs into a pipx venv that has no pip of its own."""
    found = shutil.which("uv")
    if found:
        return found
    for candidate in (managed_bin() / "uv", Path.home() / ".local" / "bin" / "uv",
                      Path("/usr/local/bin/uv"), Path("/usr/bin/uv")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _bbot_module_importable(interpreter: str, module: str) -> bool:
    """True when BBOT's own interpreter can already import this module."""
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        return subprocess.run([interpreter, "-c", f"import {module}"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=60, check=False, env=env).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _bbot_has_pip(interpreter: str) -> bool:
    try:
        return subprocess.run([interpreter, "-m", "pip", "--version"],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30,
                              check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _bbot_install_module(interpreter: str, package: str, progress=None) -> None:
    """Install one distribution into BBOT's venv, with or without uv.

    A pipx-created venv built by uv has no ``pip`` of its own, and a plain pipx
    install has pip but may have no uv. Prefer the interpreter's own pip, then
    uv, so the repair works on both kinds of install instead of demanding a
    tool the setup never installed.
    """
    if progress:
        progress(f"Installing BBOT module dependency: {package}")
    if _bbot_has_pip(interpreter):
        _command([interpreter, "-m", "pip", "install", "--disable-pip-version-check", package],
                 timeout=900)
        return
    uv = _uv_binary()
    if uv is not None:
        env = os.environ.copy()
        env["UV_VENV_CLEAR"] = "0"
        _command([uv, "pip", "install", "--python", interpreter, package], env=env, timeout=900)
        return
    raise Rejected(f"cannot install '{package}' into BBOT's venv: it has no pip and uv is not "
                   f"installed; install uv (https://docs.astral.sh/uv/) or run "
                   f"'{interpreter} -m ensurepip'")


def ensure_bbot_dependencies(progress=None) -> None:
    """Install the module dependencies a pipx-installed BBOT cannot fetch itself.

    BBOT keeps its scan modules' pip requirements outside the wheel metadata
    (``crt_db`` needs ``asyncpg``), installs them lazily at scan time, and the
    uv-built pipx venv has no ``pip`` for its own ``--install-all-deps``. Warden
    launches with ``--no-deps``, so setup has to place them up front; otherwise a
    fresh or interrupted install sits there looking ready and dies on launch.
    """
    binary = shutil.which("bbot") or str(managed_bin() / "bbot")
    interpreter = _bbot_interpreter(binary)
    if interpreter is not None:
        for module in BBOT_REQUIRED_MODULES:
            if not _bbot_module_importable(interpreter, module):
                _bbot_install_module(interpreter, BBOT_MODULE_PACKAGES.get(module, module), progress)
    for _ in range(5):
        intact, detail = _bbot_modules_ready(binary)
        if intact is not False:
            return
        missing = re.search(r"No module named '([^'.]+)", detail)
        if missing is None or interpreter is None:
            raise Rejected(detail)
        package = BBOT_MODULE_PACKAGES.get(missing.group(1), missing.group(1))
        _bbot_install_module(interpreter, package, progress)
    intact, detail = _bbot_modules_ready(binary)
    if intact is False:
        raise Rejected(detail)


def _probe(spec: InstallSpec) -> dict:
    binary = shutil.which(spec.built_name or spec.name)
    if not binary:
        return {"state": "missing", "path": None}
    if spec.name == "waymore":
        from .waymore_bridge import waymore_version_ready

        if not waymore_version_ready(binary):
            return {"state": "incompatible", "path": binary,
                    "detail": "waymore 8.9 is required; older system builds reject the reviewed provider flags"}
        return {"state": "ready", "path": binary}
    if spec.name in HELP_FLAGS:
        checked = check_tool(spec.name, HELP_FLAGS[spec.name])
        good = checked.get("flags") == "ok" and checked.get("launch") != "broken"
        if spec.name == "bbot" and good:
            try:
                version = subprocess.run([binary, "--version"], stdin=subprocess.DEVNULL,
                                         capture_output=True, text=True, timeout=10,
                                         check=False)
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
        # A flagless binary reads stdin, so a closed stdin keeps this probe from
        # waiting for input until the timeout and reading as incompatible.
        result = subprocess.run([binary, "--help"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=10, check=False)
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
    templates = nuclei_templates_dir()
    return {"platform": require_linux(), "profile": profile,
            "tools": {spec.name: _probe(spec) for spec in _specs(profile)},
            "resources": {"seclists": {"state": "ready" if _wordlists_ready() else "missing",
                                     "path": str(_wordlists_root() or SYSTEM_SECLISTS)},
                          # Nuclei is not launch-ready without a local template set;
                          # report it beside the tools instead of hiding it.
                          "nuclei-templates": {"state": "ready" if (templates / "http").is_dir()
                                              else "missing", "path": str(templates)}}}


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


def _install_packages(packages: list[str]) -> list[str]:
    """Install logical packages with the host package manager.

    Returns the logical names that this image did not offer.
    """
    if not packages:
        return []
    manager = package_manager.detect()
    if manager is None:
        raise Rejected("no supported package manager found "
                       "(supported: apt, dnf/yum, pacman, zypper, apk)")
    if manager.update:
        _command(_privileged(list(manager.update)), timeout=900)
    selected, skipped = package_manager.select_packages(manager, packages)
    if selected:
        _command(_privileged(manager.install_command(selected)))
    return skipped


def _install_one(spec: InstallSpec) -> list[str]:
    if spec.method == "go":
        env = toolchain_env(os.environ)
        env["GOBIN"] = str(managed_bin())
        env["GOTOOLCHAIN"] = "auto"
        _command(["go", "install", spec.source], env=env)
        if spec.built_name:
            _link_managed(spec.name, managed_bin() / spec.built_name)
        return []
    if spec.method == "package":
        return _install_packages([spec.source])
    if spec.method == "pipx":
        env = toolchain_env(os.environ)
        env["PIPX_HOME"] = str(data_root() / "pipx")
        env["PIPX_BIN_DIR"] = str(managed_bin())
        # A venv left behind by an interrupted install makes uv refuse to create
        # another one, so --force has to clear it instead of failing.
        env["UV_VENV_CLEAR"] = "1"
        _command(["pipx", "install", "--force", spec.source], env=env)
        if spec.name == "bbot":
            ensure_bbot_dependencies()
        return []
    raise Rejected(f"unknown setup method for {spec.name}")


def install_required(profile: str = "mvp", progress=None) -> dict:
    """Check first, install only absent/incompatible tools, then check again."""
    platform = require_linux()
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
        package_prerequisites = []
        if not _wordlists_ready():
            package_prerequisites.append("seclists")
        if pipx_needed and shutil.which("pipx") is None:
            package_prerequisites.append("pipx")
        if go_needed:
            if not _go_compatible():
                package_prerequisites.append("golang-go")
            if shutil.which("git") is None:
                package_prerequisites.append("git")
            if shutil.which("gcc") is None:
                package_prerequisites.append("build-essential")
            if not Path("/usr/include/pcap/pcap.h").exists():
                package_prerequisites.append("libpcap-dev")
        if package_prerequisites:
            if progress:
                progress("Installing build prerequisites")
            _install_packages(package_prerequisites)
        result["resources"]["seclists"] = {
            "state": "ready" if _wordlists_ready() else "missing",
            "path": str(_wordlists_root() or SYSTEM_SECLISTS)}
        if result["resources"]["seclists"]["state"] != "ready":
            result["ok"] = False
        if go_needed and not _go_compatible():
            raise Rejected("Go 1.21 or newer is required; the distribution package did not provide it")
        for spec in specs:
            before = _probe(spec)
            if before["state"] == "ready":
                result["tools"][spec.name] = {"state": "ready", "action": "kept",
                                              "path": before["path"]}
                continue
            if progress:
                progress(f"Installing {spec.name}")
            try:
                skipped = _install_one(spec) or []
                if skipped:
                    result["tools"][spec.name] = {
                        "state": "unavailable", "action": "skipped",
                        "reason": f"no distribution package for: {', '.join(skipped)}"}
                    continue
                after = _probe(spec)
                if after["state"] != "ready":
                    raise Rejected(f"{spec.name} is still {after['state']} after installation")
                result["tools"][spec.name] = {"state": "ready", "action": "installed",
                                              "path": after["path"]}
            except Rejected as exc:
                result["tools"][spec.name] = {"state": "failed", "action": "attempted",
                                              "reason": str(exc)}
                result["ok"] = False
        if result["tools"].get("nuclei", {}).get("state") == "ready":
            # Nuclei refuses to run without a local template directory, so the
            # profile install is not complete until the pinned set exists.
            from .install import provision_nuclei_templates

            try:
                path = provision_nuclei_templates(progress)
                result["resources"]["nuclei-templates"] = {"state": "ready", "path": str(path)}
            except Rejected as exc:
                result["resources"]["nuclei-templates"] = {"state": "missing", "reason": str(exc)}
                result["ok"] = False
    return result
