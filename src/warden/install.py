"""Check and install every tool Warden can drive, on a Linux install.

Two rules shape this module.

*Discovery, never assumption*: a distribution package is used only when this
host's package manager offers it. Otherwise the declared upstream module is used,
and a tool with no declared source is reported as ``unavailable`` instead of
being guessed at.

*No failure is fatal*: a tool that cannot be installed becomes one degraded
report entry. Every other tool, and the daemon itself, keeps working, so Warden
still runs its own adapters and can still run partial recipes.
"""

from __future__ import annotations

import fcntl
import hashlib
import http.client
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from . import bootstrap as engine
from . import package_manager
from .environment import configure_path, managed_bin, nuclei_templates_dir, toolchain_env

# Upstream sources for tools Kali does not package (or packages too old to keep
# the reviewed CLI contract). Verified by execution, not by reputation: a tool
# only leaves ``unverified`` after its own smoke check.
# Pinned, not floating. A mutable branch or ``@latest`` means the next setup on
# any host can pull different code into a tool that runs against live targets, so
# every module carries the tagged release it was reviewed at. Resolved from the
# module server on 2026-11-11 (``go list -m <module>@latest``) and installed here;
# raise a value only together with a smoke check of that tool.
GO_MODULES: dict[str, str] = {
    **{spec.name: spec.source for spec in engine.EXTENDED_REQUIRED if spec.method == "go"},
    "alterx": "github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0",
    "asnmap": "github.com/projectdiscovery/asnmap/cmd/asnmap@v1.2.0",
    # Kali packages amass 5.1.1, whose passive enum loads no datasource and
    # returns no names however its configuration is written. amass 4.2.0 ignores
    # -passive (running active Reverse DNS/DNS SRV floods) and removed the db
    # subcommand. The pinned 4.1.0 build truly applies passive mode and exposes
    # `amass db -names`, which Warden's passive launcher reads.
    "amass": "github.com/owasp-amass/amass/v4/cmd/amass@v4.1.0",
    "tlsx": "github.com/projectdiscovery/tlsx/cmd/tlsx@v1.5.0",
    "github-subdomains": "github.com/gwen001/github-subdomains@v1.2.2",
    "urlfinder": "github.com/projectdiscovery/urlfinder/cmd/urlfinder@v0.0.3",
    "shuffledns": "github.com/projectdiscovery/shuffledns/cmd/shuffledns@v1.2.1",
    "cdncheck": "github.com/projectdiscovery/cdncheck/cmd/cdncheck@v1.4.0",
    "notify": "github.com/projectdiscovery/notify/cmd/notify@v1.0.7",
    # Discovered from the module itself: main lives at cmd/kiterunner, so this is
    # also the binary name (there is no cmd/kr package).
    "kiterunner": "github.com/assetnote/kiterunner/cmd/kiterunner@v1.0.2",
    "kr": "github.com/assetnote/kiterunner/cmd/kiterunner@v1.0.2",
    "trickest": "github.com/trickest/trickest-cli@v1.9.4",
    "subzy": "github.com/PentestPad/subzy@v1.2.1",
    # Published from the reviewed tree, so a Warden install can build the crawler
    # without a local checkout. Pinned; raise only with a review of the new tag.
    "deep-crawler": "github.com/EteRnityAtom/deep_crawler@v0.1.0",
    "puredns": "github.com/d3mondev/puredns/v2@v2.1.1",
    # Resolved and installed 2026-11-11 (go version -m of the built binary). cero
    # scrapes TLS-certificate SANs; kxss is a pipeline reflected-parameter checker.
    "cero": "github.com/glebarez/cero@v1.3.0",
    "kxss": "github.com/Emoe/kxss@v0.0.0-20260531193025-acb2dc76e840",
}

# Distribution package aliases are declared in package_manager.TOOL_PACKAGES.

PIPX_PACKAGES: dict[str, str] = {
    "bbot": "bbot==2.7.1",
    "cloud_enum": "git+https://github.com/initstring/cloud_enum.git@21af4f9b0899bebb8f0b6dd4c0839eec33d2bb19",
    # PyPI's ghauri project is gone (404); upstream's tagged release is the
    # reviewed source. Pin the tag so setup cannot pull a different commit.
    "ghauri": "git+https://github.com/r0oth3x49/ghauri.git@1.4.3",
    "semgrep": "semgrep==1.190.0",
    # 8.9 is the reviewed release that accepts --providers/--stream; an older
    # system binary must be replaced by this pinned package.
    "waymore": "waymore==8.9",
}

# Official release binaries. tlsx v1.4.5 needed Go 1.27.5 (tls.MLKEM1024) and
# could not be built by the reviewed Go toolchain; v1.5.0 ships a Linux binary.
# Hashes are from the upstream release checksums file.
TLSX_RELEASE_TAG = "v1.5.0"
TLSX_RELEASE_URL = "https://github.com/projectdiscovery/tlsx/releases/download/v1.5.0"
TLSX_ASSETS = {
    "x86_64": ("tlsx_1.5.0_linux_amd64.zip", "9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4"),
    "amd64": ("tlsx_1.5.0_linux_amd64.zip", "9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4"),
    "aarch64": ("tlsx_1.5.0_linux_arm64.zip", "04238d8df8f4e3ec4bd11608d2bcb9528287c0e8723bd57f5687818b9d71b9af"),
    "arm64": ("tlsx_1.5.0_linux_arm64.zip", "04238d8df8f4e3ec4bd11608d2bcb9528287c0e8723bd57f5687818b9d71b9af"),
    "i386": ("tlsx_1.5.0_linux_386.zip", "1059c3a48ae7b86452db97d96c158f63ba9e1fcc1af6d18be0aa8978b93f36a7"),
    "i686": ("tlsx_1.5.0_linux_386.zip", "1059c3a48ae7b86452db97d96c158f63ba9e1fcc1af6d18be0aa8978b93f36a7"),
    "armv7l": ("tlsx_1.5.0_linux_arm.zip", "e471f02aef2aa51057cb0b06e23b9c7bba538790da9d54b3018f3eadd167c811"),
    "armv6l": ("tlsx_1.5.0_linux_arm.zip", "e471f02aef2aa51057cb0b06e23b9c7bba538790da9d54b3018f3eadd167c811"),
}
OPENGREP_RELEASE_TAG = "v2.2.0"
OPENGREP_RELEASE_URL = "https://github.com/opengrep/opengrep/releases/download/v2.2.0"
OPENGREP_ASSETS = {
    "x86_64": ("opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"),
    "amd64": ("opengrep_linux_x86", "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"),
    "aarch64": ("opengrep_linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"),
    "arm64": ("opengrep_linux_aarch64", "135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca"),
}

# Nuclei ships no templates and refuses to run without an explicitly reviewed
# local set. Setup provisions this pinned checkout so a fresh install can run
# the subdomain-nuclei recipe; @latest or a branch would make an unchanged
# Warden run different checks over time.
NUCLEI_TEMPLATES_SOURCE = "https://github.com/projectdiscovery/nuclei-templates.git"
NUCLEI_TEMPLATES_TAG = "v10.5.3"

# x8 is the Rust parameter-discovery tool, not a same-named PyPI project.
RUST_MODULES = {'x8': 'https://github.com/Sh1Yo/x8.git@ab1ba6cd6b32fb7772f6d186facb00decb94d61c'}

# A binary is only satisfied by the name the adapter's argv actually runs. A
# differently named shim (for example a hand-built `kr` next to `kiterunner`) is
# not an alias: the job would die with "command not found".

# No trustworthy unattended source: installing these needs a manual decision
# (a repo clone, a licence, a credential). Reported with the step to take,
# never silently guessed.
# Tools that are reported and usable when present but do not make a workspace
# degraded when absent. httpx-waf has no maintained upstream source.
OPTIONAL_TOOLS = frozenset({"httpx-waf"})
MANUAL_SOURCES: dict[str, str] = {
    # There is no `smuggler` package on PyPI, so pipx cannot supply it: upstream
    # ships a single script and the payload directories next to it.
    "smuggler": "clone https://github.com/defparam/smuggler and put smuggler.py on "
                "PATH; Warden keeps it unlaunchable until malformed HTTP can be "
                "metered and scope-gated",
    "httpx-waf": "build the TBHM httpx-waf fork into your Warden bin folder: "
                 "cd httpx-waf && go build -o \"${WARDEN_HOME:-$HOME/warden}/bin/httpx-waf\" ./cmd/httpx",
    "npm-audit": "install Node.js/npm on PATH; run-source scans package-lock.json snapshots",
    "yarn-audit": "install Yarn on PATH; run-source scans yarn.lock snapshots",
}
# Implemented but deliberately unlaunchable. Doctor separates "cannot" from
# "not installed" so an operator does not hunt for a package that must not exist.
BY_DESIGN: dict[str, str] = {
    "smuggler": "malformed HTTP cannot be scope-gated; the adapter refuses to launch",
    "cloud_enum": "provider probes cannot be scope-gated; the adapter refuses to launch",
}
SECRETFINDER_SOURCE = "https://github.com/m4ll0k/SecretFinder.git"
LINKFINDER_SOURCE = "https://github.com/GerbenJavado/LinkFinder.git"
CTFR_SOURCE = "https://github.com/UnaPibaGeek/ctfr.git"
# PyPI's project of this name is a defensive-hold placeholder that only prints
# "this is NOT the real tool"; upstream ships no pyproject/setup, so the
# reviewed source is cloned and run from a private venv.
GRAPHW00F_SOURCE = "https://github.com/dolevf/graphw00f.git"

DISABLE_ENV = "WARDEN_AUTO_INSTALL"
OFFLINE_ENV = "WARDEN_OFFLINE"


def _binary_for(name: str, adapter) -> str:
    """The binary an adapter really executes: spec-declared first, then class, then name.

    The declarative adapters carry the binary on ``spec`` (``kiterunner`` runs `kr`,
    ``secretfinder`` runs `SecretFinder`), so reading only the adapter object would
    silently probe the wrong name.
    """
    spec = getattr(adapter, "spec", None)
    declared = getattr(spec, "binary", None) or getattr(adapter, "binary", None)
    return declared or name


def shipped_tools() -> dict[str, str]:
    """Every tool name Warden can drive, mapped to the binary it executes."""
    from .adapters.registry import ADAPTERS
    from .core import TOOLS

    mapping = dict.fromkeys(TOOLS)
    mapping = {name: _binary_for(name, ADAPTERS.get(name)) for name in mapping}
    mapping.setdefault("bbot", "bbot")
    mapping.setdefault("trickest", "trickest-cli")
    mapping.setdefault("notify", "notify")
    mapping.setdefault("proxychains4", "proxychains4")
    mapping.setdefault("massdns", "massdns")
    mapping.setdefault("testssl-openssl", "warden-testssl-openssl")
    mapping.setdefault("gitleaks", "gitleaks")
    mapping.setdefault("trufflehog", "trufflehog")
    mapping.setdefault("semgrep", "semgrep")
    mapping.setdefault("opengrep", "opengrep")
    mapping.setdefault("npm-audit", "npm")
    mapping.setdefault("yarn-audit", "yarn")
    return mapping


def _binary_path(binary: str) -> str | None:
    """Locate exactly the binary the adapter runs, never a differently named shim."""
    return shutil.which(binary)


def _package_available(package: str, cache: dict[str, bool]) -> bool:
    if package not in cache:
        manager = package_manager.detect()
        cache[package] = bool(manager and package_manager.available(manager, package))
    return cache[package]


def resolve(name: str, binary: str | None = None, cache: dict[str, bool] | None = None) -> dict:
    """Decide how to obtain one tool. Never invents a source."""
    binary = binary or name
    cache = {} if cache is None else cache
    found = _binary_path(binary)
    if found:
        return {"method": "present", "binary": binary, "detail": found}
    return _source_plan(name, binary, cache)


def _source_plan(name: str, binary: str, cache: dict[str, bool], *, repair: bool = False) -> dict:
    """Choose a declared repair source even when an existing launcher is broken."""
    if name == "testssl-openssl":
        return {"method": "testssl-runtime", "binary": "warden-testssl-openssl"}
    if name == "kxss":
        return {"method": "kxss-metered", "binary": "warden-kxss", "source": GO_MODULES["kxss"]}
    if name == "subzy":
        return {"method": "subzy-metered", "binary": "warden-subzy", "source": GO_MODULES['subzy']}
    if name == "amass":
        # Never a distribution package: Kali's v5 collects nothing, so the
        # declared module (not the packaged binary) is the only usable source.
        return {"method": "go", "binary": binary, "source": GO_MODULES["amass"]}
    if name == "graphw00f":
        return {"method": "graphw00f", "binary": binary, "source": GRAPHW00F_SOURCE}
    if name == "tlsx":
        return {"method": "tlsx-release", "binary": binary,
                "source": f"https://github.com/projectdiscovery/tlsx/releases/tag/{TLSX_RELEASE_TAG}"}
    if name == "opengrep":
        return {"method": "opengrep-release", "binary": binary,
                "source": f"https://github.com/opengrep/opengrep/releases/tag/{OPENGREP_RELEASE_TAG}"}
    if name == 'masscan':
        from .config.masscan import SOURCE_COMMIT, SOURCE_URL

        return {'method': 'masscan-native', 'binary': 'masscan', 'source': SOURCE_URL + '@' + SOURCE_COMMIT}
    if name == "secretfinder":
        return {"method": "secretfinder", "binary": binary,
                "source": SECRETFINDER_SOURCE}
    if name == "linkfinder":
        return {"method": "linkfinder", "binary": binary,
                "source": LINKFINDER_SOURCE}
    if name == "ctfr":
        return {"method": "ctfr", "binary": binary, "source": CTFR_SOURCE}
    if name == "dmarc-recon":
        return {"method": "dmarc-recon", "binary": binary, "source": "warden/data/dmarc_recon.py"}
    if name == "openintel-subs":
        return {"method": "openintel-subs", "binary": binary, "source": "warden/data/openintel_subs.py"}
    if name == "tracking-relations":
        return {"method": "tracking-relations", "binary": binary, "source": "warden/data/tracking_relations.py"}
    if repair and name in RUST_MODULES:
        return {'method': 'cargo', 'binary': binary, 'source': RUST_MODULES[name]}
    if repair and name in GO_MODULES:
        return {"method": "go", "binary": binary, "source": GO_MODULES[name]}
    if repair and name in PIPX_PACKAGES:
        return {"method": "pipx", "binary": binary, "source": PIPX_PACKAGES[name]}
    # These two have no trustworthy distribution package: waymore 3.x rejects
    # the reviewed provider flags and an old semgrep build lacks the current
    # CLI. Always use the pinned upstream package from pipx.
    if name in {"waymore", "semgrep"}:
        return {"method": "pipx", "binary": binary, "source": PIPX_PACKAGES[name]}
    manager = package_manager.detect()
    if manager is not None:
        for package in package_manager.tool_candidates(manager.name, name):
            if _package_available(package, cache):
                return {"method": "package", "binary": binary, "source": package,
                        "manager": manager.name}
    if name in GO_MODULES:
        return {"method": "go", "binary": binary, "source": GO_MODULES[name]}
    if name in RUST_MODULES:
        return {'method': 'cargo', 'binary': binary, 'source': RUST_MODULES[name]}
    if name in PIPX_PACKAGES:
        return {"method": "pipx", "binary": binary, "source": PIPX_PACKAGES[name]}
    if name in MANUAL_SOURCES:
        return {"method": "manual", "binary": binary, "detail": MANUAL_SOURCES[name]}
    return {"method": "unknown", "binary": binary,
            "detail": "no distribution package and no declared upstream source"}


def _probe(name: str, binary: str) -> dict:
    """Presence plus a launch check on the real binary name; never raises."""
    path = _binary_path(binary)
    if not path:
        return {"state": "missing", "path": None}
    if name == "waymore":
        from .waymore_bridge import waymore_version_ready

        good = waymore_version_ready(path)
        return {"state": "ready" if good else "incompatible", "path": path,
                "detail": "" if good else "waymore 8.9 is required; older system builds reject the reviewed provider flags"}
    reviewed = next((spec for spec in engine.EXTENDED_REQUIRED
                     if spec.name == name and not spec.built_name), None)
    if reviewed is not None:
        return engine._probe(reviewed)
    try:
        if name in {"npm-audit", "yarn-audit"}:
            # `npm --help` exits 1 on a healthy npm install; probe the audit
            # subcommand the bridge actually runs. Yarn 4 (Berry) removed
            # `yarn audit` in favor of `yarn npm audit`, so accept either.
            if name == "yarn-audit":
                probes = (("npm", "audit", "--help"), ("audit", "--help"))
            else:
                probes = (("audit", "--help"),)
            good = False
            for probe in probes:
                result = subprocess.run([path, *probe], stdin=subprocess.DEVNULL,
                                        capture_output=True, text=True, timeout=10,
                                        check=False)
                text = (result.stdout + result.stderr).lower()
                if result.returncode == 0 and "audit" in text and "usage error" not in text:
                    good = True
                    break
            return {"state": "ready" if good else "incompatible", "path": path,
                    "detail": "" if good else f"{binary} audit is not available"}
        if name == "tlsx":
            result = subprocess.run([path, "-version"], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=10, check=False)
            text = result.stdout + result.stderr
            good = result.returncode == 0 and "1.5.0" in text
            return {"state": "ready" if good else "incompatible", "path": path,
                    "detail": "" if good else "tlsx 1.5.0 release binary is required; older builds need a newer Go toolchain"}
        if name == "amass":
            result = subprocess.run([path, "-version"], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=10, check=False)
            text = result.stdout + result.stderr
            good = "v4.1." in text
            return {"state": "ready" if good else "incompatible", "path": path,
                    'detail': '' if good else 'amass v4.1.0 is required; v4.2 ignores -passive and removed db, and Kali\'s v5 loads no datasource'}
        if name == "graphw00f":
            with Path(path).open("rb") as stream:
                prefix = stream.read(8192)
            if b"DEFENSIVE-HOLD" in prefix or b"this is NOT the real tool" in prefix:
                return {"state": "incompatible", "path": path,
                        "detail": "PyPI's graphw00f is a placeholder, not the tool; run setup to install dolevf/graphw00f"}
            result = subprocess.run([path, "-l"], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=10, check=False)
            good = result.returncode == 0 and "graphql" in (result.stdout + result.stderr).lower()
            return {"state": "ready" if good else "incompatible", "path": path,
                    "detail": "" if good else "graphw00f did not list its detection technologies"}
        if name == 'subzy':
            from .config.inputs import read_text
            from .config.subzy import (
                BUILD_VERSION,
                default_fingerprints,
                validate_fingerprints,
            )
            from .core import Rejected

            version = subprocess.run([path, '--version'], stdin=subprocess.DEVNULL,
                                     capture_output=True, text=True, timeout=10, check=False)
            if version.returncode or BUILD_VERSION not in version.stdout:
                return {'state': 'incompatible', 'path': path, 'detail': 'reviewed proxy-required Subzy build is missing'}
            try:
                validate_fingerprints(read_text(default_fingerprints(), 2_000_000))
            except (ValueError, Rejected, OSError) as exc:
                return {'state': 'incompatible', 'path': path,
                        'detail': f'local Subzy fingerprint data is missing or invalid: {exc}'[:300]}
        if name == "testssl-openssl":
            with Path(path).open("rb") as stream:
                prefix = stream.read(512)
            if b"# warden-testssl-runtime-v2\n" not in prefix:
                return {"state": "incompatible", "path": path, "detail": "TestSSL runtime wrapper needs an update"}
        if name == "proxychains4":
            result = subprocess.run([path, "-q", "/usr/bin/true"], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, check=False)
            return {"state": "ready" if result.returncode == 0 else "incompatible", "path": path}
        if name == "masscan":
            from .config.masscan import BUILD_VERSION

            result = subprocess.run([path, "--version"], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=10, check=False)
            good = result.returncode in {0, 1} and BUILD_VERSION in result.stdout + result.stderr
            return {"state": "ready" if good else "incompatible", "path": path,
                    'detail': '' if good else 'reviewed nonblocking-capture Masscan build is required; run setup'}
        if name == "kxss":
            # kxss takes URLs on stdin and defines no flags, so `--help` exits
            # non-zero on a perfectly working build. Probe the interface the
            # adapter actually uses: an empty batch must exit cleanly.
            result = subprocess.run([path], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=10, check=False)
            return {"state": "ready" if result.returncode == 0 else "incompatible",
                    "path": path,
                    "detail": "" if result.returncode == 0 else "kxss did not accept an empty URL batch"}
        # A flagless binary reads stdin, so a closed stdin keeps this probe from
        # waiting for input until the timeout and reading as incompatible.
        result = subprocess.run([path, "--help"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10, check=False)
        text = (result.stdout + result.stderr).lower()
        broken = any(marker in text for marker in (
            "traceback (most recent call last)", "modulenotfounderror:", "importerror:",
            "please pip install requirements.txt", "error while loading shared libraries"))
        return {"state": "ready" if result.returncode == 0 and not broken else "incompatible", "path": path}
    except (OSError, subprocess.TimeoutExpired):
        return {"state": "incompatible", "path": path}


def _install_enabled() -> tuple[bool, str]:
    if os.environ.get(OFFLINE_ENV):
        return False, f"{OFFLINE_ENV} is set; only checking, not installing"
    disabled = os.environ.get(DISABLE_ENV, "").strip().lower()
    if disabled in {"0", "false", "no", "off"}:
        return False, f"{DISABLE_ENV}={disabled}; only checking, not installing"
    if os.geteuid() != 0 and shutil.which("sudo") is None:
        return False, "installing system packages requires root or passwordless sudo"
    return True, ""


def _package_batch(packages: list[str]) -> None:
    """One package-manager transaction for every package-installable tool."""
    engine._install_packages(sorted(set(packages)))


def _prefer_working_apt_launcher(binary: str) -> None:
    """Use a working apt binary when a broken /usr/local shim shadows it."""
    from .core import Rejected

    candidate = Path("/usr/bin") / binary
    if not candidate.is_file() or not os.access(candidate, os.X_OK):
        return
    # Kali's dirsearch launcher invokes ambient `python3`. A private Warden
    # venv on PATH can make that interpreter miss apt's requests dependency.
    command = (["/usr/bin/python3", "/usr/lib/python3/dist-packages/dirsearch/dirsearch.py"]
               if binary == "dirsearch" else [str(candidate)])
    try:
        probe = subprocess.run([*command, "--help"], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return
    if probe.returncode != 0:
        return
    launcher = managed_bin() / binary
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if binary == "dirsearch":
        script = '#!/bin/sh\nexec /usr/bin/python3 /usr/lib/python3/dist-packages/dirsearch/dirsearch.py "$@"\n'
        if launcher.is_file() and not launcher.is_symlink() and launcher.read_text() == script:
            return
        if launcher.is_symlink() and launcher.resolve() == candidate.resolve():
            launcher.unlink()
        elif launcher.exists() or launcher.is_symlink():
            raise Rejected("managed dirsearch launcher already exists and differs from apt binary")
        launcher.write_text(script)
        launcher.chmod(0o700)
        return
    if launcher.is_symlink() and launcher.resolve() == candidate.resolve():
        return
    if launcher.exists() or launcher.is_symlink():
        raise Rejected(f"managed {binary} launcher already exists and differs from apt binary")
    launcher.symlink_to(candidate)


def _go_install(name: str, module: str) -> None:
    if name == "amass":
        _install_amass(module)
        return
    env = toolchain_env(os.environ)
    env["GOBIN"] = str(managed_bin())
    env["GOTOOLCHAIN"] = "auto"
    env["CGO_ENABLED"] = "1"
    engine._command(["go", "install", module], env=env, timeout=1800)


def _download_verified(url: str, destination: Path, expected_sha256: str) -> None:
    """Download a release asset with retries and refuse an unexpected hash."""
    from .core import Rejected

    last_error: Exception | None = None
    for attempt in range(1, 4):
        try:
            digest = hashlib.sha256()
            request = urllib.request.Request(
                url, headers={"User-Agent": "warden-setup/1", "Accept": "*/*"})
            with urllib.request.urlopen(request, timeout=90) as response, \
                    destination.open("wb") as stream:
                while True:
                    chunk = response.read(1 << 16)
                    if not chunk:
                        break
                    digest.update(chunk)
                    stream.write(chunk)
            actual = digest.hexdigest()
            if actual != expected_sha256:
                destination.unlink(missing_ok=True)
                raise Rejected(f"release asset checksum mismatch for {url}: got {actual}")
            return
        except Rejected:
            raise
        except urllib.error.HTTPError as exc:
            last_error = exc
            destination.unlink(missing_ok=True)
            if exc.code not in {408, 425, 429, 500, 502, 503, 504}:
                raise Rejected(f"release asset download failed for {url}: HTTP {exc.code}") from exc
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
            last_error = exc
            destination.unlink(missing_ok=True)
        if attempt < 3:
            time.sleep(min(2 ** (attempt - 1), 4))
    raise Rejected(f"release asset download failed for {url}: {last_error}")


def _install_tlsx() -> None:
    """Install the reviewed official tlsx 1.5.0 Linux release binary."""
    from .core import Rejected

    arch = platform.machine().strip().lower()
    asset = TLSX_ASSETS.get(arch)
    if asset is None:
        raise Rejected(f"tlsx release has no prebuilt Linux binary for architecture {arch!r}")
    name, checksum = asset
    url = f"{TLSX_RELEASE_URL}/{name}"
    with tempfile.TemporaryDirectory(prefix="warden-tlsx-", dir=engine._private_root()) as temporary:
        archive = Path(temporary) / name
        _download_verified(url, archive, checksum)
        try:
            with zipfile.ZipFile(archive) as bundle:
                members = [member for member in bundle.infolist()
                           if not member.is_dir() and Path(member.filename).name == "tlsx"]
                if len(members) != 1:
                    raise Rejected("tlsx release archive does not contain one tlsx binary")
                payload = bundle.read(members[0])
        except zipfile.BadZipFile as exc:
            raise Rejected("tlsx release download is not a valid zip archive") from exc
        binary = Path(temporary) / "tlsx"
        binary.write_bytes(payload)
        binary.chmod(0o700)
        probe = subprocess.run([str(binary), "-version"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=15, check=False)
        if probe.returncode != 0 or "1.5.0" not in probe.stdout + probe.stderr:
            raise Rejected("downloaded tlsx release binary did not report version 1.5.0")
        target = managed_bin() / "tlsx"
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(binary, target)


def _install_opengrep() -> None:
    """Install the reviewed official opengrep Linux release binary."""
    from .core import Rejected

    arch = platform.machine().strip().lower()
    asset = OPENGREP_ASSETS.get(arch)
    if asset is None:
        raise Rejected(f"opengrep release has no prebuilt Linux binary for architecture {arch!r}")
    name, checksum = asset
    url = f"{OPENGREP_RELEASE_URL}/{name}"
    with tempfile.TemporaryDirectory(prefix="warden-opengrep-", dir=engine._private_root()) as temporary:
        binary = Path(temporary) / "opengrep"
        _download_verified(url, binary, checksum)
        binary.chmod(0o700)
        probe = subprocess.run([str(binary), "--version"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=15, check=False)
        if probe.returncode != 0:
            raise Rejected("downloaded opengrep release binary did not launch cleanly")
        target = managed_bin() / "opengrep"
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(binary, target)


def _ensure_yarn_launcher() -> None:
    """Provide the `yarn` name when a distribution installed only `yarnpkg`."""
    if _binary_path("yarn") is not None:
        return
    yarnpkg = shutil.which("yarnpkg") or (str(Path("/usr/bin/yarnpkg"))
                                           if Path("/usr/bin/yarnpkg").is_file() else None)
    if yarnpkg is None:
        return
    launcher = managed_bin() / "yarn"
    try:
        if launcher.is_symlink() or launcher.exists():
            return
        launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        launcher.symlink_to(yarnpkg)
    except OSError:
        return


def _install_amass(module_source: str) -> None:
    """Build pinned amass 4.1.0 with its passive CT source and idle wait fixed.

    The upstream crt.sh Lua script queries only the exact domain, and the enum
    loop stops after ten seconds without a new source result. On a slow crt.sh
    response or a rate-limited secondary source, passive enumeration ended with
    only the apex and www names. Warden can own a reviewed source patch, as it
    already does for the metered kxss and subzy builds; the original module
    cache stays untouched.
    """
    import json
    from .core import Rejected

    package, _, version = module_source.rpartition("@")
    if not package or not version:
        raise Rejected("amass source must be a pinned Go module")
    module_path = package.rsplit("/cmd/", 1)[0]
    result = subprocess.run(["go", "mod", "download", "-json", module_path + "@" + version],
                            capture_output=True, text=True, timeout=180, check=False,
                            env=toolchain_env(os.environ))
    if result.returncode or len(result.stdout) > 100_000:
        raise Rejected("cannot obtain pinned amass source")
    downloaded = json.loads(result.stdout)
    if downloaded.get("Error") or not downloaded.get("Dir"):
        raise Rejected("cannot obtain pinned amass source")
    source = Path(downloaded["Dir"])
    input_path = source / "enum" / "input.go"
    crtsh_path = source / "resources" / "scripts" / "cert" / "crtsh.ads"
    if not input_path.is_file() or not crtsh_path.is_file():
        raise Rejected("pinned amass source lacks the reviewed files")
    old_wait = "const waitForDuration = 10 * time.Second"
    old_crtsh = '    local url = "https://crt.sh/?q=" .. domain .. "&output=json"'
    new_crtsh = '    local url = "https://crt.sh/?q=%25." .. domain .. "&output=json"'
    input_text = input_path.read_text()
    crtsh_text = crtsh_path.read_text()
    if input_text.count(old_wait) != 1 or crtsh_text.count(old_crtsh) != 1:
        raise Rejected("pinned amass source no longer matches the reviewed patch")
    input_text = input_text.replace(old_wait, "const waitForDuration = 35 * time.Second", 1)
    crtsh_text = crtsh_text.replace(old_crtsh, new_crtsh, 1)
    with tempfile.TemporaryDirectory(prefix="warden-amass-build-",
                                     dir=engine._private_root()) as temporary:
        build = Path(temporary) / "source"
        shutil.copytree(source, build, copy_function=shutil.copyfile)
        build.chmod(0o700)
        for path in build.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)
        (build / "enum" / "input.go").write_text(input_text)
        (build / "resources" / "scripts" / "cert" / "crtsh.ads").write_text(crtsh_text)
        binary = Path(temporary) / "amass"
        env = {**toolchain_env(os.environ), "GOTOOLCHAIN": "auto", "CGO_ENABLED": "1"}
        engine._command(["go", "-C", str(build), "build", "-trimpath", "-o", str(binary),
                         "./cmd/amass"], env=env, timeout=1800)
        probe = subprocess.run([str(binary), "-version"], stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=10, check=False)
        if "v4.1." not in probe.stdout + probe.stderr:
            raise Rejected("built amass does not report the reviewed v4.1 version")
        binary.chmod(0o700)
        target = managed_bin() / "amass"
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(binary, target)


def _pipx_install(module: str) -> None:
    env = toolchain_env(os.environ)
    env["PIPX_HOME"] = str(engine.data_root() / "pipx")
    env["PIPX_BIN_DIR"] = str(managed_bin())
    # uv refuses to create a venv where an interrupted install left one, so a
    # forced install clears it instead of failing with "already exists".
    env["UV_VENV_CLEAR"] = "1"
    engine._command(["pipx", "install", "--force", module], env=env, timeout=1800)
    if module.startswith("bbot=="):
        engine.ensure_bbot_dependencies()


def _cargo_install(name: str, source: str) -> None:
    import hashlib
    from importlib import resources

    from .core import Rejected

    repository, revision = source.rsplit('@', 1)
    with tempfile.TemporaryDirectory(prefix='warden-cargo-', dir=engine._private_root()) as stage:
        env = toolchain_env(os.environ)
        env.update(CARGO_NET_GIT_FETCH_WITH_CLI='true', GIT_TERMINAL_PROMPT='0',
                   CARGO_TARGET_DIR=str(Path(stage) / 'target'), CARGO_BUILD_JOBS=str(min(4, os.cpu_count() or 1)))
        checkout = Path(stage) / 'source'
        for args in (['init', str(checkout)], ['-C', str(checkout), 'fetch', '--depth', '1', repository, revision],
                     ['-C', str(checkout), 'checkout', '--detach', 'FETCH_HEAD']):
            engine._command(['git', '-c', 'core.hooksPath=/dev/null', *args], env=env, timeout=120)
        if name == 'x8':
            # Upstream's time 0.3.20 fails on modern Rust. This reviewed lock
            # changes it to 0.3.36 and pins the complete compatible dependency set.
            lock = resources.files('warden').joinpath('data/x8.Cargo.lock').read_bytes().replace(b'\r\n', b'\n')
            if hashlib.sha256(lock).hexdigest() != '2237cd53bc671db47be492b46dbcd9d63db5ded467377a6be358654541c12f10':
                raise Rejected('x8 compatibility lockfile failed integrity verification')
            (checkout / 'Cargo.lock').write_bytes(lock)
        engine._command(['cargo', 'install', '--locked', '--path', str(checkout),
                         '--root', stage, '--bin', name], env=env, timeout=3600)
        candidate = Path(stage) / 'bin' / name
        if _probe(name, str(candidate))['state'] != 'ready':
            raise Rejected('built Rust tool does not match the reviewed interface')
        managed_bin().mkdir(parents=True, exist_ok=True)
        os.replace(candidate, managed_bin() / name)


def _install_metered_kxss() -> None:
    """Build the pinned upstream with an explicit, mandatory proxy transport.

    Upstream's custom Go Transport ignores HTTP_PROXY. The reviewed change only
    adds its Proxy callback, leaving the scanner and parser contract intact.
    The original kxss executable is never replaced.
    """
    from .core import Rejected

    module = "github.com/Emoe/kxss@v0.0.0-20260531193025-acb2dc76e840"
    result = subprocess.run(["go", "mod", "download", "-json", module], capture_output=True,
                            text=True, timeout=180, check=False, env=toolchain_env(os.environ))
    if result.returncode or len(result.stdout) > 100_000:
        raise Rejected("cannot obtain the pinned kxss source")
    import json

    source = Path(json.loads(result.stdout)["Dir"])
    main = (source / "main.go").read_text()
    marker = "var transport = &http.Transport{"
    if main.count(marker) != 1:
        raise Rejected("pinned kxss transport no longer matches the reviewed patch")
    callback = '''
    Proxy: func(req *http.Request) (*url.URL, error) {
        proxy := os.Getenv("HTTP_PROXY")
        if proxy == "" { return nil, fmt.Errorf("Warden HTTP proxy is required") }
        return url.Parse(proxy)
    },'''
    main = main.replace(marker, marker + callback, 1)
    directory = engine._private_root()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="warden-kxss-build-", dir=directory) as temporary:
        build = Path(temporary)
        (build / "main.go").write_text(main)
        for name in ("go.mod", "go.sum", "LICENSE"):
            if (source / name).is_file():
                shutil.copyfile(source / name, build / name)
        output = build / "warden-kxss"
        env = {**toolchain_env(os.environ), "GOTOOLCHAIN": "auto", "CGO_ENABLED": "0"}
        engine._command(["go", "-C", str(build), "build", "-trimpath", "-o", str(output), "."], env=env)
        target = managed_bin() / "warden-kxss"
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        output.chmod(0o700)
        os.replace(output, target)


def _install_metered_subzy() -> None:
    """Build proxy-required Subzy without changing the operator's upstream binary."""
    import hashlib
    import json
    import urllib.request

    from .config.subzy import (
        FINGERPRINT_SHA256,
        FINGERPRINT_URL,
        default_fingerprints,
        patch_source,
        validate_fingerprints,
    )
    from .core import Rejected

    result = subprocess.run(['go', 'mod', 'download', '-json', GO_MODULES['subzy']],
                            capture_output=True, text=True, timeout=180, check=False,
                            env=toolchain_env(os.environ))
    if result.returncode or len(result.stdout) > 100_000:
        raise Rejected('cannot obtain pinned Subzy source')
    source = Path(json.loads(result.stdout)['Dir'])
    private = engine._private_root()
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='warden-subzy-build-', dir=private) as temporary:
        build = Path(temporary) / 'source'
        shutil.copytree(source, build, copy_function=shutil.copyfile)
        build.chmod(0o700)
        for path in build.rglob('*'):
            path.chmod(0o700 if path.is_dir() else 0o600)
        patch_source(build)
        binary = Path(temporary) / 'warden-subzy'
        engine._command(['go', '-C', str(build), 'build', '-trimpath', '-o', str(binary), '.'],
                         env={**toolchain_env(os.environ), 'GOTOOLCHAIN': 'auto', 'CGO_ENABLED': '0'})
        # Dataset acquisition happens only during setup, never during a scan.
        with urllib.request.urlopen(FINGERPRINT_URL, timeout=30) as response:
            content = response.read(2_000_001)
        if len(content) > 2_000_000 or hashlib.sha256(content).hexdigest() != FINGERPRINT_SHA256:
            raise Rejected('Subzy fingerprint download differs from the pinned dataset')
        validate_fingerprints(content.decode('utf-8'))
        destination = default_fingerprints()
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor, staged = tempfile.mkstemp(prefix='.fingerprints-', dir=destination.parent)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(content)
            os.replace(staged, destination)
        finally:
            Path(staged).unlink(missing_ok=True)
        binary.chmod(0o700)
        target = managed_bin() / 'warden-subzy'
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.replace(binary, target)


def _install_secretfinder() -> None:
    """Install upstream's script and requirements in a private, repairable venv."""
    from .core import Rejected

    root = engine._private_root() / "third-party"
    root.mkdir(mode=0o700, exist_ok=True)
    source = root / "SecretFinder"
    if source.is_symlink():
        raise Rejected("SecretFinder checkout must not be a symlink")
    if not source.exists():
        with tempfile.TemporaryDirectory(prefix="warden-secretfinder-", dir=root) as temporary:
            staged = Path(temporary) / "SecretFinder"
            engine._command(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
                             "--", SECRETFINDER_SOURCE, str(staged)])
            if not (staged / "SecretFinder.py").is_file() or not (staged / "requirements.txt").is_file():
                raise Rejected("SecretFinder checkout lacks its script or requirements")
            staged.rename(source)
    if not source.is_dir() or not (source / ".git").is_dir():
        raise Rejected("SecretFinder destination is not a Git checkout")
    remote = subprocess.run(["git", "-C", str(source), "remote", "get-url", "origin"],
                            capture_output=True, text=True, timeout=10, check=False)
    if remote.returncode != 0 or remote.stdout.strip() != SECRETFINDER_SOURCE:
        raise Rejected("SecretFinder checkout origin differs from the declared source")
    python = source / "venv" / "bin" / "python"
    if python.is_file() and not _venv_ready(python):
        stale = source / ("venv.stale." + str(int(time.time())))
        (source / "venv").rename(stale)
    if not python.is_file():
        _create_venv(source / "venv")
    engine._command([str(python), "-m", "pip", "install", "--disable-pip-version-check",
                     "-r", str(source / "requirements.txt")])
    engine._command([str(python), str(source / "SecretFinder.py"), "--help"], timeout=30)
    launcher = managed_bin() / "SecretFinder"
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".SecretFinder-", dir=launcher.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("#!/bin/sh\nexec " + shlex.quote(str(python)) + " " +
                         shlex.quote(str(source / "SecretFinder.py")) + ' "$@"\n')
        os.chmod(temporary, 0o700)
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _install_linkfinder() -> None:
    """Install upstream LinkFinder with its requirements in an isolated venv."""
    from .core import Rejected

    root = engine._private_root() / "third-party"
    root.mkdir(mode=0o700, exist_ok=True)
    source = root / "LinkFinder"
    if source.is_symlink():
        raise Rejected("LinkFinder checkout must not be a symlink")
    if not source.exists():
        with tempfile.TemporaryDirectory(prefix="warden-linkfinder-", dir=root) as temporary:
            staged = Path(temporary) / "LinkFinder"
            engine._command(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
                             "--", LINKFINDER_SOURCE, str(staged)])
            if not (staged / "linkfinder.py").is_file() or not (staged / "requirements.txt").is_file():
                raise Rejected("LinkFinder checkout lacks its script or requirements")
            staged.rename(source)
    if not source.is_dir() or not (source / ".git").is_dir():
        raise Rejected("LinkFinder destination is not a Git checkout")
    remote = subprocess.run(["git", "-C", str(source), "remote", "get-url", "origin"],
                            capture_output=True, text=True, timeout=10, check=False)
    if remote.returncode != 0 or remote.stdout.strip() != LINKFINDER_SOURCE:
        raise Rejected("LinkFinder checkout origin differs from the declared source")
    python = source / "venv" / "bin" / "python"
    if python.is_file() and not _venv_ready(python):
        (source / "venv").rename(source / ("venv.stale." + str(int(time.time()))))
    if not python.is_file():
        _create_venv(source / "venv")
    engine._command([str(python), "-m", "pip", "install", "--disable-pip-version-check",
                     "-r", str(source / "requirements.txt")])
    engine._command([str(python), str(source / "linkfinder.py"), "--help"], timeout=30)
    launcher = managed_bin() / "linkfinder"
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".linkfinder-", dir=launcher.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("#!/bin/sh\nexec " + shlex.quote(str(python)) + " " +
                         shlex.quote(str(source / "linkfinder.py")) + ' "$@"\n')
        os.chmod(temporary, 0o700)
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _install_ctfr() -> None:
    """Install upstream CTFR (crt.sh CT-log subdomain query) in an isolated venv."""
    from .core import Rejected

    root = engine._private_root() / "third-party"
    root.mkdir(mode=0o700, exist_ok=True)
    source = root / "ctfr"
    if source.is_symlink():
        raise Rejected("CTFR checkout must not be a symlink")
    if not source.exists():
        with tempfile.TemporaryDirectory(prefix="warden-ctfr-", dir=root) as temporary:
            staged = Path(temporary) / "ctfr"
            engine._command(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
                             "--", CTFR_SOURCE, str(staged)])
            if not (staged / "ctfr.py").is_file() or not (staged / "requirements.txt").is_file():
                raise Rejected("CTFR checkout lacks its script or requirements")
            staged.rename(source)
    if not source.is_dir() or not (source / ".git").is_dir():
        raise Rejected("CTFR destination is not a Git checkout")
    remote = subprocess.run(["git", "-C", str(source), "remote", "get-url", "origin"],
                            capture_output=True, text=True, timeout=10, check=False)
    if remote.returncode != 0 or remote.stdout.strip() != CTFR_SOURCE:
        raise Rejected("CTFR checkout origin differs from the declared source")
    python = source / "venv" / "bin" / "python"
    if python.is_file() and not _venv_ready(python):
        (source / "venv").rename(source / ("venv.stale." + str(int(time.time()))))
    if not python.is_file():
        _create_venv(source / "venv")
    engine._command([str(python), "-m", "pip", "install", "--disable-pip-version-check",
                     "-r", str(source / "requirements.txt")])
    engine._command([str(python), str(source / "ctfr.py"), "--help"], timeout=30)
    launcher = managed_bin() / "ctfr"
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".ctfr-", dir=launcher.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("#!/bin/sh\nexec " + shlex.quote(str(python)) + " " +
                         shlex.quote(str(source / "ctfr.py")) + ' "$@"\n')
        os.chmod(temporary, 0o700)
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)


# Warden-authored scripts are copied into the private staging directory at
# install time and launched from there, so a changed script only takes effect
# once staging runs again. Presence alone would keep launching the old copy.
BUNDLED_SCRIPTS: dict[str, tuple[str, str]] = {
    "dmarc-recon": ("dmarc_recon.py", "dmarc_recon.py"),
    "openintel-subs": ("openintel_subs.py", "openintel_subs.py"),
    "tracking-relations": ("tracking_relations.py", "tracking_relations.py"),
}


def _stale_bundled_script(name: str) -> bool:
    """Whether a staged Warden script no longer matches the packaged copy."""
    entry = BUNDLED_SCRIPTS.get(name)
    if entry is None:
        return False
    data_name, stage_name = entry
    staged = engine._private_root() / 'warden-scripts' / stage_name
    if not staged.is_file():
        return False
    from importlib import resources

    try:
        packaged = resources.files('warden').joinpath(f'data/{data_name}').read_bytes()
        return staged.read_bytes() != packaged
    except OSError:
        return False


def _stage_bundled_script(data_name: str, stage_name: str) -> Path:
    """Copy a Warden-authored script from package data into a private, writable staging path."""
    from importlib import resources

    from .core import Rejected

    content = resources.files('warden').joinpath(f'data/{data_name}').read_bytes()
    if not content.startswith(b'#!'):
        raise Rejected(f'{data_name} is missing its shebang line')
    root = engine._private_root() / 'warden-scripts'
    root.mkdir(mode=0o700, exist_ok=True)
    destination = root / stage_name
    if destination.is_symlink():
        raise Rejected(f'{stage_name} staging path must not be a symlink')
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{stage_name}-', dir=root)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(content)
        os.chmod(temporary, 0o600)
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return destination


def _write_script_launcher(binary_name: str, python: str, script: Path) -> None:
    launcher = managed_bin() / binary_name
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{binary_name}-', dir=launcher.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write('#!/bin/sh\nexec ' + shlex.quote(python) + ' ' +
                         shlex.quote(str(script)) + ' "$@"\n')
        os.chmod(temporary, 0o700)
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _install_dmarc_recon() -> None:
    """Stage Warden's own reverse-DMARC script; stdlib-only, so system python3 is enough."""
    from .core import Rejected

    python = shutil.which('python3')
    if python is None:
        raise Rejected('dmarc-recon requires a system python3')
    script = _stage_bundled_script('dmarc_recon.py', 'dmarc_recon.py')
    engine._command([python, str(script), '--help'], timeout=30)
    _write_script_launcher('warden-dmarc-recon', python, script)


def _install_openintel_subs() -> None:
    """Stage Warden's own OpenINTEL reader; stdlib-only, so system python3 is enough."""
    from .core import Rejected

    python = shutil.which('python3')
    if python is None:
        raise Rejected('openintel-subs requires a system python3')
    script = _stage_bundled_script('openintel_subs.py', 'openintel_subs.py')
    engine._command([python, str(script), '--help'], timeout=30)
    _write_script_launcher('warden-openintel-subs', python, script)


def _install_tracking_relations() -> None:
    """Stage Warden's own tracking-ID extractor; needs httpx, so pin Warden's own interpreter."""
    script = _stage_bundled_script('tracking_relations.py', 'tracking_relations.py')
    engine._command([sys.executable, str(script), '--help'], timeout=30)
    _write_script_launcher('warden-tracking-relations', sys.executable, script)


def _install_testssl_runtime():
    """Keep TestSSL's no-target feature probes away from localhost:443."""
    from .core import Rejected

    native = shutil.which("openssl")
    if native is None:
        raise Rejected("TestSSL runtime requires the system openssl command")
    native = str(Path(native).resolve())
    probe = subprocess.run([native, "s_client", "-help"], capture_output=True, text=True, timeout=10, check=False)
    if "-unix" not in probe.stdout + probe.stderr:
        raise Rejected("TestSSL runtime requires system OpenSSL with Unix-socket support")
    script = '''#!/usr/bin/python3
# warden-testssl-runtime-v2
import os
import sys

arguments = sys.argv[1:]
if arguments and arguments[0] == "s_client":
    destination = False
    sentinels = {"127.0.0.1:0", "invalid.", "invalid.:0"}
    for index, argument in enumerate(arguments):
        if argument in {"-connect", "-unix", "-proxy"}:
            destination = True
            if argument == "-connect" and index + 1 < len(arguments) and arguments[index + 1] in sentinels:
                arguments[index:index + 2] = ["-unix", "/dev/null"]
        elif argument.startswith(("-connect=", "-unix=", "-proxy=")):
            destination = True
            if argument.startswith("-connect=") and argument.partition("=")[2] in sentinels:
                arguments[index:index + 1] = ["-unix", "/dev/null"]
    if not destination:
        arguments.extend(["-unix", "/dev/null"])
os.execv(''' + repr(native) + ", [" + repr(native) + ", *arguments])\n"
    destination = managed_bin() / "warden-testssl-openssl"
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".testssl-runtime-", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(script)
        os.chmod(temporary, 0o700)
        os.replace(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _install_graphw00f() -> None:
    """Clone the real graphw00f and run it from a private venv.

    The PyPI name of the same title is a placeholder, and upstream ships no
    packaging metadata, so a checkout plus a launcher is the only install that
    actually produces the tool.
    """
    from .core import Rejected

    root = engine._private_root() / "third-party"
    root.mkdir(mode=0o700, exist_ok=True)
    source = root / "graphw00f"
    if source.is_symlink():
        raise Rejected("graphw00f checkout must not be a symlink")
    if not source.exists():
        with tempfile.TemporaryDirectory(prefix="warden-graphw00f-", dir=root) as temporary:
            staged = Path(temporary) / "graphw00f"
            engine._command(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
                             "--", GRAPHW00F_SOURCE, str(staged)])
            if not (staged / "main.py").is_file():
                raise Rejected("graphw00f checkout lacks main.py")
            staged.rename(source)
    if not source.is_dir() or not (source / ".git").is_dir():
        raise Rejected("graphw00f destination is not a Git checkout")
    remote = subprocess.run(["git", "-C", str(source), "remote", "get-url", "origin"],
                            capture_output=True, text=True, timeout=10, check=False)
    if remote.returncode != 0 or remote.stdout.strip() != GRAPHW00F_SOURCE:
        raise Rejected("graphw00f checkout origin differs from the declared source")
    python = source / "venv" / "bin" / "python"
    if python.is_file() and not _venv_ready(python):
        (source / "venv").rename(source / ("venv.stale." + str(int(time.time()))))
    if not python.is_file():
        _create_venv(source / "venv")
    requirements = source / "requirements.txt"
    packages = ["-r", str(requirements)] if requirements.is_file() else ["requests"]
    engine._command([str(python), "-m", "pip", "install", "--disable-pip-version-check", *packages])
    engine._command([str(python), str(source / "main.py"), "-l"], timeout=60)
    launcher = managed_bin() / "graphw00f"
    launcher.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".graphw00f-", dir=launcher.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write("#!/bin/sh\nexec " + shlex.quote(str(python)) + " " +
                         shlex.quote(str(source / "main.py")) + ' "$@"\n')
        os.chmod(temporary, 0o700)
        os.replace(temporary, launcher)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _python_module(python: str, *arguments: str) -> bool:
    """True when this interpreter already provides the requested module or command."""
    try:
        return subprocess.run([python, *arguments], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=20,
                              check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _venv_ready(python: Path) -> bool:
    return python.is_file() and _python_module(str(python), "-m", "pip", "--version")


def _create_venv(destination: Path) -> None:
    """Create a private venv with pip, including on ensurepip-less Python builds."""
    from .core import Rejected

    python3 = shutil.which("python3")
    if python3 is None:
        raise Rejected("Python 3 is required to create a virtual environment")

    def create(*options: str) -> bool:
        try:
            engine._command([python3, "-m", "venv", "--clear", *options, str(destination)],
                            timeout=300)
        except Rejected:
            return False
        return _venv_ready(destination / "bin" / "python")

    if create():
        return
    engine._install_packages(["python3-venv", "python3-pip"])
    if create():
        return
    if _python_module(python3, "-m", "pip", "--version") and create(
            "--without-pip", "--system-site-packages"):
        return
    raise Rejected("could not create a Python virtual environment with pip")


def _prerequisites(plans: dict[str, dict], progress=None) -> tuple[bool, str]:
    """Ensure the build chain the chosen methods need. Failure is not fatal."""
    needed: list[str] = []
    if any(plan["method"] == "testssl-runtime" for plan in plans.values()) and shutil.which("openssl") is None:
        needed.append("openssl")
    if any(plan['method'] == 'masscan-native' for plan in plans.values()):
        for binary, package in (('git', 'git'), ('make', 'make'), ('gcc', 'build-essential')):
            if shutil.which(binary) is None:
                needed.append(package)
        if not Path('/usr/include/pcap/pcap.h').exists():
            needed.append('libpcap-dev')
    if any(plan["method"] in {"go", "kxss-metered", "subzy-metered"} for plan in plans.values()):
        if not engine._go_compatible():
            needed.append("golang-go")
        if shutil.which("git") is None:
            needed.append("git")
        if shutil.which("gcc") is None:
            needed.append("build-essential")
        if not Path("/usr/include/pcap/pcap.h").exists():
            needed.append("libpcap-dev")
    if any(plan["method"] == "pipx" for plan in plans.values()) and shutil.which("pipx") is None:
        needed.append("pipx")
    if any(plan['method'] == 'cargo' for plan in plans.values()):
        for binary, package in (('cargo', 'cargo'), ('rustc', 'rustc'), ('git', 'git'),
                                ('cc', 'build-essential'), ('pkg-config', 'pkg-config')):
            if shutil.which(binary) is None:
                needed.append(package)
        if not Path('/usr/include/openssl/ssl.h').exists():
            needed.append('libssl-dev')
    if any(plan["method"] in {"secretfinder", "linkfinder", "ctfr", "graphw00f"} for plan in plans.values()):
        python = shutil.which("python3")
        if python is None:
            needed.append("python3")
        else:
            # python3-venv supplies venv/ensurepip on Debian-family hosts. Other
            # distributions bundle them or use a system pip with a
            # system-site-packages venv. Ask only for what is missing.
            venv_ok = _python_module(python, "-c", "import venv")
            ensurepip_ok = _python_module(python, "-c", "import ensurepip")
            pip_ok = _python_module(python, "-m", "pip", "--version")
            if not venv_ok or (not ensurepip_ok and not pip_ok):
                needed.append("python3-venv")
            if not pip_ok:
                needed.append("python3-pip")
        if shutil.which("git") is None:
            needed.append("git")
    if not engine._wordlists_ready():
        needed.append("seclists")
    if not needed:
        return True, ""
    if progress:
        progress(f"Installing build prerequisites: {', '.join(needed)}")
    try:
        skipped = engine._install_packages(needed)
    except Exception as exc:  # noqa: BLE001 - degraded, never fatal
        return False, f"prerequisites failed: {exc}"
    if skipped:
        return False, f"prerequisites unavailable: {', '.join(skipped)}"
    return True, ""


def inspect_tools(names: list[str] | None = None) -> dict:
    """Report what is present, absent and how each absent tool would be obtained."""
    configure_path()
    mapping = shipped_tools()
    selected = set(names or mapping)
    if "testssl" in selected:
        selected.add("testssl-openssl")
    if selected & {"puredns", "shuffledns"}:
        selected.add("massdns")
    names = sorted(selected)
    cache: dict[str, bool] = {}
    rows = {}
    for name in names:
        binary = mapping.get(name, name)
        plan = resolve(name, binary, cache)
        present = plan["method"] == "present"
        launch = _probe(name, binary) if present else {"state": "missing"}
        if name in {"puredns", "shuffledns"} and _binary_path("massdns") is None:
            launch = {"state": "incompatible", "detail": "massdns dependency is missing"}
        if name == "testssl" and _binary_path("warden-testssl-openssl") is None:
            launch = {"state": "incompatible", "detail": "TestSSL capability-probe wrapper is missing"}
        rows[name] = {**plan, "present": present, "launch": launch,
                      "ready": launch["state"] == "ready"}
    templates = nuclei_templates_dir()
    return {"tools": rows, "total": len(rows),
            "present": sorted(name for name, row in rows.items() if row["present"]),
            "ready": sorted(name for name, row in rows.items() if row["ready"]),
            "unready": sorted(name for name, row in rows.items() if not row["ready"]),
            "missing": sorted(name for name, row in rows.items() if not row["present"]),
            "optional": sorted(name for name in rows if name in OPTIONAL_TOOLS),
            "by_design": sorted(name for name in rows if name in BY_DESIGN),
            # Nuclei cannot run without these, so a setup check that hid them
            # reported a tool as launch-ready that always failed its first job.
            "nuclei_templates": {"path": str(templates),
                                 "state": "ready" if (templates / "http").is_dir() else "missing"}}


def provision_nuclei_templates(progress=None) -> Path:
    """Fetch the pinned template set once, into Warden's private data root."""
    destination = nuclei_templates_dir()
    if (destination / "http").is_dir():
        return destination
    if destination.exists():
        raise engine.Rejected(f"nuclei template directory is incomplete: {destination}")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if progress:
        progress(f"Installing nuclei templates ({NUCLEI_TEMPLATES_TAG})")
    with tempfile.TemporaryDirectory(prefix="warden-nuclei-templates-",
                                     dir=engine._private_root()) as temporary:
        staged = Path(temporary) / "templates"
        engine._command(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1",
                         "--branch", NUCLEI_TEMPLATES_TAG, "--",
                         NUCLEI_TEMPLATES_SOURCE, str(staged)], timeout=1800)
        if not (staged / "http").is_dir():
            raise engine.Rejected("nuclei template checkout lacks the http template directory")
        staged.rename(destination)
    return destination


def ensure_tools(names: list[str] | None = None, install: bool = True,
                 progress=None) -> dict:
    """Serialize repair operations across daemon, doctor and setup processes."""
    try:
        enabled = _install_enabled()[0] and install
        supported = engine.require_linux().get("supported") is True if enabled else False
        if enabled and supported:
            root = engine._private_root()
            descriptor = os.open(root / "setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "a") as lock:
                info = os.fstat(lock.fileno())
                if info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError("setup lock must be owned by this user and private")
                fcntl.flock(lock, fcntl.LOCK_EX)
                return _ensure_tools(names, install, progress)
    except Exception as exc:  # noqa: BLE001 - check-only report still available after a setup failure
        report = _ensure_tools(names, False, progress)
        report["notes"].append(f"automatic repair disabled: {exc}")
        return report
    return _ensure_tools(names, install, progress)


def _ensure_tools(names: list[str] | None = None, install: bool = True,
                  progress=None) -> dict:
    """Check every tool, install what can be installed, and never raise.

    The returned ``degraded`` flag is the only signal callers need: it is true
    when at least one tool is not runnable, and the daemon is still expected to
    start and serve every other tool.
    """
    report: dict = {"tools": {}, "installed": [], "missing": [], "unavailable": [],
                    "failed": [], "degraded": False, "install_enabled": False,
                    "optional_missing": [], "notes": []}
    try:
        configure_path()
        try:
            report["platform"] = engine.require_linux()
        except Exception as exc:  # noqa: BLE001 - still report, never abort
            report["platform"] = {"supported": False, "detail": str(exc)}
            report["notes"].append(f"platform check failed: {exc}")
        mapping = shipped_tools()
        selected = set(names or mapping)
        if "testssl" in selected:
            selected.add("testssl-openssl")
        if selected & {"puredns", "shuffledns"}:
            selected.add("massdns")
        names = sorted(selected)
        enabled, reason = _install_enabled()
        enabled = enabled and install and report["platform"].get("supported") is True
        if not report["platform"].get("supported"):
            report["notes"].append("installation disabled: platform not supported")
        report["install_enabled"] = enabled
        if reason:
            report["notes"].append(reason)

        plans: dict[str, dict] = {}
        repair_notes: dict[str, str] = {}
        for name in names:
            binary = mapping.get(name, name)
            from .adapters.registry import get

            custom = get(name)
            if hasattr(custom, 'definition'):
                row = {'method': 'custom', 'binary': binary, 'state': 'ready' if _binary_path(binary) else 'missing',
                       'path': _binary_path(binary)}
                if row['state'] == 'missing' and enabled and custom.definition.get('auto_install'):
                    import asyncio

                    from .custom_tool_setup import install as install_custom

                    if progress:
                        progress('Installing custom tool: ' + name)
                    try:
                        result = asyncio.run(install_custom(custom.definition))
                        if result['installed'] and all(item['returncode'] == 0 for item in result['results']):
                            row.update(state='installed', path=_binary_path(binary))
                            report['installed'].append(name)
                        else:
                            row.update(state='failed', detail='installer did not produce a working executable; use tool-install for diagnostics')
                            report['failed'].append(name)
                    except Exception as error:  # noqa: BLE001 - isolate a custom installer
                        row.update(state='failed', detail=str(error))
                        report['failed'].append(name)
                report['tools'][name] = row
                continue
            if name == "dirsearch" and enabled:
                try:
                    _prefer_working_apt_launcher(binary)
                except Exception as exc:  # noqa: BLE001 - report degradation below
                    report["notes"].append(f"dirsearch launcher repair failed: {exc}")
            plan = resolve(name, binary)
            if plan["method"] == "present":
                checked = _probe(name, binary)
                if checked["state"] != "ready":
                    plan = _source_plan(name, binary, {}, repair=True)
                    note = f"{name} launcher is present but broken; repair requested"
                    report["notes"].append(note)
                    repair_notes[name] = note
                elif _stale_bundled_script(name):
                    # The launcher works; the script it launches is an older
                    # copy than this checkout ships, so staging must run again.
                    plan = _source_plan(name, binary, {}, repair=True)
                    report["notes"].append(f"{name} staged script is out of date; refreshing it")
            plans[name] = plan
            if plan["method"] == "present":
                report["tools"][name] = {"state": "ready", "method": "present",
                                         "binary": binary, "path": plan.get("detail")}
        pending = {name: plan for name, plan in plans.items() if plan["method"] != "present"}
        report["missing"] = sorted(pending)

        if pending and not enabled:
            for name, plan in pending.items():
                state = ("by_design" if name in BY_DESIGN
                         else "optional" if name in OPTIONAL_TOOLS else "skipped")
                report["tools"][name] = {"state": state, "method": plan["method"],
                                         "binary": plan["binary"],
                                         "detail": BY_DESIGN.get(name) or plan.get("detail") or reason,
                                         "by_design": name in BY_DESIGN}
            report["degraded"] = bool(pending)
            for name, plan in pending.items():
                if (plan["method"] in {"manual", "unknown"} and name not in OPTIONAL_TOOLS
                        and name not in BY_DESIGN):
                    report["unavailable"].append(name)
            if _binary_path("massdns") is None:
                for name in {"puredns", "shuffledns"} & report["tools"].keys():
                    report["tools"][name].update(state="unavailable", detail="massdns dependency is missing")
            report['missing'] = sorted(name for name, row in report['tools'].items() if row['state'] not in {'ready', 'installed'})
            report['optional_missing'] = sorted(name for name in report['missing'] if name in OPTIONAL_TOOLS)
            report['degraded'] = bool([name for name in report['missing']
                                       if name not in OPTIONAL_TOOLS and name not in BY_DESIGN])
            return report

        if pending:
            ok, detail = _prerequisites(pending, progress)
            if not ok:
                report["notes"].append(detail)

        # One package-manager transaction, then one build per remaining tool.
        manager = package_manager.detect()
        package_packages = [plan["source"] for plan in pending.values()
                            if plan["method"] == "package"]
        if ("wfuzz" in pending and pending["wfuzz"]["method"] == "package"
                and manager is not None and manager.name == "apt"):
            package_packages.append("python3-pkg-resources")
        if package_packages:
            if progress:
                progress(f"Installing system packages: {', '.join(sorted(set(package_packages)))}")
            try:
                _package_batch(package_packages)
                if any(plan["method"] == "package" for name, plan in pending.items()
                       if name in {"npm-audit", "yarn-audit"}):
                    _ensure_yarn_launcher()
            except Exception as exc:  # noqa: BLE001 - degraded, never fatal
                report["notes"].append(f"package install failed: {exc}")

        for name, plan in pending.items():
            if progress:
                progress(f"Installing {name} ({plan['method']})")
            try:
                if plan["method"] == "go":
                    _go_install(name, plan["source"])
                elif plan["method"] == "tlsx-release":
                    _install_tlsx()
                elif plan["method"] == "opengrep-release":
                    _install_opengrep()
                elif plan["method"] == "kxss-metered":
                    _install_metered_kxss()
                elif plan["method"] == "subzy-metered":
                    _install_metered_subzy()
                elif plan['method'] == 'masscan-native':
                    from .config.masscan import install as install_masscan

                    install_masscan()
                elif plan["method"] == "pipx":
                    _pipx_install(plan["source"])
                elif plan['method'] == 'cargo':
                    _cargo_install(name, plan['source'])
                elif plan["method"] == "secretfinder":
                    _install_secretfinder()
                elif plan["method"] == "linkfinder":
                    _install_linkfinder()
                elif plan["method"] == "ctfr":
                    _install_ctfr()
                elif plan["method"] == "graphw00f":
                    _install_graphw00f()
                elif plan["method"] == "dmarc-recon":
                    _install_dmarc_recon()
                elif plan["method"] == "openintel-subs":
                    _install_openintel_subs()
                elif plan["method"] == "tracking-relations":
                    _install_tracking_relations()
                elif plan["method"] == "testssl-runtime":
                    _install_testssl_runtime()
                elif plan["method"] == "package":
                    if _probe(name, plan["binary"])["state"] != "ready":
                        _prefer_working_apt_launcher(plan["binary"])
                else:
                    optional = name in OPTIONAL_TOOLS
                    deliberate = name in BY_DESIGN
                    state = "by_design" if deliberate else ("optional" if optional else "unavailable")
                    detail = (BY_DESIGN.get(name) if deliberate
                              else plan.get("detail", "no installation source"))
                    report["tools"][name] = {"state": state,
                                             "method": plan["method"],
                                             "binary": plan["binary"],
                                             "detail": detail,
                                             "by_design": deliberate}
                    if deliberate:
                        report.setdefault("by_design", []).append(name)
                        report["notes"].append(f"{name} is disabled by design: {detail}")
                    elif optional:
                        report["notes"].append(f"{name} is optional: {detail}")
                    else:
                        report["unavailable"].append(name)
                    continue
                found = _binary_path(plan["binary"])
                after = _probe(name, plan["binary"]) if found else {"state": "missing"}
                if after.get("state") != "ready" and plan["method"] == "package":
                    repair = _source_plan(name, plan["binary"], {}, repair=True)
                    if repair["method"] in {"go", "pipx", 'cargo'}:
                        report["notes"].append(f"{name} distribution package is incompatible; using its reviewed upstream source")
                        ok, detail = _prerequisites({name: repair}, progress)
                        if not ok:
                            report["notes"].append(detail)
                        if repair["method"] == "go":
                            _go_install(name, repair["source"])
                        elif repair['method'] == 'cargo':
                            _cargo_install(name, repair['source'])
                        else:
                            _pipx_install(repair["source"])
                        plan = repair
                        found = _binary_path(plan["binary"])
                        after = _probe(name, plan["binary"]) if found else {"state": "missing"}
                if after.get("state") == "ready":
                    report["tools"][name] = {"state": "installed", "method": plan["method"],
                                             "binary": plan["binary"], "path": found,
                                             "launch": "ready"}
                    report["installed"].append(name)
                    warning = repair_notes.get(name)
                    if warning and warning in report["notes"]:
                        report["notes"].remove(warning)
                elif found:
                    # On PATH but it never launched cleanly: present is not compatible.
                    report["tools"][name] = {"state": "incompatible", "method": plan["method"],
                                             "binary": plan["binary"], "path": found,
                                             "detail": "binary is on PATH but did not run cleanly"}
                else:
                    report["tools"][name] = {"state": "failed", "method": plan["method"],
                                             "binary": plan["binary"],
                                             "detail": "installer finished but the binary is not on PATH"}
                    report["failed"].append(name)
            except Exception as exc:  # noqa: BLE001 - one broken tool never stops the rest
                report["tools"][name] = {"state": "failed", "method": plan["method"],
                                         "binary": plan["binary"], "detail": str(exc)}
                report["failed"].append(name)
        if enabled and _binary_path(mapping.get("nuclei", "nuclei")):
            try:
                report["nuclei_templates"] = str(provision_nuclei_templates(progress))
            except Exception as exc:  # noqa: BLE001 - templates are data, not a launch failure
                report["notes"].append(f"nuclei templates unavailable: {exc}")
    except Exception as exc:  # noqa: BLE001 - the caller must always get a report
        report["notes"].append(f"environment check aborted: {exc}")
        report["degraded"] = True
        return report

    # Recompute from what actually landed: a tool installed during this run is no
    # longer missing, whatever the pre-install plan said.
    if _binary_path("massdns") is None:
        for name in {"puredns", "shuffledns"} & report["tools"].keys():
            report["tools"][name].update(state="unavailable", detail="massdns dependency is missing")
    report["missing"] = sorted(name for name, row in report["tools"].items()
                               if row["state"] not in {"ready", "installed"})
    report["optional_missing"] = sorted(name for name in report["missing"]
                                        if name in OPTIONAL_TOOLS)
    report["incompatible"] = sorted(name for name, row in report["tools"].items()
                                    if row["state"] == "incompatible")
    report["degraded"] = bool([name for name in report["missing"]
                               if name not in OPTIONAL_TOOLS and name not in BY_DESIGN])
    return report


def summary(report: dict) -> str:
    """One line an operator can act on."""
    ready = sum(1 for row in report["tools"].values()
                if row.get("state") in {"ready", "installed"} or row.get("ready"))
    total = len(report["tools"])
    parts = [f"{ready}/{total} tools ready"]
    if report.get("installed"):
        parts.append(f"installed: {', '.join(report['installed'])}")
    if report.get("failed"):
        parts.append(f"failed: {', '.join(report['failed'])}")
    unavailable = [name for name in report.get("unavailable", [])
                   if name not in OPTIONAL_TOOLS and name not in BY_DESIGN]
    if unavailable:
        parts.append(f"no source: {', '.join(unavailable)}")
    deliberate = [name for name, row in report["tools"].items()
                  if row.get("state") == "by_design"]
    if deliberate:
        parts.append(f"disabled by design: {', '.join(deliberate)}")
    if report.get("optional_missing"):
        parts.append(f"optional missing: {', '.join(report['optional_missing'])}")
    if report.get("notes"):
        parts.append(f"notes: {'; '.join(report['notes'])}")
    return " | ".join(parts)
