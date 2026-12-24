"""Detect the host Linux package manager and translate package names.

Warden installs system packages through the manager the distribution provides.
Logical package names declared by setup are translated to native names for apt,
dnf/yum, pacman, zypper and apk. No package is installed when no supported
manager is found.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class PackageManager:
    name: str
    install_binary: str
    install_args: tuple[str, ...]
    query_binary: str
    query_args: tuple[str, ...]
    update: tuple[str, ...] | None = None
    query_output_required: bool = False
    query_not_found: tuple[str, ...] = ()

    def install_command(self, packages: list[str] | tuple[str, ...]) -> list[str]:
        return [self.install_binary, *self.install_args, *packages]

    def query_command(self, package: str) -> list[str]:
        return [self.query_binary, *self.query_args, package]


MANAGERS: dict[str, PackageManager] = {
    "apt": PackageManager(
        "apt", "apt-get", ("install", "-y", "--no-install-recommends"),
        "apt-cache", ("show", "--no-all-versions"), ("apt-get", "update"),
        query_output_required=True,
        query_not_found=("no packages found", "unable to locate package")),
    "dnf": PackageManager(
        "dnf", "dnf", ("install", "-y"),
        "dnf", ("-q", "list", "--available"), ("dnf", "-q", "makecache"),
        query_output_required=True,
        query_not_found=("no matching packages", "no packages to list",
                         "no match for argument")),
    "yum": PackageManager(
        "yum", "yum", ("install", "-y"),
        "yum", ("-q", "list", "available"), ("yum", "-q", "makecache"),
        query_output_required=True,
        query_not_found=("no matching packages", "no packages to list",
                         "no match for argument")),
    "pacman": PackageManager(
        "pacman", "pacman", ("-S", "--noconfirm", "--needed"),
        "pacman", ("-Si",), ("pacman", "-Sy", "--noconfirm"),
        query_output_required=True),
    "zypper": PackageManager(
        "zypper", "zypper", ("--non-interactive", "install", "--no-recommends"),
        "zypper", ("--non-interactive", "search", "--match-exact", "--provides",
                   "--type", "package"),
        ("zypper", "--non-interactive", "refresh"),
        query_output_required=True, query_not_found=("no matching items",)),
    "apk": PackageManager(
        "apk", "apk", ("add", "--no-cache"),
        "apk", ("search", "--exact"), ("apk", "update"),
        query_output_required=True,
        query_not_found=("no matching packages", "no such package", "no such file")),
}

# os-release ID or ID_LIKE values that select a manager first.
DISTRO_MANAGERS: dict[str, tuple[str, ...]] = {
    "debian": ("apt",), "ubuntu": ("apt",), "kali": ("apt",),
    "linuxmint": ("apt",), "pop": ("apt",), "raspbian": ("apt",),
    "fedora": ("dnf", "yum"), "rhel": ("dnf", "yum"), "centos": ("dnf", "yum"),
    "rocky": ("dnf", "yum"), "almalinux": ("dnf", "yum"), "ol": ("dnf", "yum"),
    "arch": ("pacman",), "manjaro": ("pacman",), "endeavouros": ("pacman",),
    "opensuse": ("zypper",), "opensuse-leap": ("zypper",),
    "opensuse-tumbleweed": ("zypper",), "sles": ("zypper",), "suse": ("zypper",),
    "alpine": ("apk",),
}
PROBE_ORDER = ("apt", "dnf", "yum", "pacman", "zypper", "apk")

# Debian-style logical names used by setup, mapped to native package names.
LOGICAL_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "golang-go": {"apt": ("golang-go",), "dnf": ("golang",), "pacman": ("go",),
                  "zypper": ("go",), "apk": ("go",)},
    "build-essential": {"apt": ("build-essential",), "dnf": ("gcc", "gcc-c++", "make"),
                        "pacman": ("base-devel",), "zypper": ("gcc", "gcc-c++", "make"),
                        "apk": ("build-base",)},
    "libpcap-dev": {"apt": ("libpcap-dev",), "dnf": ("libpcap-devel",),
                    "pacman": ("libpcap",), "zypper": ("libpcap-devel",),
                    "apk": ("libpcap-dev",)},
    "libssl-dev": {"apt": ("libssl-dev",), "dnf": ("openssl-devel",),
                   "pacman": ("openssl",), "zypper": ("libopenssl-devel",),
                   "apk": ("openssl-dev",)},
    "python3": {"apt": ("python3",), "dnf": ("python3",), "pacman": ("python",),
                "zypper": ("python3",), "apk": ("python3",)},
    "python3-venv": {"apt": ("python3-venv",), "dnf": ("python3-pip",),
                     "pacman": ("python",), "zypper": ("python3-pip",),
                     "apk": ("python3", "py3-pip")},
    "python3-pip": {"apt": ("python3-pip",), "dnf": ("python3-pip",),
                    "pacman": ("python-pip",), "zypper": ("python3-pip",),
                    "apk": ("py3-pip",)},
    "pipx": {"apt": ("pipx",), "dnf": ("pipx",), "pacman": ("python-pipx",),
             "zypper": ("python3-pipx",), "apk": ("pipx",)},
    "cargo": {"apt": ("cargo",), "dnf": ("cargo",), "pacman": ("rust",),
              "zypper": ("cargo",), "apk": ("cargo",)},
    "rustc": {"apt": ("rustc",), "dnf": ("rust",), "pacman": ("rust",),
              "zypper": ("rust",), "apk": ("rust",)},
    "pkg-config": {"apt": ("pkg-config",), "dnf": ("pkgconf-pkg-config",),
                   "pacman": ("pkgconf",), "zypper": ("pkgconf-pkg-config",),
                   "apk": ("pkgconf",)},
}

# Tool packages whose names differ by distribution.
TOOL_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "httpx": {"apt": ("httpx-toolkit", "httpx"), "default": ("httpx", "httpx-toolkit")},
    "testssl": {"apt": ("testssl.sh", "testssl"), "default": ("testssl.sh", "testssl")},
    "npm-audit": {"default": ("npm", "nodejs")},
    "yarn-audit": {"default": ("yarn", "yarnpkg")},
}


def detect(info: dict | None = None, which=None) -> PackageManager | None:
    """Return the installed package manager, preferring the os-release family."""
    find = which or shutil.which
    if info is None:
        try:
            from .environment import platform_info

            info = platform_info()
        except Exception:  # noqa: BLE001 - detection falls back to installed commands
            info = {}
    names: list[str] = []
    distro = str(info.get("distro") or "").lower()
    id_like = [str(item).lower() for item in (info.get("id_like") or [])]
    for key in (distro, *id_like):
        for name in DISTRO_MANAGERS.get(key, ()):
            if name not in names:
                names.append(name)
    names.extend(name for name in PROBE_ORDER if name not in names)
    for name in names:
        manager = MANAGERS[name]
        if find(manager.install_binary) and find(manager.query_binary):
            return manager
    return None


def available(manager: PackageManager, package: str) -> bool:
    """True when this host's package index offers the package."""
    env = {**os.environ, "LC_ALL": "C"}
    try:
        result = subprocess.run(manager.query_command(package),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env=env,
                                timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    output = result.stdout or ""
    if manager.query_output_required and not output.strip():
        return False
    lowered = output.lower()
    return not any(marker in lowered for marker in manager.query_not_found)


def logical_packages(manager_name: str, name: str) -> tuple[str, ...]:
    """Native packages required for one logical prerequisite name."""
    table = LOGICAL_PACKAGES.get(name)
    if table is None:
        return (name,)
    if manager_name in table:
        return table[manager_name]
    if manager_name == "yum" and "dnf" in table:
        return table["dnf"]
    return (name,)


def tool_candidates(manager_name: str, name: str) -> tuple[str, ...]:
    """Package names to probe for a tool on this manager."""
    table = TOOL_PACKAGES.get(name)
    if not table:
        return (name,)
    return table.get(manager_name) or table.get("default") or (name,)


def select_packages(manager: PackageManager, names: list[str],
                    cache: dict[str, bool] | None = None) -> tuple[list[str], list[str]]:
    """Translate logical names and keep the packages this image offers.

    Returns ``(selected, skipped)``: native package names to install and logical
    names that had at least one required native package unavailable.
    """
    offered = {} if cache is None else cache
    selected: list[str] = []
    skipped: list[str] = []
    for name in names:
        required = logical_packages(manager.name, name)
        missing = []
        for package in required:
            if package not in offered:
                offered[package] = available(manager, package)
            if not offered[package]:
                missing.append(package)
        if missing:
            skipped.append(name)
            continue
        for package in required:
            if package not in selected:
                selected.append(package)
    return selected, skipped
