"""Package-manager discovery, commands and package-name translation."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from warden import package_manager as pm


def _which(*available):
    return lambda binary: f"/usr/bin/{binary}" if binary in available else None


def test_detects_apt_from_debian_family_before_other_installed_managers():
    manager = pm.detect({"distro": "ubuntu", "id_like": ["debian"]},
                        _which("apt-get", "apt-cache", "dnf", "pacman"))
    assert manager is not None and manager.name == "apt"


@pytest.mark.parametrize(("distro", "id_like", "binary", "expected"), [
    ("fedora", [], "dnf", "dnf"),
    ("rhel", ["fedora"], "yum", "yum"),
    ("arch", [], "pacman", "pacman"),
    ("opensuse-leap", ["suse"], "zypper", "zypper"),
    ("alpine", [], "apk", "apk"),
])
def test_detects_non_apt_distributions(distro, id_like, binary, expected):
    manager = pm.detect({"distro": distro, "id_like": id_like}, _which(binary))
    assert manager is not None and manager.name == expected


def test_unknown_distribution_falls_back_to_an_installed_manager():
    manager = pm.detect({"distro": "gentoo", "id_like": []}, _which("pacman"))
    assert manager is not None and manager.name == "pacman"


def test_no_supported_manager_returns_none():
    assert pm.detect({"distro": "gentoo", "id_like": []}, _which()) is None


@pytest.mark.parametrize(("name", "expected"), [
    ("apt", ["apt-get", "install", "-y", "--no-install-recommends", "git", "curl"]),
    ("dnf", ["dnf", "install", "-y", "git", "curl"]),
    ("yum", ["yum", "install", "-y", "git", "curl"]),
    ("pacman", ["pacman", "-S", "--noconfirm", "--needed", "git", "curl"]),
    ("zypper", ["zypper", "--non-interactive", "install", "--no-recommends", "git", "curl"]),
    ("apk", ["apk", "add", "--no-cache", "git", "curl"]),
])
def test_install_commands(name, expected):
    assert pm.MANAGERS[name].install_command(["git", "curl"]) == expected


@pytest.mark.parametrize(("name", "expected"), [
    ("apt", ["apt-cache", "show", "--no-all-versions", "curl"]),
    ("dnf", ["dnf", "-q", "list", "--available", "curl"]),
    ("yum", ["yum", "-q", "list", "available", "curl"]),
    ("pacman", ["pacman", "-Si", "curl"]),
    ("zypper", ["zypper", "--non-interactive", "search", "--match-exact",
                "--provides", "--type", "package", "curl"]),
    ("apk", ["apk", "search", "--exact", "curl"]),
])
def test_available_queries_each_manager(name, expected):
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=0, stdout="curl-8.0\n")) as run:
        assert pm.available(pm.MANAGERS[name], "curl") is True
    assert run.call_args.args[0] == expected


def test_available_rejects_missing_packages_and_empty_results():
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=1, stdout="")):
        assert pm.available(pm.MANAGERS["dnf"], "missing") is False
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=0, stdout="E: No packages found\n")):
        assert pm.available(pm.MANAGERS["apt"], "missing") is False
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=0, stdout="No packages to list.\n")):
        assert pm.available(pm.MANAGERS["dnf"], "missing") is False
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=0, stdout="No matching items found.\n")):
        assert pm.available(pm.MANAGERS["zypper"], "missing") is False
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(returncode=0, stdout="")):
        assert pm.available(pm.MANAGERS["apk"], "missing") is False
    with patch.object(pm.subprocess, "run",
                      return_value=SimpleNamespace(
                          returncode=0,
                          stdout="WARNING: opening from cache: No such file or directory\n")):
        assert pm.available(pm.MANAGERS["apk"], "curl") is False


def test_select_packages_translates_and_skips_unavailable_packages():
    manager = pm.MANAGERS["dnf"]
    with patch.object(pm, "available",
                      side_effect=lambda m, package: package in {"golang", "gcc", "gcc-c++", "make"}):
        selected, skipped = pm.select_packages(
            manager, ["golang-go", "build-essential", "seclists"])
    assert selected == ["golang", "gcc", "gcc-c++", "make"]
    assert skipped == ["seclists"]


def test_logical_package_names_follow_the_distribution():
    assert pm.logical_packages("dnf", "golang-go") == ("golang",)
    assert pm.logical_packages("yum", "build-essential") == ("gcc", "gcc-c++", "make")
    assert pm.logical_packages("zypper", "build-essential") == ("gcc", "gcc-c++", "make")
    assert pm.logical_packages("pacman", "pipx") == ("python-pipx",)
    assert pm.logical_packages("zypper", "pipx") == ("python3-pipx",)
    assert pm.logical_packages("apk", "python3-pip") == ("py3-pip",)
    assert pm.logical_packages("apk", "python3-venv") == ("python3", "py3-pip")
    assert pm.logical_packages("arch", "whatweb") == ("whatweb",)


def test_tool_candidates_keep_aliases_by_manager():
    assert pm.tool_candidates("apt", "httpx") == ("httpx-toolkit", "httpx")
    assert pm.tool_candidates("dnf", "httpx") == ("httpx", "httpx-toolkit")
    assert pm.tool_candidates("apt", "testssl")[0] == "testssl.sh"
    assert pm.tool_candidates("dnf", "unknown") == ("unknown",)
