"""Defects reported from the ASUS run: install sources and run-time inputs."""

from __future__ import annotations

import asyncio
import re
import subprocess
from unittest.mock import patch

import pytest

from warden import install
from warden.core import Controller, Rejected, Scope
from warden.planning import readiness
from warden.source_jobs import Snapshot, command


def test_gitleaks_argv_drops_the_flag_current_gitleaks_rejects(tmp_path):
    snapshot = Snapshot(temporary=None, root=tmp_path / "input", source_id="source",
                        source_path="src", manifest_sha256="0" * 64, files=0, bytes=0)
    snapshot.root.mkdir()
    argv = command("gitleaks", snapshot, tmp_path / "report.json", 600)
    assert "--timeout" not in argv
    assert argv[-2:] == ["--exit-code", "0"]


def test_amass_is_pinned_to_the_v4_module_not_kali_package():
    plan = install._source_plan("amass", "amass", {})
    assert plan == {"method": "go", "binary": "amass",
                    "source": install.GO_MODULES["amass"]}
    assert "/v4/" in plan["source"]


def test_probe_rejects_amass_v5_and_v4_2_and_accepts_v4_1(tmp_path):
    binary = tmp_path / "amass"
    binary.write_text("#!/bin/sh\necho v5.1.1\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("amass", "amass")["state"] == "incompatible"
    binary.write_text("#!/bin/sh\necho v4.2.0\n")
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("amass", "amass")["state"] == "incompatible"
    binary.write_text("#!/bin/sh\necho v4.1.0\n")
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("amass", "amass")["state"] == "ready"


def _fake_python(tmp_path, *, venv_ok: bool, pip_ok: bool,
                 ensurepip_ok: bool | None = None) -> str:
    if ensurepip_ok is None:
        ensurepip_ok = venv_ok
    script = tmp_path / "python3"
    script.write_text(
        "#!/bin/sh\n"
        "case \"$*\" in\n"
        f"  *'import venv'*) exit {0 if venv_ok else 1};;\n"
        f"  *'import ensurepip'*) exit {0 if ensurepip_ok else 1};;\n"
        f"  *'pip --version'*) exit {0 if pip_ok else 1};;\n"
        "  *) exit 1;;\n"
        "esac\n")
    script.chmod(0o755)
    return str(script)


def test_prerequisites_skip_python_packages_that_are_already_present(tmp_path):
    executable = _fake_python(tmp_path, venv_ok=True, pip_ok=True)
    calls = []
    with patch.object(install.shutil, "which", return_value=executable), \
         patch.object(install.engine, "_wordlists_ready", return_value=True), \
         patch.object(install.engine, "_install_packages", side_effect=calls.append):
        result = install._prerequisites({"graphw00f": {"method": "graphw00f"}})
    assert result == (True, "")
    assert calls == []


def test_prerequisites_apt_installs_only_the_missing_python_package(tmp_path):
    executable = _fake_python(tmp_path, venv_ok=False, pip_ok=True)
    calls = []
    with patch.object(install.shutil, "which", return_value=executable), \
         patch.object(install.engine, "_wordlists_ready", return_value=True), \
         patch.object(install.engine, "_install_packages", side_effect=calls.append):
        install._prerequisites({"graphw00f": {"method": "graphw00f"}})
    assert calls == [["python3-venv"]]


def test_prerequisites_accept_a_system_pip_when_ensurepip_is_absent(tmp_path):
    executable = _fake_python(tmp_path, venv_ok=True, ensurepip_ok=False, pip_ok=True)
    calls = []
    with patch.object(install.shutil, "which", return_value=executable), \
         patch.object(install.engine, "_wordlists_ready", return_value=True), \
         patch.object(install.engine, "_install_packages", side_effect=calls.append):
        result = install._prerequisites({"graphw00f": {"method": "graphw00f"}})
    assert result == (True, "")
    assert calls == []


def test_testssl_installs_from_its_apt_package_name():
    with patch.object(install.package_manager, "detect",
                      return_value=install.package_manager.MANAGERS["apt"]), \
         patch.object(install, "_package_available",
                      side_effect=lambda package, cache: package == "testssl.sh"):
        plan = install._source_plan("testssl", "testssl", {})
    assert plan["method"] == "package" and plan["source"] == "testssl.sh"


def test_graphw00f_is_declared_from_upstream_not_the_placeholder_package():
    plan = install._source_plan("graphw00f", "graphw00f", {})
    assert plan["method"] == "graphw00f"
    assert plan["source"] == install.GRAPHW00F_SOURCE


def test_upstream_script_checkouts_pin_full_commit_shas():
    pins = {
        "secretfinder": install.SECRETFINDER_COMMIT,
        "linkfinder": install.LINKFINDER_COMMIT,
        "ctfr": install.CTFR_COMMIT,
        "graphw00f": install.GRAPHW00F_COMMIT,
    }
    for label, commit in pins.items():
        assert re.fullmatch(r"[0-9a-f]{40}", commit), label


def test_clone_pinned_fetches_the_exact_commit(tmp_path):
    commands = []
    with patch.object(install.engine, "_command",
                      side_effect=lambda command, **kwargs: commands.append(command)):
        install._clone_pinned(install.CTFR_SOURCE, install.CTFR_COMMIT, tmp_path / "ctfr")
    assert commands[0] == ["git", "-c", "core.hooksPath=/dev/null", "init", "--quiet",
                           str(tmp_path / "ctfr")]
    fetch = next(command for command in commands if "fetch" in command)
    assert fetch[-2:] == ["origin", install.CTFR_COMMIT]
    assert "clone" not in fetch


def test_verify_pinned_checkout_rejects_a_checkout_at_another_commit(tmp_path):
    source = tmp_path / "checkout"
    (source / ".git").mkdir(parents=True)

    def fake_run(command, **kwargs):
        if "remote" in command:
            output = install.SECRETFINDER_SOURCE + "\n"
        else:
            output = "0" * 40 + "\n"
        return subprocess.CompletedProcess(command, 0, output, "")

    with patch.object(install.subprocess, "run", side_effect=fake_run):
        with pytest.raises(Rejected, match="pinned commit"):
            install._verify_pinned_checkout(source, "SecretFinder",
                                            install.SECRETFINDER_SOURCE,
                                            install.SECRETFINDER_COMMIT)

    def pinned_run(command, **kwargs):
        if "remote" in command:
            output = install.SECRETFINDER_SOURCE + "\n"
        else:
            output = install.SECRETFINDER_COMMIT + "\n"
        return subprocess.CompletedProcess(command, 0, output, "")

    with patch.object(install.subprocess, "run", side_effect=pinned_run):
        install._verify_pinned_checkout(source, "SecretFinder",
                                        install.SECRETFINDER_SOURCE,
                                        install.SECRETFINDER_COMMIT)


def test_probe_rejects_the_placeholder_graphw00f(tmp_path):
    binary = tmp_path / "graphw00f"
    binary.write_text("#!/bin/sh\necho 'DEFENSIVE-HOLD: this is NOT the real tool'\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("graphw00f", "graphw00f")["state"] == "incompatible"


def test_manual_sources_explain_the_step_and_mark_design_refusals():
    assert "smuggler" in install.MANUAL_SOURCES
    assert install.BY_DESIGN["smuggler"]


def test_setup_sources_cover_the_unready_tools_from_the_field_report():
    with patch.object(install, "_package_available",
                      side_effect=lambda package, cache: package in {"npm", "yarnpkg"}):
        github = install._source_plan("github-subdomains", "github-subdomains", {})
        semgrep = install._source_plan("semgrep", "semgrep", {})
        waymore = install._source_plan("waymore", "waymore", {})
        opengrep = install._source_plan("opengrep", "opengrep", {})
        npm = install._source_plan("npm-audit", "npm", {})
        yarn = install._source_plan("yarn-audit", "yarn", {})
    assert github["method"] == "go"
    assert github["source"] == "github.com/gwen001/github-subdomains@v1.2.2"
    assert semgrep["method"] == "pipx" and semgrep["source"] == "semgrep==1.190.0"
    assert waymore["method"] == "pipx" and waymore["source"] == "waymore==8.9"
    assert opengrep["method"] == "opengrep-release" and "v2.2.0" in opengrep["source"]
    assert npm["method"] == "package" and npm["source"] == "npm"
    assert yarn["method"] == "package" and yarn["source"] == "yarnpkg"


def test_tlsx_probe_requires_release_1_5_0(tmp_path):
    binary = tmp_path / "tlsx"
    binary.write_text("#!/bin/sh\necho 'tlsx version 1.4.5'\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("tlsx", "tlsx")["state"] == "incompatible"
    binary.write_text("#!/bin/sh\necho 'Current Version: v1.5.0'\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("tlsx", "tlsx")["state"] == "ready"


def test_waymore_probe_rejects_old_system_waymore(tmp_path):
    binary = tmp_path / "waymore"
    binary.write_text("#!/bin/sh\necho 'Current waymore version 3.7'\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("waymore", "waymore")["state"] == "incompatible"


def test_yarn_launcher_links_yarnpkg_when_yarn_is_missing(tmp_path):
    yarnpkg = tmp_path / "yarnpkg"
    yarnpkg.write_text("#!/bin/sh\nexit 0\n")
    yarnpkg.chmod(0o755)
    target = tmp_path / "bin"
    with patch.object(install, "_binary_path", return_value=None), \
         patch.object(install.shutil, "which",
                      side_effect=lambda name: str(yarnpkg) if name == "yarnpkg" else None), \
         patch.object(install, "managed_bin", return_value=target):
        install._ensure_yarn_launcher()
    assert (target / "yarn").resolve() == yarnpkg.resolve()


def test_probe_accepts_npm_audit_when_plain_help_exits_nonzero(tmp_path):
    binary = tmp_path / "npm"
    binary.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"audit\" ] && [ \"$2\" = \"--help\" ]; then echo 'npm audit'; exit 0; fi\n"
        "exit 1\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("npm-audit", "npm")["state"] == "ready"


def test_probe_accepts_yarn_berry_npm_audit(tmp_path):
    binary = tmp_path / "yarn"
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "npm" ] && [ "$2" = "audit" ]; then echo "vulnerability audit"; exit 0; fi\n'
        'echo "Usage Error: Couldn\'t find a script named audit."; exit 1\n')
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("yarn-audit", "yarn")["state"] == "ready"


def test_probe_accepts_yarn_classic_audit(tmp_path):
    binary = tmp_path / "yarn"
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "audit" ]; then echo "yarn audit"; exit 0; fi\n'
        "exit 1\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("yarn-audit", "yarn")["state"] == "ready"


def test_probe_rejects_yarn_usage_error_even_when_exit_is_zero(tmp_path):
    binary = tmp_path / "yarn"
    binary.write_text(
        "#!/bin/sh\n"
        'echo "Usage Error: Couldn\'t find a script named audit."\n'
        "exit 0\n")
    binary.chmod(0o755)
    with patch.object(install, "_binary_path", return_value=str(binary)):
        assert install._probe("yarn-audit", "yarn")["state"] == "incompatible"


def test_readiness_rejects_old_waymore_and_tlsx_versions(tmp_path):
    from warden.core import Controller, Scope

    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        waymore = tmp_path / "waymore"
        waymore.write_text("#!/bin/sh\necho 'Current waymore version 3.7'\n")
        waymore.chmod(0o755)
        with patch("warden.planning.shutil.which", return_value=str(waymore)):
            row = readiness(controller, "waymore")
        assert row["ready"] is False
        assert any("waymore 8.9" in reason for reason in row["reasons"])

        tlsx = tmp_path / "tlsx"
        tlsx.write_text("#!/bin/sh\necho 'tlsx version 1.4.5'\n")
        tlsx.chmod(0o755)
        with patch("warden.planning.shutil.which", return_value=str(tlsx)):
            row = readiness(controller, "tlsx")
        assert row["ready"] is False
        assert any("tlsx 1.5.0" in reason for reason in row["reasons"])
    finally:
        asyncio.run(controller.close())


def test_deep_crawler_comes_from_its_published_pinned_repository():
    # It used to be a manual step, which made a downloaded Warden unable to
    # install the crawler at all.
    assert "deep-crawler" not in install.MANUAL_SOURCES
    plan = install._source_plan("deep-crawler", "deep_crawler", {})
    assert plan["method"] == "go"
    assert plan["source"] == "github.com/EteRnityAtom/deep_crawler@v0.1.0"


def _controller():
    return Controller(Scope([], enforce=False), True)


def test_readiness_reports_inputs_warden_supplies_instead_of_blocking():
    with patch("warden.planning.shutil.which",
               side_effect=lambda name: "/fixture/" + name), \
         patch("warden.inputs.default_input",
               side_effect=lambda tool, key: "/warden/common.txt" if key == "wordlist"
               else "/warden/resolvers.txt"):
        row = readiness(_controller(), "puredns")
    assert row["ready"] is True
    assert row["required_options"] == []
    assert row["runtime_inputs"] == {"wordlist": "/warden/common.txt",
                                     "resolvers": "/warden/resolvers.txt"}


def test_readiness_keeps_a_format_specific_input_blocking():
    with patch("warden.planning.shutil.which",
               side_effect=lambda name: "/fixture/" + name), \
         patch("warden.inputs.default_input", return_value=None):
        row = readiness(_controller(), "kiterunner")
    assert row["ready"] is False
    assert row["required_options"] == ["wordlist"]
    assert any(reason.startswith("runtime input required: wordlist")
               for reason in row["reasons"])


def test_readiness_reports_missing_subzy_fingerprints(tmp_path):
    with patch("warden.planning.shutil.which",
               side_effect=lambda name: "/fixture/" + name), \
         patch("warden.config.subzy.default_fingerprints",
               return_value=tmp_path / "missing.json"):
        missing = readiness(_controller(), "subzy", {"rotate_ip": True})
    assert missing["ready"] is False
    assert any("fingerprint file" in reason for reason in missing["reasons"])

    fingerprints = tmp_path / "fingerprints.json"
    fingerprints.write_text('[{"service":"lab","fingerprint":"fixture","nxdomain":false}]')
    with patch("warden.planning.shutil.which",
               side_effect=lambda name: "/fixture/" + name), \
         patch("warden.config.subzy.default_fingerprints", return_value=fingerprints):
        present = readiness(_controller(), "subzy", {"rotate_ip": True})
    assert present["ready"] is True, present["reasons"]


def test_smoke_shares_the_live_rotator_without_stopping_it(tmp_path):
    import asyncio

    class SharedRotator:
        state = 'ready'
        stopped = False

        async def stop(self):
            self.stopped = True

    seen = {}

    class SmokeAdapter:
        async def smoke_test(self, controller, target, options, expected_kind):
            seen['same'] = controller.rotator is seen['rotator']
            return {'compatible': True}

    async def scenario():
        controller = _controller()
        shared = SharedRotator()
        seen['rotator'] = shared
        controller.rotator = shared
        controller._owns_rotator = False
        with patch('warden.adapters.registry.get', return_value=SmokeAdapter()), \
             patch('warden.adapters.registry.record_smoke'), \
             patch('warden.environment.data_root', return_value=tmp_path):
            result = await controller.smoke('httpx', 'https://lab.invalid', {'rotate_ip': True})
        assert result['compatible'] is True
        assert seen['same'] is True
        assert shared.stopped is False
        await controller.close()
        assert shared.stopped is False

    asyncio.run(scenario())


def test_private_home_is_declared_on_the_tool_that_stages_its_files():
    from warden.adapters.registry import get

    assert get("subzy").spec.private_home is True
    assert get("amass").spec.private_home is False


def test_installer_keeps_launcher_and_caches_inside_the_warden_folder():
    from pathlib import Path

    project = Path(__file__).resolve().parents[1]
    text = (project / "install.sh").read_text(encoding="utf-8")
    assert 'launcher="$warden_home/bin/warden"' in text
    assert 'export WARDEN_HOME="$warden_home"' in text
    assert 'WARDEN_LAUNCHER_DIR' in text
    assert 'export PIP_CACHE_DIR="$warden_home/cache/pip"' in text
    assert 'export GOMODCACHE="$warden_home/go/pkg/mod"' in text
    assert 'export CARGO_HOME="$warden_home/cargo"' in text
    assert 'export TMPDIR="$warden_home/tmp"' in text
    assert 'export CARGO_TARGET_DIR="$warden_home/cargo/target"' in text
    assert "/usr/local/bin" not in text
    launcher = (project / "warden.sh").read_text(encoding="utf-8")
    assert 'export WARDEN_HOME="$warden_home"' in launcher
    assert 'export XDG_CACHE_HOME="$warden_home/cache"' in launcher
    assert 'export TMPDIR="$warden_home/tmp"' in launcher
    assert 'export PIPX_HOME="$warden_home/pipx"' in launcher


def test_installed_source_launcher_uses_its_own_folder():
    from pathlib import Path

    launcher = (Path(__file__).resolve().parents[1] / "warden.sh").read_text(encoding="utf-8")
    assert '"${project_root##*/}" == source' in launcher
    assert 'project_root/../venv/bin/python' in launcher
