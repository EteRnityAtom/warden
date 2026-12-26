"""Setup contracts; these checks do not contact targets or install tools."""

import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from warden import package_manager
from warden.bootstrap import (EXTENDED_REQUIRED, MVP_REQUIRED, _install_one, _install_packages,
                              _probe, install_required)
from warden.catalog import MVP_REQUIRED as CATALOG_MVP_REQUIRED
from warden.cli import parser
from warden.core import Rejected
from warden.environment import checklist_index


class BootstrapTests(unittest.TestCase):
    def test_mvp_manifest_and_bundled_checklist(self):
        names = {spec.name for spec in MVP_REQUIRED}
        self.assertEqual(names, CATALOG_MVP_REQUIRED)
        self.assertEqual(names, {"subfinder", "httpx", "ffuf", "nuclei", "katana", "bbot"})
        extended = [spec.name for spec in EXTENDED_REQUIRED]
        self.assertEqual(len(extended), len(set(extended)))
        self.assertTrue(names <= set(extended))
        self.assertTrue({"sstimap", "deep-crawler", "mubeng"} <= set(extended))
        self.assertTrue(checklist_index().is_file())
        self.assertEqual(parser().parse_args(["setup"]).profile, "auto")

    def test_existing_tools_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ready = {"state": "ready", "path": "/usr/bin/tool"}
            with (patch("warden.bootstrap.require_linux", return_value={"supported": True}),
                  patch("warden.bootstrap.configure_path"),
                  patch("warden.bootstrap.data_root", return_value=root),
                  patch("warden.bootstrap.managed_bin", return_value=root / "bin"),
                  patch("warden.bootstrap._wordlists_ready", return_value=True),
                  patch("warden.bootstrap._probe", return_value=ready),
                  patch("warden.bootstrap._install_one") as installer,
                  patch("warden.bootstrap._install_packages") as packages):
                result = install_required("mvp")
            self.assertTrue(result["ok"])
            self.assertEqual(set(result["tools"]), CATALOG_MVP_REQUIRED)
            installer.assert_not_called()
            packages.assert_not_called()

    def test_failed_tool_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch("warden.bootstrap.require_linux", return_value={"supported": True}),
                  patch("warden.bootstrap.configure_path"),
                  patch("warden.bootstrap.data_root", return_value=root),
                  patch("warden.bootstrap.managed_bin", return_value=root / "bin"),
                  patch("warden.bootstrap._wordlists_ready", return_value=True),
                  patch("warden.bootstrap._go_compatible", return_value=True),
                  patch("warden.bootstrap._probe", return_value={"state": "missing", "path": None}),
                  patch("warden.bootstrap._install_packages"),
                  patch("warden.bootstrap._install_one", side_effect=Rejected("install failed"))):
                result = install_required("mvp")
            self.assertFalse(result["ok"])
            self.assertEqual(result["tools"]["subfinder"]["state"], "failed")

    def test_system_packages_use_detected_manager_commands(self):
        manager = package_manager.MANAGERS["dnf"]
        calls = []
        with (patch("warden.bootstrap.package_manager.detect", return_value=manager),
              patch("warden.bootstrap.package_manager.select_packages",
                    return_value=(["golang", "gcc"], ["seclists"])),
              patch("warden.bootstrap._privileged", side_effect=lambda command: command),
              patch("warden.bootstrap._command",
                    side_effect=lambda command, **kwargs: calls.append(command))):
            skipped = _install_packages(["golang-go", "seclists"])
        self.assertEqual(skipped, ["seclists"])
        self.assertEqual(calls, [["dnf", "-q", "makecache"],
                                 ["dnf", "install", "-y", "golang", "gcc"]])

    def test_system_packages_return_skipped_names_when_nothing_is_offered(self):
        manager = package_manager.MANAGERS["apk"]
        calls = []
        with (patch("warden.bootstrap.package_manager.detect", return_value=manager),
              patch("warden.bootstrap.package_manager.select_packages",
                    return_value=([], ["seclists"])),
              patch("warden.bootstrap._privileged", side_effect=lambda command: command),
              patch("warden.bootstrap._command",
                    side_effect=lambda command, **kwargs: calls.append(command))):
            skipped = _install_packages(["seclists"])
        self.assertEqual(skipped, ["seclists"])
        self.assertEqual(calls, [["apk", "update"]])

    def test_system_packages_refuse_an_unsupported_host(self):
        with patch("warden.bootstrap.package_manager.detect", return_value=None):
            with self.assertRaises(Rejected):
                _install_packages(["whatweb"])

    def test_package_spec_uses_the_system_package_installer(self):
        spec = next(item for item in EXTENDED_REQUIRED if item.name == "whatweb")
        self.assertEqual(spec.method, "package")
        with patch("warden.bootstrap._install_packages", return_value=[]) as packages:
            self.assertEqual(_install_one(spec), [])
        packages.assert_called_once_with(["whatweb"])

    def test_deep_crawler_builds_from_its_published_pinned_repository(self):
        spec = next(item for item in EXTENDED_REQUIRED if item.name == "deep-crawler")
        # A downloaded Warden must be able to install the crawler, so setup may
        # not depend on a checkout on this machine.
        self.assertEqual(spec.method, "go")
        self.assertEqual(spec.source,
                         "github.com/EteRnityAtom/deep_crawler@v0.1.0")
        self.assertEqual(spec.built_name, "deep_crawler")

        with tempfile.TemporaryDirectory() as directory:
            bin_dir = Path(directory) / "bin"
            bin_dir.mkdir()

            def fake_go(argv, **kwargs):
                (bin_dir / "deep_crawler").write_text("", encoding="utf-8")
                fake_go.seen = (argv, kwargs)

            with (patch("warden.bootstrap.managed_bin", return_value=bin_dir),
                  patch("warden.bootstrap._command", side_effect=fake_go)):
                _install_one(spec)

        argv, kwargs = fake_go.seen
        self.assertEqual(argv, ["go", "install", spec.source])
        self.assertEqual(kwargs["env"]["GOBIN"], str(bin_dir))

    def test_probe_requires_expected_help_flags(self):
        spec = MVP_REQUIRED[0]
        with (patch("warden.bootstrap.shutil.which", return_value="/usr/bin/subfinder"),
              patch("warden.bootstrap.check_tool", return_value={"flags": "missing",
                                                               "launch": "broken"})):
            self.assertEqual(_probe(spec)["state"], "incompatible")

    def test_command_retries_a_transient_network_reset(self):
        from warden.bootstrap import _command

        with tempfile.TemporaryDirectory() as directory:
            calls = []

            def fake_run(command, **kwargs):
                calls.append(command)
                if len(calls) < 3:
                    kwargs["stdout"].write(b"fatal: unable to access: Connection reset by peer\n")
                    kwargs["stdout"].flush()
                    return CompletedProcess(command, 1)
                return CompletedProcess(command, 0)

            with (patch("warden.bootstrap._private_root", return_value=Path(directory)),
                  patch("warden.bootstrap.subprocess.run", side_effect=fake_run),
                  patch("warden.bootstrap.time.sleep")):
                _command(["go", "install", "example.com/mod@v1"])
        self.assertEqual(len(calls), 3)

    def test_command_does_not_retry_a_permanent_input_error(self):
        from warden.bootstrap import _command

        with tempfile.TemporaryDirectory() as directory:
            calls = []

            def fake_run(command, **kwargs):
                calls.append(command)
                kwargs["stdout"].write(b"invalid module path: bad syntax\n")
                kwargs["stdout"].flush()
                return CompletedProcess(command, 1)

            with (patch("warden.bootstrap._private_root", return_value=Path(directory)),
                  patch("warden.bootstrap.subprocess.run", side_effect=fake_run),
                  patch("warden.bootstrap.time.sleep")):
                with self.assertRaises(Rejected):
                    _command(["go", "install", "bad"])
        self.assertEqual(len(calls), 1)

    def test_waymore_probe_rejects_old_system_build_and_accepts_8_9(self):
        from warden.waymore_bridge import _VERSION_CACHE

        spec = next(item for item in EXTENDED_REQUIRED if item.name == "waymore")
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "waymore"
            binary.write_text("#!/bin/sh\necho 'Current waymore version 3.7'\n", encoding="utf-8")
            binary.chmod(0o755)
            _VERSION_CACHE.clear()
            with (patch("warden.bootstrap.shutil.which", return_value=str(binary)),
                  patch("warden.bootstrap.check_tool", return_value={"flags": "ok", "launch": "ok"})):
                self.assertEqual(_probe(spec)["state"], "incompatible")
            binary.write_text("#!/bin/sh\necho 'Current waymore version 8.9 released'\n", encoding="utf-8")
            binary.chmod(0o755)
            _VERSION_CACHE.clear()
            with (patch("warden.bootstrap.shutil.which", return_value=str(binary)),
                  patch("warden.bootstrap.check_tool", return_value={"flags": "ok", "launch": "ok"})):
                self.assertEqual(_probe(spec)["state"], "ready")
            _VERSION_CACHE.clear()

    def test_bbot_probe_rejects_new_cli_contract(self):
        spec = next(item for item in MVP_REQUIRED if item.name == "bbot")
        with (patch("warden.bootstrap.shutil.which", return_value="/usr/bin/bbot"),
              patch("warden.bootstrap.check_tool", return_value={"flags": "ok",
                                                               "launch": "ok"}),
              patch("warden.bootstrap.subprocess.run",
                    return_value=CompletedProcess(["bbot", "--version"], 0,
                                                  "BBOT 3.0.2", ""))):
            self.assertEqual(_probe(spec)["state"], "incompatible")

    def test_bbot_probe_accepts_pinned_version(self):
        spec = next(item for item in MVP_REQUIRED if item.name == "bbot")
        with (patch("warden.bootstrap.shutil.which", return_value="/usr/bin/bbot"),
              patch("warden.bootstrap.check_tool", return_value={"flags": "ok",
                                                               "launch": "ok"}),
              patch("warden.bootstrap.subprocess.run",
                    return_value=CompletedProcess(["bbot", "--version"], 0,
                                                  "BBOT 2.7.1", ""))):
            self.assertEqual(_probe(spec)["state"], "ready")


def test_wordlists_ready_accepts_system_tree_without_copying(tmp_path, monkeypatch):
    from warden import bootstrap

    monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    system = tmp_path / "system-seclists"
    marker = system / "Discovery" / "Web-Content" / "common.txt"
    marker.parent.mkdir(parents=True)
    marker.write_text("admin\n", encoding="utf-8")
    with patch.object(bootstrap, "SYSTEM_SECLISTS", system):
        assert bootstrap._wordlists_ready() is True
        assert bootstrap._wordlists_root() == system
    assert not (tmp_path / "warden" / "wordlists" / "seclists").exists()

    managed = tmp_path / "warden" / "wordlists" / "seclists"
    managed_marker = managed / "Discovery" / "Web-Content" / "common.txt"
    managed_marker.parent.mkdir(parents=True)
    managed_marker.write_text("admin\n", encoding="utf-8")
    with patch.object(bootstrap, "SYSTEM_SECLISTS", tmp_path / "missing-seclists"):
        assert bootstrap._wordlists_root() == managed


def test_toolchain_environment_for_go_install_stays_inside_the_folder(tmp_path, monkeypatch):
    from warden.bootstrap import _install_one

    monkeypatch.setenv("WARDEN_HOME", str(tmp_path / "warden"))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    spec = next(item for item in EXTENDED_REQUIRED if item.name == "deep-crawler")
    with (patch("warden.bootstrap._command") as command,
          patch("warden.bootstrap._link_managed")):
        _install_one(spec)
    environment = command.call_args.kwargs["env"]
    for key in ("GOBIN", "GOPATH", "GOMODCACHE", "GOCACHE", "GOTMPDIR", "PIP_CACHE_DIR"):
        assert environment[key].startswith(str(tmp_path / "warden")), key
