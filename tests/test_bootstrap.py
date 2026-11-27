"""Setup contracts; these checks do not contact targets or install tools."""

import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from warden.bootstrap import EXTENDED_REQUIRED, MVP_REQUIRED, _install_one, _probe, install_required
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
            with (patch("warden.bootstrap.require_kali_wsl", return_value={"supported": True}),
                  patch("warden.bootstrap.configure_path"),
                  patch("warden.bootstrap.data_root", return_value=root),
                  patch("warden.bootstrap.managed_bin", return_value=root / "bin"),
                  patch("warden.bootstrap._wordlists_ready", return_value=True),
                  patch("warden.bootstrap._probe", return_value=ready),
                  patch("warden.bootstrap._install_one") as installer,
                  patch("warden.bootstrap._apt") as apt):
                result = install_required("mvp")
            self.assertTrue(result["ok"])
            self.assertEqual(set(result["tools"]), CATALOG_MVP_REQUIRED)
            installer.assert_not_called()
            apt.assert_not_called()

    def test_failed_tool_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch("warden.bootstrap.require_kali_wsl", return_value={"supported": True}),
                  patch("warden.bootstrap.configure_path"),
                  patch("warden.bootstrap.data_root", return_value=root),
                  patch("warden.bootstrap.managed_bin", return_value=root / "bin"),
                  patch("warden.bootstrap._wordlists_ready", return_value=True),
                  patch("warden.bootstrap._go_compatible", return_value=True),
                  patch("warden.bootstrap._probe", return_value={"state": "missing", "path": None}),
                  patch("warden.bootstrap._apt"),
                  patch("warden.bootstrap._install_one", side_effect=Rejected("install failed"))):
                result = install_required("mvp")
            self.assertFalse(result["ok"])
            self.assertEqual(result["tools"]["subfinder"]["state"], "failed")

    def test_local_go_rebuild_refuses_a_tree_without_the_fix_marker(self):
        spec = next(item for item in EXTENDED_REQUIRED if item.name == "deep-crawler")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tree = root / "deep-crawler-go"
            tree.mkdir()
            (tree / "go.mod").write_text("module deepcrawler\n", encoding="utf-8")
            bin_dir = root / "bin"
            bin_dir.mkdir()

            def fake_go(argv, **kwargs):
                (bin_dir / (spec.built_name or spec.name)).write_text("", encoding="utf-8")
                fake_go.seen = kwargs

            with (patch.dict("os.environ", {"WARDEN_DEEP_CRAWLER": str(tree)}),
                  patch("warden.bootstrap.managed_bin", return_value=bin_dir),
                  patch("warden.bootstrap._command", side_effect=fake_go) as command):
                with self.assertRaises(Rejected):
                    _install_one(spec)
                command.assert_not_called()
                (tree / "WARDEN_FIXES").write_text("reviewed\n", encoding="utf-8")
                _install_one(spec)
            command.assert_called_once()
            self.assertEqual(fake_go.seen.get("cwd"), tree)

    def test_probe_requires_expected_help_flags(self):
        spec = MVP_REQUIRED[0]
        with (patch("warden.bootstrap.shutil.which", return_value="/usr/bin/subfinder"),
              patch("warden.bootstrap.check_tool", return_value={"flags": "missing",
                                                               "launch": "broken"})):
            self.assertEqual(_probe(spec)["state"], "incompatible")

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
