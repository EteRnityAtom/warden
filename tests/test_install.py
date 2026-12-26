"""Auto-install contracts: discovery, degradation and isolation.

Nothing here installs anything or touches a target; every process boundary is
patched, so the suite stays offline and fast.
"""

import os
import unittest
from unittest.mock import patch

from warden import install, package_manager
from warden.install import ensure_tools, inspect_tools, resolve, shipped_tools


def _tools(*names):
    return {name: name for name in names}


class ResolveTests(unittest.TestCase):
    def test_apt_is_used_only_when_this_image_offers_the_package(self):
        with (patch("warden.install.shutil.which", return_value=None),
              patch("warden.install.package_manager.detect",
                    return_value=package_manager.MANAGERS["apt"]),
              patch("warden.install._package_available",
                    side_effect=lambda pkg, cache: pkg == "httpx-toolkit")):
            plan = resolve("httpx", "httpx")
        self.assertEqual(plan["method"], "package")
        self.assertEqual(plan["manager"], "apt")
        self.assertEqual(plan["source"], "httpx-toolkit")

    def test_non_apt_manager_uses_its_native_package_name(self):
        with (patch("warden.install.shutil.which", return_value=None),
              patch("warden.install.package_manager.detect",
                    return_value=package_manager.MANAGERS["dnf"]),
              patch("warden.install._package_available",
                    side_effect=lambda pkg, cache: pkg == "testssl")):
            plan = resolve("testssl", "testssl")
        self.assertEqual(plan["method"], "package")
        self.assertEqual(plan["manager"], "dnf")
        self.assertEqual(plan["source"], "testssl")

    def test_package_availability_uses_the_detected_manager(self):
        manager = package_manager.MANAGERS["pacman"]
        cache = {}
        with (patch("warden.install.package_manager.detect", return_value=manager),
              patch("warden.install.package_manager.available", return_value=True) as check):
            self.assertTrue(install._package_available("whatweb", cache))
            self.assertTrue(install._package_available("whatweb", cache))
        check.assert_called_once_with(manager, "whatweb")

    def test_tlsx_uses_the_pinned_v1_5_release_binary(self):
        with (patch("warden.install.shutil.which", return_value=None),
              patch("warden.install._package_available", return_value=False)):
            plan = resolve("tlsx", "tlsx")
        self.assertEqual(plan["method"], "tlsx-release")
        self.assertIn("projectdiscovery/tlsx", plan["source"])
        self.assertIn("v1.5.0", plan["source"])
        self.assertIn("1.5.0", install.TLSX_ASSETS["x86_64"][0])

    def test_no_source_is_never_invented(self):
        with (patch("warden.install.shutil.which", return_value=None),
              patch("warden.install._package_available", return_value=False)):
            plan = resolve("mystery-tool", "mystery-tool")
        self.assertEqual(plan["method"], "unknown")
        self.assertNotIn("source", plan)

    def test_present_binary_short_circuits(self):
        with patch("warden.install.shutil.which", return_value="/usr/bin/ffuf"):
            self.assertEqual(resolve("ffuf", "ffuf")["method"], "present")

    def test_differently_named_shim_does_not_satisfy_presence(self):
        installed = {"kr": "/data/bin/kr"}
        with (patch("warden.install.shutil.which", side_effect=installed.get),
              patch("warden.install._package_available", return_value=False)):
            plan = resolve("kiterunner", "kiterunner")
        self.assertEqual(plan["method"], "go")
        self.assertIn("cmd/kiterunner", plan["source"])

    def test_secretfinder_uses_its_declared_script_install(self):
        with patch("warden.install.shutil.which", return_value=None):
            plan = resolve("secretfinder", "SecretFinder")
        self.assertEqual(plan["method"], "secretfinder")
        self.assertEqual(plan["binary"], "SecretFinder")
        self.assertIn("m4ll0k/SecretFinder", plan["source"])


class ManifestTests(unittest.TestCase):
    def test_massdns_is_an_explicit_dependency_of_both_dns_wrappers(self):
        self.assertEqual(shipped_tools()["massdns"], "massdns")
        with (patch("warden.install.shipped_tools", return_value={"puredns": "puredns", "massdns": "massdns"}),
              patch("warden.install._binary_path", side_effect=lambda name: "/bin/puredns" if name == "puredns" else None),
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch("warden.install._package_available", return_value=False)):
            report = inspect_tools(["puredns"])
        self.assertIn("massdns", report["missing"])
        self.assertIn("puredns", report["unready"])

    def test_every_adapter_binary_is_installable(self):
        from warden.adapters.registry import ADAPTERS

        manifest = shipped_tools()
        for name, adapter in ADAPTERS.items():
            self.assertIn(name, manifest)
            spec = getattr(adapter, "spec", None)
            expected = (getattr(spec, "binary", None) or getattr(adapter, "binary", None) or name)
            self.assertEqual(manifest[name], expected, name)

    def test_manifest_uses_the_binary_each_adapter_executes(self):
        manifest = shipped_tools()
        self.assertEqual(manifest["kiterunner"], "kiterunner")
        self.assertEqual(manifest["secretfinder"], "SecretFinder")

    def test_inventory_reports_presence_without_installing(self):
        with (patch("warden.install.shipped_tools", return_value=_tools("a", "b")),
              patch("warden.install.shutil.which", side_effect=lambda name: "/bin/a" if name == "a" else None),
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch("warden.install._package_available", return_value=False),
              patch("warden.install._package_batch") as packages):
            rows = inspect_tools(["a", "b"])
        self.assertEqual(rows["present"], ["a"])
        self.assertEqual(rows["missing"], ["b"])
        packages.assert_not_called()


class EnsureToolsTests(unittest.TestCase):
    def test_incompatible_fresh_apt_install_falls_back_within_the_same_setup(self):
        plan = {"method": "package", "binary": "httpx", "source": "httpx-toolkit"}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value={"httpx": "httpx"}),
              patch("warden.install.resolve", return_value=plan),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch("warden.install._package_batch"),
              patch("warden.install._prefer_working_apt_launcher"),
              patch("warden.install._binary_path", return_value="/private/bin/httpx"),
              patch("warden.install._probe", side_effect=[{"state": "incompatible"},
                    {"state": "incompatible"}, {"state": "ready"}]),
              patch("warden.install._go_install") as build,
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools(["httpx"])
        build.assert_called_once()
        self.assertFalse(report["degraded"])
        self.assertEqual(report["tools"]["httpx"]["method"], "go")

    def test_all_present_means_no_install_and_no_degradation(self):
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("a", "b")),
              patch("warden.install.resolve", return_value={"method": "present", "binary": "x"}),
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch("warden.install._go_install") as go,
              patch("warden.install._package_batch") as packages,
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools()
        self.assertFalse(report["degraded"])
        self.assertEqual(report["installed"], [])
        go.assert_not_called()
        packages.assert_not_called()

    def test_broken_present_launcher_is_repaired_and_rechecked(self):
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value={"secretfinder": "SecretFinder"}),
              patch("warden.install.resolve", return_value={"method": "present", "binary": "SecretFinder"}),
              patch("warden.install._probe", side_effect=[{"state": "incompatible"},
                                                          {"state": "ready"}]),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch("warden.install._install_secretfinder") as installer,
              patch("warden.install.shutil.which", return_value="/data/bin/SecretFinder"),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools(["secretfinder"])
        installer.assert_called_once()
        self.assertEqual(report["installed"], ["secretfinder"])
        self.assertFalse(report["degraded"])

    def test_one_failing_tool_never_stops_the_others(self):
        plans = {
            "broken": {"method": "go", "binary": "broken", "source": "example.com/broken"},
            "good": {"method": "go", "binary": "good", "source": "example.com/good"},
        }
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("broken", "good")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch("warden.install._go_install", side_effect=[RuntimeError("build failed"), None]) as go,
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch("warden.install.shutil.which", return_value="/data/bin/tool"),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools()
        self.assertEqual(go.call_count, 2)
        self.assertEqual(report["failed"], ["broken"])
        self.assertEqual(report["installed"], ["good"])
        self.assertTrue(report["degraded"])

    def test_install_can_be_disabled_and_still_reports(self):
        plans = {"a": {"method": "go", "binary": "a", "source": "example.com/a"}}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("a")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._go_install") as go,
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "0"}, clear=False)):
            report = ensure_tools()
        go.assert_not_called()
        self.assertEqual(report["tools"]["a"]["state"], "skipped")
        self.assertTrue(report["degraded"])

    def test_tool_without_a_source_is_unavailable_not_an_exception(self):
        plans = {"SecretFinder": {"method": "unknown", "binary": "SecretFinder", "detail": "no source"}}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("SecretFinder")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch("warden.install._probe", return_value={"state": "missing"}),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools()
        self.assertEqual(report["unavailable"], ["SecretFinder"])
        self.assertTrue(report["degraded"])

    def test_smuggler_is_reported_by_design_not_as_a_failed_install(self):
        plans = {"smuggler": {"method": "manual", "binary": "smuggler", "detail": "manual"}}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("smuggler")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools(["smuggler"])
        self.assertEqual(report["tools"]["smuggler"]["state"], "by_design")
        self.assertEqual(report["unavailable"], [])
        self.assertFalse(report["degraded"])

    def test_prerequisite_failure_is_degraded_not_fatal(self):
        plans = {"a": {"method": "go", "binary": "a", "source": "example.com/a"}}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("a")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._prerequisites", return_value=(False, "prerequisites failed: no network")),
              patch("warden.install._go_install") as go,
              patch("warden.install.shutil.which", return_value="/data/bin/a"),
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools()
        go.assert_called_once()
        self.assertIn("no network", " ".join(report["notes"]))
        self.assertEqual(report["installed"], ["a"])

    def test_installed_tool_is_not_reported_missing(self):
        plans = {"a": {"method": "go", "binary": "a", "source": "example.com/a"}}
        with (patch("warden.install.engine.require_linux", return_value={"supported": True}),
              patch("warden.install.configure_path"),
              patch("warden.install.shipped_tools", return_value=_tools("a")),
              patch("warden.install.resolve", side_effect=lambda name, binary, cache=None: plans[name]),
              patch("warden.install._prerequisites", return_value=(True, "")),
              patch("warden.install._go_install"),
              patch("warden.install.shutil.which", return_value="/data/bin/a"),
              patch("warden.install._probe", return_value={"state": "ready"}),
              patch.dict(os.environ, {"WARDEN_AUTO_INSTALL": "1"}, clear=False)):
            report = ensure_tools()
        self.assertEqual(report["installed"], ["a"])
        self.assertEqual(report["missing"], [])
        self.assertFalse(report["degraded"])

    def test_environment_error_still_returns_a_report(self):
        with patch("warden.install.shipped_tools", side_effect=RuntimeError("registry broken")):
            report = ensure_tools()
        self.assertTrue(report["degraded"])
        self.assertIn("registry broken", " ".join(report["notes"]))
