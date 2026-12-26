"""Adapter registry contracts: no tool is invoked by these checks."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.adapters import registry
from warden.adapters.base import Adapter
from warden.adapters.recon import masscan_line, nmap_line, rustscan_line
from warden.adapters.spec import ToolSpec
from warden.core import TOOLS, Rejected


class RegistryTests(unittest.TestCase):
    def test_every_adapter_satisfies_the_four_method_contract(self):
        self.assertGreaterEqual(len(registry.names()), 40)
        for name in registry.names():
            adapter = registry.get(name)
            self.assertIsInstance(adapter, Adapter)
            for method in ("build_cmd", "parse_line", "progress", "smoke_test"):
                self.assertTrue(callable(getattr(adapter, method)), f"{name}.{method}")

    def test_registry_names_are_runnable_tools(self):
        self.assertEqual(set(registry.names()), TOOLS)
        self.assertEqual(len(set(registry.names())), len(registry.names()))

    def test_spec_categories_come_from_the_reviewed_catalog(self):
        self.assertEqual(registry.get("sstimap").spec.category, "candidate-testing")
        self.assertEqual(registry.get("deep-crawler").spec.category, "asset-discovery")

    def test_no_adapter_spec_duplicates_a_phase_one_proof_adapter(self):
        overlap = set(registry.SPEC_BY_NAME) & {"subfinder", "httpx", "ffuf", "nuclei", "katana"}
        self.assertEqual(overlap, set())

    def test_http_tools_are_flagged_for_the_sensitive_endpoint_guard(self):
        http = registry.http_tools()
        for name in ("feroxbuster", "gobuster", "dalfox", "sqlmap", "hakrawler"):
            self.assertIn(name, http)
        for name in ("amass", "dnsgen", "masscan"):
            self.assertNotIn(name, http)

    def test_stdin_tools_declare_their_input_mode(self):
        stdin = registry.stdin_tools()
        self.assertEqual(stdin, {"dnsgen", "alterx", "hakrawler", "subjs", "kxss", "dnsx", "naabu", "waybackurls", "waymore"})

    def test_cloud_enum_does_not_pass_a_log_file_flag_for_stdout(self):
        from pathlib import Path

        command = registry.get("cloud_enum").build_cmd("example.com", {}, 5)
        self.assertEqual(Path(command[-3]).name, "cloud_enum")
        self.assertEqual(command[-2:], ["-k", "example.com"])
        # A Python launcher may be wrapped under its interpreter to force
        # unbuffered output; the cloud_enum arguments still start at the tool.
        self.assertNotIn("-l", command)
        self.assertNotIn("--logfile", command)
        self.assertNotIn("/dev/stdout", command)

    def test_spec_adapter_rejects_unknown_options(self):
        spec = ToolSpec("demo", "demo", lambda t, o, r: ["demo"], lambda line: None)
        from warden.adapters.spec import SpecAdapter

        adapter = SpecAdapter(spec)
        with self.assertRaises(Rejected):
            adapter.build_cmd("example.com", {"nonsense": 1}, 5)
        self.assertEqual(adapter.build_cmd("example.com", {"rate": 1, "timeout": 30}, 5), ["demo"])
        self.assertIsNone(adapter.parse_line("anything"))
        self.assertIsNone(adapter.progress("anything"))

    def test_wordlist_and_resolvers_are_required_before_launch(self):
        with self.assertRaises(Rejected):
            registry.get("puredns").build_cmd("example.com", {}, 5)
        with self.assertRaises(Rejected):
            registry.get("shuffledns").build_cmd("example.com", {}, 5)
        with self.assertRaises(Rejected):
            registry.get("feroxbuster").build_cmd("https://example.com", {}, 5)

    def test_http_adapters_require_a_url_and_dns_adapters_require_a_bare_host(self):
        with self.assertRaises(Rejected):
            registry.get("gobuster").build_cmd("example.com", {"wordlist": "x"}, 5)
        with self.assertRaises(Rejected):
            registry.get("amass").build_cmd("https://example.com/path", {}, 5)

    def test_parsers_extract_only_real_candidates(self):
        self.assertEqual(registry.get("tlsx").parse_line(
            '{"host":"a.example.com","subject_an":["a.example.com"]}').value, "a.example.com")
        self.assertIsNone(registry.get("tlsx").parse_line("not json"))
        self.assertEqual(registry.get("gospider").parse_line(
            "[url] - [200] - https://a.example.com/x").value, "https://a.example.com/x")
        self.assertIsNone(registry.get("gospider").parse_line("[info] no url here"))
        self.assertEqual(registry.get("x8").parse_line(
            "http://a.example.com/search?q=1").value, "http://a.example.com/search?q=1")
        self.assertIsNone(registry.get("x8").parse_line(
            "GET http://a.example.com/search?q=1&%s (200) [12] {0}"))

    def test_service_parsers_build_host_port_values(self):
        self.assertEqual(masscan_line(
            "Discovered open port 443/tcp on 192.0.2.4").value, "192.0.2.4:443")
        self.assertEqual(nmap_line(
            "Host: 192.0.2.4 (demo)\tPorts: 80/open/tcp//http///").value, "192.0.2.4:80")
        self.assertEqual(rustscan_line("192.0.2.4 -> [80,443]").value, "192.0.2.4:80")
        self.assertIsNone(masscan_line("nothing open"))
        self.assertIsNone(nmap_line("Host: 192.0.2.4 (demo)\tPorts: closed"))
        self.assertIsNone(rustscan_line("no ports"))

    def test_progress_is_parsed_only_when_the_tool_reports_it(self):
        progress = registry.get("gobuster").progress("Progress: 12 / 40")
        self.assertEqual((progress.current, progress.total), (12, 40))
        self.assertIsNone(registry.get("gobuster").progress("Progress: 41 / 40"))
        self.assertIsNone(registry.get("amass").progress("Progress: 1 / 2"))

    def test_compatibility_stays_unverified_until_a_smoke_result_is_recorded(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-v1"})):
            path = Path(directory) / "smoke.json"
            rows = {row["name"]: row for row in registry.compatibility(path)}
            self.assertEqual(rows["amass"]["compatibility"], "unverified")
            registry.record_smoke(path, [{"tool": "amass", "compatible": True, "expected_kind": "asset",
                                          "state": "succeeded",
                                          "produced_expected_output": True}])
            rows = {row["name"]: row for row in registry.compatibility(path)}
            self.assertEqual(rows["amass"]["compatibility"], "verified")
            with patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-v2"}):
                stale = {row["name"]: row for row in registry.compatibility(path)}
                self.assertEqual(stale["amass"]["compatibility"], "unverified")
            self.assertEqual(rows["sqlmap"]["compatibility"], "unverified")
            registry.record_smoke(path, [{"tool": "sqlmap", "compatible": False,
                                          "state": "failed",
                                          "produced_expected_output": False}])
            rows = {row["name"]: row for row in registry.compatibility(path)}
            self.assertEqual(rows["sqlmap"]["compatibility"], "unverified")

    def test_execution_state_reports_the_smoke_verdict_for_this_build(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-v1"}),
              patch("warden.adapters.registry._build_matches", return_value=True)):
            path = Path(directory) / "smoke.json"
            self.assertEqual(registry.execution_state("amass", path), "unverified")
            recorded = registry.record_smoke(path, [{"tool": "amass", "compatible": True,
                                                     "expected_kind": "asset", "state": "succeeded",
                                                     "produced_expected_output": True}])
            self.assertEqual(recorded["amass"]["package_sha256"], registry._LOADED_PACKAGE_SHA256)
            self.assertEqual(registry.execution_state("amass", path), "verified")
            with patch("warden.adapters.registry._build_matches", return_value=False):
                self.assertEqual(registry.execution_state("amass", path), "unverified")
            with patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-v2"}):
                self.assertEqual({row["name"]: row for row in registry.compatibility(path)}["amass"]["compatibility"],
                                 "unverified")

    def test_an_adapter_edit_unverifies_only_the_tools_that_use_it(self):
        """Editing one adapter must not unverify every other tool's card."""
        from warden.verification import digest_paths, file_hash

        with tempfile.TemporaryDirectory() as directory:
            package = Path(registry.__file__).resolve().parents[1]
            first, second = Path(directory) / "first.py", Path(directory) / "second.py"
            first.write_bytes(b"one")
            second.write_bytes(b"two")
            groups = {"alpha": {"build": {first}}, "beta": {"build": {second}}}
            loaded = {first: file_hash(first), second: file_hash(second)}

            def recorded(name):
                return {"fingerprint": {"capabilities": {
                    "build": digest_paths(groups[name]["build"], package)}}}

            alpha, beta = recorded("alpha"), recorded("beta")
            with (patch.object(registry, "_capability_groups", return_value=groups),
                  patch.object(registry, "_LOADED_SOURCE_HASHES", loaded)):
                self.assertTrue(registry._tool_code_matches("alpha", alpha))
                first.write_bytes(b"one plus a new line")
                loaded[first] = file_hash(first)
                self.assertFalse(registry._tool_code_matches("alpha", alpha))
                self.assertTrue(registry._tool_code_matches("beta", beta))
                self.assertFalse(registry._tool_code_matches("alpha", {"fingerprint": {}}))
                loaded.pop(second)
                self.assertFalse(registry._tool_code_matches("beta", beta))

    def test_the_shared_launcher_is_an_input_to_every_card(self):
        """Every adapter starts through launch.py and preflight.py."""
        from warden.verification import capability_paths

        package = Path(registry.__file__).resolve().parents[1]
        for name, adapter in registry.ADAPTERS.items():
            build = capability_paths(package, name, adapter)["build"]
            self.assertIn(package / "adapters/launch.py", build, name)
            self.assertIn(package / "adapters/preflight.py", build, name)

    def test_each_tool_script_is_an_input_to_only_its_own_card(self):
        """A bridge, staged script or engine must unverify one card, not all."""
        from warden.verification import capability_paths

        package = Path(registry.__file__).resolve().parents[1]
        owners = {
            "adapters/arjun_compat.py": "arjun",
            "data/xss_payloads.json": "xss-chrome",
            "xss_chrome.py": "xss-chrome",
            "deep_crawler_bridge.py": "deep-crawler",
            "gau_bridge.py": "gau",
            "waymore_bridge.py": "waymore",
            "data/dmarc_recon.py": "dmarc-recon",
            "data/openintel_subs.py": "openintel-subs",
            "data/tracking_relations.py": "tracking-relations",
            "trickest_hosted.py": "trickest",
            "trickest_sources.py": "trickest",
        }
        names = set(registry.ADAPTERS) | registry.SOURCE_TOOLS | set(owners.values())
        groups = {name: capability_paths(package, name, registry.ADAPTERS.get(name)) for name in names}
        for relative, owner in owners.items():
            path = package / relative
            self.assertIn(path, groups[owner]["build"], owner)
            for name, other in groups.items():
                if name != owner:
                    self.assertNotIn(path, set().union(*other.values()), name)

    def test_a_card_checks_its_own_code_not_the_whole_package(self):
        from warden.verification import file_hash

        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "tool"
            binary.write_bytes(b"fixture executable")
            result = {"fingerprint": {"binary": str(binary),
                                      "binary_sha256": file_hash(binary),
                                      "capabilities": {"build": "recorded"}}}
            with (patch.object(registry.shutil, "which", return_value=str(binary)),
                  patch.object(registry, "_LOADED_PACKAGE_SHA256", "a-different-build"),
                  patch.object(registry, "_tool_code_matches", return_value=True)):
                self.assertTrue(registry._build_matches("amass", result))
            with patch.object(registry, "_tool_code_matches", return_value=False):
                self.assertFalse(registry._build_matches("amass", result))

    def test_readiness_takes_execution_from_the_smoke_evidence(self):
        import os

        from warden.core import Controller, Scope
        from warden.planning import readiness

        with (tempfile.TemporaryDirectory() as directory,
              patch.dict(os.environ, {"XDG_DATA_HOME": directory}),
              patch("warden.adapters.registry._fingerprint", return_value={"binary_sha256": "test-v1"}),
              patch("warden.adapters.registry._build_matches", return_value=True)):
            evidence = Path(directory) / "warden" / "smoke.json"
            evidence.parent.mkdir(mode=0o700)
            controller = Controller(Scope(["example.com"]), True)
            self.assertEqual(readiness(controller, "amass")["execution"], "unverified")
            registry.record_smoke(evidence, [{"tool": "amass", "compatible": True, "expected_kind": "asset",
                                              "state": "succeeded",
                                              "produced_expected_output": True}])
            self.assertEqual(readiness(controller, "amass")["execution"], "verified")

    def test_spec_catalogue_is_json_ready(self):
        rows = registry.specs()
        self.assertEqual(len(rows), len(registry.SPEC_BY_NAME))
        self.assertTrue(all(set(row) == {"name", "binary", "stdin", "http", "options", "notes", "launchable", "blocked_reason"}
                            for row in rows))

    def test_legacy_parsers_are_exposed_without_replacing_service_attribution(self):
        for tool, line, value in (
                ("assetfinder", "api.example.com", "api.example.com"),
                ("waybackurls", "https://example.com/public", "https://example.com/public"),
                ("dnsx", '{"host":"example.com","status_code":"NOERROR","a":["192.0.2.1"]}', "example.com"),
                ("gau", '{"url":"https://example.com/public"}', "https://example.com/public"),
                ("whatweb", "https://example.com [200 OK]", "https://example.com")):
            self.assertEqual(registry.get(tool).parse_line(line).value, value)
        from warden.core import Controller, Job, Scope
        controller = Controller(Scope(["example.com"]), True)
        job = Job("job", "naabu", "example.com", [], resolved_ips=frozenset({"192.0.2.1"}))
        controller._candidate(job, '{"host":"example.com","ip":"192.0.2.2","port":443}')
        self.assertEqual(job.candidates, 0)
        self.assertEqual(job.dropped, 1)

    def test_changed_execution_fingerprint_cannot_be_recorded_as_a_pass(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("warden.adapters.registry._fingerprint", return_value={"code_sha256": "new"})):
            path = Path(directory) / "smoke.json"
            result = {"tool": "amass", "compatible": True, "state": "succeeded",
                      "produced_expected_output": True, "expected_kind": "asset",
                      "execution_fingerprint": {"code_sha256": "old"}}
            registry.record_smoke(path, [result])
            self.assertFalse(registry.smoke_results(path)["amass"]["compatible"])

    def test_process_with_stale_loaded_source_cannot_attest_to_new_disk_code(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch("warden.adapters.registry.shutil.which", return_value=str(Path(directory) / "tool")),
              patch("warden.adapters.registry._LOADED_PACKAGE_SHA256", "stale-code")):
            (Path(directory) / "tool").write_bytes(b"fixture executable")
            self.assertIsNone(registry._fingerprint("subfinder"))


if __name__ == "__main__":
    unittest.main()
