"""Contracts for the extra band (takeover, 403-bypass, smuggling); no tool runs."""

import unittest

from warden.adapters.extra import (
    ctfr_line,
    host_line,
    nomore403_line,
    nomore403_target,
    subzy_ignored,
    subzy_line,
    subzy_target,
)
from warden.adapters.registry import ADAPTERS


class SubzyParserTests(unittest.TestCase):
    def test_vulnerable_line_is_a_takeover_finding(self):
        parsed = subzy_line("[ VULNERABLE ] - takeover.example.com (GitHub Pages)")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.event_type, "FINDING")
        self.assertIn("example.com", parsed.value)

    def test_target_variant_attributes_the_candidate_to_the_scoped_host(self):
        parsed = subzy_target("[ VULNERABLE ] - takeover.example.com", "takeover.example.com")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "takeover.example.com")
        self.assertEqual(parsed.event_type, "FINDING")

    def test_not_vulnerable_and_noise_never_match(self):
        self.assertIsNone(subzy_line("[ NOT VULNERABLE ] safe.example.com"))
        self.assertIsNone(subzy_line("checking 1 target"))

    def test_real_banner_and_config_lines_are_ignored_not_parse_failures(self):
        noise = (
            "[ * ] Loaded 1 targets",
            "[ * ] Loaded 76 fingerprints",
            "[ No ] HTTPS by default (--https)",
            "[ 1 ] Concurrent requests (--concurrency)",
            "[ Yes ] Check target only if SSL is valid (--verify_ssl)",
            "[ 10 ] HTTP request timeout (in seconds) (--timeout)",
            "[ Yes ] Show only potentially vulnerable subdomains (--hide_fails)",
            "-----------------",
            "[ DISCUSSION ]  -  [Issue #154](https://github.com/EdOverflow/can-i-take-over-xyz/issues/154)",
            "[ DOCUMENTATION ]  -  [Article](https://khaledibnalwalid.wordpress.com/2020/06/25/gemfury-subdomain-takeover/)",
        )
        for line in noise:
            self.assertIsNone(subzy_line(line))
            self.assertTrue(subzy_ignored(line), line)
        self.assertFalse(subzy_ignored("[ VULNERABLE ] - takeover.example.com"))


class NoMore403ParserTests(unittest.TestCase):
    def test_observed_live_rows_bind_header_payloads_and_skip_baseline(self):
        target = 'http://127.0.0.1:8080/blocked'
        parsed = nomore403_target('200 \t             8 bytes ' + target + '/.', target)
        self.assertEqual(parsed.value, target + '/.')
        self.assertEqual(parsed.record['status_code'], 200)
        parsed = nomore403_target('200 \t             8 bytes X-Original-URL: /public', target)
        self.assertEqual(parsed.value, target)
        self.assertEqual(parsed.record['payload'], 'X-Original-URL: /public')
        self.assertIsNone(nomore403_target('200 \t             8 bytes ' + target, target))
        self.assertIsNone(nomore403_target('  "status_code": 200,', target))

    def test_pinned_payload_data_is_packaged_and_read_techniques_are_selectable(self):
        from pathlib import Path

        from warden.adapters.native_args import expand
        from warden.config.nomore403 import payload_folder

        folder = Path(payload_folder())
        self.assertTrue((folder / 'headers').is_file())
        self.assertTrue((folder.parent / 'LICENSE').is_file())
        options = expand('nomore403', {'native_args': '--technique path-case,endpaths --timeout 3000'})
        command = ADAPTERS['nomore403'].build_cmd('http://127.0.0.1/blocked', options, 5)
        self.assertEqual(command.count('--technique'), 1)
        self.assertEqual(command[command.index('--technique') + 1], 'path-case,endpaths')
        self.assertEqual(command[command.index('--folder') + 1], str(folder))

    def test_permissive_json_status_is_a_bypass_finding_for_the_url(self):
        parsed = nomore403_line('{"url":"http://host/admin","status":200}')
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "http://host/admin")
        self.assertEqual(parsed.event_type, "FINDING")

    def test_forbidden_status_and_non_json_never_match(self):
        self.assertIsNone(nomore403_line('{"url":"http://host/admin","status":403}'))
        self.assertIsNone(nomore403_line("not json at all"))


class HostLineParserTests(unittest.TestCase):
    """cero (TLS SANs) and ctfr (CT-log subdomains) both emit plain host lines."""

    def test_dotted_hostname_is_an_asset_candidate(self):
        parsed = host_line("api.example.com")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "api.example.com")
        self.assertEqual(parsed.event_type, "")  # plain asset, not a finding

    def test_banners_status_and_wildcards_are_skipped(self):
        for noise in (r"     \____| |_| |_|", "[X] Information not available!",
                      "Version 1.2 - Hey", "*.example.com", "", "   "):
            self.assertIsNone(host_line(noise))

    def test_ctfr_prefixed_first_name_and_plain_continuation_both_survive(self):
        self.assertEqual(ctfr_line("[-] api.example.com").value, "api.example.com")
        self.assertEqual(ctfr_line("other.example.com").value, "other.example.com")
        self.assertIsNone(ctfr_line("[-] *.example.com"))
        self.assertIsNone(ctfr_line("[X] Information not available!"))
        self.assertEqual(ADAPTERS["ctfr"].parse_line("[-] api.example.com").value, "api.example.com")


class RegistryWiringTests(unittest.TestCase):
    def test_cero_and_ctfr_are_registered_as_host_keyed_recon(self):
        for name in ("cero", "ctfr"):
            self.assertIn(name, ADAPTERS)
            self.assertFalse(ADAPTERS[name].http)
            argv = ADAPTERS[name].build_cmd("example.com", {"rate": 1, "timeout": 30}, 5)
            # A managed install is a Python launcher, so build_cmd prefixes its
            # interpreter. The reviewed part is the tool's own arguments.
            tail = ['-d', 'example.com']
            self.assertEqual(argv[-len(tail):], tail)

    def test_extra_band_adapters_are_registered(self):
        for name in ("subzy", "nomore403", "smuggler"):
            self.assertIn(name, ADAPTERS)
        # A host-keyed target still sends HTTP traffic. Scope/path guards must
        # handle that target type without bypassing request mediation.
        self.assertTrue(ADAPTERS["nomore403"].http)
        self.assertTrue(ADAPTERS["smuggler"].http)
        self.assertTrue(ADAPTERS["subzy"].http)


class DmarcReconTests(unittest.TestCase):
    """dmarc-recon: one DNS TXT query plus a read-only lookup in the operator's own DB."""

    def test_registered_as_native_host_keyed_recon(self):
        self.assertIn("dmarc-recon", ADAPTERS)
        self.assertFalse(ADAPTERS["dmarc-recon"].http)

    def test_build_cmd_requires_an_existing_dmarc_db_file(self):
        from warden.core import Rejected

        with self.assertRaises(Rejected):
            ADAPTERS["dmarc-recon"].build_cmd(
                "example.com", {"rate": 1, "timeout": 30, "dmarc_db": "/no/such/file.sqlite"}, 5)

    def test_build_cmd_resolves_a_real_db_path_and_bare_host(self):
        import tempfile
        from pathlib import Path

        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as handle:
            db_path = handle.name
        try:
            argv = ADAPTERS["dmarc-recon"].build_cmd(
                "example.com", {"rate": 1, "timeout": 30, "dmarc_db": db_path}, 5)
            # A managed install adds its interpreter prefix; the host and the
            # resolved database path are the reviewed part.
            self.assertEqual(argv[-3:-1], ["example.com", "--db"])
            self.assertEqual(Path(argv[-1]), Path(db_path).resolve())
        finally:
            Path(db_path).unlink(missing_ok=True)

    def test_build_cmd_rejects_a_url_target(self):
        from warden.core import Rejected

        with self.assertRaises(Rejected):
            ADAPTERS["dmarc-recon"].build_cmd(
                "https://example.com/", {"rate": 1, "timeout": 30, "dmarc_db": __file__}, 5)

    def test_output_lines_parse_as_plain_host_candidates(self):
        parsed = ADAPTERS["dmarc-recon"].parse_line("sibling-corp.example")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "sibling-corp.example")


class TrackingRelationsTests(unittest.TestCase):
    """tracking-relations: fetch one page, extract GA/GTM/Pixel IDs; Phase 1 only."""

    def test_registered_as_metered_http_tool(self):
        self.assertIn("tracking-relations", ADAPTERS)
        self.assertTrue(ADAPTERS["tracking-relations"].http)

    def test_build_cmd_requires_an_http_url(self):
        from warden.core import Rejected

        with self.assertRaises(Rejected):
            ADAPTERS["tracking-relations"].build_cmd("bare-host.example", {"rate": 1, "timeout": 30}, 5)

    def test_build_cmd_shape(self):
        argv = ADAPTERS["tracking-relations"].build_cmd(
            "https://example.com/", {"rate": 1, "timeout": 30}, 5)
        self.assertEqual(argv[-2:], ["-u", "https://example.com/"])

    def test_output_lines_parse_as_plain_candidates(self):
        parsed = ADAPTERS["tracking-relations"].parse_line("google_tag_manager:GTM-ABC123")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "google_tag_manager:GTM-ABC123")


class NonInteractiveSpecTests(unittest.TestCase):
    def test_commix_ignores_stdin_and_quits_its_post_hit_shell(self):
        command = ADAPTERS["commix"].build_cmd("http://127.0.0.1:8080/?ip=1",
                                              {"rate": 1, "timeout": 30}, 5)
        self.assertIn("--ignore-stdin", command)
        self.assertIn("--technique=C", command)
        # A batch job has no terminal: without an answer commix loops in
        # os_shell after confirming the injection and never exits.
        self.assertEqual(ADAPTERS["commix"].prompt_reply, "quit\n")

    def test_arjun_parses_current_per_parameter_detection_line(self):
        from warden.adapters.enum import arjun_line

        parsed = arjun_line("parameter detected: q, based on: body length",
                            "http://lab.invalid/")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.record["parameters"], ["q"])

    def test_dirsearch_keeps_a_result_merged_after_its_progress_prefix(self):
        from warden.adapters.enum import dirsearch_line

        line = "[######              ] 33% 2/6 errors:0[23:37:39] 200 - 66B - https://lab.invalid/robots.txt"
        parsed = dirsearch_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.value, "https://lab.invalid/robots.txt")


class ArjunLaunchTests(unittest.TestCase):
    def test_arjun_runs_through_the_probe_fix_under_its_own_interpreter(self):
        import tempfile
        from pathlib import Path

        from warden.adapters.enum import launch_prefix

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            wrapper = root / "arjun_compat.py"
            wrapper.write_text("", encoding="utf-8")
            binary = root / "arjun"
            binary.write_text("#!/usr/bin/python3\nimport sys\n", encoding="utf-8")
            # arjun's package lives under the interpreter in its own shebang, and
            # -I keeps the wrapper's directory (which holds an ``enum`` module)
            # off sys.path.
            # -u keeps arjun's progress visible to the stall watchdog: without
            # it a long scan buffers everything and is killed as silent.
            self.assertEqual(launch_prefix(str(binary), wrapper),
                             ["/usr/bin/python3", "-u", "-I", str(wrapper)])
            # A compiled binary, a missing wrapper and a missing tool all keep
            # arjun exactly as it is.
            native = root / "arjun-native"
            native.write_bytes(b"\x7fELF")
            self.assertEqual(launch_prefix(str(native), wrapper), ["arjun"])
            self.assertEqual(launch_prefix(None, wrapper), ["arjun"])
            self.assertEqual(launch_prefix(str(binary), root / "gone.py"), ["arjun"])

    def test_native_timeout_goes_after_the_compatibility_wrapper(self):
        from unittest.mock import patch

        prefix = ["/usr/bin/python3", "-u", "-I", "/tmp/arjun_compat.py"]
        with patch("warden.adapters.enum.arjun_launch", return_value=prefix):
            command = ADAPTERS["arjun"].build_cmd(
                "https://lab.invalid/", {"threads": 2, "native_timeout": 25}, 5)
        self.assertEqual(command[:len(prefix)], prefix)
        self.assertEqual(command[len(prefix):len(prefix) + 4], ["-T", "25", "-u", "https://lab.invalid/"])

    def test_arjun_uses_smaller_default_chunk_size_and_keeps_operator_choice(self):
        from unittest.mock import patch

        with patch("warden.adapters.enum.arjun_launch", return_value=["arjun"]):
            default = ADAPTERS["arjun"].build_cmd("https://lab.invalid/", {}, 100000)
            explicit = ADAPTERS["arjun"].build_cmd(
                "https://lab.invalid/", {"chunk_size": 40}, 100000)
        self.assertEqual(default.count("-c"), 1)
        self.assertEqual(default[default.index("-c") + 1], "100")
        self.assertEqual(explicit.count("-c"), 1)
        self.assertEqual(explicit[explicit.index("-c") + 1], "40")


class PythonLaunchTests(unittest.TestCase):
    """A Python tool without -u can hide its progress until it exits."""

    def test_a_pipx_launcher_keeps_its_interpreter_flags_and_adds_unbuffered(self):
        import tempfile
        from pathlib import Path

        from warden.adapters.launch import python_launch

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            script = root / "tool"
            script.write_text("#!/opt/venv/bin/python -E\nprint('hi')\n", encoding="utf-8")
            script.chmod(0o755)
            self.assertEqual(python_launch(str(script)),
                             ("/opt/venv/bin/python", "-u", "-E", str(script)))

    def test_env_python_is_resolved_to_the_interpreter_on_path(self):
        import shutil
        import tempfile
        from pathlib import Path

        from warden.adapters.launch import python_launch

        with tempfile.TemporaryDirectory() as root:
            script = Path(root) / "tool"
            script.write_text("#!/usr/bin/env python3\nprint('hi')\n", encoding="utf-8")
            script.chmod(0o755)
            self.assertEqual(python_launch(str(script)),
                             (shutil.which("python3"), "-u", str(script)))

    def test_a_warden_shell_launcher_is_followed_to_its_python_script(self):
        import tempfile
        from pathlib import Path

        from warden.adapters.launch import python_launch

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            script = root / "dirsearch.py"
            script.write_text("print('hi')\n", encoding="utf-8")
            launcher = root / "dirsearch"
            launcher.write_text(
                "#!/bin/sh\nexec /usr/bin/python3 " + str(script) + ' "$@"\n',
                encoding="utf-8")
            launcher.chmod(0o755)
            self.assertEqual(python_launch(str(launcher)),
                             ("/usr/bin/python3", "-u", str(script)))

    def test_a_path_change_is_not_hidden_by_the_launcher_cache(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from warden.adapters.launch import python_launch

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            first, second = root / "first", root / "second"
            for directory in (first, second):
                directory.mkdir()
            python_tool = first / "tool"
            python_tool.write_text("#!/usr/bin/python3\nprint('hi')\n", encoding="utf-8")
            python_tool.chmod(0o755)
            shell_tool = second / "tool"
            shell_tool.write_text("#!/bin/sh\nexec other \"$@\"\n", encoding="utf-8")
            shell_tool.chmod(0o755)
            # The cache used to be keyed on the name, so the second lookup
            # returned the first launcher even though PATH now named another.
            with patch.dict(os.environ, {"PATH": str(first)}):
                self.assertEqual(python_launch("tool"),
                                 ("/usr/bin/python3", "-u", str(python_tool)))
            with patch.dict(os.environ, {"PATH": str(second)}):
                self.assertIsNone(python_launch("tool"))

    def test_a_shell_wrapper_or_binary_is_not_prefixed(self):
        import tempfile
        from pathlib import Path

        from warden.adapters.launch import python_launch

        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            shell = root / "wrapper"
            shell.write_text("#!/bin/bash\nexec tool \"$@\"\n", encoding="utf-8")
            shell.chmod(0o755)
            binary = root / "native"
            binary.write_bytes(b"\x7fELF")
            self.assertIsNone(python_launch(str(shell)))
            self.assertIsNone(python_launch(str(binary)))
            self.assertIsNone(python_launch(str(root / "gone")))


if __name__ == "__main__":
    unittest.main()
