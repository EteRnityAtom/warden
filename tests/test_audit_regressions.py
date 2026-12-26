import asyncio
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.adapters import plugins, registry
from warden.adapters.spec import ToolSpec
from warden.core import TOOLS, Controller, Job, Rejected, Scope
from warden.health.remediate import retryable
from warden.install import shipped_tools


class AuditRegressions(unittest.TestCase):
    def test_negative_and_banner_output_is_not_a_takeover_or_smuggling_hit(self):
        for name, lines in {
            "subzy": ("[NOT VULNERABLE] - example.com", "Checking vulnerable domains"),
            "smuggler": ("HTTP request smuggling scanner", "No vulnerable targets found", "not vulnerable"),
        }.items():
            for line in lines:
                with self.subTest(tool=name, line=line):
                    self.assertIsNone(registry.get(name).parse_line(line))
        self.assertIsNotNone(registry.get("subzy").parse_line("[ VULNERABLE ] - example.com"))
        self.assertIsNotNone(registry.get("smuggler").parse_line("[Potential] CL.TE desync"))

    def test_arjun_parameter_evidence_reaches_the_parameter_store(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("params", "arjun", "http://127.0.0.1/search", [])
        controller._candidate(job, "[+] Parameters found: q, id")
        self.assertEqual({name for _url, name in controller.parameters}, {"q", "id"})
        self.assertEqual(controller.candidates[0]["kind"], "endpoint")

    def test_local_guard_rejection_is_not_reported_as_an_arjun_discovery(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("params", "arjun", "http://127.0.0.1/parameters", [])
        controller._meter_event(job, "request_blocked", parameter_names=["admin"])
        controller._candidate(job, "[+] Parameters found: q, admin")
        self.assertEqual({name for _url, name in controller.parameters}, {"q"})
        self.assertEqual(job.dropped, 1)

    def test_installer_covers_every_supported_core_command(self):
        self.assertFalse(TOOLS - set(shipped_tools()))

    def test_startup_reserves_mvp_and_legacy_names(self):
        for name in ("httpx", "subfinder", "ffuf", "nuclei", "katana", "naabu", "bbot"):
            spec = ToolSpec(name, name, lambda *args, binary=name: [binary], lambda line: None)
            self.assertIn("already registered", plugins.rejection(spec, registry.RESERVED_NAMES))

    def test_default_run_after_learning_remains_valid_for_unmetered_adapter(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        controller._learn(Job("n", "nmap", "127.0.0.1", [], rate=1), "127.0.0.1", 1)
        self.assertEqual(controller._prepare("nmap", "127.0.0.1", {})[0]["rate"], 1)
        self.assertNotIn(("nmap", "127.0.0.1"), controller.adaptive)

    def test_learning_does_not_make_a_no_rate_http_adapter_unlaunchable(self):
        controller = Controller(Scope(["127.0.0.1"]), True, native_mode=True)
        controller._learn(Job("d", "dalfox", "http://127.0.0.1/search?q=1", [], rate=1),
                          "127.0.0.1", 1)
        options, command, _addresses = asyncio.run(
            controller._prepare_target("dalfox", "http://127.0.0.1/search?q=1", {}))
        self.assertEqual(options["rate"], 1)
        self.assertNotIn(("dalfox", "127.0.0.1"), controller.adaptive)
        self.assertIn("http://127.0.0.1/search?q=1", command)

    def test_parser_contract_accepts_a_single_line(self):
        for name in ("sqlmap", "ghauri", "commix"):
            self.assertIsNone(registry.get(name).parse_line("parameter is vulnerable"))
            result = registry.get(name).parse_line("https://example.com/ is vulnerable")
            self.assertEqual(result.value, "https://example.com/")

    def test_nomore403_consumes_native_rate_and_proxy(self):
        command = registry.get("nomore403").build_cmd("http://127.0.0.1/", {
            "rate": 2, "proxy": "http://127.0.0.1:8888"}, 5)
        self.assertEqual(command[command.index("--delay") + 1], "500")
        self.assertEqual(command[command.index("--max-goroutines") + 1], "100")
        self.assertEqual(command[command.index("--proxy") + 1], "http://127.0.0.1:8888")

    def test_active_injection_tools_are_not_automatically_retried(self):
        for tool in ("sqlmap", "ghauri", "commix", "smuggler", "nomore403", "unknown-plugin"):
            self.assertFalse(retryable(tool, {}, "network"))

    def test_proxy_route_never_falls_back_to_direct(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        with patch("warden.routing.wrapper_path", return_value=None), self.assertRaises(Rejected):
            controller._prepare("nmap", "127.0.0.1", {"proxy": "socks5://127.0.0.1:9050"})
        with self.assertRaises(Rejected):
            controller._prepare("assetfinder", "127.0.0.1", {"proxy": "http://127.0.0.1:8888"})


class RoutedJobTests(unittest.IsolatedAsyncioTestCase):
    async def test_graphw00f_clean_negative_requires_exact_line_and_empty_stderr(self):
        # Upstream exits 1 after its exact no-GraphQL verdict. Only that line
        # with empty stderr is a clean negative; other exit-1 cases stay failed.
        cases = [('[x] Could not find GraphQL anywhere.', '', 'succeeded'),
                 ('[x] Could not find GraphQL anywhere.', 'unexpected runtime failure', 'failed'),
                 ('unrelated output', '', 'failed'),
                 ('prefix [x] Could not find GraphQL anywhere.', '', 'failed')]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / 'graphw00f'
            for output, error, expected in cases:
                binary.write_text('#!/bin/sh\nprintf "%s\\n" "' + output + '"\n' +
                                  ('printf "%s\\n" "' + error + '" >&2\n' if error else '') + 'exit 1\n')
                binary.chmod(0o700)
                controller = Controller(Scope(['example.com']), True)
                try:
                    with patch.dict(os.environ, {'PATH': str(root) + os.pathsep + os.environ['PATH']}), \
                            patch('warden.routing.route_for', return_value='environment'):
                        submitted = await controller.submit('graphw00f', 'https://example.com', {})
                        job = controller.jobs[submitted['id']]
                        await job.task
                    self.assertEqual(job.state, expected)
                    self.assertEqual(job.returncode, 1)  # Preserve the real tool exit code.
                    self.assertEqual(job.candidates, 0)
                finally:
                    await controller.close()

    async def test_arjun_rejects_empty_and_crash_prone_single_parameter_wordlists(self):
        with tempfile.TemporaryDirectory() as temporary:
            wordlist = Path(temporary) / 'parameters.txt'
            wordlist.write_text('q\nq\n')
            with self.assertRaisesRegex(Rejected, 'use native -c 1'):
                await Controller._check_wordlist('arjun', {'wordlist': str(wordlist), 'chunk_size': 10})
            await Controller._check_wordlist('arjun', {'wordlist': str(wordlist), 'chunk_size': 1})
            wordlist.write_text('q\nid\n')
            await Controller._check_wordlist('arjun', {'wordlist': str(wordlist)})
            wordlist.write_text('\n')
            with self.assertRaisesRegex(Rejected, 'nonempty'):
                await Controller._check_wordlist('arjun', {'wordlist': str(wordlist), 'chunk_size': 1})

    async def test_asnmap_key_is_passed_in_environment_and_redacted_from_output(self):
        with tempfile.TemporaryDirectory() as temporary, patch('warden.secrets._keyring', return_value=None):
            root = Path(temporary)
            binary = root / 'asnmap'
            binary.write_text('#!/bin/sh\n'
                              'test "$PDCP_API_KEY" = "secret-sentinel" || exit 2\n'
                              'echo secret-sentinel >&2\necho example.com\n')
            binary.chmod(0o700)
            controller = Controller(Scope(['example.com']), True)
            controller.secrets.set('PDCP_API_KEY', 'secret-sentinel')
            try:
                with patch.dict(os.environ, {'PATH': str(root) + os.pathsep + os.environ['PATH']}):
                    submitted = await controller.submit('asnmap', 'example.com', {})
                    job = controller.jobs[submitted['id']]
                    await job.task
                self.assertEqual(job.state, 'succeeded')
                self.assertNotIn('secret-sentinel', str(job.command) + str(controller.events) + str(job.stderr))
                self.assertIn('[redacted]', str(job.stderr))
            finally:
                await controller.close()

    async def test_subfinder_receives_private_provider_config_without_secret_logs(self):
        with tempfile.TemporaryDirectory() as temporary, patch("warden.secrets._keyring", return_value=None):
            root = Path(temporary)
            binary = root / "subfinder"
            capture = root / "provider-path"
            binary.write_text('#!/bin/sh\nwhile [ "$1" != "-pc" ]; do shift; done\n'
                              'printf "%s" "$2" > "' + str(capture) + '"\n'
                              'grep -q secret-sentinel "$2" || exit 2\n'
                              'echo example.com\necho secret-sentinel >&2\n')
            binary.chmod(0o700)
            controller = Controller(Scope(["example.com"]), True)
            controller.secrets.set("SHODAN_API_KEY", "secret-sentinel")
            with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                result = await controller.submit("subfinder", "example.com", {})
                job = controller.jobs[result["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertFalse(Path(capture.read_text()).exists())
            self.assertNotIn("secret-sentinel", str(job.command) + str(controller.events) + str(job.stderr))

    async def test_category_evidence_never_claims_a_complete_clean_or_verified_assessment(self):
        controller = Controller(Scope(["example.com"]), True)
        job = Job("sqli", "sqlmap", "https://example.com/", [], state="succeeded")
        controller._candidate(job, "parameter is vulnerable")
        rows = controller.coverage_view("example.com")["categories"]
        sql = next(row for row in rows if row["title"] == "SQL Injection — Full Testing Matrix")
        self.assertEqual(sql["status"], "candidate")
        controller.record_tool_coverage(job)
        self.assertEqual(controller.coverage.records[("example.com", sql["number"])]["status"], "candidate")
        controller.coverage.mark("example.com", sql["number"], "verified", "manual-proof-123")
        job.state = "failed"
        controller.record_tool_coverage(job)
        self.assertEqual(controller.coverage.records[("example.com", sql["number"])]["status"], "verified")

    async def test_masscan_dns_runs_off_loop_and_output_is_bound_to_resolution(self):
        controller = Controller(Scope(["example.com"]), True)
        # A candidate feeds the OSINT crawler, which starts worker tasks and an
        # HTTP client on this loop; leaving them running outlived the test.
        self.addAsyncCleanup(controller.close)
        threads = []

        def resolve(*args, **kwargs):
            threads.append(threading.get_ident())
            return [(2, 1, 6, "", ("192.0.2.10", 0))]

        with (patch("warden.core.socket.getaddrinfo", side_effect=resolve),
              patch("warden.planning._raw_socket_available", return_value=True)):
            options, command, addresses = await controller._prepare_target("masscan", "example.com", {})
        self.assertNotEqual(threads[0], threading.get_ident())
        self.assertEqual(command[1], "192.0.2.10")
        job = Job("ports", "masscan", "example.com", command, resolved_ips=addresses, options=options)
        controller._candidate(job, "Discovered open port 443/tcp on 192.0.2.10")
        controller._candidate(job, "Discovered open port 443/tcp on 192.0.2.11")
        self.assertEqual([row["value"] for row in controller.candidates], ["example.com:443"])
        self.assertEqual(job.dropped, 1)

    async def test_json_429_stops_and_retries_a_native_rate_tool_with_lower_rate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "attempted"
            binary = root / "httpx"
            binary.write_text('#!/bin/sh\nif [ -f "' + str(marker) + '" ]; then\n'
                              'echo \'{"url":"http://127.0.0.1/","status_code":200}\'\n'
                              'else\ntouch "' + str(marker) + '"\n'
                              'echo \'{"url":"http://127.0.0.1/","status_code":429}\'\nfi\n')
            binary.chmod(0o700)
            controller = Controller(Scope(["127.0.0.1"]), True, backoff_base=0)
            with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                result = await controller.submit("httpx", "http://127.0.0.1/", {"rate": 3})
                job = controller.jobs[result["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertEqual(job.attempts, 2)
            self.assertEqual(job.rate, 1)
            self.assertEqual(job.command[job.command.index("-rl") + 1], "1")

    async def test_selected_proxy_config_is_private_used_and_cleaned_up(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            captured = root / "route.txt"
            wrapper = root / "proxychains4"
            wrapper.write_text('#!/bin/sh\ncat "$3" > "' + str(captured) + '"\nshift 3\nexec "$@"\n')
            wrapper.chmod(0o700)
            binary = root / "nmap"
            binary.write_text('#!/bin/sh\necho "Host: 127.0.0.1 () Ports: 80/open/tcp//http///"\n')
            binary.chmod(0o700)
            controller = Controller(Scope(["127.0.0.1"]), True)
            with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                submitted = await controller.submit("nmap", "127.0.0.1", {
                    "proxy": "socks5://127.0.0.1:9050", "ports": "80"})
                job = controller.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertEqual(job.proxy_route, "proxychains")
            self.assertIn("socks5 127.0.0.1 9050", captured.read_text())
            self.assertIsNone(job.proxy_file)
            self.assertEqual(job.candidates, 1)

    def test_distinct_findings_on_one_url_are_not_deduplicated(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("n1", "nuclei", "http://127.0.0.1/", [])
        for template in ("tech-detect", "exposed-panel"):
            controller._candidate(job, json.dumps({
                "template-id": template, "matched-at": "http://127.0.0.1/",
                "type": "http", "severity": "info"}))
        self.assertEqual(len(controller.candidates), 2)
        self.assertEqual({candidate["evidence"]["record"]["template-id"]
                          for candidate in controller.candidates},
                         {"tech-detect", "exposed-panel"})
        self.assertEqual(job.dropped, 0)

    def test_repeated_finding_keeps_job_provenance(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        record = json.dumps({"template-id": "tech-detect", "matched-at": "http://127.0.0.1/",
                             "type": "http"})
        first = Job("n1", "nuclei", "http://127.0.0.1/", [])
        second = Job("n2", "nuclei", "http://127.0.0.1/", [])
        controller._candidate(first, record)
        controller._candidate(second, record)
        self.assertEqual(len(controller.candidates), 1)
        candidate = controller.candidates[0]
        observations = candidate["evidence"]["observations"]
        self.assertEqual({candidate["job"]} | {row["job"] for row in observations},
                         {"n1", "n2"})
        self.assertTrue(any(event["kind"] == "candidate_repeated" for event in controller.events))

    def test_export_refuses_a_symlink_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            controller = Controller(Scope(["127.0.0.1"]), True)
            job = Job("e1", "httpx", "http://127.0.0.1/", [])
            controller._candidate(job, "http://127.0.0.1/")
            target = Path(directory) / "real.ndjson"
            link = Path(directory) / "link.ndjson"
            link.symlink_to(target)
            with self.assertRaisesRegex(Rejected, "symlink"):
                controller.export(str(link), "ndjson")
            self.assertFalse(target.exists())

    def test_attempt_timeout_is_accepted_by_declarative_and_mvp_adapters(self):
        for name in ("nmap", "httpx"):
            with self.subTest(tool=name):
                command = registry.get(name).build_cmd("127.0.0.1", {"rate": 1, "attempt_timeout": 30}, 100)
                self.assertTrue(command)

    def test_nested_bbot_findings_on_one_url_stay_distinct(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("b1", "bbot", "127.0.0.1", [])
        for name in ("exposed admin panel", "default credentials"):
            controller._candidate(job, json.dumps({
                "type": "FINDING", "data": {"name": name, "severity": "HIGH",
                                               "url": "http://127.0.0.1/"}}))
        self.assertEqual(len(controller.candidates), 2)
        self.assertEqual({candidate["evidence"]["record"]["data"]["name"]
                          for candidate in controller.candidates},
                         {"exposed admin panel", "default credentials"})

    def test_repeat_observation_is_visible_in_the_reporting_job_view(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        record = json.dumps({"template-id": "tech-detect", "matched-at": "http://127.0.0.1/",
                             "type": "http"})
        first = Job("n1", "nuclei", "http://127.0.0.1/", [])
        second = Job("n2", "nuclei", "http://127.0.0.1/", [])
        controller.jobs[first.id] = first
        controller.jobs[second.id] = second
        controller._candidate(first, record)
        controller._candidate(second, record)
        self.assertEqual(second.candidates, 0)
        self.assertEqual(second.observations, 1)
        view = controller.candidates_view(job=second.id)
        self.assertEqual(view["total"], 1)
        self.assertEqual(view["rows"][0]["observations"][0]["job"], second.id)

    def test_bbot_data_json_findings_and_long_descriptions_stay_distinct(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        job = Job("b2", "bbot", "127.0.0.1", [])
        for payload in ({"name": "open redirect", "description": "first"},
                        {"name": "debug endpoint", "description": "second"}):
            controller._candidate(job, json.dumps({
                "type": "FINDING", "data_json": json.dumps(payload),
                "url": "http://127.0.0.1/"}))
        self.assertEqual(len(controller.candidates), 2)
        shared = "x" * 200
        for suffix in ("alpha", "omega"):
            controller._candidate(job, json.dumps({
                "type": "FINDING", "data": {"name": "same", "description": shared + suffix,
                                               "url": "http://127.0.0.1/next"}}))
        self.assertEqual(len(controller.candidates), 4)

    def test_source_scanner_repeats_use_the_shared_observation_path(self):
        from types import SimpleNamespace

        from warden import source_jobs
        from warden.core import Controller, Job, Scope

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "secret.txt").write_text("aws_key = AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
            snapshot = SimpleNamespace(root=root, source_id="s1", source_path=str(root),
                                       manifest_sha256="0" * 64, files=1, bytes=34)
            record = {"File": "secret.txt", "StartLine": 1, "RuleID": "aws-access-key",
                      "Fingerprint": "fp-1", "StartColumn": 1, "EndColumn": 5}
            controller = Controller(Scope(["127.0.0.1"]), True)
            first = Job("g1", "gitleaks", str(root), [])
            second = Job("g2", "gitleaks", str(root), [])
            controller.jobs[first.id] = first
            controller.jobs[second.id] = second
            source_jobs.ingest_record(controller, first, record, snapshot)
            source_jobs.ingest_record(controller, second, record, snapshot)
            self.assertEqual(len(controller.candidates), 1)
            self.assertEqual(second.candidates, 0)
            self.assertEqual(second.observations, 1)
            self.assertEqual(controller.candidates_view(job=second.id)["total"], 1)
            self.assertEqual(controller.candidates[0]["observations"][0]["job"], second.id)

    def test_event_pages_start_at_the_cursor_and_report_the_backlog(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        for index in range(600):
            controller.event("probe", index=index)
        first = controller.events_page(0, 500)
        self.assertEqual([event["seq"] for event in first["events"]][:1], [1])
        self.assertEqual([event["seq"] for event in first["events"]][-1:], [500])
        self.assertTrue(first["has_more"])
        second = controller.events_page(first["next_after"], 500)
        self.assertEqual([event["seq"] for event in second["events"]][:1], [501])
        self.assertFalse(second["has_more"])
        self.assertEqual(second["retained"], 600)
        self.assertEqual(second["oldest"], 1)
