import asyncio
import os
import re
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from warden.core import (
    KATANA_EXCLUDE,
    Controller,
    Rejected,
    Scope,
    command_for,
    request_failure_line,
    scan_wordlist,
)
from warden.daemon import request, serve


class ScopeTests(unittest.TestCase):
    def test_exact_wildcard_and_cidr(self):
        scope = Scope(["example.com", "*.example.org", "192.0.2.0/24", "2001:db8::/32"])
        self.assertTrue(scope.allows("https://example.com/a"))
        self.assertTrue(scope.allows("a.example.org"))
        self.assertTrue(scope.allows("192.0.2.4"))
        self.assertTrue(scope.allows("2001:db8::1"))
        for target in ("badexample.com", "example.org", "a.example.org.evil", "192.0.3.4"):
            self.assertFalse(scope.allows(target))
        self.assertEqual(len(Scope(["example.com"]).warnings()), 1)
        self.assertEqual(Scope(["example.com", "*.example.com"]).warnings(), [])
        with self.assertRaises(Rejected):
            Scope(["bad-.example.com"])
        with self.assertRaises(Rejected):
            Scope(["127.1"])
        with self.assertRaises(Rejected):
            scope.allows("bad..example.org")
        with self.assertRaises(Rejected):
            scope.allows("https://example.com:0/")

    def test_command_validation(self):
        with self.assertRaises(Rejected):
            command_for("ffuf", "https://example.com", {}, 5)
        with self.assertRaises(Rejected):
            command_for("httpx", "https://example.com", {"rate": 6}, 5)
        with self.assertRaises(Rejected):
            command_for("subfinder", "192.0.2.1", {}, 5)
        with self.assertRaises(Rejected):
            command_for("subfinder", "example.com?unexpected=1", {}, 5)
        for tool, target in (("httpx", "example.com/extra"),
                             ("httpx", "https://example.com/#fragment"),
                             ("nuclei", "example.com"), ("katana", "example.com")):
            with self.subTest(tool=tool, target=target), self.assertRaises(Rejected):
                command_for(tool, target, {}, 5)
        katana = command_for("katana", "https://example.com", {}, 5)
        self.assertNotIn('-fs', katana)
        self.assertIn("-dr", katana)
        with tempfile.TemporaryDirectory() as directory:
            template = Path(directory) / "safe.yaml"
            template.write_text("id: local-template\n")
            nuclei = command_for("nuclei", "https://example.com",
                                 {"templates": str(template),
                                  "templates_approved": True}, 5)
            self.assertIn("-ni", nuclei)
            # A finding-only scan prints nothing for minutes: the stats line
            # keeps the stall watchdog fed while the scan is alive.
            self.assertIn("-stats", nuclei)
            self.assertEqual(nuclei[nuclei.index("-si") + 1], "10")
            wordlist = Path(directory) / "words.txt"
            wordlist.write_text("public\nreset-password\n")
            self.assertEqual(scan_wordlist(str(wordlist)), 2)
            scan_wordlist(str(wordlist), allow_sensitive=True)
            for unsafe in ("%72eset", "../admin", "//outside.test", "?next=outside.test"):
                wordlist.write_text(unsafe + "\n")
                with self.subTest(unsafe=unsafe):
                    self.assertEqual(scan_wordlist(str(wordlist)), 1)
            wordlist.write_text("public\n")
            with self.assertRaises(Rejected):
                command_for("ffuf", "https://example.com/?q=1", {"wordlist": str(wordlist)}, 5)

    def test_katana_exclusion_targets_path_and_query_not_hostname(self):
        self.assertIsNone(re.search(KATANA_EXCLUDE, "https://admin.example.com/public"))
        self.assertIsNotNone(re.search(KATANA_EXCLUDE, "https://example.com/admin"))
        self.assertIsNotNone(re.search(KATANA_EXCLUDE, "https://example.com/?action=delete"))

    def test_sensitive_query_is_checked_after_nested_decoding(self):
        from warden.core import sensitive_url

        self.assertTrue(sensitive_url("https://example.com/?action=%2564elete"))
        self.assertTrue(sensitive_url("https://example.com/?next=%25252Fadmin"))
        self.assertFalse(sensitive_url("https://example.com/?q=public%20docs"))


class RunnerTests(unittest.IsolatedAsyncioTestCase):
    async def test_documented_nonzero_exit_still_counts_as_a_finished_scan(self):
        """sslyze exits 1 after printing results on a self-signed target; that is
        a completed scan, while an undeclared code on any other tool stays a failure."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "sslyze"
            binary.write_text("#!/bin/sh\necho '127.0.0.1:8443  => 127.0.0.1'\nexit 1\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("sslyze", "https://127.0.0.1:8443/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertEqual(job.returncode, 1)
            self.assertIn(("service", "127.0.0.1:8443"),
                          [(c["kind"], c["value"]) for c in ctrl.candidates])

    async def test_successful_httpx_probe_prunes_only_the_host_it_targeted(self):
        """A probe is the point where a name is provably dead, but only the
        names it actually tried; unprobed inventory must survive."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '{\"url\":\"https://live.example.com/\",\"status_code\":200}'\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "dead.example.com"},
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "unprobed.example.com"},
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "live.example.com"},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("httpx", "https://dead.example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
                self.assertEqual(job.state, "succeeded")
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            values = {candidate["value"] for candidate in ctrl.candidates}
            self.assertNotIn("dead.example.com", values)
            # The probe printed a result for this host but never tried it, and
            # the other host has no status at all: both keep their inventory.
            self.assertIn("unprobed.example.com", values)
            self.assertIn("live.example.com", values)
            self.assertIn("https://live.example.com/", values)
            pruned = [event for event in ctrl.events
                      if event["kind"] == "dead_candidates_pruned"]
            self.assertTrue(any(event.get("auto") is True for event in pruned))
            self.assertTrue(all(event.get("covered_hosts") == 1 for event in pruned))
            self.assertEqual(ctrl._prune_hosts_pending, set())

    async def test_sequential_probe_run_prunes_covered_hosts(self):
        """Each finished probe queues its host; debounced scans prune both."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '{\"url\":\"https://seen.example.com/\",\"status_code\":200}'\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": host}
                for host in ("a.example.com", "b.example.com", "untouched.example.com")
            ]
            nodes = [
                {"id": "a", "tool": "httpx", "target": "https://a.example.com/",
                 "options": {}, "after": []},
                {"id": "b", "tool": "httpx", "target": "https://b.example.com/",
                 "options": {}, "after": ["a"]},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                run = await ctrl.run_dag(nodes)
                await ctrl.runs[run["id"]]["task"]
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            values = {candidate["value"] for candidate in ctrl.candidates}
            self.assertNotIn("a.example.com", values)
            self.assertNotIn("b.example.com", values)
            self.assertIn("untouched.example.com", values)
            self.assertIn("https://seen.example.com/", values)
            pruned = [event for event in ctrl.events
                      if event["kind"] == "dead_candidates_pruned"]
            self.assertTrue(pruned)
            self.assertTrue(all(event.get("auto") is True for event in pruned))
            self.assertGreaterEqual(sum(event["covered_hosts"] for event in pruned), 2)
            last = ctrl.database_view()["auto_prune"]
            self.assertEqual(last["removed"], pruned[-1]["removed"])
            self.assertEqual(last["covered_hosts"], pruned[-1]["covered_hosts"])
            self.assertIsInstance(last["time"], float)

    async def test_last_auto_prune_survives_a_store_reopen(self):
        """The Database page keeps the last automatic result across restarts."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '{\"url\":\"https://seen.example.com/\",\"status_code\":200}'\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            path = Path(directory) / "candidates.sqlite"
            store = CandidateStore(path)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "dead.example.com"},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("httpx", "https://dead.example.com/", {})
                await ctrl.jobs[submitted["id"]].task
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            first = ctrl.database_view()["auto_prune"]
            self.assertEqual(first["removed"], 1)
            await ctrl.close()

            reopened = CandidateStore(path)
            again = Controller(Scope(["example.com", "*.example.com"]), True,
                               candidate_store=reopened, auto_prune_dead=True)
            try:
                self.assertEqual(again.database_view()["auto_prune"], first)
                self.assertEqual(reopened.get_meta("last_auto_prune"), first)
            finally:
                await again.close()

    async def test_clear_database_drops_the_last_auto_prune_record(self):
        """Deleting all data clears the record, including the persisted copy."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '{\"url\":\"https://seen.example.com/\",\"status_code\":200}'\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            path = Path(directory) / "candidates.sqlite"
            store = CandidateStore(path)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "dead.example.com"},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("httpx", "https://dead.example.com/", {})
                await ctrl.jobs[submitted["id"]].task
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            self.assertIsNotNone(ctrl.database_view()["auto_prune"])
            ctrl.clear_database()
            self.assertIsNone(ctrl.database_view()["auto_prune"])
            self.assertIsNone(store.get_meta("last_auto_prune"))
            await ctrl.close()

            reopened = CandidateStore(path)
            again = Controller(Scope(["example.com", "*.example.com"]), True,
                               candidate_store=reopened, auto_prune_dead=True)
            try:
                self.assertIsNone(again.database_view()["auto_prune"])
            finally:
                await again.close()

    async def test_clear_during_a_scan_does_not_restore_the_record(self):
        """A scan that finishes after delete-all must not record its count."""
        from warden.store.candidates import CandidateStore

        store = CandidateStore()
        ctrl = Controller(Scope(["example.com"]), True, candidate_store=store,
                          auto_prune_dead=True)

        def clear_mid_scan(hosts):
            ctrl.clear_database()
            return {"removed": 1, "covered_hosts": 2}

        ctrl.prune_dead_candidates = clear_mid_scan
        ctrl._prune_hosts_pending.add("example.com")
        ctrl._schedule_dead_prune()
        for _ in range(200):
            if ctrl._prune_task is None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNone(ctrl.database_view()["auto_prune"])
        self.assertIsNone(store.get_meta("last_auto_prune"))
        await ctrl.close()

    async def test_failed_probe_run_prunes_nothing(self):
        """A run whose only probe failed adds no coverage and scans nothing."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text("#!/bin/sh\necho 'connection failed' >&2\nexit 2\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True,
                              backoff_base=0.001)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "dead.example.com"},
            ]
            nodes = [{"id": "p", "tool": "httpx",
                      "target": "https://dead.example.com/",
                      "options": {}, "after": []}]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                run = await ctrl.run_dag(nodes)
                await ctrl.runs[run["id"]]["task"]
                await asyncio.sleep(0.05)
            self.assertIn("dead.example.com",
                          {candidate["value"] for candidate in ctrl.candidates})
            self.assertEqual(ctrl._prune_hosts_pending, set())
            self.assertFalse(any(event["kind"] == "dead_candidates_pruned"
                                 for event in ctrl.events))
            self.assertIsNone(ctrl.database_view()["auto_prune"])

    async def test_pipeline_probe_coverage_prunes_run_hosts(self):
        """A pipeline run queues probe coverage and prunes dead hosts promptly."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '{\"url\":\"https://seen.example.com/\",\"status_code\":200}'\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "pipeline.example.com"},
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "unprobed.example.com"},
            ]
            spec = {
                "version": 1, "target": "pipeline.example.com",
                "nodes": [
                    {"id": "first", "tool": "httpx", "options": {}},
                    {"id": "second", "tool": "httpx", "options": {},
                     "input": {"from": ["first"], "kind": "endpoint",
                               "transform": "url"}},
                ],
            }
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                run = await ctrl.run_pipeline(spec)
                await ctrl.runs[run["id"]]["task"]
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            values = {candidate["value"] for candidate in ctrl.candidates}
            # The first node covered the apex and found nothing; the second
            # covered the discovered host, which now has a live endpoint.
            self.assertNotIn("pipeline.example.com", values)
            self.assertIn("unprobed.example.com", values)
            self.assertIn("https://seen.example.com/", values)
            pruned = [event for event in ctrl.events
                      if event["kind"] == "dead_candidates_pruned"]
            self.assertTrue(pruned)
            self.assertTrue(all(event.get("auto") is True for event in pruned))
            self.assertGreaterEqual(sum(event["covered_hosts"] for event in pruned), 2)
            self.assertEqual(ctrl._prune_hosts_pending, set())

    async def test_recipe_probe_coverage_prunes_run_hosts(self):
        """A recipe run queues probe coverage from every probe stage."""
        with tempfile.TemporaryDirectory() as directory:
            binaries = {
                "subfinder": "#!/bin/sh\necho a.recipe.example.com\n",
                "httpx": ("#!/bin/sh\n"
                          "echo '{\"url\":\"https://live.recipe.example.com/\","
                          "\"status_code\":200}'\n"),
                "katana": "#!/bin/sh\necho https://a.recipe.example.com/page\n",
            }
            for name, script in binaries.items():
                path = Path(directory) / name
                path.write_text(script)
                path.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["recipe.example.com", "*.recipe.example.com"]),
                              True, candidate_store=store, auto_prune_dead=True)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "a.recipe.example.com"},
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "unprobed.recipe.example.com"},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                run = await ctrl.run_recipe("subdomain-web", "recipe.example.com", {})
                await ctrl.runs[run["id"]]["task"]
                for _ in range(200):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            values = {candidate["value"] for candidate in ctrl.candidates}
            self.assertEqual(ctrl.runs[run["id"]]["state"], "succeeded")
            # The target and the seeded child were probed; neither answered, so
            # both are pruned. The unprobed child and the live endpoint remain.
            self.assertNotIn("a.recipe.example.com", values)
            self.assertIn("unprobed.recipe.example.com", values)
            self.assertIn("https://live.recipe.example.com/", values)
            pruned = [event for event in ctrl.events
                      if event["kind"] == "dead_candidates_pruned"]
            self.assertTrue(pruned)
            self.assertTrue(all(event.get("auto") is True for event in pruned))
            self.assertGreaterEqual(sum(event["covered_hosts"] for event in pruned), 2)
            self.assertEqual(ctrl._prune_hosts_pending, set())

    async def test_failed_httpx_probe_prunes_nothing(self):
        """An incomplete probe proves nothing about the hosts it missed."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "httpx"
            binary.write_text("#!/bin/sh\necho 'connection failed' >&2\nexit 2\n")
            binary.chmod(0o755)
            from warden.store.candidates import CandidateStore

            store = CandidateStore(Path(directory) / "candidates.sqlite")
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              candidate_store=store, auto_prune_dead=True,
                              backoff_base=0.001)
            ctrl.candidates = [
                {"job": "seed", "tool": "subfinder", "kind": "asset",
                 "value": "dead.example.com"},
            ]
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("httpx", "https://dead.example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertNotEqual(job.state, "succeeded")
            self.assertIn("dead.example.com",
                          {candidate["value"] for candidate in ctrl.candidates})
            self.assertEqual(ctrl._prune_hosts_pending, set())
            self.assertIsNone(ctrl._prune_task)
            self.assertFalse(any(event["kind"] == "dead_candidates_pruned"
                                 for event in ctrl.events))

    async def test_ansi_colour_is_stripped_before_candidate_validation(self):
        """dalfox marks a POC in magenta; the trailing escape used to fail "control
        character" validation, so a real finding was dropped as malformed."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "dalfox"
            binary.write_text(
                "#!/bin/sh\n"
                "printf '\\033[95m[POC][V][GET][inHTML-URL] "
                "http://127.0.0.1:8080/echo?q=1\\033[0m\\n'\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", "http://127.0.0.1:8080/echo?q=1", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertEqual([(c["kind"], c["value"]) for c in ctrl.candidates],
                             [("finding_candidate", "http://127.0.0.1:8080/echo?q=1")])

    async def test_native_output_line_cap_stops_a_runaway_tool(self):
        """A low candidate cap must also bound the producer's raw line stream.

        subfinder can emit far more rows than the shared candidate buffer keeps;
        those surplus rows used to become unbounded output events and keep the
        process alive. The job should stop at the total cap, keep the rows read
        before it, and finish without a retry loop.
        """
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text(
                "#!/bin/sh\n"
                "i=0\n"
                "while [ $i -lt 500 ]; do echo \"h$i.example.com\"; i=$((i+1)); done\n"
                "sleep 30\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              max_candidates=5, max_output_lines=25)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("subfinder", "example.com", {})
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 10)
            self.assertTrue(job.output_capped)
            self.assertEqual(job.lines, 25)
            self.assertEqual(job.state, "succeeded")
            self.assertIn("output cap", job.reason)
            self.assertEqual(len(ctrl.candidates), 5)

    def test_output_line_cap_defaults_to_the_candidate_cap_with_a_floor(self):
        low = Controller(Scope(["example.com"]), True, max_candidates=10)
        high = Controller(Scope(["example.com"]), True, max_candidates=2_500)
        self.assertEqual(low.max_output_lines, 100)
        self.assertEqual(high.max_output_lines, 2_500)

    async def test_injection_hits_become_finding_candidates(self):
        """A confirmed SQL injection or CRLF hit is a finding, not just the
        endpoint that was tested: candidate-verify only accepts findings, so an
        empty event_type silently excluded the highest-severity classes."""
        with tempfile.TemporaryDirectory() as directory:
            sqlmap = Path(directory) / "sqlmap"
            sqlmap.write_text(
                "#!/bin/sh\n"
                "echo 'Parameter: id (GET)'\n"
                "echo '    Type: boolean-based blind'\n"
                "echo \"[INFO] GET parameter 'id' is vulnerable\"\n")
            sqlmap.chmod(0o755)
            crlfuzz = Path(directory) / "crlfuzz"
            crlfuzz.write_text(
                "#!/bin/sh\n"
                "echo 'http://127.0.0.1:8080/%0d%0aSet-Cookie:wdn=1'\n")
            crlfuzz.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                for tool in ("sqlmap", "crlfuzz"):
                    submitted = await ctrl.submit(tool, "http://127.0.0.1:8080/search?id=1", {})
                    await ctrl.jobs[submitted["id"]].task
            self.assertEqual([(c["tool"], c["kind"]) for c in ctrl.candidates],
                             [("sqlmap", "finding_candidate"),
                              ("crlfuzz", "finding_candidate")])

    async def test_sqlmap_on_a_page_that_is_gone_is_an_empty_result(self):
        """A stale bucket URL answers 404, and sqlmap quits with code 1 before it
        tests a parameter. Failing that job marked the stage and the whole deep
        recon run partial, though there was nothing left to inject into."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "sqlmap"
            binary.write_text(
                "#!/bin/sh\n"
                "echo '[11:30:14] [INFO] testing connection to the target URL'\n"
                "echo '[11:30:16] [CRITICAL] page not found (404)'\n"
                "exit 1\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("sqlmap", "http://127.0.0.1:8080/mock?id=1", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
        self.assertEqual(job.state, "succeeded")
        self.assertIn("page gone", job.reason)
        self.assertEqual(job.cause, "")
        self.assertEqual(ctrl.candidates, [])

    async def test_long_running_collector_is_not_stalled_out(self):
        """interactsh-client never exits on its own, so the stall watchdog would
        quarantine a healthy listener; it runs until the operator stops it."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "interactsh-client"
            binary.write_text("#!/bin/sh\nsleep 3\nexit 0\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("interactsh-client", "127.0.0.1",
                                              {"timeout": 2, "stall_timeout": 1})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual((job.state, job.cause), ("succeeded", ""))

    async def test_undeclared_nonzero_exit_is_still_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "sslscan"
            binary.write_text("#!/bin/sh\necho 'Testing SSL server 127.0.0.1 on port 8443'\nexit 1\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                try:
                    submitted = await ctrl.submit("sslscan", "https://127.0.0.1:8443/", {})
                except Rejected as exc:
                    self.fail(f"submit rejected before the exit-code check: {exc}")
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "failed")

    async def test_candidate_drop_dedup_and_cap(self):
        ctrl = Controller(Scope(["example.com", "*.example.com"]), True, max_candidates=1)
        from warden.core import Job
        job = Job("a", "subfinder", "example.com", [])
        ctrl._candidate(job, "outside.test")
        ctrl._candidate(job, "a.example.com")
        ctrl._candidate(job, "a.example.com")
        ctrl._candidate(job, "b.example.com")
        self.assertEqual(job.candidates, 1)
        self.assertEqual(job.dropped, 2)
        self.assertEqual(ctrl.dropped, 2)
        self.assertEqual(len(ctrl.candidates), 1)
        # The cap protects the shared view, not the producing job's handoff: a
        # downstream pipeline stage can still see b.example.com.
        self.assertIn(("asset", "a.example.com"), job.outputs)
        self.assertIn(("asset", "b.example.com"), job.outputs)
        self.assertEqual([e["reason"] for e in ctrl.events if e["kind"] == "candidate_dropped"],
                         ["out of scope", "candidate buffer full"])

    async def test_rotated_httpx_5xx_and_proxy_banner_are_not_target_evidence(self):
        import json
        from warden.core import Job

        ctrl = Controller(Scope(["example.com", "*.example.com"]), True)
        job = Job("a", "httpx", "example.com", [], options={"rotate_ip": True})
        waf = Job("w", "httpx-waf", "example.com", [], options={"rotate_ip": True})
        direct = Job("b", "httpx", "example.com", [])
        ctrl._candidate(job, json.dumps({"url": "https://example.com/", "status_code": 200,
                                        "webserver": "LiteSpeed"}))
        ctrl._candidate(job, json.dumps({"url": "https://dead.example.com/", "status_code": 502,
                                        "webserver": "nginx"}))
        ctrl._candidate(job, json.dumps({"url": "http://fake.example.com/", "status_code": 200,
                                        "webserver": "squid/4.10"}))
        ctrl._candidate(waf, json.dumps({"url": "http://wafdown.example.com/", "status_code": 503,
                                        "webserver": "nginx"}))
        ctrl._candidate(direct, json.dumps({"url": "https://down.example.com/", "status_code": 502,
                                           "webserver": "nginx"}))
        self.assertEqual([row["value"] for row in ctrl.candidates],
                         ["https://example.com/", "https://down.example.com/"])

    async def test_rotated_httpx_cloudflare_409_is_not_target_evidence(self):
        import json
        from warden.core import Job

        ctrl = Controller(Scope(["example.com", "*.example.com"]), True)
        job = Job("a", "httpx", "example.com", [], options={"rotate_ip": True})
        waf = Job("w", "httpx-waf", "example.com", [], options={"rotate_ip": True})
        direct = Job("b", "httpx", "example.com", [])
        ctrl._candidate(job, json.dumps({"url": "https://cf.example.com/", "status_code": 409,
                                        "webserver": "cloudflare"}))
        ctrl._candidate(job, json.dumps({"url": "https://cftech.example.com/", "status_code": 409,
                                        "tech": ["Cloudflare"]}))
        ctrl._candidate(waf, json.dumps({"url": "http://wafcf.example.com/", "status_code": 409,
                                        "webserver": "cloudflare"}))
        ctrl._candidate(direct, json.dumps({"url": "https://realcf.example.com/", "status_code": 409,
                                           "webserver": "cloudflare"}))
        self.assertEqual([row["value"] for row in ctrl.candidates],
                         ["https://realcf.example.com/"])

    async def test_candidate_url_path_case_is_distinct(self):
        from warden.core import Job
        ctrl = Controller(Scope(["example.com"]), True)
        job = Job("a", "katana", "example.com", [])
        ctrl._candidate(job, "https://EXAMPLE.com/API")
        ctrl._candidate(job, "https://example.com/api")
        self.assertEqual(job.candidates, 2)

    async def test_naabu_service_record_must_match_requested_ip(self):
        from warden.core import Job

        ctrl = Controller(Scope(["192.0.2.0/24"]), True)
        job = Job("a", "naabu", "192.0.2.4", [])
        ctrl._candidate(job, '{"ip":"192.0.2.5","port":443}')
        ctrl._candidate(job, '{"host":"192.0.2.5","ip":"192.0.2.4","port":443}')
        ctrl._candidate(job, '{"ip":["192.0.2.4"],"port":443}')
        ctrl._candidate(job, '{"ip":"192.0.2.4","port":443}')
        self.assertEqual(job.dropped, 3)
        self.assertEqual([candidate["value"] for candidate in ctrl.candidates],
                         ["192.0.2.4:443"])

    async def test_naabu_hostname_service_ip_must_match_pinned_resolution(self):
        from warden.core import Job

        ctrl = Controller(Scope(["example.com"]), True)
        job = Job("a", "naabu", "example.com", [],
                  resolved_ips=frozenset({"192.0.2.4"}))
        ctrl._candidate(job, '{"host":"example.com","ip":"192.0.2.5","port":443}')
        ctrl._candidate(job, '{"host":"example.com","ip":"192.0.2.4","port":443}')
        self.assertEqual(job.dropped, 1)
        self.assertEqual([row["value"] for row in ctrl.candidates], ["example.com:443"])

    async def test_circuit_isolated_to_target_host(self):
        ctrl = Controller(Scope(["example.com", "other.test"]), True)
        ctrl.failures[("subfinder", "example.com", "rate_limit")] = 3
        with self.assertRaisesRegex(Rejected, "circuit is open"):
            ctrl._prepare("subfinder", "example.com", {})
        _options, command = ctrl._prepare("subfinder", "other.test", {})
        self.assertEqual(command[0], "subfinder")

    async def test_candidate_shape_and_sensitive_query_guard(self):
        from warden.core import Job
        ctrl = Controller(Scope(["example.com"]), True)
        job = Job("a", "subfinder", "example.com", [])
        ctrl._candidate(job, "example.com/hidden")
        ctrl._candidate(job, "https://example.com/public#fragment")
        self.assertEqual(job.dropped, 1)
        self.assertEqual(ctrl.candidates[0]["value"], "https://example.com/public")
        self.assertIn('https://example.com/?action=delete', command_for("httpx", "https://example.com/?action=delete", {}, 5))
        approved = command_for("katana", "https://example.com/admin",
                               {"sensitive_approved": True}, 5)
        self.assertNotIn('-cs', approved)
        self.assertNotIn("-cos", approved)
        self.assertEqual(approved[approved.index("-d") + 1], "3")

    async def test_nested_trickest_report_records(self):
        report = {"name": "report", "results": {"domains": [
            "a.example.com", {"url": "https://example.com/public"}]}}
        self.assertEqual(list(Controller._trickest_records(report)),
                         ["a.example.com", {"url": "https://example.com/public"}])
        from warden.core import Job
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output.json"
            output.write_text('{"results":{"domains":["a.example.com","outside.test"]}}')
            ctrl = Controller(Scope(["*.example.com"]), True)
            job = Job("hosted", "trickest", "a.example.com", [])
            await ctrl._ingest_trickest_outputs(job, Path(temporary))
            self.assertEqual([row["value"] for row in ctrl.candidates], ["a.example.com"])
            self.assertEqual(job.dropped, 1)

    async def test_cloud_keyword_expansion_cannot_bypass_scope(self):
        ctrl = Controller(Scope(["example.com"]), True)
        with self.assertRaisesRegex(Rejected, "provider assets"):
            await ctrl.submit("cloud_enum", "example.com", {})

    async def test_multiport_service_lines_keep_every_open_tcp_port(self):
        from warden.core import Job

        ctrl = Controller(Scope(["127.0.0.1/32"]), True)
        nmap = Job("n", "nmap", "127.0.0.1", [])
        ctrl._candidate(nmap, "Host: 127.0.0.1 () Ports: 80/open/tcp//http///, "
                        "443/open/tcp//https///, 22/closed/tcp//ssh///")
        rustscan = Job("r", "rustscan", "127.0.0.1", [])
        ctrl._candidate(rustscan, "127.0.0.1 -> [8080, 8443]")
        self.assertEqual([row["value"] for row in ctrl.candidates],
                         ["127.0.0.1:80", "127.0.0.1:443",
                          "127.0.0.1:8080", "127.0.0.1:8443"])

    async def test_normalized_asset_endpoint_parameter_and_finding_candidate(self):
        from warden.core import Job
        ctrl = Controller(Scope(["example.com"]), True)
        job = Job("a", "bbot", "example.com", [])
        ctrl._candidate(job, '{"type":"URL","data":"https://example.com/search?q=x"}')
        ctrl._candidate(job, '{"type":"FINDING","data_json":{"url":"https://example.com/a"}}')
        self.assertIn("example.com", ctrl.assets)
        self.assertIn(("https://example.com/search?q=x", "q"), ctrl.parameters)
        self.assertEqual([candidate["kind"] for candidate in ctrl.candidates],
                         ["endpoint", "finding_candidate"])
        self.assertTrue(all(not candidate["verified"] for candidate in ctrl.candidates))
        katana = Job("b", "katana", "example.com", [])
        ctrl._candidate(katana, '{"request":{"endpoint":"https://example.com/from-katana"},"response":{"status_code":200}}')
        self.assertEqual(katana.candidates, 1)
        nuclei = Job("c", "nuclei", "example.com", [])
        ctrl._candidate(nuclei, '{"host":"example.com","matched-at":"https://outside.test/x"}')
        self.assertEqual(nuclei.candidates, 0)
        self.assertEqual(nuclei.dropped, 1)

    async def test_explicit_export_and_csv_formula_guard(self):
        from warden.core import Job
        with tempfile.TemporaryDirectory() as directory:
            ctrl = Controller(Scope(["example.com"]), True)
            job = Job("a", "subfinder", "example.com", [])
            ctrl._candidate(job, "example.com")
            ctrl.candidates.append({"job": "a", "tool": "test", "kind": "asset",
                                    "value": "=HYPERLINK(1)", "raw": "", "verified": False})
            target = Path(directory) / "candidates.csv"
            self.assertFalse(target.exists())
            ctrl.export(str(target), "csv")
            self.assertIn("example.com", target.read_text())
            self.assertIn("'=HYPERLINK", target.read_text())
            with self.assertRaises(Rejected):
                ctrl.export(str(target), "csv")

    async def test_save_force_replaces_only_after_snapshot_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            ctrl = Controller(Scope(["example.com"]), True)
            target = Path(directory) / "snapshot.sqlite"
            first = ctrl.save(str(target))
            self.assertEqual(first["candidates"], 0)
            with self.assertRaises(Rejected):
                ctrl.save(str(target))
            from warden.core import Job

            ctrl._candidate(Job("a", "subfinder", "example.com", []), "example.com")
            second = ctrl.save(str(target), force=True)
            self.assertEqual(second["candidates"], 1)
            with closing(sqlite3.connect(target)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)

    async def test_wordlist_scan_does_not_block_loop(self):
        with tempfile.TemporaryDirectory() as directory:
            wordlist = Path(directory) / "words.txt"
            wordlist.write_text("public\n")
            ctrl = Controller(Scope(["example.com"]), True)
            def slow_scan(*_args, **_kwargs):
                time.sleep(0.2)
            with patch("warden.core.scan_wordlist", side_effect=slow_scan):
                task = asyncio.create_task(ctrl.submit("ffuf", "https://example.com", {"wordlist": str(wordlist)}))
                await asyncio.sleep(0.02)
                self.assertFalse(task.done())
                self.assertEqual(len(ctrl.events), 1)  # startup warning still readable
                submitted = await task
                await ctrl.kill(submitted["id"])

    async def test_rate_budget_and_host_parallel(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 0.3\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True, parallel=2, rate_cap=2, host_parallel=2)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                a = await ctrl.submit("subfinder", "example.com", {})
                b = await ctrl.submit("subfinder", "example.com", {})
                await asyncio.sleep(0.1)
                self.assertEqual(ctrl.reserved_rate, 2)
                self.assertEqual(ctrl.jobs[a["id"]].state, "running")
                self.assertEqual(ctrl.jobs[b["id"]].state, "running")
                await asyncio.gather(ctrl.jobs[a["id"]].task, ctrl.jobs[b["id"]].task)
            self.assertEqual(ctrl.reserved_rate, 0)

    async def test_pause_holds_queued_launches(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\necho example.com\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            await ctrl.pause()
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("subfinder", "example.com", {})
                await asyncio.sleep(0.02)
                self.assertEqual(ctrl.jobs[submitted["id"]].state, "queued")
                self.assertEqual(ctrl.running_jobs, 0)
                await ctrl.resume()
                await ctrl.jobs[submitted["id"]].task
            self.assertEqual(ctrl.jobs[submitted["id"]].state, "succeeded")

    async def test_parallel_limit_can_be_changed(self):
        ctrl = Controller(Scope(["example.com"]), True, parallel=3, host_parallel=3)
        changed = await ctrl.set_parallel(2, 1)
        self.assertEqual(changed, {"parallel": 2, "host_parallel": 1})
        changed = await ctrl.set_parallel(0, 0)
        self.assertEqual(changed, {"parallel": 0, "host_parallel": 0})
        changed = await ctrl.set_parallel(1000000, 1000000)
        self.assertEqual(changed, {"parallel": 1000000, "host_parallel": 1000000})
        with self.assertRaises(Rejected):
            await ctrl.set_parallel(-1)

    async def test_resource_failure_does_not_repeat_nuclei_template(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "nuclei"
            binary.write_text("#!/bin/sh\necho 'out of memory' >&2\nexit 1\n")
            binary.chmod(0o755)
            template = Path(directory) / "reviewed.yaml"
            template.write_text("id: reviewed\n")
            ctrl = Controller(Scope(["example.com"]), True,
                              parallel=4, backoff_base=0.01)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("nuclei", "https://example.com",
                                              {"templates": str(template),
                                               "templates_approved": True,
                                               "threads": 8})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.command[job.command.index("-t") + 1], str(template))
            self.assertEqual(job.command[job.command.index("-c") + 1], "8")
            self.assertEqual(job.attempts, 1)
            self.assertEqual(job.state, "failed")
            self.assertEqual(ctrl.parallel, 4)

    async def test_state_changing_ffuf_request_is_not_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "ffuf"
            binary.write_text("#!/bin/sh\necho '429 rate limit' >&2\nexit 1\n")
            binary.chmod(0o755)
            wordlist = Path(directory) / "words.txt"
            wordlist.write_text("public\n")
            ctrl = Controller(Scope(["example.com"]), True, backoff_base=0.01)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit(
                    "ffuf", "https://example.com", {"wordlist": str(wordlist),
                                                   "verb": "POST",
                                                   "unsafe_verb_approved": True})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.attempts, 1)
            self.assertEqual(job.state, "failed")

    async def test_rate_budget_queues_excess_job(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 0.25\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True, parallel=2, rate_cap=2, host_parallel=2)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                a = await ctrl.submit("subfinder", "example.com", {"rate": 2})
                b = await ctrl.submit("subfinder", "example.com", {"rate": 2})
                await asyncio.sleep(0.08)
                self.assertEqual(ctrl.reserved_rate, 2)
                self.assertEqual(sum(ctrl.jobs[j["id"]].state == "running" for j in (a, b)), 1)
                await asyncio.gather(ctrl.jobs[a["id"]].task, ctrl.jobs[b["id"]].task)
                self.assertEqual(ctrl.reserved_rate, 0)

    async def test_per_host_declared_rate_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 0.3\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com", "example.org"]), True,
                              parallel=3, rate_cap=3, host_parallel=3, host_rate_cap=1)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                a = await ctrl.submit("subfinder", "example.com", {})
                b = await ctrl.submit("subfinder", "example.com", {})
                c = await ctrl.submit("subfinder", "example.org", {})
                await asyncio.sleep(0.08)
                self.assertEqual(ctrl.reserved_rate, 2)
                self.assertEqual(ctrl.host_reserved_rate,
                                 {"example.com": 1, "example.org": 1})
                await asyncio.gather(*(ctrl.jobs[j["id"]].task for j in (a, b, c)))
                self.assertEqual(ctrl.host_reserved_rate, {})

    async def test_over_cap_rate_is_rejected_instead_of_queueing_forever(self):
        ctrl = Controller(Scope(["example.com"]), True, parallel=2, rate_cap=2, host_parallel=2)
        with self.assertRaises(Rejected):
            await ctrl.submit("subfinder", "example.com", {"rate": 5})
        self.assertEqual(ctrl.jobs, {})
        self.assertEqual(ctrl.reserved_rate, 0)

    async def test_stall_watchdog_isolates_and_fails_after_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 5\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True, backoff_base=0.01)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("subfinder", "example.com",
                                              {"timeout": 10, "stall_timeout": 1})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "failed")
            self.assertEqual(job.attempts, 3)
            self.assertIn("stalled", job.reason)
            self.assertEqual(ctrl.failures[("subfinder", "example.com", "stall")], 1)
            self.assertEqual(ctrl.reserved_rate, 0)

    async def test_transient_retry_and_circuit(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            marker = Path(directory) / "marker"
            binary.write_text(f"#!/bin/sh\nif [ ! -f '{marker}' ]; then touch '{marker}'; echo '429 rate limit' >&2; exit 1; fi\necho a.example.com\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True, backoff_base=0.01)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                first = await ctrl.submit("subfinder", "example.com", {"rate": 4})
                await ctrl.jobs[first["id"]].task
                self.assertEqual(ctrl.jobs[first["id"]].state, "succeeded")
                self.assertEqual(ctrl.jobs[first["id"]].attempts, 2)
                self.assertEqual(ctrl.jobs[first["id"]].rate, 2)
                # A retried success is not a finished failure and clears nothing.
                self.assertNotIn(("subfinder", "example.com", "rate_limit"), ctrl.failures)
                binary.write_text("#!/bin/sh\necho '429 rate limit' >&2\nexit 1\n")
                failed_jobs = []
                for _ in range(3):
                    submitted = await ctrl.submit("subfinder", "example.com", {})
                    failed_jobs.append(ctrl.jobs[submitted["id"]])
                    await failed_jobs[-1].task
                for job in failed_jobs[:2]:
                    self.assertEqual(job.state, "failed")
                    self.assertEqual(job.attempts, 3)
                self.assertEqual(ctrl.failures[("subfinder", "example.com", "rate_limit")], 3)
                self.assertEqual(failed_jobs[-1].state, "quarantined")
                with self.assertRaises(Rejected):
                    await ctrl.submit("subfinder", "example.com", {})
                binary.write_text("#!/bin/sh\necho fixed.example.com\n")
                fixed = await ctrl.fix(failed_jobs[-1].id)
                await ctrl.jobs[fixed["id"]].task
                self.assertEqual(ctrl.jobs[fixed["id"]].state, "succeeded")

    async def test_request_empty_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            socket = Path(directory) / "empty.sock"
            async def close(reader, writer):
                await reader.readline()
                writer.close()
                await writer.wait_closed()
            server = await asyncio.start_unix_server(close, path=str(socket))
            try:
                with self.assertRaises(ConnectionError):
                    await request(socket, {"cmd": "status"})
            finally:
                server.close()
                await server.wait_closed()

    async def test_request_partial_reply(self):
        with tempfile.TemporaryDirectory() as directory:
            socket = Path(directory) / "partial.sock"
            async def close(reader, writer):
                await reader.readline()
                writer.write(b'{"ok": true')
                await writer.drain()
                writer.close()
                await writer.wait_closed()
            server = await asyncio.start_unix_server(close, path=str(socket))
            try:
                with self.assertRaises(ConnectionError):
                    await request(socket, {"cmd": "status"})
            finally:
                server.close()
                await server.wait_closed()

    async def test_daemon_client_ipc(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            scope = folder / "scope.txt"
            socket = folder / "warden.sock"
            scope.write_text("example.com\n")
            task = asyncio.create_task(serve(socket, scope, False, 2, 5))
            for _ in range(50):
                if socket.exists():
                    break
                await asyncio.sleep(0.01)
            try:
                status = await request(socket, {"cmd": "status"})
                self.assertTrue(status["ok"])
                self.assertFalse(status["result"]["authorized"])
                self.assertEqual(socket.stat().st_mode & 0o777, 0o600)
                self.assertEqual(len(status["result"]["scope_warnings"]), 1)
                blocked = await request(socket, {"cmd": "run", "tool": "subfinder", "target": "example.com"})
                self.assertFalse(blocked["ok"])
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_failure_isolated_and_save_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\necho found.example.com\nexit 7\n")
            binary.chmod(0o755)
            db_path = Path(directory) / "saved.sqlite"
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                first = await ctrl.submit("subfinder", "example.com", {})
                await ctrl.jobs[first["id"]].task
                self.assertEqual(ctrl.jobs[first["id"]].state, "failed")
                self.assertEqual(ctrl.jobs[first["id"]].candidates, 1)
                self.assertFalse(db_path.exists())
                binary.write_text("#!/bin/sh\necho second.example.com\n")
                second = await ctrl.submit("subfinder", "example.com", {})
                await ctrl.jobs[second["id"]].task
                self.assertEqual(ctrl.jobs[second["id"]].state, "succeeded")
            ctrl.save(str(db_path))
            with self.assertRaises(Rejected):
                ctrl.save(str(db_path))
            with closing(sqlite3.connect(db_path)) as db:
                self.assertEqual(db.execute("select count(*) from jobs").fetchone()[0], 2)
                self.assertEqual(db.execute("select count(*) from candidates").fetchone()[0], 2)

    async def test_gate_and_out_of_scope(self):
        ctrl = Controller(Scope(["example.com"]), False)
        with self.assertRaises(Rejected):
            await ctrl.submit("subfinder", "example.com", {})
        ctrl.authorized = True
        with self.assertRaises(Rejected):
            await ctrl.submit("subfinder", "evil.example.com", {})
        self.assertEqual(len(ctrl.jobs), 0)

    async def test_bbot_attach_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.ndjson"
            path.write_text('{"type":"DNS_NAME","data":"a.example.com"}\n')
            ctrl = Controller(Scope(["*.example.com"]), True)
            job = await ctrl.attach_bbot(str(path), "a.example.com")
            await asyncio.sleep(0.6)
            self.assertEqual(path.read_text(), '{"type":"DNS_NAME","data":"a.example.com"}\n')
            self.assertEqual(ctrl.jobs[job["id"]].candidates, 1)
            path.write_text("")
            await asyncio.sleep(0.6)
            path.write_text('{"type":"FINDING","data":{"url":"https://b.example.com/x"}}\n')
            await asyncio.sleep(0.6)
            self.assertEqual(ctrl.jobs[job["id"]].candidates, 2)
            await ctrl.kill(job["id"])

    async def test_generic_attach_uses_the_tools_own_adapter_parser(self):
        """attach() generalises attach_bbot to any registered adapter.

        A tool that is not launchable inside Warden today -- not installed,
        or deliberately guarded with a blocked_reason -- can still have its
        externally produced output attached and parsed through the exact
        same adapter its own subprocess output would use.
        """
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.txt"
            path.write_text("new.example.com\n")
            ctrl = Controller(Scope(["*.example.com"]), True)
            job = await ctrl.attach("subfinder", str(path), "a.example.com")
            self.assertEqual(ctrl.jobs[job["id"]].tool, "subfinder")
            await asyncio.sleep(0.6)
            self.assertEqual(ctrl.jobs[job["id"]].candidates, 1)
            await ctrl.kill(job["id"])

    async def test_generic_attach_works_for_a_blocked_reason_tool(self):
        """The whole point: kiterunner/smuggler/cloud_enum cannot launch inside
        Warden, but their externally produced output can still be attached."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.txt"
            path.write_text("https://api.example.com/v1\n")
            ctrl = Controller(Scope(["*.example.com"]), True)
            job = await ctrl.attach("kiterunner", str(path), "api.example.com")
            await asyncio.sleep(0.6)
            self.assertEqual(ctrl.jobs[job["id"]].tool, "kiterunner")
            # The attached line is parsed into a real, scope-gated candidate --
            # a job that only carries the tool name proves nothing.
            self.assertEqual(ctrl.jobs[job["id"]].candidates, 1)
            self.assertEqual(ctrl.candidates[0]["value"], "https://api.example.com/v1")
            await ctrl.kill(job["id"])

    async def test_attach_reopen_events_keep_each_flows_name(self):
        """The generic command must not rename BBOT's historical event."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.ndjson"
            path.write_text('{"type":"DNS_NAME","data":"a.example.com"}\n')
            ctrl = Controller(Scope(["*.example.com"]), True)
            bbot = await ctrl.attach_bbot(str(path), "a.example.com")
            generic = await ctrl.attach("subfinder", str(path), "a.example.com")
            await asyncio.sleep(0.6)
            kinds = [event["kind"] for event in ctrl.events]
            self.assertIn("bbot_reopened", kinds)
            self.assertIn("attach_reopened", kinds)
            await ctrl.kill(bbot["id"])
            await ctrl.kill(generic["id"])

    async def test_generic_attach_rejects_an_unknown_tool_name(self):
        ctrl = Controller(Scope(["*.example.com"]), True)
        with self.assertRaises(Rejected):
            await ctrl.attach("not-a-real-tool", "/tmp/does-not-matter", "example.com")

    async def test_generic_attach_rejects_out_of_scope_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output.txt"
            path.write_text("x\n")
            ctrl = Controller(Scope(["example.com"]), True)
            with self.assertRaises(Rejected):
                await ctrl.attach("subfinder", str(path), "evil.example.net")

    async def test_bbot_launch_primes_dependency_cache_before_warmup(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as data:
            binary = Path(directory) / "bbot"
            binary.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  --help) grep -q '\"ansible:community.general\": true' "
                "\"$HOME/.bbot/cache/depsinstaller/setup_status.json\" || exit 9; exit 0;;\n"
                "esac\n"
                "echo '{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}'\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            environment = {"PATH": directory + os.pathsep + os.environ["PATH"],
                           "XDG_DATA_HOME": data}
            with patch.dict(os.environ, environment):
                submitted = await ctrl.launch_bbot("example.com", timeout=0)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
            self.assertEqual(job.state, "succeeded", job.reason)
            self.assertEqual(job.candidates, 1)
            self.assertEqual(job.options["timeout"], 0)

    async def test_alterx_has_no_implicit_limit(self):
        ctrl = Controller(Scope(["example.com"]), True)
        _options, command = ctrl._prepare("alterx", "example.com", {})
        self.assertNotIn("-limit", command)
        _options, command = ctrl._prepare("alterx", "example.com", {"result_limit": 0})
        self.assertEqual(command[command.index("-limit") + 1], "0")

    def test_zero_depth_and_full_port_scan_are_unlimited(self):
        ctrl = Controller(Scope(["example.com"]), True)
        _options, command = ctrl._prepare("katana", "https://example.com/", {"depth": 0})
        self.assertEqual(command[command.index("-d") + 1], "2147483647")
        _options, command = ctrl._prepare("gospider", "https://example.com/", {"depth": 0})
        self.assertEqual(command[command.index("-d") + 1], "0")
        _options, command = ctrl._prepare("hakrawler", "https://example.com/", {"depth": 0})
        self.assertEqual(command[command.index("-d") + 1], "0")
        _options, command = ctrl._prepare("naabu", "example.com", {"top_ports": 0})
        self.assertEqual(command[command.index("-top-ports") + 1], "full")
        _options, command = ctrl._prepare("naabu", "example.com", {"ports": "1-65535"})
        self.assertEqual(command[command.index("-p") + 1], "1-65535")

    async def test_zero_timeout_and_stall_timeout_are_accepted_as_unlimited(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 0.3\necho www.example.com\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("subfinder", "example.com",
                                              {"timeout": 0, "stall_timeout": 0})
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 10)
            self.assertEqual(job.state, "succeeded", job.reason)
            self.assertEqual(job.options["timeout"], 0)
            self.assertEqual(job.options["stall_timeout"], 0)
            self.assertTrue(job.command)

    async def test_bbot_launch_passive_and_strict_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "bbot"
            binary.write_text("#!/bin/sh\necho '{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}'\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            with self.assertRaises(Rejected):
                await ctrl.launch_bbot("https://example.com/path")
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.launch_bbot("example.com")
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded")
            self.assertEqual(job.candidates, 1)
            self.assertIn("--strict-scope", job.command)
            self.assertIn("passive", job.command)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                active = await ctrl.launch_bbot("example.com", profile="active-http", rate=1)
                await ctrl.jobs[active["id"]].task
            active_command = ctrl.jobs[active["id"]].command
            self.assertIn("httpx", active_command)
            self.assertNotIn("web.http_rate_limit=1", active_command)
            self.assertIn("web.http_max_redirects=0", active_command)

    async def test_bbot_launch_keeps_raw_output_and_skips_keyless_modules(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as data:
            binary = Path(directory) / "bbot"
            binary.write_text(
                "#!/bin/sh\n"
                "name=; out=\n"
                "while [ $# -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    -n) name=\"$2\"; shift 2;;\n"
                "    -o) out=\"$2\"; shift 2;;\n"
                "    *) shift;;\n"
                "  esac\n"
                "done\n"
                "if [ -n \"$out\" ] && [ -n \"$name\" ]; then mkdir -p \"$out/$name\"; "
                "printf '{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}\\n' > \"$out/$name/output.json\"; fi\n"
                "printf '{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}\\n'\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            environment = {"PATH": directory + os.pathsep + os.environ["PATH"],
                           "XDG_DATA_HOME": data}
            with patch.dict(os.environ, environment):
                submitted = await ctrl.launch_bbot("example.com", keep_raw=True)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
            self.assertEqual(job.state, "succeeded")
            self.assertIn("-em", job.command)
            excluded = set(job.command[job.command.index("-em") + 1:])
            self.assertEqual(excluded, {"ipneighbor", "shodan_idb"})
            self.assertTrue(job.raw_output)
            raw = Path(job.raw_output)
            self.assertTrue(raw.is_file())
            self.assertTrue(raw.is_relative_to(Path(data) / "warden" / "bbot"))
            self.assertEqual(raw.read_text().count("DNS_NAME"), 1)
            self.assertEqual(submitted["raw_output"], job.raw_output)
            self.assertTrue(any(event["kind"] == "bbot_raw_kept" for event in ctrl.events))

    async def test_bbot_keep_raw_preserves_artifacts_when_output_json_is_missing(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as data:
            binary = Path(directory) / "bbot"
            binary.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in --help) exit 0;; esac\n"
                "name=; out=\n"
                "while [ $# -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    -n) name=\"$2\"; shift 2;;\n"
                "    -o) out=\"$2\"; shift 2;;\n"
                "    *) shift;;\n"
                "  esac\n"
                "done\n"
                "if [ -n \"$out\" ] && [ -n \"$name\" ]; then mkdir -p \"$out/$name\"; "
                "printf 'name: %s\\n' \"$name\" > \"$out/$name/preset.yml\"; fi\n"
                "exit 1\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            environment = {"PATH": directory + os.pathsep + os.environ["PATH"],
                           "XDG_DATA_HOME": data}
            with patch.dict(os.environ, environment):
                submitted = await ctrl.launch_bbot("example.com", keep_raw=True)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
            self.assertEqual(job.state, "failed")
            self.assertIsNone(job.raw_output)
            scan = Path(data) / "warden" / "bbot" / f"warden_{job.id}"
            self.assertTrue((scan / "preset.yml").is_file())
            kept = [event for event in ctrl.events if event["kind"] == "bbot_raw_kept"]
            self.assertEqual(len(kept), 1)
            self.assertEqual(kept[0]["path"], str(scan))
            self.assertTrue(kept[0]["output_missing"])
            self.assertGreater(kept[0]["bytes"], 0)

    async def test_bbot_keep_raw_removes_an_empty_scan_directory(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as data:
            binary = Path(directory) / "bbot"
            binary.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in --help) exit 0;; esac\n"
                "name=; out=\n"
                "while [ $# -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    -n) name=\"$2\"; shift 2;;\n"
                "    -o) out=\"$2\"; shift 2;;\n"
                "    *) shift;;\n"
                "  esac\n"
                "done\n"
                "if [ -n \"$out\" ] && [ -n \"$name\" ]; then mkdir -p \"$out/$name\"; fi\n"
                "exit 0\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            environment = {"PATH": directory + os.pathsep + os.environ["PATH"],
                           "XDG_DATA_HOME": data}
            with patch.dict(os.environ, environment):
                submitted = await ctrl.launch_bbot("example.com", keep_raw=True)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
            self.assertEqual(job.state, "succeeded")
            self.assertIsNone(job.raw_output)
            scan = Path(data) / "warden" / "bbot" / f"warden_{job.id}"
            self.assertFalse(scan.exists())
            self.assertFalse(any(event["kind"] == "bbot_raw_kept" for event in ctrl.events))

    async def test_bbot_launch_does_not_keep_raw_output_by_default(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as data:
            binary = Path(directory) / "bbot"
            binary.write_text("#!/bin/sh\necho '{\"type\":\"DNS_NAME\",\"data\":\"example.com\"}'\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            environment = {"PATH": directory + os.pathsep + os.environ["PATH"],
                           "XDG_DATA_HOME": data}
            with patch.dict(os.environ, environment):
                submitted = await ctrl.launch_bbot("example.com", skip_keyless=False)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 30)
            self.assertEqual(job.state, "succeeded")
            self.assertNotIn("-em", job.command)
            self.assertIsNone(job.raw_output)
            self.assertFalse((Path(data) / "warden" / "bbot").exists())

    async def test_bbot_output_line_cap_stops_a_runaway_tool(self):
        """BBOT must share the total output cap and finish without retrying."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "bbot"
            binary.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = "--help" ]; then exit 0; fi\n'
                "i=0\n"
                "while [ $i -lt 500 ]; do "
                "printf '{\"type\":\"DNS_NAME\",\"data\":\"h%s.example.com\"}\\n' \"$i\"; "
                "i=$((i+1)); done\n"
                "sleep 30\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True,
                              max_candidates=5, max_output_lines=25)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.launch_bbot("example.com")
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 10)
            self.assertTrue(job.output_capped)
            self.assertTrue(job.view()["output_capped"])
            self.assertEqual(job.lines, 25)
            self.assertEqual(job.state, "succeeded")
            self.assertIn("output cap", job.reason)
            self.assertEqual(len(ctrl.candidates), 5)

    async def test_opt_in_monitor_diff(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            marker = Path(directory) / "seen"
            binary.write_text(f"#!/bin/sh\nif [ -e '{marker}' ]; then echo b.example.com; else touch '{marker}'; echo a.example.com; fi\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com", "*.example.com"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                monitor = await ctrl.monitor_start("subfinder", "example.com", {}, interval=1)
                for _ in range(30):
                    if any(e["kind"] == "monitor_diff" for e in ctrl.events):
                        break
                    await asyncio.sleep(0.1)
                stopped = await ctrl.monitor_stop(monitor["id"])
            self.assertEqual(stopped["state"], "stopped")
            diff = next(e for e in ctrl.events if e["kind"] == "monitor_diff")
            self.assertEqual(diff["added_count"], 1)
            self.assertEqual(diff["removed_count"], 1)

    async def test_dag_preflight_and_dependency_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nexit 1\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True)
            nodes = [
                {"id": "first", "tool": "subfinder", "target": "example.com", "options": {}, "after": []},
                {"id": "second", "tool": "subfinder", "target": "example.com", "options": {}, "after": ["first"]},
            ]
            with self.assertRaises(Rejected):
                await ctrl.run_dag([{**nodes[0], "target": "outside.test"}, nodes[1]])
            with self.assertRaises(Rejected):
                await ctrl.run_dag([{**nodes[0], "after": ["second"]}, nodes[1]])
            with self.assertRaises(Rejected):
                await ctrl.run_dag([{**nodes[0], "tool": "katana",
                                     "target": "https://outside.test/reset"}, nodes[1]])
            self.assertEqual(len(ctrl.jobs), 0)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.run_dag(nodes)
                run = ctrl.runs[submitted["id"]]
                await run["task"]
            self.assertEqual(run["state"], "partial")
            self.assertEqual(run["nodes"]["first"]["state"], "failed")
            self.assertEqual(run["nodes"]["second"]["state"], "blocked")
            self.assertEqual(len(ctrl.jobs), 1)

    async def test_nuclei_recipe_requires_reviewed_template_before_launch(self):
        ctrl = Controller(Scope(["example.com", "*.example.com"]), True)
        # Setup provisions a pinned default. When that is absent the recipe must
        # still refuse before launching anything rather than running bare.
        with patch("warden.environment.nuclei_templates_dir",
                   return_value=Path("/nonexistent-warden-nuclei-templates")):
            with self.assertRaises(Rejected):
                await ctrl.run_recipe("subdomain-nuclei", "example.com", {})
        self.assertEqual(ctrl.runs, {})
        self.assertEqual(ctrl.jobs, {})

    async def test_job_timeout_is_a_total_budget_not_per_attempt(self):
        """A retried tool must not receive the whole timeout again per attempt."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "whatweb"
            binary.write_text("#!/bin/sh\nsleep 5\nexit 0\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            ctrl.backoff_base = 0.01
            started = time.monotonic()
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("whatweb", "http://127.0.0.1/",
                                              {"timeout": 1, "attempt_timeout": 1})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            elapsed = time.monotonic() - started
            self.assertEqual(job.state, "failed")
            self.assertEqual(job.attempts, 1)
            self.assertLess(elapsed, 2.5)

    async def test_preparation_cannot_outlive_the_job_deadline(self):
        ctrl = Controller(Scope(["127.0.0.1/32"]), True)
        original = ctrl._prepare_target

        async def slow_prepare(*args, **kwargs):
            await asyncio.sleep(1.2)
            return await original(*args, **kwargs)

        ctrl._prepare_target = slow_prepare
        with self.assertRaisesRegex(Rejected, "preparation exceeded"):
            await ctrl.submit("whatweb", "http://127.0.0.1/", {"timeout": 1})
        self.assertEqual(ctrl.jobs, {})

    async def test_paused_job_expires_while_queued(self):
        ctrl = Controller(Scope(["127.0.0.1/32"]), True)
        await ctrl.pause()
        started = time.monotonic()
        submitted = await ctrl.submit("whatweb", "http://127.0.0.1/", {"timeout": 1})
        job = ctrl.jobs[submitted["id"]]
        await job.task
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertEqual(job.state, "failed")
        self.assertIn("deadline", job.reason)

    async def test_queue_wait_does_not_consume_the_job_timeout(self):
        """A job queued behind a full scheduler keeps its full execution budget."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\nsleep 1.2\necho www.example.com\n")
            binary.chmod(0o755)
            ctrl = Controller(Scope(["example.com"]), True, parallel=1)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                first = await ctrl.submit("subfinder", "example.com", {"timeout": 2})
                second = await ctrl.submit("subfinder", "example.com", {"timeout": 2})
                await asyncio.gather(ctrl.jobs[first["id"]].task,
                                     ctrl.jobs[second["id"]].task)
            self.assertEqual(ctrl.jobs[first["id"]].state, "succeeded")
            self.assertEqual(ctrl.jobs[second["id"]].state, "succeeded")

    async def test_attempt_timeout_cannot_exceed_the_job_timeout(self):
        ctrl = Controller(Scope(["127.0.0.1/32"]), True)
        with self.assertRaisesRegex(Rejected, "attempt timeout"):
            await ctrl.submit("whatweb", "http://127.0.0.1/",
                              {"timeout": 10, "attempt_timeout": 60})


class FieldRegressionTests(unittest.IsolatedAsyncioTestCase):
    def test_request_failure_markers_cover_tls_waf_graph_and_dns(self):
        from warden.core import request_failure_line

        self.assertTrue(request_failure_line("sslscan", "ERROR: Could not connect: Connection timed out"))
        self.assertTrue(request_failure_line("sslscan", "Unable to resolve host: no such host"))
        self.assertTrue(request_failure_line("wafw00f", "Site appears to be down"))
        self.assertTrue(request_failure_line("wafw00f", "HTTPS connection timed out"))
        self.assertTrue(request_failure_line(
            "graphw00f", "HTTPSConnectionPool(host='example.com', port=443): Max retries exceeded"))
        self.assertTrue(request_failure_line("dnsx", '{"host":"a.example.com","status_code":"REFUSED"}'))
        self.assertTrue(request_failure_line("dnsx", "[WRN] Failed to resolve guess.example.com"))
        self.assertFalse(request_failure_line(
            "dnsx", '{"host":"www.example.com","a":["192.0.2.1"],"status_code":"NOERROR"}'))
        self.assertFalse(request_failure_line("sslscan", "Accepted  TLSv1.3  256 bits  TLS_AES_256_GCM_SHA384"))

    def test_request_failure_markers_are_shared_with_failure_classifier(self):
        from warden.core import REQUEST_FAILURE_MARKERS
        from warden.health.taxonomy import REQUEST_FAILURE_PATTERNS, SIGNATURES

        self.assertIs(REQUEST_FAILURE_MARKERS, REQUEST_FAILURE_PATTERNS)
        for tool, pattern in REQUEST_FAILURE_PATTERNS.items():
            self.assertTrue(any(item is pattern for item, _cause in SIGNATURES[tool]), tool)
        self.assertTrue(any(item is REQUEST_FAILURE_PATTERNS["httpx"]
                            for item, _cause in SIGNATURES["httpx-waf"]))
        self.assertTrue(request_failure_line(
            "httpx-waf", "[DBG] Failed 'https://example.com/': context deadline exceeded"))

    def test_scan_commands_add_bounded_ffuf_naabu_and_dns_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            words = Path(directory) / "words.txt"
            words.write_text("admin\n", encoding="utf-8")
            ffuf = command_for("ffuf", "https://example.com/", {"wordlist": str(words)}, 5)
            self.assertEqual(ffuf[ffuf.index("-timeout") + 1], "5")
            self.assertEqual(ffuf[ffuf.index("-maxtime-job") + 1], "300")
            overridden = command_for("ffuf", "https://example.com/",
                                     {"wordlist": str(words), "native_timeout": 12}, 5)
            self.assertEqual(overridden.count("-timeout"), 1)
            self.assertEqual(overridden[overridden.index("-timeout") + 1], "12")
        naabu = command_for("naabu", "example.com", {}, 5)
        self.assertEqual(naabu[naabu.index("-retries") + 1], "0")
        self.assertEqual(naabu[naabu.index("-timeout") + 1], "1000")
        dnsx = command_for("dnsx", "example.com", {}, 5)
        self.assertEqual(dnsx[dnsx.index("-retry") + 1], "1")

    async def test_sslscan_exit_zero_with_transport_error_is_a_failed_network_job(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "sslscan"
            binary.write_text("#!/bin/sh\necho 'ERROR: Could not connect: Connection timed out' >&2\nexit 0\n")
            binary.chmod(0o755)
            controller = Controller(Scope(["example.com"]), True)
            try:
                with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}), \
                        patch("warden.routing.route_for", return_value="environment"):
                    submitted = await controller.submit("sslscan", "https://example.com", {})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                self.assertEqual(job.state, "failed")
                self.assertEqual(job.cause, "network")
                self.assertEqual(job.returncode, 1)
                self.assertGreater(job.request_failures, 0)
                self.assertEqual(
                    controller.failures.get(("sslscan", "example.com", "network")), 1)
            finally:
                await controller.close()

    async def _run_dnsx(self, script):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "dnsx"
            binary.write_text("#!/bin/sh\n" + script, encoding="utf-8")
            binary.chmod(0o755)
            resolvers = root / "resolvers.txt"
            resolvers.write_text("127.0.0.1\n", encoding="utf-8")
            controller = Controller(Scope(["example.com", "*.example.com"]), True,
                                    backoff_base=0.01)
            try:
                with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}), \
                        patch("warden.routing.route_for", return_value="environment"):
                    submitted = await controller.submit(
                        "dnsx", "example.com", {"resolvers": str(resolvers)})
                    job = controller.jobs[submitted["id"]]
                    await asyncio.wait_for(job.task, timeout=10)
                return (job, list(controller.candidates), dict(controller.failures),
                        [event for event in controller.events
                         if event.get("kind") == "dnsx_partial_failures"])
            finally:
                await controller.close()

    async def test_dnsx_tolerates_partial_resolver_failures_when_records_resolve(self):
        job, candidates, failures, partial = await self._run_dnsx(
            "echo '[WRN] 569 domains failed to resolve (consider increasing -retry or reducing -threads)' >&2\n"
            "echo '{\"host\":\"ok.example.com\",\"status_code\":\"NOERROR\",\"a\":[\"192.0.2.1\"]}'\n"
            "echo '{\"host\":\"bad.example.com\",\"status_code\":\"REFUSED\"}'\n"
            "exit 0\n")
        self.assertEqual(job.state, "succeeded")
        self.assertEqual(job.returncode, 0)
        self.assertEqual(job.valid_records, 1)
        self.assertEqual(job.candidates, 1)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(job.dropped_domains, 569)
        self.assertGreater(job.request_failures, 0)
        self.assertTrue(partial)
        self.assertEqual(failures, {})

    async def test_dnsx_keeps_a_batch_when_failures_are_a_minority(self):
        job, candidates, failures, partial = await self._run_dnsx(
            "i=0\n"
            "while [ $i -lt 25 ]; do\n"
            "  echo '{\"host\":\"n.example.com\",\"status_code\":\"NXDOMAIN\"}'\n"
            "  i=$((i+1))\n"
            "done\n"
            "echo '{\"host\":\"bad.example.com\",\"status_code\":\"REFUSED\"}'\n"
            "exit 0\n")
        self.assertEqual(job.state, "succeeded")
        self.assertEqual(job.candidates, 0)
        self.assertEqual(job.dnsx_answered, 25)
        self.assertEqual(job.dnsx_failed, 1)
        self.assertTrue(partial)
        self.assertEqual(failures, {})

    async def test_dnsx_dominant_failures_fail_and_count_one_finished_job(self):
        job, candidates, failures, partial = await self._run_dnsx(
            "echo '[WRN] 5 domains failed to resolve (consider increasing -retry or reducing -threads)' >&2\n"
            "echo '{\"host\":\"a.example.com\",\"status_code\":\"REFUSED\"}'\n"
            "echo '{\"host\":\"b.example.com\",\"status_code\":\"NXDOMAIN\"}'\n"
            "exit 0\n")
        self.assertEqual(job.state, "failed")
        self.assertEqual(job.cause, "network")
        self.assertEqual(job.returncode, 1)
        self.assertEqual(job.attempts, 3)
        self.assertFalse(partial)
        self.assertEqual(failures.get(("dnsx", "example.com", "network")), 1)

    async def test_ffuf_stops_early_after_repeated_request_errors_without_results(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "ffuf"
            binary.write_text(
                "#!/bin/sh\n"
                "i=0\n"
                "while [ $i -lt 100 ]; do\n"
                "  echo ':: Error: dial tcp: i/o timeout' >&2\n"
                "  i=$((i+1))\n"
                "  sleep 0.01\n"
                "done\n"
                "sleep 30\n")
            binary.chmod(0o755)
            words = root / "words.txt"
            words.write_text("admin\nlogin\n", encoding="utf-8")
            controller = Controller(Scope(["example.com"]), True)
            try:
                with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}), \
                        patch("warden.routing.route_for", return_value="environment"):
                    submitted = await controller.submit("ffuf", "https://example.com/",
                                                        {"wordlist": str(words)})
                    job = controller.jobs[submitted["id"]]
                    await asyncio.wait_for(job.task, timeout=10)
                self.assertEqual(job.state, "failed")
                self.assertTrue(job.failure_stopped)
                self.assertEqual(job.attempts, 1)
                self.assertGreaterEqual(job.request_failures, 25)
                self.assertTrue(any("stopped early" in line for line in job.stderr))
            finally:
                await controller.close()


if __name__ == "__main__":
    unittest.main()
