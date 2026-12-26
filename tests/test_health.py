"""Self-heal contracts: taxonomy, remediation policy, supervision."""

import asyncio
import time
import unittest

import psutil

from warden.core import Controller, Job, Rejected, Scope
from warden.health import remediate
from warden.health.supervisor import Supervisor, health_report
from warden.health.taxonomy import REMEDIATIONS, classify, diagnose


class TaxonomyTests(unittest.TestCase):
    def test_classification_prefers_the_most_specific_cause(self):
        self.assertEqual(classify(127, []), "missing")
        self.assertEqual(classify(1, ["bash: subfinder: command not found"]), "missing")
        self.assertEqual(classify(1, ["429 Too Many Requests"]), "rate_limit")
        self.assertEqual(classify(1, ["403 from Cloudflare"]), "waf")
        self.assertEqual(classify(1, ["connection refused"]), "network")
        self.assertEqual(classify(1, ["NXDOMAIN"]), "network")
        self.assertEqual(classify(-1, ["stalled: no output"]), "stall")
        self.assertEqual(classify(-1, ["wall clock timeout"]), "timeout")
        self.assertEqual(classify(1, ["401 unauthorized"]), "auth")
        self.assertEqual(classify(1, ["out of memory"]), "resource")
        self.assertEqual(classify(1, ["invalid target"]), "bad_input")
        self.assertEqual(classify(2, ["segmentation fault"]), "crash")

    def test_every_cause_has_a_remediation(self):
        causes = {classify(127, []), classify(1, ["429"]), classify(1, ["403"]),
                  classify(1, ["connection refused"]), classify(-1, ["stalled"]),
                  classify(1, ["401"]), classify(1, ["invalid input"]),
                  classify(1, ["out of memory"]), classify(2, []), classify(-1, ["wall clock timeout"])}
        self.assertTrue(causes <= set(REMEDIATIONS))

    def test_diagnosis_is_re_checkable(self):
        self.assertEqual(diagnose(-1, ["stalled: no output within configured interval"]),
                         "stalled with no output")
        self.assertEqual(diagnose(7, []), "tool exited with code 7")
        self.assertIn("rate", diagnose(1, ["429 rate limit"]))
        self.assertIn("WAF", diagnose(1, ["403 Cloudflare"]))


class RemediationTests(unittest.TestCase):
    def test_backoff_doubles_and_rejects_invalid_attempts(self):
        self.assertEqual([remediate.backoff(1.0, n) for n in (1, 2, 3)], [1.0, 2.0, 4.0])
        self.assertEqual(remediate.backoff(0.5, 4), 4.0)
        with self.assertRaises(ValueError):
            remediate.backoff(1.0, 0)

    def test_state_changing_requests_are_never_retried(self):
        self.assertTrue(remediate.retryable("subfinder", {}, "rate_limit"))
        self.assertTrue(remediate.retryable("ffuf", {"verb": "GET"}, "network"))
        self.assertFalse(remediate.retryable("ffuf", {"verb": "POST"}, "network"))
        self.assertFalse(remediate.retryable("nuclei", {}, "rate_limit"))
        self.assertFalse(remediate.retryable("subfinder", {}, "bad_input"))

    def test_circuit_opens_only_for_the_failing_tool_and_host(self):
        failures = {("subfinder", "example.com", "crash"): 3}
        self.assertTrue(remediate.circuit_open(failures, "subfinder", "example.com"))
        self.assertFalse(remediate.circuit_open(failures, "httpx", "example.com"))
        self.assertFalse(remediate.circuit_open(failures, "subfinder", "other.test"))
        self.assertFalse(remediate.circuit_open(
            {("subfinder", "example.com", "crash"): 2}, "subfinder", "example.com"))
        self.assertEqual(remediate.halve_rate(5), 2)
        self.assertEqual(remediate.halve_rate(1), 1)
        self.assertEqual(remediate.thread_flag("nuclei"), "-c")
        self.assertIsNone(remediate.thread_flag("subfinder"))


class NativeCircuitTests(unittest.TestCase):
    def test_circuit_state_blocks_new_jobs_in_native_mode_too(self):
        async def scenario():
            controller = Controller(Scope(["example.com"]), True, native_mode=True)
            try:
                controller.failures[("whatweb", "example.com", "network")] = 3
                with self.assertRaisesRegex(Rejected, "circuit is open"):
                    await controller.submit("whatweb", "https://example.com/", {})
            finally:
                await controller.close()

        asyncio.run(scenario())

    def test_batched_httpx_failure_quarantines_the_failing_host_not_first_url(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        async def scenario():
            with tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / "httpx"
                binary.write_text(
                    "#!/bin/sh\n"
                    "cat >/dev/null\n"
                    "printf \"[dbg] failed request 'https://demo.vflyorions.in/': "
                    "context deadline exceeded\\n\" >&2\n"
                    "exit 0\n", encoding="utf-8")
                binary.chmod(0o700)
                controller = Controller(Scope(["vflyorions.in", "*.vflyorions.in"]),
                                       True, native_mode=True, backoff_base=0.01)
                try:
                    batch = ["https://ciproject.vflyorions.in/",
                             "https://demo.vflyorions.in/"]
                    with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                        jobs = []
                        for _ in range(3):
                            submitted = await controller.submit(
                                "httpx", batch[0], {}, stdin_values=batch)
                            job = controller.jobs[submitted["id"]]
                            jobs.append(job)
                            await job.task
                    self.assertEqual(controller.failures,
                                     {("httpx", "demo.vflyorions.in", "network"): 3})
                    self.assertEqual([job.state for job in jobs],
                                     ["failed", "failed", "quarantined"])
                    self.assertEqual(jobs[-1].failed_hosts, {"demo.vflyorions.in"})
                    self.assertEqual(jobs[-1].view()["failed_hosts"],
                                     ["demo.vflyorions.in"])
                    opened = [event["host"] for event in controller.events
                              if event["kind"] == "circuit_open"]
                    self.assertEqual(opened, ["demo.vflyorions.in"])
                    report = health_report(controller)
                    failed = [row for row in report["failed_jobs"]
                              if row["state"] == "quarantined"][0]
                    self.assertEqual(failed["target"], batch[0])
                    self.assertEqual(failed["targets"], batch)
                    self.assertEqual(failed["failed_hosts"], ["demo.vflyorions.in"])
                    with self.assertRaisesRegex(Rejected, "circuit is open for demo.vflyorions.in"):
                        await controller.submit("httpx", "https://demo.vflyorions.in/", {})
                finally:
                    await controller.close()

        asyncio.run(scenario())

    def test_batched_submit_checks_circuit_for_every_target(self):
        async def scenario():
            controller = Controller(Scope(["127.0.0.0/24"]), True, native_mode=True)
            try:
                controller.failures[("httpx", "127.0.0.2", "network")] = 3
                with self.assertRaisesRegex(Rejected, "circuit is open for 127.0.0.2"):
                    await controller.submit(
                        "httpx", "http://127.0.0.1/", {},
                        stdin_values=["http://127.0.0.1/", "http://127.0.0.2:8080/"])
                self.assertEqual(controller.jobs, {})
            finally:
                await controller.close()

        asyncio.run(scenario())

    def test_fix_relaunches_quarantined_batch_with_all_original_targets(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        async def scenario():
            with tempfile.TemporaryDirectory() as directory:
                binary = Path(directory) / "httpx"
                binary.write_text(
                    "#!/bin/sh\n"
                    "cat >/dev/null\n"
                    "printf \"[dbg] failed request 'https://demo.vflyorions.in/': "
                    "context deadline exceeded\\n\" >&2\n"
                    "exit 0\n", encoding="utf-8")
                binary.chmod(0o700)
                controller = Controller(Scope(["vflyorions.in", "*.vflyorions.in"]),
                                       True, native_mode=True, backoff_base=0.01)
                try:
                    batch = ["https://ciproject.vflyorions.in/",
                             "https://demo.vflyorions.in/"]
                    with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                        jobs = []
                        for _ in range(3):
                            submitted = await controller.submit(
                                "httpx", batch[0], {}, stdin_values=batch)
                            job = controller.jobs[submitted["id"]]
                            jobs.append(job)
                            await job.task
                        self.assertEqual(jobs[-1].state, "quarantined")
                        seen = Path(directory) / "seen.txt"
                        binary.write_text(
                            "#!/bin/sh\n"
                            f"cat > '{seen}'\n", encoding="utf-8")
                        binary.chmod(0o700)
                        fixed = await controller.fix(jobs[-1].id)
                        relaunched = controller.jobs[fixed["id"]]
                        self.assertEqual(fixed["batch_size"], 2)
                        self.assertEqual(relaunched.stdin_targets, batch)
                        await relaunched.task
                    self.assertEqual(relaunched.state, "succeeded", relaunched.reason)
                    self.assertEqual(seen.read_text(encoding="utf-8").splitlines(), batch)
                    self.assertEqual(controller.failures, {})
                finally:
                    await controller.close()

        asyncio.run(scenario())


class SupervisorTests(unittest.TestCase):
    def test_stall_detection_uses_the_newest_activity(self):
        supervisor = Supervisor(1)
        now = time.time()
        self.assertTrue(supervisor.stalled(now - 5, now - 5))
        self.assertFalse(supervisor.stalled(now, now - 50))
        self.assertFalse(supervisor.stalled(None, None))
        self.assertLessEqual(supervisor.interval(), 0.5)
        self.assertEqual(supervisor.next_timeout(), 2.0)
        unlimited = Supervisor(0)
        self.assertFalse(unlimited.stalled(now - 5000, now - 5000))
        self.assertEqual(unlimited.next_timeout(), 0.0)
        self.assertEqual(unlimited.interval(), 0.5)
        with self.assertRaises(ValueError):
            Supervisor(-1)

    def test_sampling_a_live_process_returns_cpu_and_rss(self):
        sample = Supervisor.sample(psutil.Process())
        self.assertIsNotNone(sample)
        rss, cpu = sample
        self.assertGreater(rss, 0)
        self.assertGreaterEqual(cpu, 0)

    def test_health_report_summarises_failures_and_circuits(self):
        controller = Controller(Scope(["example.com"]), True)
        job = Job("a", "subfinder", "example.com", [])
        job.state, job.cause, job.reason = "quarantined", "rate_limit", "rate limited"
        job.remediation = REMEDIATIONS["rate_limit"]
        controller.jobs[job.id] = job
        controller.failures[("subfinder", "example.com", "rate_limit")] = 3
        report = health_report(controller)
        self.assertEqual(report["quarantined"], 1)
        self.assertEqual(report["tool_health"][0]["tool"], "subfinder")
        self.assertEqual(report["tool_health"][0]["host"], "example.com")
        self.assertTrue(report["tool_health"][0]["circuit_open"])
        self.assertEqual(report["failed_jobs"][0]["job"], "a")
        self.assertIn("remediations", report)


if __name__ == "__main__":
    unittest.main()
