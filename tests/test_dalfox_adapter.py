"""dalfox's argv and exit codes follow the installed major version.

The adapter used to hard-code ``dalfox url --url <target>``, which the shipped
v2.13 build rejects with ``unknown flag: --url`` and exit 1 before any request is
made. These tests pin the per-major argv, the per-major exit codes, the flag
preflight and the discovery/validation deadline split.
"""

import asyncio
import os
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from warden.adapters.attack import SPECS
from warden.adapters.preflight import unsupported_flags
from warden.adapters.spec import SpecAdapter
from warden.core import Controller, Rejected, Scope
from warden.pipelines import VALIDATION_TAIL_SHARE, stage_deadline

TARGET = "http://127.0.0.1:8080/echo?q=1"

HELP_V2 = """Dalfox is a parameter analysis and XSS scanning tool.

Usage:
  dalfox url [target] [flags]

Flags:
      --proxy string    Send all requests through a proxy server.
      --skip-headless   Skip headless browser-based scanning (DOM XSS and inJS verification).
  -S, --silence         Only print PoC code and progress.
"""

HELP_V3 = """Dalfox is a parameter analysis and XSS scanning tool.

Usage:
  dalfox scan [targets]... [flags]

Flags:
      --proxy string    Send all requests through a proxy server.
  -S, --silence         Silence all logs except PoC output.
"""

SCRIPT = """#!/bin/sh
printf '%s\\n' "$@" >> "__LOG__"
if [ "$1" = "version" ] || [ "$1" = "--version" ]; then
  echo "Dalfox v__VERSION__"
  exit 0
fi
if [ "$2" = "--help" ]; then
  cat <<'HELP'
__HELP__
HELP
  exit 0
fi
for arg in "$@"; do
  if [ "$arg" = "--url" ]; then
    echo "Error: unknown flag: --url" >&2
    exit 1
  fi
done
printf '[POC][R][GET][inHTML-URL] %s\\n' "$2"
exit __EXIT__
"""


def fake_dalfox(directory: str, version: str, help_text: str, exit_code: int) -> tuple[Path, Path]:
    binary = Path(directory) / "dalfox"
    log = Path(directory) / "argv.log"
    binary.write_text(SCRIPT.replace("__LOG__", str(log))
                      .replace("__VERSION__", version)
                      .replace("__HELP__", help_text)
                      .replace("__EXIT__", str(exit_code)))
    binary.chmod(0o755)
    return binary, log


def dalfox_spec():
    return next(spec for spec in SPECS if spec.name == "dalfox")


class DalfoxVersionTests(unittest.IsolatedAsyncioTestCase):
    async def test_v2_runs_positional_url_and_parses_a_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            _binary, log = fake_dalfox(directory, "2.13.0", HELP_V2, 0)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", TARGET, {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded", job.reason)
            self.assertEqual([(c["kind"], c["value"]) for c in ctrl.candidates],
                             [("finding_candidate", TARGET)])
            argv = [line.strip() for line in log.read_text().splitlines()]
            self.assertIn("url", argv)
            self.assertNotIn("--url", argv)
            self.assertIn("--silence", argv)

    async def test_v3_uses_scan_and_treats_exit_one_as_findings(self):
        """v3 exits 1 when it reports a finding; that is a completed scan."""
        with tempfile.TemporaryDirectory() as directory:
            _binary, log = fake_dalfox(directory, "3.0.0", HELP_V3, 1)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", TARGET, {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded", job.reason)
            self.assertEqual([c["value"] for c in ctrl.candidates], [TARGET])
            self.assertIn("scan", [line.strip() for line in log.read_text().splitlines()])

    async def test_v2_skips_the_headless_step_only_when_asked(self):
        """The switch is opt-in: the default argv is what the adapter always sent."""
        with tempfile.TemporaryDirectory() as directory:
            _binary, log = fake_dalfox(directory, "2.13.0", HELP_V2, 0)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", TARGET, {"skip_headless": True})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded", job.reason)
            argv = [line.strip() for line in log.read_text().splitlines()]
            self.assertIn("--skip-headless", argv)

    async def test_v3_has_no_headless_switch_and_its_argv_does_not_grow_one(self):
        """v3 dropped --skip-headless; asking for it must not reach its argv."""
        with tempfile.TemporaryDirectory() as directory:
            _binary, log = fake_dalfox(directory, "3.0.0", HELP_V3, 1)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", TARGET, {"skip_headless": True})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertEqual(job.state, "succeeded", job.reason)
            argv = [line.strip() for line in log.read_text().splitlines()]
            self.assertNotIn("--skip-headless", argv)
            self.assertIn("scan", argv)

    async def test_v3_exit_two_is_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_dalfox(directory, "3.0.0", HELP_V3, 2)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                submitted = await ctrl.submit("dalfox", TARGET, {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            self.assertNotEqual(job.state, "succeeded")

    async def test_rejected_argv_is_refused_at_prepare_not_after_sixteen_jobs(self):
        """The v2.13 build rejects --url in help, so prepare must refuse it."""
        with tempfile.TemporaryDirectory() as directory:
            fake_dalfox(directory, "2.13.0", HELP_V2, 0)
            stale = replace(dalfox_spec(),
                            argv=lambda target, _o, _r: ["dalfox", "url", "--url", target,
                                                         "--silence"])
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                with self.assertRaises(Rejected) as caught:
                    SpecAdapter(stale).build_cmd(TARGET, {}, 5)
            self.assertIn("--url", str(caught.exception))
            self.assertIn("does not accept", str(caught.exception))


class PreflightTests(unittest.TestCase):
    def test_flags_the_installed_help_lists_are_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_dalfox(directory, "2.13.0", HELP_V2, 0)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(unsupported_flags(["dalfox", "url", TARGET, "--silence"]), [])

    def test_flags_missing_from_help_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_dalfox(directory, "2.13.0", HELP_V2, 0)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(
                    unsupported_flags(["dalfox", "url", "--url", TARGET, "--silence"]),
                    ["--url"])

    def test_unreadable_help_is_not_evidence(self):
        """A stub that prints findings for every call must not look like help."""
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "dalfox"
            binary.write_text("#!/bin/sh\nprintf '[POC][V][GET] http://x/?q=1\\n'\n")
            binary.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(unsupported_flags(["dalfox", "url", "--url", TARGET]), [])


class StageDeadlineWiringTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_discovery_stage_is_cut_before_the_validation_share(self):
        """The stage timeout is wired, not just computed: the job is killed."""
        from warden import pipelines

        with tempfile.TemporaryDirectory() as directory:
            slow = Path(directory) / "whatweb"
            slow.write_text("#!/bin/sh\nsleep 30\n")
            slow.chmod(0o755)
            ctrl = Controller(Scope(["127.0.0.1/32"]), True)
            spec = {"version": 1, "name": "share", "target": "http://127.0.0.1:8080/",
                    "params_only": False, "max_targets": 0, "max_jobs": 10, "timeout": 4,
                    "confirm_attack_repairs": True,
                    "nodes": [
                        {"id": "tech", "tool": "whatweb", "input": "target",
                         "output": "endpoint"},
                        {"id": "xss", "tool": "dalfox",
                         "input": {"from": ["tech"], "kind": "endpoint",
                                   "params_only": True},
                         "output": "finding_candidate", "on_upstream_failure": "skip"},
                    ]}
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                view = await pipelines.start(ctrl, spec)
                run = ctrl.runs[view["id"]]
                await asyncio.wait_for(run["task"], 20)
            self.assertIn(run["state"], {"failed", "partial"})
            self.assertIn("stage deadline share exhausted", run["nodes"]["tech"]["reason"])
            self.assertTrue(any(event["kind"] == "pipeline_stage_budget"
                                for event in ctrl.events))
            tech_job = ctrl.jobs[run["nodes"]["tech"]["jobs"][0]]
            self.assertNotEqual(tech_job.state, "succeeded")
            # The 30 s tool was stopped by the stage's slice (~2 s), not by the
            # run deadline: validation keeps the rest of the budget.
            self.assertLess(tech_job.ended - tech_job.started, 4)


class StageDeadlineTests(unittest.TestCase):
    def _run(self, states):
        return {"nodes": {key: {"state": value, "tool": key} for key, value in states.items()}}

    def _spec(self, deadline):
        return {"_deadline_at": deadline,
                "nodes": [{"id": "params", "tool": "arjun"},
                          {"id": "xss", "tool": "dalfox"},
                          {"id": "triage", "tool": "url-triage"}]}

    def test_no_deadline_means_no_bound(self):
        self.assertIsNone(stage_deadline(self._run({"xss": "queued"}), self._spec(None),
                                         {"id": "params", "tool": "arjun"}))

    def test_local_triage_is_never_bounded(self):
        deadline = time.monotonic() + 100
        self.assertIsNone(stage_deadline(self._run({"xss": "queued"}), self._spec(deadline),
                                         {"id": "triage", "tool": "url-triage"}))

    def test_discovery_keeps_a_tail_for_validation(self):
        deadline = time.monotonic() + 100
        run = self._run({"params": "queued", "xss": "queued", "triage": "queued"})
        boundary = stage_deadline(run, self._spec(deadline), {"id": "params", "tool": "arjun"})
        self.assertLess(boundary, deadline)
        self.assertAlmostEqual(deadline - boundary, 100 * VALIDATION_TAIL_SHARE, delta=2)

    def test_validation_gets_the_whole_remaining_budget(self):
        deadline = time.monotonic() + 100
        run = self._run({"params": "running", "xss": "queued", "triage": "queued"})
        self.assertEqual(stage_deadline(run, self._spec(deadline), {"id": "xss", "tool": "dalfox"}),
                         deadline)

    def test_discovery_takes_everything_once_validation_has_run(self):
        deadline = time.monotonic() + 100
        run = self._run({"params": "running", "xss": "succeeded", "triage": "succeeded"})
        self.assertEqual(stage_deadline(run, self._spec(deadline), {"id": "params", "tool": "arjun"}),
                         deadline)


if __name__ == "__main__":
    unittest.main()
