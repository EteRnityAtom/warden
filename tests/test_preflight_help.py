"""Preflight reads a tool's advanced help too, and respects suppressed switches.

sqlmap documents ``--smart`` only in ``-hh``; commix declares ``--ignore-stdin``
with ``help=SUPPRESS``. Neither is drift, so neither may reject a real job.
"""

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from warden.adapters.attack import SPECS
from warden.adapters.preflight import unsupported_flags
from warden.adapters.spec import SpecAdapter
from warden.core import Rejected

BASIC_HELP = """Usage: sqlmap.py [options]

Options:
    --batch             Never ask for user input, use the default behaviour.
    --level=LEVEL       Level of tests to perform (1-5, default 1).
    --risk=RISK         Risk of tests to perform (1-3, default 1).
    --flush-session     Flush session files for current target.
"""

ADVANCED_HELP = BASIC_HELP + """
    --smart             Perform thorough tests only if positive heuristic(s).
"""

SCRIPT = """#!/bin/sh
case "$1" in
  --help) printf '%s' '__BASIC__' ;;
  -hh) printf '%s' '__ADVANCED__' ;;
esac
exit 0
"""


def fake_sqlmap(directory: str, basic: str = BASIC_HELP) -> Path:
    binary = Path(directory) / "sqlmap"
    binary.write_text(SCRIPT.replace("__BASIC__", basic).replace("__ADVANCED__", ADVANCED_HELP))
    binary.chmod(0o755)
    return binary


def sqlmap_spec():
    return next(spec for spec in SPECS if spec.name == "sqlmap")


def commix_spec():
    return next(spec for spec in SPECS if spec.name == "commix")


class TieredHelpTests(unittest.TestCase):
    def test_advanced_help_only_switch_is_rejected_without_its_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_sqlmap(directory)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(unsupported_flags(["sqlmap", "--batch", "--smart"]),
                                 ["--smart"])

    def test_advanced_help_probe_lists_the_switch(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_sqlmap(directory)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(
                    unsupported_flags(["sqlmap", "--batch", "--smart"], ("-hh",)), [])

    def test_build_cmd_uses_the_probe_declared_by_the_spec(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_sqlmap(directory)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                command = SpecAdapter(sqlmap_spec()).build_cmd(
                    "http://127.0.0.1:8080/?q=1", {}, 5)
            self.assertIn("--batch", command)
            self.assertIn("--flush-session", command)

    def test_build_cmd_still_refuses_a_switch_no_help_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_sqlmap(directory)
            stale = replace(sqlmap_spec(),
                            argv=lambda target, _o, _r: ["sqlmap", "-u", target,
                                                         "--batch", "--nope"])
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                with self.assertRaises(Rejected) as caught:
                    SpecAdapter(stale).build_cmd("http://127.0.0.1:8080/?q=1", {}, 5)
            self.assertIn("--nope", str(caught.exception))


class SuppressedSwitchTests(unittest.TestCase):
    def test_hidden_switch_is_not_reported_as_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_sqlmap(directory)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(
                    unsupported_flags(["sqlmap", "--batch", "--ignore-stdin"],
                                      hidden=frozenset({"--ignore-stdin"})), [])
                self.assertEqual(
                    unsupported_flags(["sqlmap", "--batch", "--ignore-stdin"]),
                    ["--ignore-stdin"])


class SpecWiringTests(unittest.TestCase):
    def test_the_four_scanners_verify_their_flags(self):
        for name in ("sqlmap", "ghauri", "commix", "sstimap"):
            spec = next(spec for spec in SPECS if spec.name == name)
            self.assertTrue(spec.verify_flags, name)

    def test_only_the_specs_that_need_extra_help_have_it(self):
        self.assertEqual(sqlmap_spec().help_probes, ("-hh",))
        self.assertEqual(commix_spec().hidden_flags, frozenset({"--ignore-stdin"}))
        for spec in SPECS:
            if spec.name not in ("sqlmap", "commix"):
                self.assertEqual(spec.help_probes, (), spec.name)
                self.assertEqual(spec.hidden_flags, frozenset(), spec.name)
