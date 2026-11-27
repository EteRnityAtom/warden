"""Drop-in tool definitions must load strictly, in isolation, and run for real."""

from __future__ import annotations

import os
import tempfile
import unittest
import warnings
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from warden.adapters import plugins, registry
from warden.adapters.spec import ToolSpec
from warden.core import TOOLS, Controller, Scope

VALID = '''
from warden.adapters.base import ParsedLine
from warden.adapters.spec import ToolSpec


def argv(target, options, rate_cap):
    return ["pluggable-tool"]


def parse(line):
    value = line.strip()
    return ParsedLine(value) if value else None


SPECS = (ToolSpec("pluggable", "pluggable-tool", argv, parse),)
'''


class PluginLoadTests(unittest.TestCase):
    def test_malformed_spec_fields_never_raise_during_validation(self):
        base = ToolSpec("valid", "tool", lambda target, options, cap: ["tool"], lambda line: None)
        for field, value in (("name", None), ("rate_unit", []), ("options", None),
                             ("options", "rate"), ("http", "yes"), ("proxy_flag", "-p bad"),
                             ("nonzero_ok", {True}), ("parse_target", 12), ("notes", 42)):
            with self.subTest(field=field, value=value):
                self.assertTrue(plugins.rejection(replace(base, **{field: value}), set()))

    def test_system_exit_plugin_does_not_exit_the_process(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "exit.py").write_text("raise SystemExit(1)\n")
            with warnings.catch_warnings(record=True):
                specs, _loaded, problems = plugins.load([Path(directory)])
        self.assertEqual(specs, ())
        self.assertIn("SystemExit", problems[0]["reason"])

    def test_valid_plugin_loads_as_a_spec(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "pluggable.py").write_text(VALID, encoding="utf-8")
            specs, loaded, problems = plugins.load([Path(directory)])
        self.assertEqual([spec.name for spec in specs], ["pluggable"])
        self.assertEqual(problems, [])
        self.assertEqual(loaded[0]["binary"], "pluggable-tool")

    def test_plugin_cannot_shadow_a_builtin_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "shadow.py").write_text(
                VALID.replace('"pluggable"', '"nmap"'), encoding="utf-8")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                specs, _loaded, problems = plugins.load([Path(directory)], {"nmap"})
        self.assertEqual(specs, ())
        self.assertIn("already registered", problems[0]["reason"])
        self.assertTrue(caught)

    def test_broken_plugin_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "broken.py").write_text("raise RuntimeError('boom')\n",
                                                       encoding="utf-8")
            (Path(directory) / "pluggable.py").write_text(VALID, encoding="utf-8")
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                specs, _loaded, problems = plugins.load([Path(directory)])
        self.assertEqual([spec.name for spec in specs], ["pluggable"])
        self.assertEqual([Path(row["path"]).name for row in problems], ["broken.py"])
        self.assertIn("boom", problems[0]["reason"])

    def test_missing_specs_export_is_reported_not_raised(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "empty.py").write_text("VALUE = 1\n", encoding="utf-8")
            with warnings.catch_warnings(record=True):
                warnings.simplefilter("always")
                specs, _loaded, problems = plugins.load([Path(directory)])
        self.assertEqual(specs, ())
        self.assertIn("does not export SPECS", problems[0]["reason"])

    def test_report_lists_directories_and_problems(self):
        report = registry.plugin_report()
        self.assertTrue(report["directories"])
        self.assertIsInstance(report["loaded"], list)
        self.assertIsInstance(report["problems"], list)


class PluginRunTests(unittest.IsolatedAsyncioTestCase):
    async def test_registered_plugin_runs_like_a_builtin_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "pluggable.py").write_text(VALID, encoding="utf-8")
            binary = Path(directory) / "pluggable-tool"
            binary.write_text("#!/bin/sh\necho 127.0.0.1\n", encoding="utf-8")
            binary.chmod(0o755)
            spec = plugins.load([Path(directory)])[0][0]
            registry.register(spec)
            try:
                controller = Controller(Scope(["127.0.0.1/32"]), True)
                with patch.dict(os.environ,
                                {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("pluggable", "127.0.0.1", {})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                self.assertEqual(job.state, "succeeded")
                self.assertEqual([(row["kind"], row["value"])
                                  for row in controller.candidates],
                                 [("asset", "127.0.0.1")])
            finally:
                registry.ADAPTERS.pop("pluggable", None)
                registry.SPEC_BY_NAME.pop("pluggable", None)
                TOOLS.discard("pluggable")

    async def test_duplicate_registration_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "pluggable.py").write_text(VALID, encoding="utf-8")
            spec = plugins.load([Path(directory)])[0][0]
            registry.register(spec)
            try:
                with self.assertRaises(ValueError):
                    registry.register(spec)
            finally:
                registry.ADAPTERS.pop("pluggable", None)
                registry.SPEC_BY_NAME.pop("pluggable", None)
                TOOLS.discard("pluggable")
