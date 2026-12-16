import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import importlib.resources

from warden.core import Controller, Rejected, Scope
from warden.coverage import Coverage


class CoverageTests(unittest.TestCase):
    def test_duplicate_labels_have_distinct_numbers_and_save(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = root / "v32_index.md"
            index.write_text("H-10 | HIGH | lines 1-5 | First\nH-10 | HIGH | lines 7-EOF | Second\n")
            scope = Scope(["example.com"])
            coverage = Coverage(scope, index)
            self.assertEqual([item.number for item in coverage.categories], [1, 2])
            with self.assertRaises(Rejected):
                coverage.mark("example.com", 2, "verified")
            with self.assertRaises(Rejected):
                coverage.mark("example.com", 2, "candidate", 3)
            ctrl = Controller(scope, True, checklist_index=index)
            ctrl.coverage.mark("https://example.com/path", 2, "candidate", "tool lead")
            self.assertEqual(ctrl.coverage.view("example.com")["categories"][1]["status"],
                             "candidate")
            snapshot = root / "snapshot.sqlite"
            ctrl.save(str(snapshot))
            with closing(sqlite3.connect(snapshot)) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM categories").fetchone()[0], 2)
                self.assertEqual(db.execute("SELECT number,status FROM coverage").fetchone(), (2, "candidate"))

    def test_authorized_url_coverage_coalesces_to_host_and_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "v32_index.md"
            index.write_text(
                "H-10 | HIGH | lines 1-5 | SQL Injection — Full Testing Matrix\n")
            coverage = Coverage(Scope(["example.com"], enforce=False), index, limit=2)
            for host in ("a.example", "b.example", "c.example"):
                updates = coverage.observe(
                    "sqlmap", f"https://{host}/path?x=1", "job-1",
                    finding=True, authorized_resource=True)
                self.assertEqual(updates[0]["target"], host)
            self.assertEqual(
                set(coverage.records), {("b.example", 1), ("c.example", 1)})
            self.assertEqual(len(coverage.automatic), 2)
            self.assertEqual(coverage.resource_targets, set())
            self.assertEqual(coverage.records[("b.example", 1)]["status"], "candidate")

            same_host = Coverage(Scope(["example.com"], enforce=False), index, limit=2)
            for path in ("one", "two"):
                same_host.observe("sqlmap", f"https://a.example/{path}", "job-1",
                                  finding=True, authorized_resource=True)
            self.assertEqual(set(same_host.records), {("a.example", 1)})

    def test_authorized_out_of_scope_url_coverage_stays_viewable(self):
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "v32_index.md"
            index.write_text(
                "H-10 | HIGH | lines 1-5 | SQL Injection — Full Testing Matrix\n")
            coverage = Coverage(Scope(["example.com"]), index)
            coverage.observe("sqlmap", "https://outside.example/path", "job-1",
                             finding=True, authorized_resource=True)
            self.assertIn(("outside.example", 1), coverage.records)
            self.assertIn("outside.example", coverage.resource_targets)
            self.assertEqual(coverage.view("outside.example")["targets"], ["outside.example"])

    def test_authorized_resource_coverage_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            index = Path(directory) / "v32_index.md"
            index.write_text(
                "H-10 | HIGH | lines 1-5 | SQL Injection — Full Testing Matrix\n")
            coverage = Coverage(Scope(["example.com"]), index, limit=2)
            for resource in ("arn:a", "arn:b", "arn:c"):
                coverage.observe("sqlmap", resource, "job-1", finding=True,
                                 authorized_resource=True)
            self.assertEqual(len(coverage.resource_targets), 2)
            self.assertEqual(len(coverage.records), 2)
            self.assertIn("arn:c", coverage.resource_targets)
            self.assertIn(("arn:c", 1), coverage.records)

    def test_bundled_v32_index_is_complete(self):
        # Resolve the packaged file directly: checklist_index() honours
        # WARDEN_CHECKLIST_INDEX, so an override on the host would silently
        # point this assertion at a different checklist.
        index = Path(str(importlib.resources.files("warden").joinpath(
            "data/checklist_v32_index.md")))
        self.assertTrue(index.is_file(), index)
        self.assertEqual(len(Coverage(Scope(["example.com"]), index).categories), 263)


try:
    from warden.tui import WardenApp
except ImportError:
    WardenApp = None


@unittest.skipIf(WardenApp is None, "Textual optional dependency unavailable")
class TuiTests(unittest.IsolatedAsyncioTestCase):
    async def test_attach_ui_and_command_parser(self):
        self.assertEqual(WardenApp._parse_command("run subfinder example.com rate=2"),
                         {"cmd": "run", "tool": "subfinder", "target": "example.com", "options": {"rate": 2}})
        self.assertEqual(WardenApp._parse_command("export /tmp/results.ndjson ndjson"),
                         {"cmd": "export", "path": "/tmp/results.ndjson", "format": "ndjson"})
        self.assertEqual(
            WardenApp._parse_command("notify-enable /tmp/notify.yaml provider=ntfy external_approved=true"),
            {"cmd": "notify-enable", "config": "/tmp/notify.yaml", "external_approved": True,
             "provider": "ntfy"})
        self.assertEqual(WardenApp._parse_command("candidate-burp 1 approved=true"),
                         {"cmd": "candidate-burp", "index": 1, "approved": True})
        self.assertEqual(
            WardenApp._parse_command("run-trickest /tmp/binding.yaml example.com LAB-OPS-01 cloud_approved=true"),
            {"cmd": "run-trickest", "binding": "/tmp/binding.yaml", "seeds": ["example.com"],
             "client_signoff": "LAB-OPS-01", "cloud_approved": True})
        for command in ("notify-enable /tmp/notify.yaml",
                        "notify-enable /tmp/notify.yaml external_approved=false",
                        "candidate-burp 1", "candidate-burp 1 approved=false",
                        "run-trickest /tmp/binding.yaml example.com",
                        "run-trickest /tmp/binding.yaml example.com LAB-OPS-01"):
            with self.assertRaises(ValueError):
                WardenApp._parse_command(command)
        with tempfile.TemporaryDirectory() as directory:
            app = WardenApp(Path(directory) / "missing.sock")
            async with app.run_test() as pilot:
                await pilot.pause()
                self.assertIn("Daemon unavailable", str(app.query_one("#summary").render()))
