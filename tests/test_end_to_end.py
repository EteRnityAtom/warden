"""Exercise live IPC, DAG execution, TUI rendering and persisted results together."""

import asyncio
import csv
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

# The TUI is an optional runtime dependency; without it this module must skip
# rather than abort collection of the whole suite.
pytest.importorskip("textual")

from textual.widgets import DataTable

from warden.core import Controller, Job, Scope
from warden.daemon import request, serve
from warden.store.model import verify
from warden.tui import WardenApp


class EndToEndTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_ipc_dag_tui_export_and_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            socket = root / "warden.sock"
            scope = root / "scope.txt"
            scope.write_text("lab.invalid\n")
            binary = root / "subfinder"
            binary.write_text("#!/bin/sh\necho lab.invalid\n")
            binary.chmod(0o700)
            with patch.dict(os.environ, {"PATH": str(root) + os.pathsep + os.environ["PATH"]}):
                daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
                try:
                    for _ in range(100):
                        if socket.exists():
                            break
                        if daemon.done():
                            await daemon
                        await asyncio.sleep(0.02)
                    self.assertTrue(socket.exists())
                    nodes = [{"id": name, "tool": "subfinder", "target": "lab.invalid",
                              "options": {}, "after": deps}
                             for name, deps in (("first", []), ("next", ["first"]))]
                    run = await request(socket, {"cmd": "run-dag", "nodes": nodes})
                    self.assertTrue(run["ok"], run)
                    for _ in range(100):
                        result = await request(socket, {"cmd": "run-get", "run": run["result"]["id"]})
                        if result["result"]["state"] != "running":
                            break
                        await asyncio.sleep(0.02)
                    self.assertEqual(result["result"]["state"], "succeeded")
                    app = WardenApp(socket)
                    async with app.run_test() as pilot:
                        await pilot.pause()
                        await app.refresh_view()
                        self.assertEqual(app.query_one("#jobs", DataTable).row_count, 2)
                        self.assertFalse(app.query_one('#coverage').display)
                        app.action_toggle_coverage()
                        await app.workers.wait_for_complete()
                        await app.refresh_view()
                        self.assertEqual(app.query_one("#coverage", DataTable).row_count, 263)
                    snapshot = root / "snapshot.sqlite"
                    saved = await request(socket, {"cmd": "save", "path": str(snapshot)})
                    self.assertTrue(saved["ok"], saved)
                    self.assertTrue(verify(str(snapshot))["ok"])
                    with sqlite3.connect(snapshot) as db:
                        self.assertEqual(db.execute("SELECT state FROM runs").fetchone()[0], "succeeded")
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 2)
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM candidates").fetchone()[0], 1)
                        self.assertEqual(db.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)
                    for format_name in ("ndjson", "csv", "markdown"):
                        path = root / ("export." + format_name)
                        response = await request(socket, {"cmd": "export", "path": str(path),
                                                          "format": format_name})
                        self.assertTrue(response["ok"], response)
                        content = path.read_text()
                        if format_name == "ndjson":
                            rows = [json.loads(line) for line in content.splitlines()]
                            self.assertEqual(rows[0]["value"], "lab.invalid")
                            self.assertFalse(rows[0]["verified"])
                        elif format_name == "csv":
                            rows = list(csv.DictReader(io.StringIO(content)))
                            self.assertEqual(rows[0]["verified"], "false")
                        else:
                            self.assertIn("lab.invalid", content)
                        duplicate = await request(socket, {"cmd": "export", "path": str(path),
                                                           "format": format_name})
                        self.assertFalse(duplicate["ok"])
                        self.assertEqual(path.read_text(), content)
                finally:
                    daemon.cancel()
                    await asyncio.gather(daemon, return_exceptions=True)
            self.assertFalse(socket.exists())

    async def test_shutdown_reaps_running_process_and_releases_scheduler(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "subfinder"
            binary.write_text("#!/bin/sh\necho lab.invalid\nsleep 30\n")
            binary.chmod(0o700)
            controller = Controller(Scope(["lab.invalid"]), True)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                result = await controller.submit("subfinder", "lab.invalid", {})
                job = controller.jobs[result["id"]]
                for _ in range(100):
                    if job.process is not None:
                        break
                    await asyncio.sleep(0.01)
                self.assertIsNotNone(job.process)
                await controller.close()
            self.assertTrue(job.task.done())
            self.assertIsNotNone(job.process.returncode)
            self.assertEqual(controller.running_jobs, 0)
            self.assertEqual(controller.reserved_rate, 0)

    async def test_cleanup_failure_does_not_skip_other_private_files(self):
        class BrokenMeter:
            requests = 3

            async def close(self):
                raise OSError("fixture")

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret"
            path.write_text("secret")
            job = Job("cleanup", "subfinder", "127.0.0.1", [], state="succeeded")
            job.meter, job.secret_files = BrokenMeter(), [path]
            controller = Controller(Scope(["127.0.0.1"]), True)
            await controller._cleanup_job(job)
            self.assertFalse(path.exists())
            self.assertEqual(job.state, "failed")
            self.assertEqual(job.requests_sent, 3)
            self.assertIsNone(job.meter)
            self.assertTrue(any(event["kind"] == "resource_cleanup_failed" for event in controller.events))
