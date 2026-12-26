import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.core import Controller, Scope
from warden.health.streams import records


class Chunks:
    def __init__(self, *chunks):
        self.chunks = iter(chunks)

    async def read(self, size):
        return next(self.chunks, b"")


class StreamTests(unittest.IsolatedAsyncioTestCase):
    async def test_ctfr_provider_errors_on_stdout_are_diagnosed_without_claiming_a_hit(self):
        with tempfile.TemporaryDirectory() as directory:
            # The ctfr adapter runs the Warden bridge through sys.executable.
            # Point that interpreter at a stub that prints the bridge's provider
            # failure line, so the stdout diagnosis contract is still tested.
            binary = Path(directory) / "python-ctfr-stub"
            binary.write_text("#!/bin/sh\necho '[X] Information not available!'\nexit 1\n")
            binary.chmod(0o700)
            controller = Controller(Scope(["lab.invalid"]), True)
            try:
                with patch("warden.adapters.extra.sys.executable", str(binary)):
                    submitted = await controller.submit("ctfr", "lab.invalid", {"timeout": 5})
                job = controller.jobs[submitted["id"]]
                await job.task
                assert job.state == "failed" and job.cause == "network"
                assert "provider" in job.reason and job.candidates == 0
                assert job.attempts == 1
            finally:
                await controller.close()

    async def test_carriage_return_progress_and_split_crlf_are_independent_records(self):
        stream = Chunks(b"1/3\r", b"\n2/3\r3/3\n", b"last")
        assert [row async for row in records(stream)] == [b"1/3", b"2/3", b"3/3", b"last"]

    async def test_oversize_record_is_dropped_once_then_recovers_at_delimiter(self):
        stream = Chunks(b"abcdef", b"ghijk", b"more\nvalid\r", b"\nend")
        assert [row async for row in records(stream, limit=5)] == [None, b"valid", b"end"]

    async def test_real_subprocess_cr_progress_does_not_wait_for_newline(self):
        process = await asyncio.create_subprocess_exec(
            "/bin/sh", "-c", "printf '1/2\\r'; sleep 0.2; printf '2/2\\r'",
            stdout=asyncio.subprocess.PIPE)
        updates = records(process.stdout)
        assert await asyncio.wait_for(anext(updates), 1) == b"1/2"
        assert await asyncio.wait_for(anext(updates), 1) == b"2/2"
        await process.wait()

    async def test_secretfinder_multiline_output_and_dropped_records_never_leak_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "secretfinder"
            binary.write_text("#!/bin/sh\nprintf 'private_key\\t->\\tfirst-secret-line\\nsecond-secret-line\\n'\n"
                              "printf 'diagnostic secret-value\\n' >&2\n")
            binary.chmod(0o700)
            controller = Controller(Scope(["127.0.0.1"]), True)
            try:
                with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("secretfinder", "http://127.0.0.1:9/app.js", {"timeout": 5})
                    job = controller.jobs[submitted["id"]]
                    await job.task
                exposed = json.dumps({"events": list(controller.events), "candidates": list(controller.candidates),
                                      "stderr": list(job.stderr)})
                for secret in ("first-secret-line", "second-secret-line", "diagnostic secret-value"):
                    assert secret not in exposed
            finally:
                await controller.close()
