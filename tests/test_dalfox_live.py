"""Executes the installed dalfox build, so both CLI majors are covered by runs.

``tests/test_dalfox_adapter.py`` fakes the binaries: it pins Warden's logic but
would keep passing if the real tools drifted again. This module needs a real
``dalfox`` on PATH (CI downloads v2.13.0 and v3.3.0 and sets
``WARDEN_DALFOX_MAJOR``), and asserts the subcommand and the tolerated exit
codes against what that build actually does.

Measured v2.13.0: ``dalfox url`` exits 0 whether it found something, found
nothing, or could not reach the target. Measured v3.3.0: ``dalfox scan`` exits 1
when it reported a finding, 0 when clean, and 2 on an error such as a refused
target.
"""

import asyncio
import os
import shutil
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from warden.adapters.attack import dalfox_major_version, dalfox_ok_codes
from warden.core import Controller, Scope

pytestmark = pytest.mark.skipif(shutil.which("dalfox") is None,
                                reason="dalfox is not installed")


class _Target(BaseHTTPRequestHandler):
    """``/?q=`` reflects the value; ``/plain`` answers without reflecting it.

    The query value is URL-decoded because dalfox confirms a POC by finding its
    payload in the response: echoing the percent-encoded request text back makes
    even a raw scan report nothing on a plainly injectable parameter.
    """

    protocol_version = "HTTP/1.1"

    def _reply(self) -> None:
        parts = urlsplit(self.path)
        value = parse_qs(parts.query, keep_blank_values=True).get("q", [""])[0]
        reflected = "" if parts.path == "/plain" else value
        body = (f"<html><body><h1>search</h1><div>{reflected}</div>"
                "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's spelling
        self._reply()

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._reply()

    def log_message(self, *_args) -> None:
        pass


def _serve() -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def _closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_installed_build_uses_its_own_argv_and_exit_codes():
    expected = os.environ.get("WARDEN_DALFOX_MAJOR")
    major = dalfox_major_version()
    assert major in (2, 3), f"dalfox reports an unhandled major: {major}"
    if expected:
        assert major == int(expected), f"dalfox on PATH is v{major}, CI pinned v{expected}"
    subcommand = "scan" if major >= 3 else "url"

    async def scenario():
        server, port = _serve()
        # A scenario makes only ~35 requests, but at the default 5 req/s each
        # one is spaced 200 ms and the scan waits on it: ~33 s per scenario
        # against ~2 s at this cap. Admission pacing is not what this test
        # checks, and the fixture is loopback, so the cap is raised here.
        ctrl = Controller(Scope(["127.0.0.1/32"]), True, rate_cap=200)
        try:
            # Passed to both majors on purpose: v2 must receive
            # --skip-headless (its headless step panics where no browser can be
            # allocated), and v3 - which dropped the switch - must keep exactly
            # the argv it had. Both cases are measured on the real binary.
            options = {"skip_headless": True}

            async def scan(target: str):
                submitted = await ctrl.submit("dalfox", target, options)
                job = ctrl.jobs[submitted["id"]]
                await asyncio.wait_for(job.task, 300)
                return job

            finding = await scan(f"http://127.0.0.1:{port}/?q=1")
            assert finding.state == "succeeded", finding.reason
            assert finding.command[1] == subcommand, finding.command
            # The option reached the job, so the per-major assertions below
            # measure the mapping rather than an option this test forgot.
            assert finding.options.get("skip_headless") is True, finding.options
            if major == 2:
                # The control must reach the real binary's argv, not only the
                # fake adapter's: this is the argv that triggered the crash.
                assert "--skip-headless" in finding.command, finding.command
            else:
                # v3 has no such switch; asking for it must not touch its argv.
                assert "--skip-headless" not in finding.command, finding.command
            # v3's finding exit code must be tolerated; v2's is 0.
            assert finding.returncode == (1 if major >= 3 else 0), (
                finding.returncode, list(finding.stderr)[-3:])
            hits = [item for item in ctrl.candidates
                    if item["kind"] == "finding_candidate"]
            assert hits, "the injected parameter produced no candidate"

            clean = await scan(f"http://127.0.0.1:{port}/plain?q=1")
            assert clean.state == "succeeded", clean.reason
            assert clean.returncode == 0
            assert len([item for item in ctrl.candidates
                        if item["kind"] == "finding_candidate"]) == len(hits)

            # Behind the meter the tool never sees the refused connection:
            # it is handed proxy answers, and v3 calls that a clean scan.
            # v2 is not measured here. Given proxy answers it starts its
            # headless verification and sometimes panics in chromedp (exit 2)
            # on a runner without Chrome, so its outcome says whether a
            # browser was allocatable, not whether the transport is sound.
            # Its refused-target code is measured on the binary below.
            if major >= 3:
                dead = await scan(f"http://127.0.0.1:{_closed_port()}/?q=1")
                assert dead.state == "succeeded" and dead.returncode == 0, (
                    dead.state, dead.reason, dead.cause, dead.returncode,
                    list(dead.stderr)[-3:])
        finally:
            await ctrl.close()
            server.shutdown()
            server.server_close()

    asyncio.run(scenario())


def test_installed_build_reports_an_unreachable_target_as_the_adapter_expects():
    """The error code the meter hides, measured on the binary itself.

    A job runs behind Warden's proxy, so a refused upstream arrives as a proxy
    answer and never as a connection error. v3 exits 2 only for a real runtime
    error, and Warden must not accept that as a completed scan.
    """
    major = dalfox_major_version()
    binary = shutil.which("dalfox")
    result = subprocess.run([binary, "scan" if major >= 3 else "url",
                             f"http://127.0.0.1:{_closed_port()}/?q=1", "--silence"],
                            capture_output=True, text=True, timeout=120, check=False)
    if major >= 3:
        assert result.returncode == 2, (result.returncode, result.stderr[-300:])
        assert result.returncode not in dalfox_ok_codes()
    else:
        # v2.13 reports a refused target as an empty, successful scan.
        assert result.returncode == 0, (result.returncode, result.stderr[-300:])
        assert result.returncode in dalfox_ok_codes()
