#!/usr/bin/env python3
"""Shared runner for the loopback smoke recorders.

Each recorder names one tool, the lab page it needs and the expected candidate
kind.  This module starts the right lab on a free port, runs the tool through
Warden's smoke path (so every request passes the shared meter), prints the
verdict and returns an exit code.  A card is only written when the tool
produced the expected output, so a recorder never guesses.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from lab_vuln import serve

from warden.core import Controller, Scope
from warden.environment import configure_path

Stop = Callable[[], Awaitable[None]]


async def _start_xss_lab() -> tuple[str, Stop]:
    """Start the context lab in its own process and read its address."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, str(ROOT / "labs" / "xss_lab.py"), "--port", "0",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    assert process.stdout is not None
    line = await asyncio.wait_for(process.stdout.readline(), 15)
    text = line.decode("utf-8", "replace").strip()
    prefix = "xss-lab: "
    if not text.startswith(prefix):
        process.kill()
        raise SystemExit(f"xss lab did not start: {text or 'no output'}")

    async def stop() -> None:
        process.terminate()
        await process.wait()

    return text[len(prefix):].rstrip("/"), stop


async def _start_vuln_lab() -> tuple[str, Stop]:
    """Start the injection lab in this process on a free port."""
    server, port = serve()

    async def stop() -> None:
        server.shutdown()
        server.server_close()

    return f"http://127.0.0.1:{port}", stop


LABS = {"xss": _start_xss_lab, "vuln": _start_vuln_lab}


async def record(tool: str, page: str, expected_kind: str,
                 options: dict | None = None, lab: str = "vuln") -> int:
    configure_path()
    base, stop = await LABS[lab]()
    target = base + (page if page.startswith("/") else "/" + page)
    controller = Controller(Scope(["127.0.0.1"]), True, parallel=1,
                            rate_cap=5, host_parallel=1)
    try:
        result = await controller.smoke(tool, target, options or {}, expected_kind)
    finally:
        await controller.close()
        await stop()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "requests_sent": result.get("requests_sent"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "target": target}, indent=2))
    return 0 if result.get("compatible") else 1


def main(tool: str, default_page: str, expected_kind: str,
         options: dict | None = None, lab: str = "vuln") -> None:
    """Parse ``--page`` and record one tool's card."""
    parser = argparse.ArgumentParser(
        description=f"Record {tool}'s smoke card from the loopback lab.")
    parser.add_argument("--page", default=default_page,
                        help=f"lab page to test (default: {default_page})")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(record(tool, args.page, expected_kind, options, lab)))
