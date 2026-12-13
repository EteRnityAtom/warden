#!/usr/bin/env python3
"""Record xss-chrome's smoke card against the vulnerable loopback lab.

The lab (``labs/xss_lab.py``) prints one page per injection context on
127.0.0.1.  This script starts it on a free port, runs the real adapter through
Warden's smoke path (so the browser and canary fetch pass the shared meter),
and records the result.  A card is only written when a dialog carried the run
token, so the recorder never guesses from a bare reflection.

    python3 scripts/smoke_xss_chrome.py
    python3 scripts/smoke_xss_chrome.py --page /attr-dq?q=1
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from warden.core import Controller, Scope
from warden.environment import configure_path


async def lab_url() -> tuple[asyncio.subprocess.Process, str]:
    """Start the lab on an ephemeral port and return its process and URL."""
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
    return process, text[len(prefix):].rstrip("/")


async def main(page: str) -> int:
    configure_path()
    lab, base = await lab_url()
    target = base + (page if page.startswith("/") else "/" + page)
    controller = Controller(Scope(["127.0.0.1"]), True, parallel=1,
                            rate_cap=5, host_parallel=1)
    try:
        result = await controller.smoke(
            "xss-chrome", target,
            {"max_params": 2, "max_payloads": 40, "request_timeout": 30}, "finding_candidate")
    finally:
        await controller.close()
        lab.terminate()
        await lab.wait()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "requests_sent": result.get("requests_sent"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "target": target}, indent=2))
    return 0 if result.get("compatible") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Record xss-chrome's smoke card from the loopback lab.")
    parser.add_argument("--page", default="/js-sq?q=1",
                        help="lab page to test, for example /attr-dq?q=1 (default: /js-sq?q=1)")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(main(args.page)))
