#!/usr/bin/env python3
"""Record dalfox's smoke card against the vulnerable loopback lab.

The lab (``scripts/lab_vuln.py``) serves ``/echo``, which writes the query
value back with no encoding.  This script starts that lab on a free port, runs
the real adapter through Warden's smoke path (so every request passes the
shared meter), and records the result.  A card is only written when dalfox
prints a ``[POC]`` line for this run, so the script never guesses.

    python3 scripts/smoke_dalfox.py
    python3 scripts/smoke_dalfox.py --page /render?q=hi
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from lab_vuln import serve

from warden.core import Controller, Scope
from warden.environment import configure_path


async def main(page: str) -> int:
    configure_path()
    server, port = serve()
    base = f"http://127.0.0.1:{port}"
    target = base + (page if page.startswith("/") else "/" + page)
    controller = Controller(Scope(["127.0.0.1"]), True, parallel=1,
                            rate_cap=5, host_parallel=1)
    try:
        result = await controller.smoke("dalfox", target, {"timeout": 600},
                                        "finding_candidate")
    finally:
        await controller.close()
        server.shutdown()
        server.server_close()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "requests_sent": result.get("requests_sent"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "target": target}, indent=2))
    return 0 if result.get("compatible") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Record dalfox's smoke card from the loopback lab.")
    parser.add_argument("--page", default="/echo?q=hi",
                        help="lab page to test (default: /echo?q=hi)")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(main(args.page)))
