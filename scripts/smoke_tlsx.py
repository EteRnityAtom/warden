#!/usr/bin/env python3
"""Record tlsx's smoke card against a loopback TLS fixture.

The fixture serves a self-signed certificate on 127.0.0.1:443. tlsx needs an
HTTP(S) URL target, so the lab host is passed as a URL. A card is only written
when the run reports an in-scope asset for this build.

    python3 scripts/smoke_tlsx.py
"""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import CERO_SANS, _start_cero_lab

from warden.core import Controller, Scope
from warden.environment import configure_path


async def main() -> int:
    configure_path()
    host, stop = await _start_cero_lab()
    target = f"https://{host}:443"
    controller = Controller(Scope([host, *CERO_SANS]), True, parallel=1,
                            rate_cap=5, host_parallel=1)
    try:
        result = await controller.smoke("tlsx", target, {"timeout": 120}, "asset")
    finally:
        await controller.close()
        await stop()
    print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                      "compatible": result.get("compatible"),
                      "produced": result.get("produced_expected_output"),
                      "reason": result.get("reason"),
                      "output_tail": result.get("output_tail"),
                      "stderr_tail": result.get("stderr_tail"),
                      "target": target}, indent=2))
    return 0 if result.get("compatible") else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
