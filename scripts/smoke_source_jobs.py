#!/usr/bin/env python3
"""Exercise installed source scanners against generated, nonfunctional fixture credentials."""

import asyncio
import hashlib
import json
import secrets
import string
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.adapters.registry import _fingerprint, record_smoke
from warden.core import Controller, Scope
from warden.environment import configure_path


async def main():
    configure_path()
    with tempfile.TemporaryDirectory(prefix="warden-source-lab-") as directory:
        root = Path(directory)
        token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
        fixture = root / "credentials.env"
        fixture.write_text('GITHUB_TOKEN="' + token + '"\n')
        original = hashlib.sha256(fixture.read_bytes()).hexdigest()
        failed = 0
        for tool in sys.argv[1:] or ("gitleaks", "trufflehog"):
            fingerprint = await asyncio.to_thread(_fingerprint, tool)
            controller = Controller(Scope(["127.0.0.1"]), True)
            result = await controller.submit_source(tool, str(root), str(root), timeout=45)
            job = controller.jobs[result["id"]]
            await job.task
            leaked = token in json.dumps({"events": list(controller.events), "candidates": controller.candidates})
            unchanged = hashlib.sha256(fixture.read_bytes()).hexdigest() == original
            cleanup = not Path(job.command[2]).exists()
            passed = job.state == "succeeded" and job.candidates > 0 and not leaked and unchanged and cleanup
            from warden.environment import data_root
            record_smoke(data_root() / "smoke.json", [{"tool": tool, "state": job.state,
                "execution_fingerprint": fingerprint,
                "compatible": passed, "produced_expected_output": job.candidates > 0,
                "expected_kind": "finding_candidate", "meter_required": False}])
            print(json.dumps({"tool": tool, "state": job.state, "candidates": job.candidates,
                              "secret_leaked": leaked, "source_unchanged": unchanged,
                              "snapshot_cleaned": cleanup, "passed": passed, "reason": job.reason}), flush=True)
            failed += not passed
            await controller.close()
        return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
