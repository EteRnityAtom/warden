#!/usr/bin/env python3
"""Run the test suite, routing the Kali-only tests instead of skipping them.

The daemon refuses to start outside Kali WSL (``environment.require_kali_wsl``),
so the tests that drive a real daemon cannot pass on a GitHub Ubuntu runner.
They are not skipped: ``tests/kali_only.txt`` names them, this script deselects
them so everything else is a hard gate, and ``--kali-only`` runs exactly that
list where Kali is available.

    python3 scripts/pytest_gate.py               # all but the Kali-only set
    python3 scripts/pytest_gate.py --kali-only   # only the Kali-only set

A listed test that no longer collects fails the host gate, so a renamed test
cannot quietly leave the list and stop being guarded.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIST = ROOT / "tests" / "kali_only.txt"


def _entries() -> list[str]:
    if not LIST.is_file():
        raise SystemExit(f"missing {LIST}")
    lines = LIST.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def _collection_error(entries: list[str]) -> str | None:
    """Evidence that an entry no longer collects, else None.

    One collection pass for the whole list: pytest reports every node it cannot
    find and exits non-zero, so the message names the offender without running
    pytest once per entry.
    """
    done = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", *entries],
                          cwd=ROOT, capture_output=True, text=True)
    if done.returncode == 0:
        return None
    return (done.stdout + done.stderr).strip()


def _require_pytest() -> None:
    """Fail with the install command instead of pytest's import error."""
    checked = subprocess.run([sys.executable, "-m", "pytest", "--version"],
                             cwd=ROOT, capture_output=True, text=True)
    if checked.returncode == 0:
        return
    raise SystemExit(
        f"pytest is not installed for {sys.executable}.\n"
        "A source checkout gets it from `bash install.sh`, or install it here:\n"
        f"  {sys.executable} -m pip install -e '.[dev]'")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kali-only", action="store_true",
                        help="run only the tests that need a Kali daemon")
    arguments = parser.parse_args()

    _require_pytest()
    entries = _entries()
    if arguments.kali_only:
        # pytest itself fails if one of these is gone, so no separate check.
        print(f"kali job: {len(entries)} test(s) that need a real daemon")
        command = [sys.executable, "-m", "pytest", "-q", "-rs", *entries]
        return subprocess.run(command, cwd=ROOT).returncode

    problem = _collection_error(entries)
    if problem is not None:
        raise SystemExit("tests/kali_only.txt names tests that no longer collect:\n" + problem)

    print(f"host gate: everything except the {len(entries)} Kali-only test(s),")
    print("which the Kali job runs - deselected here, not skipped:")
    for node in entries:
        print(f"  {node}")
    command = [sys.executable, "-m", "pytest", "-q", "-rs"]
    for node in entries:
        command += ["--deselect", node]
    return subprocess.run(command, cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
