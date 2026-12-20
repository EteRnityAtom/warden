#!/usr/bin/env python3
"""Run the full test suite, or the Kali compatibility subset.

The daemon platform check accepts Linux, with WSL optional. The full suite
therefore runs in the normal Linux host gate. ``--kali-only`` still runs the
explicit list in ``tests/kali_only.txt`` inside the Kali container job.

    python3 scripts/pytest_gate.py               # full suite
    python3 scripts/pytest_gate.py --kali-only   # Kali compatibility subset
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
                        help="run only the tests listed for the Kali compatibility job")
    arguments = parser.parse_args()

    _require_pytest()
    if arguments.kali_only:
        entries = _entries()
        print(f"Kali compatibility job: {len(entries)} test(s)")
        command = [sys.executable, "-m", "pytest", "-q", "-rs", *entries]
        return subprocess.run(command, cwd=ROOT).returncode

    print("host gate: full suite")
    command = [sys.executable, "-m", "pytest", "-q", "-rs"]
    return subprocess.run(command, cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
