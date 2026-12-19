"""Run amass in true passive mode and print the names it stored.

amass v4.2.0 parses ``-passive`` but never applies it, runs its active Reverse
DNS and DNS SRV sources, and has no ``db`` command.  The pinned v4.1.0 build
applies passive mode, which skips all DNS tasks, and stores findings only in
its graph database.  Its enum command prints no findings on stdout by design,
so this launcher runs the passive enumeration with a private, empty HOME, then
reads the names with ``amass db -names`` and writes them to stdout for Warden's
parser.  The temporary database is removed when the job ends.

A run that returns only the apex and www host is retried with a fresh database:
that is the signature of a transient crt.sh or provider failure, not a complete
passive result.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time

_PASSIVE_NOTICES = (
    "Passive mode does not generate output during the enumeration",
    "Obtain your list of FQDNs using the following command:",
    "amass db -names",
    "The enumeration has finished",
)
_ATTEMPTS = 3
_RETRY_DELAY = 2.0


def _target(argv: list[str]) -> str:
    for index, token in enumerate(argv):
        if token == "-d" and index + 1 < len(argv):
            return argv[index + 1]
        if token.startswith("-d="):
            return token[3:]
    return ""


def _informational(line: str) -> bool:
    stripped = line.strip()
    return not stripped or any(stripped.startswith(prefix) for prefix in _PASSIVE_NOTICES)


def _sparse(names: list[str], target: str) -> bool:
    """True when a run found no host beyond the apex and its www alias."""
    root = target.strip().rstrip(".").lower()
    allowed = {root, "www." + root}
    normalized = {name.strip().rstrip(".").lower() for name in names if name.strip()}
    return normalized <= allowed


def _collect_once(binary: str, argv: list[str], target: str) -> tuple[int, list[str], list[str], str]:
    with tempfile.TemporaryDirectory(prefix="warden-amass-") as home:
        env = dict(os.environ)
        env["HOME"] = home
        enum = subprocess.run([binary, *argv], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, env=env)
        if enum.returncode != 0:
            return enum.returncode, [], [], enum.stderr
        db = subprocess.run([binary, "db", "-names", "-d", target],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env)
        if db.returncode != 0:
            return db.returncode, [], [], db.stderr or enum.stderr
        extra = [line.rstrip() for line in enum.stdout.splitlines() if line.strip()]
        names = [line.strip() for line in db.stdout.splitlines() if line.strip()]
        stderr = enum.stderr
        return 0, names, extra, stderr


def run(argv: list[str]) -> int:
    binary = shutil.which("amass")
    if binary is None:
        print("amass: executable not found", file=sys.stderr)
        return 127
    if not argv or argv[0] != "enum":
        argv = ["enum", *argv]
    target = _target(argv)
    if not target:
        print("amass passive launcher: missing -d target", file=sys.stderr)
        return 2
    # Keep the launcher passive even if a native flag tries another mode.
    if "-passive" not in argv:
        argv = [*argv, "-passive"]
    names: list[str] = []
    extra: list[str] = []
    stderr = ""
    returncode = 0
    for attempt in range(_ATTEMPTS):
        returncode, found, extra_lines, error_text = _collect_once(binary, argv, target)
        if returncode != 0:
            stderr = error_text
            if attempt + 1 < _ATTEMPTS:
                time.sleep(_RETRY_DELAY)
                continue
            break
        names.extend(found)
        extra.extend(extra_lines)
        stderr = error_text
        if not _sparse(found, target) or attempt + 1 == _ATTEMPTS:
            break
        time.sleep(_RETRY_DELAY)
    if returncode != 0:
        if stderr:
            print(stderr, file=sys.stderr, end="")
        return returncode
    for line in dict.fromkeys(extra):
        print(line, flush=True)
    for line in stderr.splitlines():
        if not _informational(line):
            print(line, file=sys.stderr)
    for name in dict.fromkeys(names):
        print(name, flush=True)
    return 0


def main() -> int:
    return run(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
