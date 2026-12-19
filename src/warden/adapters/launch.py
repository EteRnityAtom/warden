"""Command prefixes that let a tool's own progress reach Warden in time.

A Python tool that Warden starts from its shebang writes to a block-buffered
stdout when its output is a pipe rather than a terminal.  Its banner and chunk
progress can then sit in an 8 KiB buffer until the process exits.  A scan that
runs longer than the stall window looks silent and is killed, and the buffered
report dies with it.  arjun 2.2.7 on an unresponsive URL did exactly that: four
jobs made 103 chunk requests, wrote nothing Warden could see, and were killed at
600 s as "went quiet without a finding".

Prefixing the launcher with its own interpreter and ``-u`` makes every line
reach Warden as it is written.  The shebang decides: a pipx launcher keeps its
own interpreter flags (``-E``), and ``#!/usr/bin/env python`` is resolved to the
interpreter on PATH.  Warden's own one-line ``#!/bin/sh`` launchers are followed
to the Python script they exec (dirsearch runs through one).  Any other shell or
Ruby wrapper is left alone; only a real Python entry point takes ``-u``.
"""

from __future__ import annotations

import shlex
import shutil
from functools import lru_cache
from pathlib import Path


def _shell_launcher(line: bytes) -> tuple[str, ...] | None:
    """Follow a one-line ``exec <python> <script> "$@"`` shell launcher.

    Warden writes this shape for dirsearch (and for its own scripts).  It holds
    no environment setup, so running the Python script directly is the same
    command.  Anything else (a variable, an extra statement, a non-Python exec)
    is not followed: guessing there could run a different command.
    """
    try:
        tokens = shlex.split(line.decode("utf-8", "replace").strip())
    except ValueError:
        return None
    if len(tokens) < 3 or tokens[0] != "exec" or tokens[-1] != "$@":
        return None
    interpreter, args = tokens[1], tokens[2:-1]
    if not Path(interpreter).name.startswith("python") or not args:
        return None
    if any("$" in token for token in args) or not Path(args[0]).is_file():
        return None
    if "-u" in args:
        return (interpreter, *args)
    return (interpreter, "-u", *args)


def python_launch(binary: str | None) -> tuple[str, ...] | None:
    """The interpreter prefix for a Python launcher, or ``None`` for anything else.

    ``None`` means the command runs exactly as written: a compiled tool, a shell
    wrapper or a missing file.  The cache is keyed on the resolved path, not on
    the name: a name cached before a PATH change kept the old launcher, so a
    later test or install that put a different ``ctfr`` first still ran the
    earlier one.
    """
    if not binary:
        return None
    found = shutil.which(binary)
    if not found:
        return None
    return _prefix_for(found)


@lru_cache(maxsize=256)
def _prefix_for(found: str) -> tuple[str, ...] | None:
    try:
        with open(found, "rb") as stream:
            first = stream.readline(512)
            second = stream.readline(512)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    parts = first[2:].decode("utf-8", "replace").strip().split()
    if not parts:
        return None
    if Path(parts[0]).name in {"sh", "bash", "dash"}:
        return _shell_launcher(second)
    interpreter, args = parts[0], parts[1:]
    if Path(interpreter).name == "env":
        # `#!/usr/bin/env python3` names the interpreter through PATH.  `env`
        # with flags (`env -S python -u`) is not a shape this project installs,
        # so it stays untouched rather than guessing.
        if len(args) != 1 or not Path(args[0]).name.startswith("python"):
            return None
        resolved = shutil.which(args[0])
        if not resolved:
            return None
        interpreter, args = resolved, []
    elif not Path(interpreter).name.startswith("python"):
        return None
    if "-u" in args:
        return (interpreter, *args, found)
    return (interpreter, "-u", *args, found)


__all__ = ["python_launch"]
