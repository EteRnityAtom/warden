"""Agreement between an adapter argv and the binary that will run it.

An adapter is written against one build of a tool. When the installed build
renames or removes a switch, every job dies in its first second while
readiness still reports ``ready`` — readiness checks that the binary exists,
not that it accepts the argv. This probe reads the installed binary's own help
once per (path, size, mtime) and reports long switches its help does not list.

Unreadable help is never evidence: a wrapper, a stub or a build whose help
cannot be parsed is allowed through, and the job decides for itself.

Some tools keep advanced switches out of ``--help``: sqlmap documents
``--smart`` only in ``-hh``. A spec may name extra help suffixes to read, and
a switch listed in any of them counts as accepted.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

# Help text is only trusted when it is recognisably help. A binary that prints
# findings for every invocation must not turn its output into a flag list.
_HELP_SHAPE = re.compile(r"(?im)^\s*(usage|options|flags)\b")


def _looks_like_help(text: str) -> bool:
    return bool(_HELP_SHAPE.search(text or ""))


@lru_cache(maxsize=128)
def help_text(path: str, mtime_ns: int, size: int, subcommand: str | None,
              probes: tuple[str, ...]) -> str:
    """Captured help for one binary identity, or ``""`` when unreadable."""
    text = ""
    for suffix in ("--help", *probes):
        probe = [path, *([subcommand] if subcommand else []), suffix]
        try:
            result = subprocess.run(probe, stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            continue
        candidate = (result.stdout or "") + (result.stderr or "")
        if _looks_like_help(candidate):
            text += candidate
    return text


def _listed(flag: str, text: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9-]){re.escape(flag)}(?![A-Za-z0-9-])",
                     text) is not None


def unsupported_flags(command: list[str], probes: tuple[str, ...] = (),
                      hidden: frozenset[str] = frozenset()) -> list[str]:
    """Long switches in ``command`` the installed binary's help does not list.

    Short switches are not checked: they collide with subcommand letters and
    bundled forms far more often than they drift. A ``--flag=value`` token is
    matched on its name. ``probes`` are extra help suffixes (``-hh``) read in
    addition to ``--help``; ``hidden`` names switches the tool accepts but
    deliberately keeps out of help (commix's suppressed ``--ignore-stdin``).
    """
    if not command or not command[0]:
        return []
    from ..environment import installed_binary

    executable = shutil.which(command[0]) or installed_binary(command[0])
    if not executable:
        return []
    path = Path(executable)
    try:
        info = path.stat()
    except OSError:
        return []
    subcommand = command[1] if len(command) > 1 and not command[1].startswith("-") else None
    text = help_text(str(path.resolve()), info.st_mtime_ns, info.st_size, subcommand,
                     tuple(probes))
    if not _looks_like_help(text):
        return []
    rejected = []
    for token in command[1:]:
        if not token.startswith("--") or len(token) <= 2:
            continue
        name = token.split("=", 1)[0]
        if name not in hidden and not _listed(name, text):
            rejected.append(name)
    return rejected
