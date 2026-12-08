"""Read waymore's per-provider status lines.

waymore writes one line per provider outcome to stderr and always exits 0 --
even when every source failed and no URL was returned.  A stage built on it
therefore reported success with zero archive coverage.  These helpers turn the
status lines into a reason the stage and the run can show.
"""

from __future__ import annotations

import re

# "Wayback - [ ERR ] Connection error for page  (saved 2918 URLs before error)"
# "URLScan - [ 429 ] Rate limit reached", "AlienVault - [ 401 ] ..."
_PROVIDER_LINE = re.compile(
    r"^(?P<source>[A-Za-z][A-Za-z0-9 _.\-]{0,31}) - "
    r"\[ (?P<status>ERR|[1-5]\d\d) \]\s*(?P<detail>.*)$"
)


def provider_errors(lines) -> list[str]:
    """Extract ``source [status]: detail`` notes from a job's stderr lines."""
    notes: list[str] = []
    for raw in lines or ():
        match = _PROVIDER_LINE.match(str(raw).strip())
        if match is None:
            continue
        detail = " ".join(match.group("detail").split())[:160]
        note = f"{match.group('source').strip()} [{match.group('status')}]"
        if detail:
            note += f": {detail}"
        if note not in notes:
            notes.append(note)
    return notes


__all__ = ["provider_errors"]
