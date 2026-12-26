"""Read-only catalogue of locally available wordlists."""

from __future__ import annotations

import asyncio
from pathlib import Path

from .core import Rejected
from .environment import data_root, kit_root, seclists_dir

LEGACY_SECLISTS = Path("/usr/share/seclists")
PACKAGED = Path(__file__).with_name("data") / "wordlists"
NAMED = {
    "common": Path("Discovery/Web-Content/common.txt"),
    "raft-small": Path("Discovery/Web-Content/raft-small-words.txt"),
    "dns-top-5000": Path("Discovery/DNS/subdomains-top1million-5000.txt"),
}
# Small, reviewed lists shipped with Warden. They cover the Haddix quick-hit
# canaries and common SecLists aliases without requiring a full SecLists checkout.
PACKAGED_NAMED = {
    "quick-hits": PACKAGED / "quick-hits.txt",
    "haddix-quick-hits": PACKAGED / "quick-hits.txt",
}


def default_roots() -> tuple[Path, ...]:
    """Resolve search roots per call: importing this module must read no data root."""
    return (seclists_dir(), LEGACY_SECLISTS, PACKAGED, kit_root() / "wordlists",
            data_root() / "trickest" / "wordlists")


def seclist_path(value: str | Path) -> Path:
    """Resolve Warden's built-in SecLists defaults, preferring a managed copy.

    Explicit operator paths bypass this helper and are used literally.
    """
    path = Path(value).expanduser()
    try:
        relative = path.relative_to(LEGACY_SECLISTS)
    except ValueError:
        return path
    managed = seclists_dir() / relative
    return managed if managed.is_file() else path


def resolve_wordlist(selection: str) -> str:
    if not isinstance(selection, str) or not selection:
        raise Rejected("wordlist must be a path or a named @wordlist")
    if selection.startswith("@trickest/wordlists/"):
        from .config.trickest_assets import resolve_asset

        return resolve_asset(selection, "wordlists")
    if selection.startswith("@"):
        name = selection[1:]
        if name in PACKAGED_NAMED:
            path = PACKAGED_NAMED[name]
        else:
            relative = NAMED.get(name)
            if relative is None:
                raise Rejected(f"unknown named wordlist: {selection}")
            managed = seclists_dir() / relative
            path = managed if managed.is_file() else LEGACY_SECLISTS / relative
    else:
        path = Path(selection).expanduser()
    if not path.is_file():
        raise Rejected(f"wordlist is unavailable: {selection}")
    return str(path.resolve())


async def list_wordlists(search: str = "", limit: int = 100,
                         roots: tuple[Path, ...] | None = None) -> list[dict]:
    roots = default_roots() if roots is None else roots
    if not isinstance(search, str) or len(search) > 100:
        raise Rejected("wordlist search must be a short string")
    if type(limit) is not int or not 1 <= limit <= 500:
        raise Rejected("wordlist limit must be from 1 to 500")
    def scan():
        rows = []
        for root in roots:
            if not root.is_dir():
                continue
            for path in root.rglob("*.txt"):
                if search.lower() not in str(path.relative_to(root)).lower():
                    continue
                try:
                    rows.append({"path": str(path), "source": str(root),
                                 "bytes": path.stat().st_size,
                                 "name": next((name for name, relative in NAMED.items()
                                               if root in (seclists_dir(), LEGACY_SECLISTS) and
                                               path == root / relative),
                                              next((name for name, candidate in PACKAGED_NAMED.items()
                                                    if path == candidate), None)),
                                 "builtin": path.is_relative_to(PACKAGED) if hasattr(path, 'is_relative_to') else False})
                except OSError:
                    continue
                if len(rows) >= limit:
                    return rows
        return rows
    return await asyncio.to_thread(scan)
