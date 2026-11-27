"""Resolve explicitly selected files from the local Trickest Mode A checkout."""

from __future__ import annotations

from pathlib import Path

from ..environment import data_root

KINDS = frozenset({"wordlists", "resolvers", "cve"})


def resolve_asset(selection: str, kind: str, *, allow_directory: bool = False) -> str:
    from ..core import Rejected

    if kind not in KINDS:
        raise Rejected("unknown Trickest resource kind")
    prefix = f"@trickest/{kind}/"
    if not isinstance(selection, str) or not selection.startswith(prefix):
        raise Rejected(f"select a Trickest resource with {prefix}PATH")
    relative = selection[len(prefix):]
    parts = Path(relative)
    if (not relative or parts.is_absolute() or "\\" in relative or
            any(part in {"", ".", ".."} for part in parts.parts) or
            any(ord(char) < 32 or ord(char) == 127 for char in relative)):
        raise Rejected("invalid Trickest resource path")
    root = (data_root() / "trickest" / kind).resolve()
    resolved = (root / parts).resolve()
    if not resolved.is_relative_to(root):
        raise Rejected("Trickest resource escapes its checkout")
    if not resolved.is_file() and not (allow_directory and resolved.is_dir()):
        raise Rejected(f"Trickest {kind} resource is unavailable: {selection}")
    return str(resolved)
