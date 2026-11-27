"""Wordlist registry: named selections plus read-only local discovery."""

from __future__ import annotations

from ..wordlists import DEFAULT_ROOTS, NAMED, list_wordlists, resolve_wordlist

__all__ = ["DEFAULT_ROOTS", "NAMED", "list_wordlists", "resolve_wordlist"]
