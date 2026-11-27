"""Wordlist registry: named selections plus read-only local discovery."""

from __future__ import annotations

from ..wordlists import NAMED, default_roots, list_wordlists, resolve_wordlist

__all__ = ["NAMED", "default_roots", "list_wordlists", "resolve_wordlist"]
