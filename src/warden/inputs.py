"""Run-time input files Warden can supply for a job.

Readiness and submission both resolve these, so a tool that needs a resolver
list or a DNS wordlist is reported exactly as it will be launched instead of
being called blocked forever.

Only inputs with an honest, format-correct default belong here: kiterunner's
``.kite`` routes file has none, so it stays an operator-supplied requirement.
"""

from __future__ import annotations

from pathlib import Path

# Tools that consume a plain-text wordlist and a plain resolver list.
TEXT_WORDLIST_TOOLS = frozenset({"puredns", "shuffledns"})
RESOLVER_TOOLS = frozenset({"puredns", "shuffledns"})

DEFAULT_RESOLVERS = "resources/resolvers.txt"
SYSTEM_RESOLVERS = "/usr/share/seclists/Miscellaneous/dns-resolvers.txt"


def default_wordlist() -> str | None:
    """A reviewed text wordlist that ships with Warden or SecLists."""
    from .wordlists import resolve_wordlist

    for name in ("@common", "@quick-hits"):
        try:
            return resolve_wordlist(name)
        except Exception:  # noqa: BLE001 - absence is the answer
            continue
    return None


def default_resolvers() -> str | None:
    """The resolver list setup stages, then the SecLists and Trickest fallbacks."""
    from .config.trickest_assets import resolve_asset
    from .environment import data_root

    staged = data_root() / DEFAULT_RESOLVERS
    if staged.is_file():
        return str(staged)
    system = Path(SYSTEM_RESOLVERS)
    if system.is_file():
        return str(system)
    try:
        return resolve_asset("@trickest/resolvers/resolvers.txt", "resolvers")
    except Exception:  # noqa: BLE001 - no local resolver list
        return None


def default_input(tool: str, key: str) -> str | None:
    """The file Warden would use for one required option, or None."""
    if key == "wordlist" and tool in TEXT_WORDLIST_TOOLS:
        return default_wordlist()
    if key in {"resolvers", "trusted_resolvers"} and tool in RESOLVER_TOOLS:
        return default_resolvers()
    return None


def supply_defaults(tool: str, options: dict) -> dict:
    """Fill absent inputs Warden can supply; an explicit value always wins."""
    for key in ("wordlist", "resolvers"):
        if options.get(key) not in (None, ""):
            continue
        value = default_input(tool, key)
        if value:
            options[key] = value
    return options
