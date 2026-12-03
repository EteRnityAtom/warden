"""Run-time input files Warden can supply for a job.

Readiness and submission both resolve these, so a tool that needs a resolver
list or a DNS wordlist is reported exactly as it will be launched instead of
being called blocked forever.

Only inputs with an honest, format-correct default belong here: kiterunner's
``.kite`` routes file has none, so it stays an operator-supplied requirement.
"""

from __future__ import annotations

import re
from pathlib import Path

# Tools that consume a plain-text wordlist and a plain resolver list.
TEXT_WORDLIST_TOOLS = frozenset({"puredns", "shuffledns"})
RESOLVER_TOOLS = frozenset({"puredns", "shuffledns"})
# dnsx answers through a compiled-in public resolver list unless one is named.
# Those servers are filtered or slow on some networks (WSL's NAT in particular),
# where every lookup stalled for seconds; the host's own nameservers are the
# path every other resolution Warden makes already takes.
NAMESERVER_RESOLVER_TOOLS = frozenset({"dnsx"})

DEFAULT_RESOLVERS = "resources/resolvers.txt"
SYSTEM_RESOLVERS = "/usr/share/seclists/Miscellaneous/dns-resolvers.txt"
RESOLV_CONF = Path("/etc/resolv.conf")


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


def system_resolvers() -> str | None:
    """Stage this host's configured nameservers as a dnsx resolver file.

    ``/etc/resolv.conf`` is not a resolver list, so its ``nameserver`` entries
    are copied to a private file under the data root. The copy is compared
    before it is rewritten, so a daemon restart is not required when WSL
    regenerates the file, and a read-only data root simply falls back to the
    advertised resolver list.
    """
    from .environment import data_root

    try:
        lines = RESOLV_CONF.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    servers = []
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            server = fields[1]
            if server not in servers and re.fullmatch(r"[0-9A-Fa-f:.%]+", server):
                servers.append(server)
    if not servers:
        return None
    content = "\n".join(servers) + "\n"
    try:
        target = data_root() / "resources" / "system-resolvers.txt"
        if not target.is_file() or target.read_text(encoding="utf-8") != content:
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            target.write_text(content, encoding="utf-8")
    except (OSError, ValueError):
        return None
    return str(target)


def default_input(tool: str, key: str) -> str | None:
    """The file Warden would use for one required option, or None."""
    if key == "wordlist" and tool in TEXT_WORDLIST_TOOLS:
        return default_wordlist()
    if key in {"resolvers", "trusted_resolvers"} and tool in NAMESERVER_RESOLVER_TOOLS:
        return system_resolvers() or default_resolvers()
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
