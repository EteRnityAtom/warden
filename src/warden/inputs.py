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
DEFAULT_PARAMETER_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt"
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
    from .wordlists import seclist_path

    staged = data_root() / DEFAULT_RESOLVERS
    if staged.is_file():
        return str(staged)
    system = seclist_path(SYSTEM_RESOLVERS)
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
    if key == "wordlist":
        from .prefix_flags import DEFAULT_DIRECTORY_WORDLIST, DIRECTORY_BRUTEFORCE_TOOLS
        from .wordlists import seclist_path

        if tool in DIRECTORY_BRUTEFORCE_TOOLS:
            # Every reviewed directory brute-force tool uses the same SecLists
            # default, preferring an optional managed copy over the system tree;
            # Warden's bundled fallback keeps it runnable when SecLists is absent.
            path = seclist_path(DEFAULT_DIRECTORY_WORDLIST)
            return str(path) if path.is_file() else default_wordlist()
        if tool == "x8":
            # x8 needs parameter names, not directory names. SecLists ships a
            # dedicated parameter list; no unlike-format fallback is offered.
            path = seclist_path(DEFAULT_PARAMETER_WORDLIST)
            return str(path) if path.is_file() else None
        if tool in TEXT_WORDLIST_TOOLS:
            return default_wordlist()
    if key == "templates" and tool == "nuclei":
        # Launch already falls back to the provisioned curated template set;
        # readiness must report the same input or it blocks a runnable tool.
        from .environment import nuclei_default_templates, nuclei_templates_dir

        root = nuclei_templates_dir()
        templates = nuclei_default_templates(root)
        if templates:
            return templates
        return str(root) if (root / "http").is_dir() else None
    if key in {"resolvers", "trusted_resolvers"} and tool in NAMESERVER_RESOLVER_TOOLS:
        return system_resolvers() or default_resolvers()
    if key in {"resolvers", "trusted_resolvers"} and tool in RESOLVER_TOOLS:
        return default_resolvers()
    return None


def supply_defaults(tool: str, options: dict) -> dict:
    """Fill absent inputs Warden can supply; an explicit value always wins."""
    for key in ("wordlist", "resolvers", "templates"):
        if options.get(key) not in (None, ""):
            continue
        value = default_input(tool, key)
        if value:
            options[key] = value
    return options
