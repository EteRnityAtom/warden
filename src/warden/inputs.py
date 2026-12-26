"""Run-time input files Warden can supply for a job.

Readiness and submission both resolve these, so a tool that needs a resolver
list or a DNS wordlist is reported exactly as it will be launched instead of
being called blocked forever.

Only inputs with an honest, format-correct default belong here: kiterunner's
``.kite`` routes file has none, so it stays an operator-supplied requirement.
"""

from __future__ import annotations

import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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

# Public fallbacks join the host's own nameservers only after a real UDP DNS
# reply, so blocked or filtered public resolvers never enter the dnsx pool.
PUBLIC_FALLBACK_RESOLVERS = (
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
)
RESOLVER_PROBE_TTL = 300.0
RESOLVER_PROBE_TIMEOUT = 0.7
_RESOLVER_PROBE_CACHE: dict[str, tuple[float, bool]] = {}
_RESOLVER_PROBE_LOCK = threading.Lock()
_DNS_PROBE_QUERY = (
    b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x07example\x03com\x00\x00\x01\x00\x01"
)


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


def _probe_resolver(server: str, timeout: float = RESOLVER_PROBE_TIMEOUT) -> bool:
    """True when a UDP DNS query gets a matching reply from this resolver."""
    if ":" in server or "%" in server:
        return False
    packet = _DNS_PROBE_QUERY
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, 53))
            sock.send(packet)
            reply = sock.recv(512)
    except OSError:
        return False
    return (len(reply) >= 12 and reply[:2] == packet[:2]
            and bool(reply[2] & 0x80))


def _reachable_public_resolvers() -> list[str]:
    """Public fallback resolvers that answered a recent reachability probe."""
    now = time.monotonic()
    decisions: dict[str, bool] = {}
    pending: list[str] = []
    with _RESOLVER_PROBE_LOCK:
        for server in PUBLIC_FALLBACK_RESOLVERS:
            cached = _RESOLVER_PROBE_CACHE.get(server)
            if cached is not None and now - cached[0] < RESOLVER_PROBE_TTL:
                decisions[server] = cached[1]
            elif server not in pending:
                pending.append(server)
    if pending:
        def probe(server: str) -> bool:
            try:
                return bool(_probe_resolver(server))
            except Exception:  # noqa: BLE001 - a probe must never block dnsx setup
                return False

        with ThreadPoolExecutor(max_workers=len(pending),
                                thread_name_prefix="warden-resolver-probe") as pool:
            results = list(pool.map(probe, pending))
        with _RESOLVER_PROBE_LOCK:
            for server, reachable in zip(pending, results):
                _RESOLVER_PROBE_CACHE[server] = (now, bool(reachable))
                decisions[server] = bool(reachable)
    return [server for server in PUBLIC_FALLBACK_RESOLVERS if decisions.get(server)]


def system_resolvers() -> str | None:
    """Stage this host's nameservers and reachable public fallbacks for dnsx.

    ``/etc/resolv.conf`` is not a resolver list, so its ``nameserver`` entries
    are copied to a private file under the data root. A single local resolver
    (WSL's proxy is the field case) refuses or drops queries under dnsx's load,
    so reachable public resolvers join the pool after the host's own servers.
    Probe results are cached so repeated preparation does not probe again. The
    copy is compared before it is rewritten, so a daemon restart is not needed
    when WSL regenerates the file, and a read-only data root falls back to the
    packaged resolver list.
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
    for server in _reachable_public_resolvers():
        if server not in servers:
            servers.append(server)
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
