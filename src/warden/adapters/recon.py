"""Recon band: asset, DNS, port and URL discovery specs.

Flags are the ones Warden intends to use and are recorded for doctor to
verify against each binary's own ``-h`` output. Until a smoke check passes on
an authorised lab target the adapter is reported ``unverified``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

from .base import ParsedLine
from .spec import (
    ToolSpec,
    bare_host,
    http_url,
    literal_ip,
    packet_rate,
    plain_line,
    ports,
    rate,
    resolver_list,
    service,
    threads,
    url_line,
    wordlist,
)

MASSCAN = re.compile(r"Discovered open port (\d{1,5})/\w+ on ([0-9A-Fa-f:.]+)")
NMAP = re.compile(r"Host:\s+(\S+)\s+\([^)]*\)\s+Ports:\s+(.+?)(?:\s+Ignored State:|$)")
RUSTSCAN = re.compile(r"^(\S+)\s*->\s*\[([^\]]*)\]")


def waymore_command(target: str, options: dict, rate_cap: int) -> list[str]:
    """Build a waymore URL-mode command for old and new CLI builds."""
    from warden.waymore_bridge import ALL_WAYMORE_PROVIDERS, waymore_capabilities

    capabilities = waymore_capabilities()
    command = ["waymore", "-i", bare_host(target, "waymore"), "-mode", "U"]
    if capabilities["stream"]:
        command.append("--stream")
    command.extend(["-v", "-t", "30", "-r", "1"])
    if capabilities["rate_retry"]:
        command.extend(["-wrlr", "0"])
    if capabilities["urlscan_retry"]:
        command.extend(["-urlr", "0"])
    command.extend(["-lr", "2"])
    if capabilities["providers"]:
        supported = [name for name in ALL_WAYMORE_PROVIDERS
                     if name in capabilities["supported"]]
        if supported:
            command.extend(["--providers", ",".join(supported)])
    return command


def waymore_preflight() -> str | None:
    """Refuse an old system waymore before the bridge builds an invalid argv."""
    if shutil.which("waymore") is None:
        return None
    from warden.waymore_bridge import waymore_version_ready

    if not waymore_version_ready():
        return ("waymore 8.9 is required; the installed waymore is older and rejects "
                "the reviewed provider flags. Run setup to install the pinned build")
    return None


def waymore_line(line: str) -> ParsedLine | None:
    """Keep the URL lines waymore writes to its -oU stream.

    Provider status lines ("Wayback - [ ERR ] ...") normally go to stderr, but
    a build that mixes them into stdout must not turn them into endpoint
    candidates, so only a line that starts with a URL is accepted.
    """
    value = line.strip()
    if not value.startswith(("http://", "https://")):
        return None
    if any(character.isspace() for character in value):
        return None
    try:
        parts = urlsplit(value)
        parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    return ParsedLine(value)


def waymore_ignored(line: str) -> bool:
    """Provider/status prose is informational; malformed URLs stay parse gaps."""
    text = line.strip()
    if not text:
        return True
    return not text.startswith(("http://", "https://"))


def dns_name_line(line: str) -> ParsedLine | None:
    """Accept only normalized, syntactically valid DNS names.

    dnsgen/alterx can emit empty labels (``org..example.com``), wildcards or
    stray tokens. Those must never reach a resolver batch. A malformed
    non-empty name remains an unparsed line rather than masquerading as a
    valid candidate.
    """
    from warden.core import valid_dns_name

    value = line.strip().rstrip(".").lower()
    return ParsedLine(value) if valid_dns_name(value) else None


HAKRAWLER_UNSUPPORTED_SCHEMES = (
    "tel:", "mailto:", "javascript:", "data:", "ftp:", "ws:", "wss:",
    "sms:", "about:", "blob:",
)


def _visible_crawl_line(line: str) -> str:
    """Strip terminal colour/control residue without changing normal text."""
    text = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\([A-Za-z0-9]|[=>])", "", line)
    return "".join(char for char in text if char == "\t" or ord(char) >= 32).strip()


def hakrawler_ignored(line: str) -> bool:
    """Non-HTTP links and tool banners are expected crawler output."""
    text = _visible_crawl_line(line)
    if not text:
        return True
    lowered = text.lower()
    if lowered.startswith(HAKRAWLER_UNSUPPORTED_SCHEMES):
        return True
    if lowered.startswith(("[inf]", "[wrn]", "[err]", "[dbg]", "[info]",
                           "[warn]", "[error]", "[debug]")):
        return True
    if lowered.startswith(("http://", "https://")):
        return False
    # A status/banner sentence without a URL scheme is narration; arbitrary
    # malformed HTTP-looking records still reach the parser and count as errors.
    return "://" not in text and not text.startswith(("//", "/"))


def hakrawler_line(line: str) -> ParsedLine | None:
    """Accept only standalone HTTP(S) URLs, never URLs quoted in banners."""
    text = _visible_crawl_line(line)
    if not text.startswith(("http://", "https://")):
        return None
    return url_line(text)


def tlsx_line(line: str, target: str | None = None) -> ParsedLine | None:
    """Read tlsx JSON, keeping the host and the TLS fields it reported.

    Current tlsx builds put the probed host in ``host`` (sometimes ``input``),
    the port in ``port`` and the certificate facts in ``subject_cn``,
    ``subject_an``, ``issuer_cn`` and ``tls_version``.  The old generic
    json_line parser took only ``host`` and lost those fields.
    """
    import json

    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(record, dict):
        return None
    host = record.get("host") or record.get("input")
    if not isinstance(host, str) or not host:
        return None
    text = host.strip()
    try:
        value = str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        try:
            parsed = urlsplit(text if "://" in text else "//" + text)
            hostname = parsed.hostname
        except ValueError:
            return None
        if not hostname:
            return None
        try:
            value = str(ipaddress.ip_address(hostname))
        except ValueError:
            value = hostname.removesuffix(".").lower()
    if not value:
        return None
    return ParsedLine(value, record)


def masscan_line(line: str) -> ParsedLine | None:
    match = MASSCAN.search(line)
    if not match:
        return None
    port, host = int(match[1]), match[2]
    if not 1 <= port <= 65535:
        return None
    return ParsedLine(service(host, port))


def nmap_line(line: str) -> ParsedLine | None:
    records = nmap_records(line)
    return records[0] if records else None


def nmap_ignored(line: str) -> bool:
    """Greppable nmap headers, host-status rows and footers are normal noise."""
    text = line.strip()
    if not text or text.startswith(("#", "Starting Nmap", "Nmap done", "Nmap scan report")):
        return True
    return bool(re.match(r"^Host:\s+\S+\s+\([^)]*\)\s+Status:", text))


def nmap_records(line: str) -> list[ParsedLine]:
    match = NMAP.search(line)
    if not match:
        return []
    host, listing = match[1], match[2]
    records = []
    for item in re.split(r',\s*(?=\d{1,5}/)', listing):
        fields = item.strip().split("/")
        if len(fields) >= 3 and fields[0].isdigit() and fields[1:3] == ["open", "tcp"]:
            port = int(fields[0])
            if 1 <= port <= 65535:
                record = {'host': host, 'port': port, 'protocol': 'tcp', 'state': 'open',
                          'service': fields[4] if len(fields) > 4 else '',
                          'version': fields[6] if len(fields) > 6 else ''}
                records.append(ParsedLine(service(host, port), record, 'OPEN_TCP_PORT'))
    return records


def gospider_ignored(line: str) -> bool:
    """Gospider writes progress/control lines as well as URLs; only URLs matter."""
    return url_line(line) is None


def rustscan_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    command = ["rustscan", "-a", bare_host(target, "rustscan"),
               "-b", str(threads(options, default=100))]
    command += ["-p", ports(options)]
    return [*command, "--greppable"]


def rustscan_line(line: str) -> ParsedLine | None:
    records = rustscan_records(line)
    return records[0] if records else None


def rustscan_records(line: str) -> list[ParsedLine]:
    match = RUSTSCAN.search(line.strip())
    if not match:
        return []
    host, listing = match[1], match[2]
    return [ParsedLine(service(host, int(item.strip()))) for item in listing.split(",")
            if item.strip().isdigit() and 1 <= int(item.strip()) <= 65535]


GOBUSTER_PROGRESS = re.compile(r"Progress:\s*(\d+)\s*/\s*(\d+)")

def puredns_command(target: str, options: dict, cap: int) -> list[str]:
    from warden.core import Rejected

    selected_rate = str(rate(options, cap, cap))
    command = ["puredns", "bruteforce", wordlist(options, "puredns"), bare_host(target, "puredns"),
               "--resolvers", resolver_list(options, "puredns"), "--rate-limit", selected_rate,
               "--rate-limit-trusted", selected_rate, "--threads", str(threads(options, default=100)), "-q"]
    if options.get("trusted_resolvers") is not None:
        command.extend(["--resolvers-trusted", resolver_list(options, "puredns", "trusted_resolvers")])
    if type(options.get("trusted_only", False)) is not bool:
        raise Rejected("trusted_only must be a boolean")
    if options.get("trusted_only"):
        if options.get("trusted_resolvers") is None:
            raise Rejected("trusted_only requires an explicitly selected trusted_resolvers list")
        command.append("--trusted-only")
    return command


def shuffledns_command(target: str, options: dict, cap: int) -> list[str]:
    import os

    command = ["shuffledns", "-d", bare_host(target, "shuffledns"), "-mode", "bruteforce",
               "-w", wordlist(options, "shuffledns"), "-r", resolver_list(options, "shuffledns"),
               "-duc", "-silent"]
    # shuffledns defaults to 10,000 concurrent resolves and 250 wildcard
    # checks. Forcing -t 1 -wt 1 throttled a 5,000-word run to zero output
    # after three minutes. Only pass an explicit operator value.
    if "threads" in options:
        command.extend(["-t", str(threads(options, default=1))])
    if options.get("trusted_resolvers") is not None:
        command.extend(["-tr", resolver_list(options, "shuffledns", "trusted_resolvers")])
    if os.geteuid() == 0:
        # Massdns otherwise drops to nobody and cannot read the daemon's
        # private temporary input directory. No user-provided command text.
        command.extend(['-mcmd', '--root'])
    return command


def nmap_command(target: str, options: dict, cap: int) -> list[str]:
    import ipaddress

    from .options import OPTION_META

    scan = OPTION_META['scan_type'].validate(options.get('scan_type', 'connect'))
    command = ['nmap', '-sT' if scan == 'connect' else '-sS', '-Pn', '-n',
               *(['-p', ports(options)] if 'ports' in options else ['--top-ports', '100']),
               '-oG', '-', bare_host(target, 'nmap')]
    if 'timing' in options:
        command.append('-T' + str(OPTION_META['timing'].validate(options['timing'])))
    try:
        if ipaddress.ip_address(target).version == 6:
            command.insert(1, '-6')
    except ValueError:
        pass
    return command


# amass v4 writes "host (FQDN) --> record --> value" when it is not
# silenced; only the leading host is a discovery, and a_record's right-hand side
# is an IP that must not become a host candidate.
AMASS_RECORD = re.compile(r"^(?P<host>[A-Za-z0-9_.-]+) \(([A-Za-z]+)\) --> ")
AMASS_EDGE = re.compile(r"--> (?P<target>[A-Za-z0-9_.-]+) \((?:FQDN|IPAddress|Netblock)\)\s*$")


AMASS_CONTEXT = re.compile(r"^\S.*? \(([A-Za-z]+)\) --> ")


def amass_ignored(line: str) -> bool:
    """Context edges for ASN/Netblock/org nodes are not host findings."""
    match = AMASS_CONTEXT.match(line.strip())
    return bool(match and match[1] != "FQDN")


def amass_reference(line: str) -> str:
    """The record target of one amass graph line; '' for anything else.

    An external name that appears only as a CNAME/MX/NS target is third-party
    infrastructure the scan was pointed at, not a host outside the scope.
    """
    from warden.core import valid_dns_name

    match = AMASS_EDGE.search(line.strip())
    if match is None:
        return ""
    target = match["target"].rstrip(".").lower()
    return target if valid_dns_name(target) else ""


def amass_line(line: str) -> ParsedLine | None:
    from warden.core import valid_dns_name

    text = line.strip()
    if not text:
        return None
    match = AMASS_RECORD.match(text)
    value = (match["host"] if match else text).rstrip(".").lower()
    if not value or "*" in value or any(character.isspace() for character in value):
        return None
    return ParsedLine(value) if valid_dns_name(value) else None


# Installed amass version, cached by binary path and its (mtime, size). A tool
# upgrade therefore re-probes on the next launch without a daemon restart.
_AMASS_VERSION: dict[str, tuple[tuple[float, int], str]] = {}


def amass_preflight() -> str | None:
    """Refuse amass builds that cannot run the reviewed passive collector.

    amass v5's ``enum`` wrapper hands collection to a separate ``amass engine``
    process and streams no findings. amass v4.2.0 parses ``-passive`` but never
    applies it (so its active Reverse DNS and DNS SRV sources flood DNS) and
    removed the ``db`` command. v4.1.0 applies passive mode and provides
    ``db -names``, which Warden's launcher reads for the job's stdout.
    """
    binary = shutil.which("amass")
    if binary is None:
        return None  # readiness reports a missing tool on its own
    try:
        info = os.stat(binary)
        stamp = (info.st_mtime, info.st_size)
        cached = _AMASS_VERSION.get(binary)
        if cached is None or cached[0] != stamp:
            done = subprocess.run([binary, "-version"], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=10)
            cached = (stamp, (done.stdout + done.stderr).strip())
            _AMASS_VERSION[binary] = cached
    except (OSError, subprocess.SubprocessError):
        return None
    text = cached[1]
    match = re.search(r"v?(\d+)\.(\d+)", text)
    if match is None:
        return None
    major, minor = int(match.group(1)), int(match.group(2))
    first_line = text.splitlines()[0][:40] if text else f"{major}.{minor}"
    if major >= 5:
        return (f"amass {first_line} streams no findings: v5 hands collection to a separate "
                "'amass engine' process, so the job would show silence until its stall limit. "
                "Install the pinned v4.1.0 with 'warden tool-install amass' (or: go install "
                "github.com/owasp-amass/amass/v4/cmd/amass@v4.1.0), or use subfinder/bbot "
                "for passive subdomains.")
    if major == 4 and minor >= 2:
        return (f"amass {first_line} ignores -passive and removed the db command, so it "
                "cannot run Warden's passive collector. Install the pinned v4.1.0 with "
                "'warden tool-install amass' (or: go install "
                "github.com/owasp-amass/amass/v4/cmd/amass@v4.1.0).")
    return None


def amass_command(target: str, options, _rate) -> list[str]:
    """Run the pinned amass v4.1.0 in true passive-only mode.

    v4.1.0 applies ``-passive`` and skips all DNS tasks (its active mode's
    resolver pool, Reverse DNS and SRV sources never start). Passive findings
    go only to its graph database, so ``warden.amass_passive`` runs the enum
    with a private empty HOME and prints the stored names with ``amass db
    -names`` for Warden's parser.

    amass's built-in DNS rate flags require a positive integer, so Warden's
    unlimited ceiling is passed even though passive mode sends no DNS queries.
    No -timeout is passed: the job timeout owns the run budget (0 = unlimited),
    and an explicit max_time option can still add amass's own -timeout.
    """
    options = options or {}
    return [sys.executable, "-m", "warden.amass_passive", "enum",
            "-d", bare_host(target, "amass"), "-norecursive", "-passive",
            "-rqps", "100000", "-trqps", "100000", "-dns-qps", "100000"]


SPECS = (
    # v4.1.0 is the pinned build because v4.2.0 ignores -passive (running active
    # Reverse DNS and DNS SRV floods) and removed the db subcommand. amass
    # v4.1.0's passive enum only writes its graph database; warden.amass_passive
    # runs it with an empty per-job HOME and prints `amass db -names` to stdout.
    # -active (zone transfers, certificate grabs) and -brute are never passed;
    # -norecursive is pinned off in case a future default changes. The parser
    # reads the graph format (`HOST (FQDN) --> a_record --> IP`) and plain host
    # lines. No -timeout is passed by default: the job timeout (0 = unlimited)
    # owns the run budget, while max_time can still map to amass's -timeout.
    ToolSpec("amass", "amass",
             amass_command,
             amass_line,
             options=frozenset(),
             references=amass_reference,
             ignored_line=amass_ignored,
             preflight=amass_preflight,
             notes="passive-only mode with no active DNS queries; -active/-brute "
                   "never passed, -norecursive pinned, no implicit collection "
                   "timeout; native resolver QPS throttles raised to the unlimited "
                   "ceiling; findings printed from the per-job graph database; "
                   "amass 4.2+ and 5.x are refused with install guidance"),
    ToolSpec("puredns", "puredns",
             puredns_command,
             plain_line,
             options=frozenset({"wordlist", "resolvers", "trusted_resolvers", "trusted_only", "rate", "threads"}),
             notes="explicit resolver inputs; public and trusted DNS query rates capped; optional explicitly trusted-only mode"),
    ToolSpec("shuffledns", "shuffledns",
             shuffledns_command,
             plain_line,
             options=frozenset({"wordlist", "resolvers", "trusted_resolvers", "threads"}),
             notes="explicit bruteforce mode; native concurrency (10000 resolves, 250 wildcard checks) unless the operator sets threads"),
    ToolSpec("dnsgen", "dnsgen",
             lambda t, o, r: ["dnsgen", "-"], dns_name_line,
             options=frozenset(), stdin=True,
             notes="reads the seed host on stdin; generated names are validated and normalized before DNS resolution"),
    ToolSpec("alterx", "alterx",
             lambda t, o, r: ["alterx", "-silent"],
             dns_name_line,
             options=frozenset(), stdin=True,
             notes="reads the seed host on stdin; generated names are validated before DNS resolution; no implicit limit unless result_limit is set"),
    ToolSpec("asnmap", "asnmap",
             lambda t, o, r: ["asnmap", "-d", bare_host(t, "asnmap"), '-auth=false', '-duc', "-silent"],
             plain_line,
             options=frozenset(),
             notes="domain-to-network mapping; -auth is never passed because it is the "
                   "interactive credential configurator, and -auth=false only skips that "
                   "prompt: the API still needs PDCP_API_KEY in the environment, so a "
                   "missing key makes the launch unready instead of prompting"),
    ToolSpec("tlsx", "tlsx",
             lambda t, o, r: ["tlsx", "-u", http_url(t, "tlsx"), "-silent", "-json", '-duc'],
             tlsx_line,
             options=frozenset(),
             http=True,
             notes="certificate and TLS metadata; JSON output"),
    # urlfinder takes a proxy only as its own -proxy flag: it ignores the proxy
    # environment, so an operator-supplied proxy is passed here.
    ToolSpec("urlfinder", "urlfinder",
             lambda t, o, r: ["urlfinder", "-d", bare_host(t, "urlfinder"),
                              "-rl", str(rate(o, r, r)), "-duc", "-silent"],
             plain_line,
             options=frozenset({"rate"}),
             proxy_flag="-proxy",
             notes="passive URL archive query; no packets reach the target"),
    # waymore consumes stdin whenever it is not a TTY, so the target is fed on
    # stdin and -i is only a fallback. Old waymore 3.x/6.1 builds reject
    # --stream or --providers, so the command is built from the installed
    # build's help text: new builds stream and select providers explicitly,
    # old builds use their default provider set or exclusion flags via the
    # bridge. -v keeps provider error lines on stderr; the archive CDX API
    # often answers in 10-30 s, so keep waymore's 30 s request timeout and one
    # retry.
    ToolSpec("waymore", "waymore",
             waymore_command,
             waymore_line,
             ignored_line=waymore_ignored,
             options=frozenset(),
             stdin=True,
             preflight=waymore_preflight,
             notes="passive archive query; compatible with both new (--stream/"
                   "--providers) and old (exclusion flags, -oU) waymore builds; "
                   "each provider runs in its own lane, provider errors go to "
                   "stderr, and the process exits 0 even when every provider failed"),
    ToolSpec("gospider", "gospider",
             lambda t, o, r: ["gospider", "-s", http_url(t, "gospider"), "-q",
                              "-t", str(threads(o, default=100)), "-c", str(threads(o, default=100)),
                              "-d", str(o.get("depth", 0)), "-k", str(o.get("delay_seconds", 0)),
                              "--no-redirect", "--whitelist-domain",
                              urlsplit(t).hostname or ""],
             url_line,
             ignored_line=gospider_ignored,
             options=frozenset({"threads"}),
             proxy_flag="-p",
             http=True,
             notes="crawler; unlimited depth (0) and 100 workers by default; crawls only the submitted in-scope URL"),
    # The maintained hakrawler has no -i/-dr: TLS verification is -insecure and
    # source display is -s, so -u (unique URLs only) replaces them.
    ToolSpec("hakrawler", "hakrawler",
             lambda t, o, r: ["hakrawler", "-d", str(o.get("depth", 0)),
                              "-t", str(threads(o, default=100)), "-u"], hakrawler_line,
             ignored_line=hakrawler_ignored,
             options=frozenset(), stdin=True, stdin_kind="url", http=True, proxy_flag="-proxy",
             notes="unlimited depth (0) and 100 workers by default; stdin takes full URLs"),
    # masscan understands socket addresses only: a hostname is resolved once here
    # instead of being handed to the scanner (which would fail and quarantine).
    ToolSpec("masscan", "masscan",
             lambda t, o, r: ["masscan", literal_ip(bare_host(t, "masscan")),
                              "-p", ports(o), "--rate", str(packet_rate(o)), '--wait', '10'],
             masscan_line,
             options=frozenset({"ports", "rate"}),
             rate_unit="packets",
             notes="SYN scan needs raw socket privileges; --rate is packets/sec with its "
                   "own band (default 1000) and reserves one scheduler slot; ports accept a full TCP list or range"),
    # -sT (connect scan) rather than the default SYN scan: on WSL/containers the
    # SYN scan reports a genuinely listening loopback port as "filtered", while
    # -sT reports it open, and -sT also works without raw-socket privileges.
    ToolSpec("nmap", "nmap",
             nmap_command,
             nmap_line,
             ignored_line=nmap_ignored,
             parse_many=nmap_records,
             options=frozenset({"ports", 'scan_type', 'timing'}),
             notes="greppable output only; top-100 TCP unless --ports is supplied"),
    ToolSpec("rustscan", "rustscan",
             rustscan_argv,
             rustscan_line,
             parse_many=rustscan_records,
             options=frozenset({"threads", "ports"}),
             notes="greppable output; a --ports list keeps the scan inside one fixture "
                   "budget instead of sweeping all 65535 ports"),
)

__all__ = ["GOBUSTER_PROGRESS", "SPECS", "masscan_line", "nmap_line", "rustscan_line"]
