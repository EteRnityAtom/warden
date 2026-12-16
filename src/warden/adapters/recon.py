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


def waymore_line(line: str) -> ParsedLine | None:
    """Keep the URL lines waymore writes to its -oU stream.

    Provider status lines ("Wayback - [ ERR ] ...") normally go to stderr, but
    a build that mixes them into stdout must not turn them into endpoint
    candidates, so only a line that starts with a URL is accepted.
    """
    value = line.strip()
    if not value.startswith(("http://", "https://")):
        return None
    return url_line(value)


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


def rustscan_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    command = ["rustscan", "-a", bare_host(target, "rustscan"),
               "-b", str(threads(options))]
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

    selected_rate = str(rate(options, cap))
    command = ["puredns", "bruteforce", wordlist(options, "puredns"), bare_host(target, "puredns"),
               "--resolvers", resolver_list(options, "puredns"), "--rate-limit", selected_rate,
               "--rate-limit-trusted", selected_rate, "--threads", str(threads(options, default=1)), "-q"]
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
               "-t", str(threads(options, default=1)), "-wt", "1", "-duc", "-silent"]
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
               '--max-rate', '50', '--max-retries', '2', '--host-timeout', '300s',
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
    """Refuse amass 5.x, whose CLI streams no findings to a batch job.

    amass v5's ``enum`` wrapper hands collection to a separate ``amass engine``
    process. The CLI then prints nothing the parser can read and exits only with
    the engine, so a Warden job looked like a silent stall and was killed at the
    no-output limit with zero candidates. v4 prints the graph lines the parser
    reads (``host (FQDN) --> a_record --> IP``), so only v4 is usable here.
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
    match = re.search(r"v?(\d+)\.", text)
    if match is None or int(match.group(1)) < 5:
        return None
    first_line = text.splitlines()[0][:40] if text else "5.x"
    return (f"amass {first_line} streams no findings: v5 hands collection to a separate "
            "'amass engine' process, so the job would show silence until its stall limit. "
            "Install 4.x with 'warden tool-install amass' (or: go install "
            "github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0), or use subfinder/bbot "
            "for passive subdomains.")


def amass_command(target: str, _options, _rate) -> list[str]:
    """Read the resolver pool from a file instead of harvesting it live.

    amass v4 builds its pool of untrusted resolvers by fetching public lists
    when a job starts. One deep recon job failed 18 s in with "the system was
    unable to build the pool of untrusted resolvers", which marked its stage
    and the whole run partial, while the same binary printed host lines in
    other runs. ``-rf`` names a file of untrusted resolvers, so the pool is
    read rather than harvested. The host's own nameservers come first because
    public resolvers are filtered on some networks, and Warden's reviewed
    resolver list is the fallback.
    """
    command = ["amass", "enum", "-d", bare_host(target, "amass"),
               "-norecursive", "-timeout", "5"]
    from warden.inputs import default_resolvers, system_resolvers

    resolvers = system_resolvers() or default_resolvers()
    if resolvers:
        command += ["-rf", resolvers]
    return command


SPECS = (
    # amass passive is the executable's default: its own help says -passive is
    # "Deprecated since passive is the default setting", while -active (zone
    # transfers, certificate grabs) and -brute are opt-in. We never pass either,
    # and -norecursive pins recursion off in case a future default changes.
    # amass v4 prints its findings as "HOST (FQDN) --> a_record --> IP" and its
    # -silent flag suppresses that stream entirely (a run then records names in
    # the database but prints nothing), so -silent is not passed and the parser
    # reads both this graph format and plain host lines. -timeout bounds the
    # per-domain collection in minutes: amass defaults to no limit, which
    # outlives the stall check on a domain with many sources.
    ToolSpec("amass", "amass",
             amass_command,
             amass_line,
             options=frozenset(),
             references=amass_reference,
             preflight=amass_preflight,
             notes="passive by the tool's own default; -active/-brute never passed, "
                   "-norecursive pinned, collection bounded to 5 minutes; the resolver "
                   "pool is read from a local file so a failed harvest cannot fail the "
                   "job; amass 5.x is refused because its engine-based CLI streams no "
                   "findings"),
    ToolSpec("puredns", "puredns",
             puredns_command,
             plain_line,
             options=frozenset({"wordlist", "resolvers", "trusted_resolvers", "trusted_only", "rate", "threads"}),
             notes="explicit resolver inputs; public and trusted DNS query rates capped; optional explicitly trusted-only mode"),
    ToolSpec("shuffledns", "shuffledns",
             shuffledns_command,
             plain_line,
             options=frozenset({"wordlist", "resolvers", "trusted_resolvers", "threads"}),
             notes="explicit bruteforce mode and bounded native concurrency; this binary has no DNS requests-per-second flag"),
    ToolSpec("dnsgen", "dnsgen",
             lambda t, o, r: ["dnsgen", "-"], plain_line,
             options=frozenset(), stdin=True,
             notes="reads the seed host on stdin"),
    ToolSpec("alterx", "alterx",
             lambda t, o, r: (["alterx", "-silent"] +
                              ([] if "result_limit" in o else ["-limit", "100"])),
             plain_line,
             options=frozenset(), stdin=True,
             notes="reads the seed host on stdin; -limit defaults to 100 per seed"),
    ToolSpec("asnmap", "asnmap",
             lambda t, o, r: ["asnmap", "-d", bare_host(t, "asnmap"), '-auth=false', '-duc', "-silent"],
             plain_line,
             options=frozenset(),
             notes="domain-to-network mapping; -auth is never passed because it is the "
                   "interactive credential configurator, and -auth=false only skips that "
                   "prompt: the API still needs PDCP_API_KEY in the environment, so a "
                   "missing key makes the launch unready instead of prompting"),
    ToolSpec("tlsx", "tlsx",
             # -timeout 5 is tlsx's own default and too tight for a CDN edge:
             # a measured host finished inside 15 s and returned nothing at 5,
             # so the stage reported "empty" for a certificate that exists.
             lambda t, o, r: ["tlsx", "-u", http_url(t, "tlsx"), "-silent", "-json", '-duc', '-c', '1', '-timeout', '15', '-retry', '1'],
             tlsx_line,
             options=frozenset(),
             http=True,
             notes="certificate and TLS metadata; JSON output"),
    # urlfinder takes a proxy only as its own -proxy flag: it ignores the proxy
    # environment, so an operator-supplied proxy is passed here.
    ToolSpec("urlfinder", "urlfinder",
             lambda t, o, r: ["urlfinder", "-d", bare_host(t, "urlfinder"),
                              "-rl", str(rate(o, r)), "-duc", "-silent"],
             plain_line,
             options=frozenset({"rate"}),
             proxy_flag="-proxy",
             notes="passive URL archive query; no packets reach the target"),
    # waymore consumes stdin whenever it is not a TTY, so the target is fed on
    # stdin and -i is only a fallback. -ow is mandatory: without it waymore
    # continues a previous run's output file and replays its URLs.
    ToolSpec("waymore", "waymore",
             lambda t, o, r: ["waymore", "-i", bare_host(t, "waymore"), "-mode", "U",
                              "-oU", "/dev/stdout", "-ow", "-r", "2"],
             waymore_line,
             options=frozenset(),
             stdin=True,
             notes="passive archive query; URLs go to stdout, provider status to stderr, "
                   "and the process exits 0 even when every provider failed"),
    ToolSpec("gospider", "gospider",
             lambda t, o, r: ["gospider", "-s", http_url(t, "gospider"), "-q",
                              "-t", "1", "-c", str(threads(o)), "-d", "1",
                              "-k", "1", "--no-redirect", "--whitelist-domain",
                              urlsplit(t).hostname or ""],
             url_line,
             options=frozenset({"threads"}),
             proxy_flag="-p",
             http=True,
             notes="crawler; crawls only the submitted in-scope URL"),
    # The maintained hakrawler has no -i/-dr: TLS verification is -insecure and
    # source display is -s, so -u (unique URLs only) replaces them.
    ToolSpec("hakrawler", "hakrawler",
             lambda t, o, r: ["hakrawler", "-d", "1", "-t", "1", "-u"], url_line,
             options=frozenset(), stdin=True, http=True, proxy_flag="-proxy",
             notes="depth pinned to 1 so the crawl cannot wander off-scope"),
    # masscan understands socket addresses only: a hostname is resolved once here
    # instead of being handed to the scanner (which would fail and quarantine).
    ToolSpec("masscan", "masscan",
             lambda t, o, r: ["masscan", literal_ip(bare_host(t, "masscan")),
                              "-p", ports(o), "--rate", str(packet_rate(o)), '--wait', '10'],
             masscan_line,
             options=frozenset({"ports", "rate"}),
             rate_unit="packets",
             notes="SYN scan needs raw socket privileges; --rate is packets/sec with its "
                   "own band (default 1000) and reserves one scheduler slot; ports capped at 1000"),
    # -sT (connect scan) rather than the default SYN scan: on WSL/containers the
    # SYN scan reports a genuinely listening loopback port as "filtered", while
    # -sT reports it open, and -sT also works without raw-socket privileges.
    ToolSpec("nmap", "nmap",
             nmap_command,
             nmap_line,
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
