"""Adapters for additional installed tools.

Each spec is added only when its argument shape and positive output can be
described from observed ``--help`` / execution on this image. Tools that need
credentials, repo/filesystem inputs, or have broken launchers are left for a
plugin once their environment is fixed - wiring a broken argv is worse than
leaving the tool unverified.
"""

from __future__ import annotations

import json
import re
import sys

from .base import ParsedLine
from .spec import ToolSpec, bare_host, dmarc_db, http_url, json_line, openintel_db, rate, threads

# httpx-waf tunes exactly the same probe as httpx, so its adapter option set and
# the argv filter below read one definition instead of drifting apart.
HTTPX_WAF_OPTIONS = frozenset({"rate", "threads", "proxy", "haddix_preset", "body_hash"})

# v1.4.0 prints live status/length/payload rows, followed by a pretty JSON array.
# Its JSON payload is sometimes a header, rather than a URL. Bind those rows to
# the submitted target; never mistake a JSON property line for a complete hit.
NOMORE403_OK = {200, 201, 202, 204, 301, 302, 307, 308}


def nomore403_command(target: str, options: dict, cap: int) -> list[str]:
    from warden.config.nomore403 import payload_folder

    selected_rate = rate(options, cap, cap)
    command = ["nomore403", "-u", http_url(target, "nomore403"), "--json",
               '--folder', payload_folder(), '--technique', 'headers,endpaths,midpaths,double-encoding,unicode,path-case',
               "--no-banner", "--unique", "--max-goroutines", str(threads(options, default=100)),
               "--delay", str((1000 + selected_rate - 1) // selected_rate),
               "--rate-limit"]
    # SpecAdapter appends the declared --proxy flag once for both direct and
    # metered routes; adding it here as well duplicated the flag.
    return command


def nomore403_line(line: str) -> ParsedLine | None:
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None
    status = record.get("status") or record.get("status_code")
    try:
        code = int(status)
    except (TypeError, ValueError):
        return None
    if code not in NOMORE403_OK:
        return None
    value = record.get("url") or record.get("uri") or record.get("request_url")
    if not isinstance(value, str) or not value:
        return None
    return ParsedLine(value, record, "FINDING")


ANSI_TEXT = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\([A-Za-z0-9]|[=>])")


def nomore403_ignored(line: str) -> bool:
    text = ANSI_TEXT.sub("", line).strip()
    if not text:
        return True
    try:
        record = json.loads(text)
    except (ValueError, TypeError):
        match = re.fullmatch(r"(\d{3})\s+\d+\s+bytes\s+(.+)", text)
        if not match:
            return True
        if int(match[1]) not in NOMORE403_OK:
            return True
        # The baseline request echoes the target itself and is never a hit.
        payload = match[2].strip()
        return bool(re.fullmatch(r"https?://[^/?#]+/?(?:[?#].*)?", payload))
    return not isinstance(record, dict)


def nomore403_target(line: str, target: str) -> ParsedLine | None:
    parsed = nomore403_line(line)
    if parsed is not None:
        return parsed
    match = re.fullmatch(r'\s*(\d{3})\s+(\d+)\s+bytes\s+(.+)', line)
    if not match or int(match[1]) not in NOMORE403_OK:
        return None
    payload = match[3]
    if payload == target:
        return None  # The tool always prints its baseline request.
    value = payload if payload.startswith(('http://', 'https://')) else target
    return ParsedLine(value, {'status_code': int(match[1]), 'content_length': int(match[2]),
                              'payload': payload}, 'FINDING')


SMUGGLER_HIT = ("[potential]", "[vulnerable]", "vulnerable", "desync", "smuggling")


def smuggler_ignored(line: str) -> bool:
    return smuggler_line(line) is None


def smuggler_line(line: str) -> ParsedLine | None:
    text = line.strip()
    lower = text.lower()
    if (not text or re.search(r"\b(?:not|no|non)[ -]+(?:potential|vulnerable|desync|smuggling)", lower)
            or not re.search(r"\[(?:potential|vulnerable)\]|\b(?:confirmed|potential)\s+(?:desync|smuggling)", lower)):
        return None
    # smuggler prints issue descriptions, not always the URL; caller pairs with target.
    return ParsedLine(text[:4096], {"line": text[:2000]}, "FINDING")


# subzy `run` reports "[ VULNERABLE ]  -  host" (and similar) for takeovers.
SUBZY_VULN = re.compile(r"\[\s*VULNERABLE\s*\]", re.IGNORECASE)


def subzy_line(line: str) -> ParsedLine | None:
    text = line.strip()
    if not text or not SUBZY_VULN.search(text):
        return None
    match = re.search(r"\[\s*VULNERABLE\s*\]\s*-\s*(\S+)", text, re.IGNORECASE)
    return ParsedLine(match[1], {"line": text[:2000]}, "FINDING") if match else None


def subzy_ignored(line: str) -> bool:
    """Subzy's config table, finding metadata and status rows are not failures."""
    text = line.strip()
    if not text or re.fullmatch(r"-{3,}", text):
        return True
    if SUBZY_VULN.search(text):
        return False
    if re.match(r"^\[\s*(?:discussion|documentation)\s*\]", text, re.IGNORECASE):
        return True
    return bool(re.match(r"^\[\s*(?:\*|-|\d+|no|yes|info|warn|warning|error|debug)\s*\]",
                         text, re.IGNORECASE))


def subzy_target(line: str, target: str) -> ParsedLine | None:
    from warden.core import Rejected, host_of

    parsed = subzy_line(line)
    if parsed is None:
        return None
    try:
        reported = host_of(parsed.value)
        bare = parsed.value.rstrip('.').lower() == reported or (
            parsed.value.startswith('[') and parsed.value.endswith(']') and ':' in reported)
        if not bare or reported != host_of(target):
            return None
    except (Rejected, ValueError):
        return None
    return ParsedLine(host_of(target), parsed.record, "FINDING")


def subzy_command(target: str, options: dict, cap: int) -> list[str]:
    from warden.config.subzy import selected_fingerprints
    from warden.core import Rejected

    selected_fingerprints(options.get('fingerprints'))
    host = bare_host(target, 'subzy')
    scheme = options.get('scheme', 'http')
    if not isinstance(scheme, str) or scheme not in {'http', 'https'}:
        raise Rejected('Subzy scheme must be http or https')
    command = ['warden-subzy', 'run', '--target', f'[{host}]' if ':' in host else host,
               '--hide_fails', '--verify_ssl']
    if scheme == 'https':
        command.append('--https')
    return command


# cero prints plain SAN hostnames; CTFR prefixes the first name of each
# certificate record with "[-]" and may print continuation names on new lines.
# Both also print a banner / status text. This matches only a
# dotted, space-free, DNS-shaped token, so banners and "[X] ..." status lines are
# skipped here (the controller still scope-filters what survives). Wildcard
# ("*.") entries are left out: they are not a concrete host to queue.
HOSTNAME_LINE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\Z", re.IGNORECASE)


def host_line(line: str) -> ParsedLine | None:
    from warden.core import valid_dns_name

    value = line.strip().rstrip(".").lower()
    if not value or any(character.isspace() for character in value):
        return None
    return ParsedLine(value) if HOSTNAME_LINE.fullmatch(value) and valid_dns_name(value) else None


def ctfr_line(line: str) -> ParsedLine | None:
    value = line.strip()
    return host_line(value[3:].strip() if value.startswith("[-]") else value)


def ctfr_ignored(line: str) -> bool:
    return ctfr_line(line) is None


def ctfr_command(target: str, options: dict, cap: int) -> list[str]:
    """Use Warden's CT bridge so a crt.sh 502 falls back to Cert Spotter."""
    return [sys.executable, "-u", "-m", "warden.ctfr_bridge",
            "-d", bare_host(target, "ctfr")]


def github_subdomains_command(target: str, options: dict, cap: int) -> list[str]:
    # The binary reads GITHUB_TOKEN from the child environment. Warden injects
    # the stored token there, so the token never appears in argv or the plan.
    return ["github-subdomains", "-d", bare_host(target, "github-subdomains")]


def httpx_waf_command(target: str, options: dict, cap: int) -> list[str]:
    """The reviewed HTTPX argv, run against the patched build.

    httpx-waf is httpx with one added field, so its probe must stay identical
    to the one Warden already reviews instead of forking a second argv that
    would slowly diverge (tech detection, rate/thread flags, proxy handling).
    """
    from warden.core import command_for

    shared = {key: value for key, value in options.items()
              if key in HTTPX_WAF_OPTIONS and key != "proxy"}
    command = command_for("httpx", target, shared, cap)
    command[0] = "httpx-waf"
    # The patched build only computes waf_name when it is printing titles
    # (`if scanopts.OutputTitle` in runner.go), and the base probe can omit
    # -title. Without this one extra flag the build is plain httpx.
    if "-title" not in command:
        command.append("-title")
    return command


SPECS = (
    ToolSpec("kxss", "warden-kxss",
             lambda target, options, cap: ["warden-kxss"] if http_url(target, "kxss") else [],
             lambda line: ParsedLine(match[1], {"parameter": match[2], "unfiltered": match[3]})
             if (match := re.fullmatch(r"URL: (https?://\S+) Param: (\S+) Unfiltered: (\[.*\])", line.strip())) else None,
             stdin=True, stdin_kind="url", http=True, proxy_env=True,
             requires_meter=True,
             notes="URL-list reflection leads; reviewed proxy-enabled build, not the direct-only upstream executable"),
    ToolSpec(
        "nomore403", "nomore403",
        nomore403_command,
        nomore403_line,
        parse_target=nomore403_target,
        ignored_line=nomore403_ignored,
        options=frozenset({"rate", "threads", "proxy"}),
        proxy_flag="--proxy",
        http=True,
        notes="403/401 probes; live status/payload rows with a permissive status become finding candidates; 100 workers by default",
    ),
    ToolSpec(
        "smuggler", "smuggler",
        lambda t, o, r: ["smuggler", "-u", http_url(t, "smuggler"), "-q", "--no-color"],
        smuggler_line,
        ignored_line=smuggler_ignored,
        parse_target=lambda line, target: (
            ParsedLine(target, parsed.record, "FINDING")
            if (parsed := smuggler_line(line)) is not None else None),
        options=frozenset(),
        http=True,
        notes="HTTP request smuggling probes; potential/desync lines report the tested URL",
        blocked_reason="smuggler requires an adapter for metering malformed HTTP; generic forwarding is unsafe",
    ),
    ToolSpec(
        "subzy", "warden-subzy",
        subzy_command,
        subzy_line,
        parse_target=subzy_target,
        ignored_line=subzy_ignored,
        options=frozenset({'fingerprints', 'scheme'}),
        http=True,
        proxy_env=True,
        # The pinned build is patched to refuse to start without HTTP_PROXY, and
        # that variable is only set on a metered route.
        requires_meter=True,
        # The staged fingerprints land in the job workspace and the pinned build
        # loads them from $HOME, including under native execution.
        private_home=True,
        notes="host-keyed HTTP takeover leads via a pinned proxy-required build; local fingerprints, no online updates",
    ),
    # cero connects to the host's TLS port(s) and prints the certificate SAN
    # hostnames. http=False: it speaks TLS, not proxyable HTTP, and is keyed by a
    # bare host; out-of-scope SANs are dropped by the controller's scope filter.
    ToolSpec(
        "cero", "cero",
        lambda t, o, r: ["cero", "-d", bare_host(t, "cero")],
        host_line,
        options=frozenset(),
        http=False,
        notes="scrapes TLS-certificate SAN hostnames for one host; each in-scope name "
              "is an asset candidate",
    ),
    # ctfr queries crt.sh Certificate Transparency logs for a domain's subdomains.
    # It is passive toward the target: its provider traffic must stay out of the
    # scope-gated meter. Strict rotation routes it by HTTPS_PROXY to mubeng.
    ToolSpec(
        "ctfr", "ctfr",
        ctfr_command,
        ctfr_line,
        ignored_line=ctfr_ignored,
        options=frozenset(),
        http=False,
        proxy_env=True,
        notes="passive CT-log subdomain enumeration via crt.sh with a Cert Spotter "
              "fallback when crt.sh errors; each in-scope subdomain is an asset candidate",
    ),
    # dmarc-recon issues one DNS TXT query against the target's own
    # _dmarc.<domain> name, then a read-only lookup in the operator's own
    # SQLite reverse-index (never bundled or fetched by Warden). http=False:
    # a DNS TXT query is not proxyable HTTP traffic, matching cero/ctfr above.
    ToolSpec(
        "dmarc-recon", "warden-dmarc-recon",
        lambda t, o, r: ["warden-dmarc-recon", bare_host(t, "dmarc-recon"), "--db", dmarc_db(o, "dmarc-recon")],
        host_line,
        options=frozenset({"dmarc_db"}),
        http=False,
        notes="reverse-DMARC sibling-domain discovery via a shared RUA/RUF report "
              "address; the operator supplies their own reverse-lookup database",
    ),
    # openintel-subs is a local snapshot lookup: OpenINTEL publishes one SQLite
    # file of `domains(domain, sub)` rows and Warden reads it read-only. Nothing
    # leaves the host, so http=False and no meter route: this is asset input.
    ToolSpec(
        "openintel-subs", "warden-openintel-subs",
        lambda t, o, r: ["warden-openintel-subs", bare_host(t, "openintel-subs"),
                         "--db", openintel_db(o, "openintel-subs")],
        host_line,
        options=frozenset({"openintel_db"}),
        http=False,
        notes="offline passive subdomains from the operator's OpenINTEL subs.db "
              "snapshot (five years of Umbrella-toplist forward DNS); each in-scope "
              "name is an asset candidate",
    ),
    # github-subdomains queries GitHub's code search index (passive toward the
    # target); the token comes from Warden's secret store or the environment and
    # is passed only in the child environment. The installed build exits 255
    # without a token, so readiness and launch both refuse a missing token.
    ToolSpec(
        "github-subdomains", "github-subdomains", github_subdomains_command,
        host_line,
        options=frozenset(),
        http=False,
        notes="passive GitHub code-search subdomain discovery; needs GITHUB_TOKEN "
              "(stored or in the environment; GH_TOKEN also accepted), passed only "
              "through the child environment, never argv",
    ),
    # httpx-waf is the same executable as httpx plus one addition: on a 403 page
    # it fingerprints the WAF and emits waf_name, which Warden already keeps as
    # host metadata (core._body_waf). Its argv is built by the reviewed HTTPX
    # builder and only the program name changes, so the probe cannot drift from
    # httpx's. The builder only adds -title in its wide preset, and -title is
    # what triggers the fingerprint in the patched build, so it is forced on.
    ToolSpec(
        "httpx-waf", "httpx-waf", httpx_waf_command,
        json_line,
        options=HTTPX_WAF_OPTIONS,
        proxy_flag="-proxy",
        http=True,
        notes="HTTPX drop-in build that names the WAF behind a 403 response "
              "(waf_name); stored as host WAF metadata, never as a finding",
    ),
)

__all__ = ["SPECS"]
