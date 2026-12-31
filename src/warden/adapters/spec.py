"""Declarative adapter engine.

One :class:`SpecAdapter` implements the four contract methods for every tool
that only differs by argument vector and output shape. Each tool's argv and
parser live in a :class:`ToolSpec` in the sibling modules, so adding a tool
never means copying runner, scope or progress plumbing.

A tool is *compatible* only after its smoke check produced the expected
candidate against an authorised lab target. Nothing here records compatibility:
the registry reports ``unverified`` until :meth:`SpecAdapter.smoke_test`
actually succeeds.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from .base import Adapter, ParsedLine, Progress
from .options import COMMON_OPTIONS, OPTION_META, OptionMeta

VALUE_KEYS = ("url", "matched-at", "data", "host", "hostname", "domain", "ip",
              "name", "input", "endpoint", "result", "line")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\]+")
MAX_VALUE = 4096


def extract(record, keys: tuple[str, ...] = VALUE_KEYS) -> str:
    """Pull the first non-empty candidate value out of a decoded record."""
    if isinstance(record, str):
        value = record.strip()
        return value if 0 < len(value) <= MAX_VALUE else ""
    if isinstance(record, dict):
        for key in keys:
            value = extract(record.get(key), keys)
            if value:
                return value
        request = record.get("request")
        if isinstance(request, dict):
            return extract(request.get("endpoint"), keys)
    return ""


def literal_ip(target: str) -> str:
    """Tools that take a socket address (masscan) reject or misread hostnames."""
    from warden.core import Rejected

    host = target.strip("[]")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise Rejected(f"cannot resolve target address: {exc}") from exc
    for answer in answers:
        try:
            return str(ipaddress.ip_address(answer[4][0]))
        except ValueError:
            continue
    raise Rejected("target resolved to no addresses")


def packet_rate(values: dict, default: int = 100_000) -> int:
    """masscan's --rate is packets per second, not requests; it has its own band."""
    from warden.core import positive_int

    return positive_int(values.get("rate", default), "packet rate")


def plain_line(line: str) -> ParsedLine | None:
    value = line.strip()
    return ParsedLine(value) if value and len(value) <= MAX_VALUE else None


def json_line(line: str, keys: tuple[str, ...] = VALUE_KEYS) -> ParsedLine | None:
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None
    value = extract(record, keys)
    if not value:
        return None
    return ParsedLine(value, record, str(record.get("type", "")).upper())


def url_line(line: str) -> ParsedLine | None:
    match = URL_PATTERN.search(line)
    return ParsedLine(match.group(0)) if match else None


def service(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# --- option helpers used by the tool tables -----------------------------

def bare_host(target: str, tool: str) -> str:
    from warden.core import Rejected, host_of, is_bare_host

    host = host_of(target)
    if not is_bare_host(target, host):
        raise Rejected(f"{tool} requires a bare hostname or IP address")
    return host


def host_port(target: str, tool: str) -> str:
    """``host:port`` as the TLS scanners expect it (sslyze rejects a URL outright)."""
    from warden.core import Rejected, host_of

    if "://" not in target:
        raise Rejected(f"{tool} requires an HTTP(S) URL so the port is explicit")
    parts = urlsplit(target)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return service(host_of(target), port)


def tls_endpoint(target: str, tool: str) -> str:
    """Validate and return ``host:port`` for a TLS-only scanner.

    Every TLS adapter shares this check: a plain HTTP URL, port 80, missing
    host, credentials or invalid port must fail before launch instead of
    producing a misleading "all protocols disabled" scan.
    """
    from warden.core import Rejected, host_of

    if not isinstance(target, str) or "://" not in target:
        raise Rejected(f"{tool} requires an HTTPS/TLS URL so the port is explicit")
    try:
        parts = urlsplit(target)
        port = parts.port
    except ValueError as exc:
        raise Rejected(f"{tool} requires a valid HTTPS/TLS URL") from exc
    if parts.scheme.lower() != "https":
        raise Rejected(f"{tool} requires an HTTPS/TLS endpoint; plain HTTP is not a valid TLS target")
    if not parts.hostname or parts.username or parts.password:
        raise Rejected(f"{tool} requires an HTTPS/TLS URL with a hostname and no credentials")
    port = port or 443
    if not 1 <= port <= 65535 or port == 80:
        raise Rejected(f"{tool} requires an HTTPS/TLS endpoint; plain HTTP port 80 is not a valid TLS target")
    return service(host_of(target), port)


def http_url(target: str, tool: str) -> str:
    from warden.core import Rejected

    if "://" not in target or urlsplit(target).scheme not in {"http", "https"}:
        raise Rejected(f"{tool} requires an HTTP(S) URL")
    return target


def parameterized_url(target: str, tool: str) -> str:
    """Require a URL that actually carries at least one query parameter.

    Injection scanners (dalfox, sqlmap, commix, SSTImap) cannot test a bare
    endpoint: they need a named parameter to place a payload into. Reject early
    with the tool's name instead of letting the scanner report a misleading
    "no parameters" failure after launch.
    """
    from warden.core import Rejected

    url = http_url(target, tool)
    query = urlsplit(url).query
    if not any(name for name, _value in parse_qsl(query, keep_blank_values=True)):
        raise Rejected(f"{tool} requires a URL with at least one query parameter")
    return url


def rate(values: dict, cap: int, default: int = 1) -> int:
    from warden.core import Rejected

    value = values.get("rate", default)
    if type(value) is not int or value < 1 or (cap not in (None, 0) and value > cap):
        bounds = "a positive integer" if cap in (None, 0) else f"an integer from 1 to {cap}"
        raise Rejected(f"rate must be {bounds}")
    return value


def threads(values: dict, default: int = 5, ceiling: int | None = None) -> int:
    from warden.core import Rejected

    if ceiling is not None and ceiling <= 0:
        ceiling = None
    value = values.get("threads", default)
    if type(value) is not int or value < 1 or (ceiling is not None and value > ceiling):
        bounds = f"an integer from 1 to {ceiling}" if ceiling is not None else "a positive integer"
        raise Rejected(f"threads must be {bounds}")
    return value


def wordlist(values: dict, tool: str) -> str:
    from warden.core import Rejected

    from warden.wordlists import resolve_wordlist

    path = values.get("wordlist")
    if not isinstance(path, str):
        raise Rejected(f"{tool} requires an existing wordlist")
    try:
        return resolve_wordlist(path)
    except Rejected as exc:
        raise Rejected(f"{tool} requires an existing wordlist") from exc


def dmarc_db(values: dict, tool: str) -> str:
    """The operator's own reverse-DMARC SQLite file; Warden never supplies one."""
    from warden.core import Rejected

    path = values.get("dmarc_db")
    if not isinstance(path, str) or not Path(path).is_file():
        raise Rejected(f"{tool} requires an existing dmarc_db SQLite file")
    return str(Path(path).resolve())


def openintel_db(values: dict, tool: str) -> str:
    """The operator's own OpenINTEL subs.db; Warden never supplies or fetches one."""
    from warden.core import Rejected

    path = values.get("openintel_db")
    if not isinstance(path, str) or not Path(path).is_file():
        raise Rejected(f"{tool} requires an existing openintel_db SQLite file")
    return str(Path(path).resolve())


def resolver_list(values: dict, tool: str, field: str = "resolvers") -> str:
    from warden.core import Rejected

    path = values.get(field)
    if isinstance(path, str) and path.startswith("@trickest/resolvers/"):
        from warden.config.trickest_assets import resolve_asset

        return resolve_asset(path, "resolvers")
    if not isinstance(path, str) or not Path(path).is_file():
        raise Rejected(f"{tool} requires an existing {field} list")
    return str(Path(path).resolve())


def ports(values: dict, default: str = "80,443") -> str:
    from warden.core import validated_ports

    return validated_ports(values.get("ports", default))


@dataclass(frozen=True)
class ToolSpec:
    """Everything Warden needs to launch and read one external tool."""

    name: str
    binary: str
    argv: Callable[[str, dict, int], list[str]]
    parse: Callable[[str], ParsedLine | None]
    parse_target: Callable[[str, str], ParsedLine | None] | None = None
    parse_many: Callable[[str], list[ParsedLine]] | None = None
    options: frozenset[str] = field(default_factory=frozenset)
    progress_re: re.Pattern | None = None
    # Exit codes the tool documents as "scan finished, findings present". Only
    # codes proven by execution belong here; anything else stays a failure.
    nonzero_ok: frozenset[int] = frozenset()
    # A tolerated code is still a failure when the tool is complaining about its
    # own argv: dalfox exits 2 both for "scan finished, nothing found" and for a
    # rejected flag, so the usage text decides which one this is.
    usage_error_re: re.Pattern | None = None
    # A build whose success codes differ by major version supplies a callable;
    # it is consulted instead of the static declaration above so an upgraded
    # binary does not need a Warden release to report its own outcomes.
    ok_codes: Callable[[], frozenset[int]] | None = None
    # Verify every long switch in the built argv against the installed binary's
    # own help before launch (see adapters/preflight.py). Off by default: it
    # costs one cached subprocess and only tools whose argv drifted need it.
    verify_flags: bool = False
    # Extra help suffixes read alongside --help (sqlmap keeps --smart in -hh).
    help_probes: tuple[str, ...] = ()
    # Switches the tool accepts but hides from help, so absence is not drift.
    hidden_flags: frozenset[str] = frozenset()
    # The pinned build refuses to start without the shared HTTP meter (it is
    # patched to require the proxy), so readiness must say so up front.
    requires_meter: bool = False
    # Optional: the record target of a graph-style output line (amass prints
    # "host (FQDN) --> rel --> target (FQDN)"). Used to tell an out-of-scope
    # drop that is only an external reference from an out-of-scope host.
    references: Callable[[str], str] | None = None
    stdin: bool = False
    http: bool = False
    # "requests" tools share the controller's aggregate RPS reservation;
    # "packets" tools (masscan) run at their own packet rate and reserve one
    # scheduler slot, because 5 packets/s is not a usable port scan.
    rate_unit: str = "requests"
    # Collectors such as interactsh-client never finish on their own: the operator
    # stops them. A silence stall check would quarantine a healthy listener, so
    # these run until stopped and are not retried or circuit-broken.
    long_running: bool = False
    proxychains: bool = False
    proxy_flag: str | None = None
    proxy_env: bool = False
    notes: str = ""
    parse_many_target: Callable[[str, str], list[ParsedLine] | None] | None = None
    # Expected non-candidate lines (headers, banners, negative rows) that must
    # not inflate parse_failed. They still count as lines read.
    ignored_line: Callable[[str], bool] | None = None
    # A nonzero exit is a clean negative when the tool prints this exact line
    # (after ANSI colour is stripped) and writes nothing to stderr.
    clean_negative_line: re.Pattern | None = None
    # A parsed target that is only an external reference (for example a
    # third-party URL copied out of JavaScript) is ignored rather than counted
    # as an out-of-scope error.
    ignored_target: Callable[[str, str], bool] | None = None
    stdin_kind: str = "host"
    # A tool that opens an interactive shell after a confirmed hit has nothing to
    # read in a batch job and loops forever. This constant answer is written to
    # its stdin once so the process can exit; it never feeds targets.
    prompt_reply: str | None = None
    blocked_reason: str = ""
    # Tools that read their own configuration from $HOME (and so can only see
    # the files Warden stages in the job workspace) declare it here. Native
    # execution otherwise keeps the operator's home in place.
    private_home: bool = False
    option_meta: dict[str, OptionMeta] = field(default_factory=dict)
    # Refuse a launch before it starts when the installed build cannot do the
    # job at all: returns the operator-facing reason, or None to proceed. Run
    # in a worker thread by the controller, so it may inspect the binary.
    preflight: Callable[[], str | None] | None = None

    @property
    def category(self) -> str:
        """The reviewed catalog group for this tool, if it has one."""
        from ..catalog import GROUPS
        for category, names in GROUPS.items():
            if self.name in names:
                return category
        return "other"


class SpecAdapter(Adapter):
    def __init__(self, spec: ToolSpec):
        self.spec = spec
        self.name = spec.name
        self.stdin = spec.stdin
        self.http = spec.http
        self.stdin_kind = spec.stdin_kind
        self.prompt_reply = spec.prompt_reply

    def build_cmd(self, target: str, options: dict, rate_cap: int) -> list[str]:
        from warden.core import Rejected

        from .native_args import expand
        from .native_options import NATIVE_OPTIONS, apply, validate

        options = expand(self.name, options)
        if not isinstance(options, dict):
            raise Rejected("options must be an object")
        # `rate` is always present as the controller's reservation. A spec
        # without a native rate flag may only reserve one unit; it must not
        # imply that an ignored user rate was applied to the subprocess. `proxy`
        # is accepted framework-wide: tools with native support consume it, others
        # are routed through proxychains by the controller when available.
        allowed = (set(self.spec.options) | set(NATIVE_OPTIONS.get(self.name, {}))
                   | COMMON_OPTIONS | {"rate", "proxy"})
        unknown = set(options) - allowed
        if unknown:
            raise Rejected(f"unsupported options: {', '.join(sorted(unknown))}")
        validate(self.name, options)
        for key, meta in self.spec.option_meta.items():
            if meta.required and (key not in options or options[key] is None or options[key] == ''
                                  or meta.kind == 'bool' and options[key] is not True):
                raise Rejected(f'{meta.label} is required')
        for key in self.spec.options & options.keys():
            meta = self.spec.option_meta.get(key, OPTION_META.get(key))
            if meta is not None:
                meta.validate(options[key])
        if options.get("proxy") is not None:
            from warden.core import validated_proxy
            validated_proxy(options["proxy"])
        if "rate" not in self.spec.options and options.get("rate", 1) != 1:
            raise Rejected(f"{self.name} has no native rate control; rate must be 1")
        command = self.spec.argv(target, options, rate_cap)
        # Check a plugin's base argv before manipulating it.
        if (not isinstance(command, list) or not command
                or any(not isinstance(value, str) or "\x00" in value or len(value) > 65536
                       for value in command) or not command[0]):
            raise Rejected("adapter argv must produce a non-empty list of text arguments")
        if self.spec.proxy_flag and options.get("proxy"):
            command.extend([self.spec.proxy_flag, options["proxy"]])
        final = apply(self.name, command, options)
        if self.spec.verify_flags:
            from .preflight import unsupported_flags

            rejected = unsupported_flags(final, self.spec.help_probes,
                                        self.spec.hidden_flags)
            if rejected:
                raise Rejected(
                    f"{self.name} does not accept {', '.join(rejected)}: the installed "
                    "binary's help does not list it, so this adapter's argv is out of "
                    "date with the build that would run it")
        # A Python tool started from its shebang buffers stdout when the pipe is
        # not a terminal, so its progress can stay invisible until it exits.  Run
        # it under its own interpreter with -u; compiled tools and shell/Ruby
        # wrappers are left exactly as written.  Applied after help verification,
        # which must still read the tool's own binary.
        from .launch import python_launch

        prefix = python_launch(final[0])
        if prefix is not None:
            final = [*prefix, *final[1:]]
        return final

    def parse_line(self, line: str) -> ParsedLine | None:
        return self.spec.parse(line)

    def parse_for_target(self, line: str, target: str) -> ParsedLine | None:
        if self.spec.parse_target is not None:
            return self.spec.parse_target(line, target)
        return self.parse_line(line)

    def parse_many(self, line: str) -> list[ParsedLine] | None:
        return self.spec.parse_many(line) if self.spec.parse_many is not None else None

    def parse_many_for_target(self, line: str, target: str) -> list[ParsedLine] | None:
        return (self.spec.parse_many_target(line, target) if self.spec.parse_many_target is not None
                else self.parse_many(line))

    def progress(self, line: str) -> Progress | None:
        if self.spec.progress_re is None:
            return None
        matches = list(self.spec.progress_re.finditer(line))
        if not matches:
            return None
        match = matches[-1]
        try:
            current, total = int(match[1]), int(match[2])
        except (ValueError, TypeError):
            return None
        return Progress(current, total) if 0 <= current <= total and total > 0 else None

    async def smoke_test(self, controller, target: str, options: dict,
                         expected_kind: str) -> dict:
        """Run on an explicitly supplied lab target and check expected output."""
        from warden.core import Rejected

        from .registry import _fingerprint

        if controller.jobs or controller.candidates or controller.seen_candidates:
            raise Rejected("smoke test requires a fresh isolated lab controller")
        fingerprint = await asyncio.to_thread(_fingerprint, self.name)
        submitted = await controller.submit(self.name, target, options)
        job = controller.jobs[submitted["id"]]
        await job.task
        produced = any(candidate["job"] == job.id and candidate["kind"] == expected_kind
                       for candidate in controller.candidates)
        return {"tool": self.name, "job": job.id, "state": job.state,
                "execution_fingerprint": fingerprint,
                "expected_kind": expected_kind, "progress_observed": job.progress_total > 0,
                "meter_required": controller._metered(self.name, job.options), "requests_sent": job.requests_sent,
                "reason": job.reason, "dropped": job.dropped, "stderr_tail": list(job.stderr)[-5:],
                "output_tail": [event["line"] for event in controller.events
                                if event["kind"] == "output" and event.get("job") == job.id][-5:],
                "produced_expected_output": produced,
                "compatible": job.state == "succeeded" and produced and
                              (not controller._metered(self.name, job.options) or job.requests_sent > 0)}
