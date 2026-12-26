"""Typed, bounded option metadata shared by forms and reviewed adapters."""

from dataclasses import dataclass


@dataclass(frozen=True)
class OptionMeta:
    kind: str
    label: str
    minimum: int = 1
    maximum: int | None = None
    choices: tuple[str, ...] = ()
    required: bool = False
    help: str = ''
    directory: bool = False

    def validate(self, value):
        from warden.errors import Rejected

        if self.kind == 'bool':
            good = type(value) is bool
        elif self.kind == 'int':
            good = (type(value) is int and value >= self.minimum
                    and (self.maximum is None or value <= self.maximum))
        else:
            good = isinstance(value, str) and 0 < len(value) <= 4096 and not any(ord(c) < 32 or ord(c) == 127 for c in value)
            if self.kind == 'choice':
                good = good and value in self.choices
        if not good:
            bounds = (f' ({self.minimum}–{self.maximum})'
                      if self.kind == 'int' and self.maximum is not None
                      else f' ({self.minimum}+)' if self.kind == 'int' else '')
            raise Rejected(f'Invalid {self.label}{bounds}')
        return value


# One contract for every tool: core, declarative adapters, CLI, TUI and IPC all
# accept these names, so a shared runtime setting never depends on the tool kind.
COMMON_OPTIONS = frozenset({"timeout", "stall_timeout", "attempt_timeout", "profile", "sensitive_approved", 'native_extra', 'prefix_flags', 'meter_http', 'exact_args', 'rotate_ip'})


def probe_preset_conflict(options: dict) -> str | None:
    """The refusal for one httpx command's preset options, or None.

    gate_probe is the wide preset without -pa, so asking for both is
    contradictory: one option promises the all-IP dialing the other removes.
    Both pipeline validation and the reviewed argv builder read this one
    predicate, so a submitted spec and a built command cannot disagree about
    which combinations are legal.
    """
    if options.get("haddix_preset") and options.get("gate_probe"):
        return "httpx options haddix_preset and gate_probe are mutually exclusive"
    return None

OPTION_META = {
    'exact_args': OptionMeta('str', 'Exact native arguments (optional; use {target})',
        help='Complete native argument list. Overrides generated argv; include input/output flags yourself. No shell evaluation.'),
    'meter_http': OptionMeta('bool', 'Measure HTTP requests through Warden (optional)'),
    'rate': OptionMeta('int', 'Rate (requests/sec)', maximum=None, help='Native rate or shared HTTP meter; 0 daemon limits disable the cap.'),
    'aggression': OptionMeta('choice', 'WhatWeb aggression', choices=('1', '3', '4'),
        help='Default 3 = aggressive. 1 = stealthy, 4 = heavy (can hang in 0.6.4).'),
    'threads': OptionMeta('int', 'Concurrency', maximum=None),
    'timeout': OptionMeta('int', 'Job timeout (seconds; 0 = no limit)', minimum=0, maximum=None,
        help='0 disables the wall-clock limit.'),
    'stall_timeout': OptionMeta('int', 'No-output timeout (seconds; 0 = no limit)', minimum=0, maximum=None,
        help='0 disables the no-output stall check.'),
    'attempt_timeout': OptionMeta('int', 'Attempt timeout (seconds; 0 = use job timeout)', minimum=0, maximum=None,
        help='Never above a positive job timeout.'),
    'wordlist': OptionMeta('path', 'Wordlist file', help='A path, @common, @quick-hits, or an available @trickest/wordlists/... selection.'),
    'fuzz_url': OptionMeta('str', 'FFUF URL template (uppercase FUZZ)', help='Use https://host/FUZZ, https://host/?q=FUZZ or https://FUZZ.authorized-domain/. Each generated request is scope checked.'),
    'request_body': OptionMeta('str', 'FFUF request body (optional FUZZ)', help='Native -d. Defaults to POST; use verb to choose another method.'),
    'headers': OptionMeta('str', 'FFUF headers (JSON array)', help='For example ["Host: FUZZ.example.com"]. Native -H can be repeated. Use an auth profile for credentials.'),
    'resolvers': OptionMeta('path', 'Resolver list'),
    'trusted_resolvers': OptionMeta('path', 'Trusted resolver list'),
    'trusted_only': OptionMeta('bool', 'Use explicitly trusted resolvers only'),
    'ports': OptionMeta('str', 'TCP ports (80,443,8000-8010)'),
    'top_ports': OptionMeta('int', 'TCP port preset (0 = all 65535, 100 or 1000)', minimum=0, maximum=None),
    'fingerprints': OptionMeta('path', 'Local Subzy fingerprint JSON'),
    'scheme': OptionMeta('choice', 'Protocol', choices=('http', 'https')),
    'templates': OptionMeta('path', 'Reviewed local Nuclei templates', directory=True),
    'dmarc_db': OptionMeta('path', 'Local DMARC reverse-lookup SQLite database',
        help='A read-only SQLite file the operator built or supplied; never bundled or fetched by Warden.'),
    'openintel_db': OptionMeta('path', 'OpenINTEL subs.db snapshot (SQLite)',
        help='The ~2.5 GB subs.db published with openintel-subs; opened read-only and never bundled, fetched or written by Warden.'),
    'templates_approved': OptionMeta('bool', 'I reviewed and approve these HTTP-only templates'),
    'sensitive_approved': OptionMeta('bool', 'Explicitly approve sensitive HTTP paths for this run'),
    'unsafe_verb_approved': OptionMeta('bool', 'Explicitly approve state-changing HTTP methods'),
    'verb': OptionMeta('choice', 'HTTP method', choices=('GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE')),
    'profile': OptionMeta('str', 'HTTP auth profile name', help='An existing unauth, low-priv or role-NAME identity; not a workspace.'),
    'proxy': OptionMeta('str', 'Upstream proxy URL', help='Optional; metered HTTP traffic still passes through Warden.'),
    'recursion': OptionMeta('bool', 'FFUF recursive discovery'),
    'recursion_depth': OptionMeta('int', 'FFUF maximum recursion depth', maximum=None),
    'recursion_strategy': OptionMeta('choice', 'FFUF recursion strategy', choices=('default', 'greedy')),
    'depth': OptionMeta('int', 'Crawl depth (0 = unlimited where supported)', minimum=0, maximum=None),
    'js_crawl': OptionMeta('bool', 'Parse JavaScript endpoints during crawling'),
    'severity': OptionMeta('str', 'Nuclei severities (comma-separated)'),
    'tags': OptionMeta('str', 'Nuclei tags (comma-separated)'),
    'scan_type': OptionMeta('choice', 'Nmap TCP scan type', choices=('connect', 'syn'), help='SYN scans need raw-socket privileges and may be unreliable on WSL loopback.'),
    'timing': OptionMeta('int', 'Nmap timing template (0–4)', minimum=0, maximum=4),
    'haddix_preset': OptionMeta('bool', 'Haddix wide-probe preset',
        help='HTTPX: adds status, title, content length, server, ASN, redirect location, all-IP probing and common alternate web ports.'),
    'gate_probe': OptionMeta('bool', 'Alive-gate wide probe',
        help='HTTPX: the wide probe without -pa all-IP dialing; keeps status, title, length, server, ASN, redirect location and the alternate web ports.'),
    'body_hash': OptionMeta('bool', 'Record SHA-256 body hash',
        help='HTTPX: adds -hash sha256; continuous diff can then detect a changed body at the same URL.'),
    'screenshot': OptionMeta('bool', 'Capture headless screenshots',
        help='HTTPX: adds -ss and saves screenshots for the authenticated Results gallery; requires Chrome/Chromium.'),
}


def metadata_error(meta) -> str:
    if not isinstance(meta, OptionMeta) or meta.kind not in {'int', 'bool', 'choice', 'str', 'path'}:
        return 'option metadata must be OptionMeta with a supported kind'
    if (not isinstance(meta.label, str) or not 1 <= len(meta.label) <= 120
            or any(ord(c) < 32 or ord(c) == 127 for c in meta.label)):
        return 'option label must be short text'
    if (type(meta.minimum) is not int or meta.minimum < 0
            or (meta.maximum is not None and (type(meta.maximum) is not int or meta.minimum > meta.maximum))):
        return 'invalid option bounds'
    if type(meta.required) is not bool or type(meta.directory) is not bool:
        return 'option required/directory switches must be booleans'
    if not isinstance(meta.help, str) or len(meta.help) > 1000:
        return 'option help must be short text'
    if (not isinstance(meta.choices, tuple) or len(meta.choices) > 100 or
            any(not isinstance(c, str) or not 1 <= len(c) <= 128
                or any(ord(char) < 32 or ord(char) == 127 for char in c) for c in meta.choices)
            or meta.kind == 'choice' and not meta.choices):
        return 'choice metadata needs bounded text choices'
    return ''
