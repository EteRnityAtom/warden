"""Candidate-generation band.

Every tool here only proposes candidates. None of them promotes a result to a
finding: that requires manual proof through ``candidate-verify``. Active
request-generating tools are marked ``http=True`` so the sensitive-endpoint
guard in :mod:`warden.core` applies before launch.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

from .base import ParsedLine
from .options import OptionMeta
from .spec import (
    ToolSpec,
    http_url,
    tls_endpoint,
    parameterized_url,
    plain_line,
    service,
    wordlist,
)

# Discovered from real output: sslscan announces the endpoint as prose while
# sslyze prints host:port pairs (and rejects a URL target outright).
SSLSCAN_ENDPOINT = re.compile(r"Testing SSL server (\S+) on port (\d{1,5})")
# Dalfox prints one POC per confirmed XSS, URL last:
#   [POC][V][GET][inHTML-URL] http://host/echo?q=%22%3E%3Csvg...
DALFOX_POC = re.compile(r"\[POC\].*?(https?://\S+)")
GRAPHQL_HIT = re.compile(r"(?:\[!\]\s*)?Found GraphQL at\s+(https?://\S+)", re.IGNORECASE)
# "[+] The site http://x is behind Cloudflare (Cloudflare Inc.) WAF."
WAF_HIT = re.compile(r"(?:\[\+\]\s*)?The site\s+\S+\s+is behind\s+(.+)", re.IGNORECASE)
ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\([A-Za-z0-9]|[=>])")
# Hit-only tools report a finding about the URL they were given, so the candidate
# is that URL. A negative sentence must never look like a hit (sqlmap's
# "might not be injectable" is not "is vulnerable").
SQL_HIT = ("is vulnerable", "Type: boolean-based", "Type: error-based",
           "Type: UNION query", "Type: time-based")
COMMIX_HIT = ("is vulnerable", "seems to be injectable", "is injectable",
              "is likely vulnerable")
PARAM_HIT = ("[+] Valid parameter", "Parameters found")
# SSTImap prints this block only after it has identified an injectable
# template context. It runs in predetermined mode and exits without prompting.
SSTI_HIT = ("SSTImap identified the following injection point", "Vulnerability confirmed")
# crlfuzz -s prints only a confirmed hit, and what it prints is the injected URL.
CRLF_URL = re.compile(r"https?://\S+")


def crlf_line(line: str) -> ParsedLine | None:
    match = CRLF_URL.search(line)
    if not match:
        return None
    return ParsedLine(match[0].rstrip(".,;"), {"line": line.strip()[:200]}, "VULNERABILITY")


def _target_hit(markers: tuple[str, ...], event_type: str = ""):
    def parse(line: str, target: str | None = None) -> ParsedLine | None:
        text = line.strip()
        if not any(marker in text for marker in markers):
            return None
        if target is None:
            match = CRLF_URL.search(text)
            if match is None:
                return None
            target = match[0]
        return ParsedLine(target, {"line": text[:200]}, event_type)

    return parse


def dalfox_line(line: str) -> ParsedLine | None:
    match = DALFOX_POC.search(line)
    if not match:
        return None
    return ParsedLine(match[1], {"url": match[1]}, "VULNERABILITY")


def attack_noise(line: str) -> bool:
    """Expected banner and progress lines from hit-only injection scanners."""
    text = ANSI.sub("", line)
    # Drop any terminal control residue and timestamps sqlmap/commix add to
    # their progress lines ("[00:59:22] [INFO] testing connection").
    text = "".join(character for character in text
                   if ord(character) >= 32 and ord(character) != 127).strip()
    if not text:
        return True
    text = re.sub(r"^\[\d{1,2}:\d{2}:\d{2}\]\s*", "", text)
    # Interactive prompts sqlmap/commix print and then answer from the batch
    # stdin (redirect confirmation, cookie question, OS/tamper/404 questions).
    # They are normal scan narration, never a candidate or a parser gap.
    if re.search(r"\[(?:Y/n|y/N|Y/N|yes/no)\]\s*[YyNn]?\s*$", text):
        return True
    if re.search(r"\bdo you (?:want to|recognize|use|merge|follow|ignore)\b", text,
                 re.IGNORECASE) and "?" in text:
        return True
    if text.startswith(("got a 3", "you have not declared", "you declared some cookie",
                        "the value appears to be base64-encoded", "continuing in such cases")):
        if text.startswith("got a 3"):
            return bool(re.match(r"got a \d{3} redirect to ", text))
        return True
    if text.endswith((" > Y", " > N", "> Y", "> N")) and "?" in text:
        return True
    # sqlmap --batch still prints its target selection prompt and answer:
    # "[1/1] URL:", "GET https://target/?q=test", "> Y". They are narration,
    # not candidates or parser gaps.
    if re.fullmatch(r"\[\d+/\d+\]\s+(?:URL|Form):(?:\s+https?://\S+)?", text):
        return True
    if re.fullmatch(r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+https?://\S+", text):
        return True
    if re.fullmatch(r">\s*[A-Za-z]*", text):
        return True
    if text.startswith(("[INFO]", "[info]", "[WARNING]", "[warning]", "[WARN]", "[warn]",
                        "[CRITICAL]", "[critical]", "[ERROR]", "[error]", "[DEBUG]",
                        "[debug]", "[*]", "[+]", "[!]", "[.]", "[-]", "(!)")):
        return True
    # sqlmap prints an aggregated summary of HTTP error retries at exit, such
    # as "429 (Too Many Requests) - 7 times" or a comma-separated list of codes.
    # It narrates throttling; it is not a candidate or a parser gap.
    if re.fullmatch(
            r"\d{3}\s+\([^)]*\)\s+-\s+\d+\s+times"
            r"(?:\s*,\s*\d{3}\s+\([^)]*\)\s+-\s+\d+\s+times)*",
            text):
        return True
    if "sqlmap.org" in text or "commixproject.com" in text:
        return True
    if text.startswith(("Automated All-in-One", "An advanced SQL injection",
                        "Copyright ", "It is the end user's responsibility",
                        "Developers assume no liability")):
        return True
    if re.match(r"^(?:___|__H__|\|_|sqlmap)", text):
        return True
    if any(character in text for character in "╔╗╚╝║═╦╩╣╠╬▀█│┌┐└┘├┤┬┴┼─━"):
        return True
    if set(text) <= set("_|\\/.,'\"`[](){}<>:;+*#=~- "):
        return True
    return text.startswith(("/", "\\"))


def graphw00f_line(line: str, target: str | None = None) -> ParsedLine | None:
    text = ANSI.sub("", line).strip()
    match = GRAPHQL_HIT.search(text)
    if match:
        return ParsedLine(match[1].rstrip(".,;)]}"))
    # "[!] Found GraphQL." has no URL; the probed target is the endpoint.
    if target and re.search(r"\[!\]\s*Found GraphQL\.?\s*$", text):
        return ParsedLine(target)
    return None


def graphw00f_ignored(line: str) -> bool:
    """graphw00f's banner, endpoint checks and negative verdict are not gaps."""
    text = ANSI.sub("", line).strip()
    if not text:
        return True
    if text.startswith(("[*] Checking ", "[x] Could not find GraphQL", "{'User-Agent':")):
        return True
    if re.match(r"^(?:graphw00f - v|The fingerprinting tool for GraphQL|Dolev Farhi\b)", text):
        return True
    if text[0] in "+|*" and text[-1] in "+|*" and "Found GraphQL" not in text:
        return True
    return bool(re.search(r"\bNode [XYZ]\b", text) or set(text) <= {"*", " "})


def wafw00f_line(line: str, target: str) -> ParsedLine | None:
    text = ANSI.sub("", line).strip()
    if not text:
        return None
    # wafw00f -f csv -o - prints one row per target after this header.
    if text.startswith("url,"):
        return None
    try:
        row = next(csv.reader([text]))
    except (csv.Error, StopIteration):
        row = []
    if len(row) >= 5 and row[0].startswith(("http://", "https://")):
        # Two wafw00f CSV column orders exist: the reviewed build emits
        # url,detected,trigger_url,firewall,manufacturer while older builds
        # emitted url,trigger_url,detected,firewall,manufacturer. Locate the
        # boolean column instead of assuming one position.
        detected = row[1].strip().lower()
        if detected in {"true", "false"}:
            trigger, firewall, manufacturer = row[2].strip(), row[3].strip(), row[4].strip()
        elif row[2].strip().lower() in {"true", "false"}:
            detected = row[2].strip().lower()
            trigger, firewall, manufacturer = row[1].strip(), row[3].strip(), row[4].strip()
        else:
            return None
        if detected != "true" or not firewall or firewall.lower() in {"none", "no waf detected"}:
            return None
        return ParsedLine(target or row[0], {"waf": firewall,
                                            "manufacturer": manufacturer,
                                            "trigger_url": trigger})
    match = WAF_HIT.search(text)
    if not match:
        return None
    waf = match[1].strip().rstrip(".")
    if waf.lower() in {"none", "no waf detected"}:
        return None
    return ParsedLine(target, {"waf": waf})


def wafw00f_ignored(line: str) -> bool:
    """CSV header and ``detected=False`` rows are expected, not parse gaps."""
    text = ANSI.sub("", line).strip()
    if not text or text.startswith("url,"):
        return True
    try:
        row = next(csv.reader([text]))
    except (csv.Error, StopIteration):
        return False
    if not (len(row) >= 5 and row[0].startswith(("http://", "https://"))):
        return False
    for index in (1, 2):
        flag = row[index].strip().lower()
        if flag in {"true", "false"}:
            return flag != "true"
    return False


def testssl_openssl() -> str:
    """Resolve the reviewed wrapper from PATH or Warden's managed bin."""
    from ..environment import installed_binary
    return installed_binary("warden-testssl-openssl") or "warden-testssl-openssl"


@lru_cache(maxsize=8)
def _testssl_flags(path: str, mtime_ns: int, size: int) -> frozenset[str]:
    """Long switches the installed testssl help lists, or none when unreadable.

    Kali ships testssl builds both with and without ``--socket-timeout`` /
    ``--openssl-timeout``. Passing a switch the build does not know aborts the
    whole run with "unrecognized option" before a single test executes, which
    is the same argv-drift class of bug the dalfox adapter already guards.
    """
    try:
        result = subprocess.run([path, "--help"], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return frozenset()
    text = (result.stdout or "") + (result.stderr or "")
    if not re.search(r"(?im)^\s*(usage|options)\b", text):
        return frozenset()
    return frozenset(re.findall(r"(?<![\w-])(--[A-Za-z][\w-]*)", text))


def testssl_supports(flag: str) -> bool:
    """Whether the testssl that PATH launches lists one long switch.

    Unreadable help counts as unsupported: both timeouts are optional, so a
    wrapper whose help cannot be captured must not receive them.
    """
    from ..environment import installed_binary

    path = shutil.which("testssl") or installed_binary("testssl")
    if not path:
        return False
    try:
        info = Path(path).stat()
    except OSError:
        return False
    return flag in _testssl_flags(str(Path(path).resolve()), info.st_mtime_ns, info.st_size)


def testssl_argv(target: str, _options: dict, _rate: int) -> list[str]:
    command = ["testssl", "--openssl", testssl_openssl(), "--quiet", "--color", "0",
               "--warnings", "batch"]
    # Only the installed build's own help decides whether these exist.
    for flag in ("--socket-timeout", "--openssl-timeout"):
        if testssl_supports(flag):
            command.extend([flag, "5"])
    command.extend(["-p", "-s", tls_endpoint(target, "testssl")])
    return command


def sslyze_argv(target: str, _options: dict, _rate: int) -> list[str]:
    return ["sslyze", tls_endpoint(target, "sslyze")]


def sstimap_binary() -> str:
    """Accept the upstream names without silently choosing a different tool."""
    for name in ("SSTImap", "sstimap", "sstimap.py"):
        found = shutil.which(name)
        if found:
            return found
    return "SSTImap"


def testssl_line(line: str) -> ParsedLine | None:
    match = re.search(r"TARGET:\s*(\S+):(\d{1,5})", line) or HOST_PORT.search(line)
    return _service_line(match[1], match[2]) if match else None
HOST_PORT = re.compile(r"(?<![A-Za-z0-9_.:-])(\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}|"
                       r"(?=[A-Za-z0-9.-]*[A-Za-z])[A-Za-z0-9][A-Za-z0-9.-]*):(\d{1,5})\b")


def sslscan_argv(target: str, options: dict, _rate: int) -> list[str]:
    """Bound every TLS connection so one stalled handshake cannot hang the job.

    A plain HTTP endpoint is not a TLS target: sslscan would connect and then
    report every protocol disabled, which looked like a TLS finding. Reject
    the protocol mismatch before launch instead of retrying it.
    """
    return ["sslscan", "--no-colour", "--timeout=5", "--connect-timeout=5",
            tls_endpoint(target, "sslscan")]


def sslscan_line(line: str) -> ParsedLine | None:
    match = SSLSCAN_ENDPOINT.search(line)
    return _service_line(match[1], match[2]) if match else None


def sslscan_ignored(line: str) -> bool:
    return sslscan_line(line) is None


def sslyze_ignored(line: str) -> bool:
    return sslyze_line(line) is None


def sslyze_line(line: str) -> ParsedLine | None:
    match = HOST_PORT.search(line)
    return _service_line(match[1], match[2]) if match else None


def testssl_ignored(line: str) -> bool:
    return testssl_line(line) is None


def kite_wordlist(values: dict, tool: str) -> str:
    """kiterunner decodes a protobuf ``.kite`` routes file; plain text fails
    inside the tool with "failed to decode kite file"."""
    from warden.core import Rejected

    path = wordlist(values, tool)
    if not path.endswith(".kite"):
        raise Rejected(f"{tool} needs a .kite routes wordlist, not a text wordlist")
    return path


def _service_line(host: str, port: str) -> ParsedLine | None:
    number = int(port)
    if not 1 <= number <= 65535:
        return None
    if host.startswith("[") and host.endswith("]"):
        try:
            address = ipaddress.ip_address(host[1:-1])
        except ValueError:
            return None
        if address.version != 6:
            return None
        host = str(address)
    return ParsedLine(service(host, number), event_type="OPEN_TCP_PORT")


@lru_cache(maxsize=16)
def _dalfox_major_version(path: str, mtime_ns: int, size: int) -> int:
    """Major version of one installed dalfox build, or 2 when it is unreadable.

    v2 (Go) runs ``dalfox url <target>`` and v3 (Rust) renamed the single-target
    subcommand to ``scan``; both take the target positionally.
    """
    for probe in (["version"], ["--version"]):
        try:
            result = subprocess.run([path, *probe], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            continue
        match = re.search(r"\bv?(\d+)\.\d+", (result.stdout or "") + (result.stderr or ""),
                          re.IGNORECASE)
        if match:
            return int(match.group(1))
    return 2


def dalfox_major_version() -> int:
    """Major version of the dalfox that PATH will actually launch."""
    from ..environment import installed_binary

    path = shutil.which("dalfox") or installed_binary("dalfox")
    if not path:
        return 2
    try:
        info = Path(path).stat()
    except OSError:
        return 2
    return _dalfox_major_version(str(Path(path).resolve()), info.st_mtime_ns, info.st_size)


def dalfox_argv(target: str, options: dict, _rate: int) -> list[str]:
    url = parameterized_url(target, "dalfox")
    major = dalfox_major_version()
    subcommand = "scan" if major >= 3 else "url"
    command = ["dalfox", subcommand, url, "--silence"]
    # v2's headless verification needs a Chrome runtime and panics (exit 2)
    # inside chromedp when it cannot allocate one. Request scanning still runs
    # without it; v3 has no such switch. An explicit false keeps the old path.
    if major < 3 and options.get("skip_headless", True) is not False:
        command.append("--skip-headless")
    return command


def dalfox_ok_codes() -> frozenset[int]:
    """v2 exits 0 with or without a finding; v3 exits 1 when it found one."""
    return frozenset({0, 1}) if dalfox_major_version() >= 3 else frozenset({0})


def _bounded(options: dict, key: str, default: int, ceiling: int | None) -> int:
    from warden.core import positive_int

    return positive_int(options.get(key, default), key, ceiling)


def _limit(options: dict, key: str, default: int, ceiling: int | None) -> int:
    """Non-negative option where 0 means no limit."""
    from warden.core import limit_int

    return limit_int(options.get(key, default), key, ceiling)


def sstimap_argv(target: str, options: dict, _rate: int) -> list[str]:
    return [sstimap_binary(), "-u", parameterized_url(target, "sstimap"),
            "--no-color", "--level", str(_bounded(options, "level", 1, 5))]


def xss_chrome_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    command = [
        sys.executable,
        "-u",
        "-m",
        "warden.xss_chrome",
        "--url",
        # Forms on the page are a second injection surface, so a bare page URL
        # is a valid target; the scanner needs a query parameter or a form.
        http_url(target, "xss-chrome"),
        "--max-params",
        str(_limit(options, "max_params", 0, None)),
        "--max-payloads",
        str(_limit(options, "max_payloads", 0, None)),
        "--timeout",
        str(_limit(options, "request_timeout", 0, None)),
    ]
    extra = options.get("params")
    if isinstance(extra, str) and extra.strip():
        command += ["--params", extra.strip()]
    for key, flag in (("stop_after_first", "--stop-after-first"),
                      ("skip_forms", "--skip-forms"),
                      ("insecure", "--insecure")):
        if options.get(key):
            command.append(flag)
    return command


def xss_chrome_line(line: str) -> ParsedLine | None:
    """A confirmed popup record; a reflection-only line never reaches Warden."""
    try:
        record = json.loads(line)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(record, dict) or record.get("type") != "FINDING":
        return None
    url = record.get("url")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        return None
    kept = {key: record[key] for key in
            ("parameter", "payload", "context", "encoding", "proof", "source", "confidence",
             "method", "form_action")
            if key in record}
    return ParsedLine(url, {"url": url, **kept}, "FINDING")


SPECS = (
    # dalfox renamed its single-target subcommand between majors and flipped its
    # exit codes: v2 (Go) takes `dalfox url <target>`, exits 0 whether or not it
    # found anything, and exits 1 only when it could not run; v3 (Rust) takes
    # `dalfox scan <target>`, exits 1 when it reported a finding and 2 on an
    # input/config/runtime error. -S/--silence keeps stdout to findings.
    ToolSpec("dalfox", "dalfox",
             dalfox_argv,
             dalfox_line,
             options=frozenset(),
             proxy_flag="--proxy",
             http=True,
             ok_codes=dalfox_ok_codes,
             verify_flags=True,
             # An argv the installed build rejects is never a scan outcome.
             usage_error_re=re.compile(
                 r"(?i)unknown flag|unexpected argument|required arguments were not provided"
                 r"|(^|\s)error:|usage: dalfox"),
             notes="XSS probes; a [POC] line carries the candidate URL; v2 exits 0 with "
                   "or without a finding, v3 exits 1 when it reported one and 2 on error; "
                   "skip_headless drops v2's headless verification step (v3 has no such switch)"),
    ToolSpec("sqlmap", "sqlmap",
             lambda t, o, r: ["sqlmap", "-u", parameterized_url(t, "sqlmap"), "--batch",
                              "--level", "1", "--risk", "1", "--flush-session"],
             _target_hit(SQL_HIT, "VULNERABILITY"),
             parse_target=_target_hit(SQL_HIT, "VULNERABILITY"),
             ignored_line=attack_noise,
             options=frozenset(),
             proxy_flag="--proxy",
             http=True,
             # --smart is documented only in sqlmap's advanced help (-hh).
             verify_flags=True,
             help_probes=("-hh",),
             notes="level/risk default to sqlmap's conservative values; set level 5 "
                   "and risk 3 for full coverage; a confirmed injection reports the tested URL"),
    ToolSpec("ghauri", "ghauri",
             lambda t, o, r: ["ghauri", "-u", parameterized_url(t, "ghauri"), "--batch",
                              "--level", "1"],
             _target_hit(SQL_HIT, "VULNERABILITY"),
             parse_target=_target_hit(SQL_HIT, "VULNERABILITY"),
             ignored_line=attack_noise,
             options=frozenset(),
             proxy_flag="--proxy",
             http=True,
             verify_flags=True,
             notes="level 1 / risk 1 only; a confirmed injection reports the tested URL"),
    ToolSpec("commix", "commix",
             # Jobs run with stdin redirected, and commix then switches to
             # "stdin" target parsing and ignores --url; --ignore-stdin keeps it
             # on the URL the framework actually scoped.
             # --technique=C keeps the classic (response-differential) check: with
             # the default mix commix first attempts file-based output against the
             # web root and aborts the batch run when that path is unavailable.
             # A confirmed hit drops commix into its interactive os_shell, so the
             # job writes one "quit" answer instead of leaving the process
             # spinning on EOF. Detection itself is the reported finding.
             lambda t, o, r: ["commix", "--url=" + parameterized_url(t, "commix"),
                              "--batch", "--level=1", "--ignore-stdin", "--technique=C"],
             _target_hit(COMMIX_HIT, "VULNERABILITY"),
             parse_target=_target_hit(COMMIX_HIT, "VULNERABILITY"),
             ignored_line=attack_noise,
             options=frozenset(),
             proxy_flag="--proxy",
             http=True,
             prompt_reply="quit\n",
             verify_flags=True,
             # commix accepts --ignore-stdin but declares it with help=SUPPRESS.
             hidden_flags=frozenset({"--ignore-stdin"}),
             notes="non-interactive, level 1; a confirmed injection reports the tested URL"),
    ToolSpec("sstimap", "sstimap",
             sstimap_argv,
             _target_hit(SSTI_HIT, "VULNERABILITY"),
             parse_target=_target_hit(SSTI_HIT, "VULNERABILITY"),
             ignored_line=attack_noise,
             options=frozenset({"level"}),
             option_meta={"level": OptionMeta("int", "Escaping level (1–5)", minimum=1, maximum=5)},
             proxy_flag="-p",
             http=True,
             verify_flags=True,
             notes="SSTI detection in predetermined mode; a confirmed injection reports the tested URL"),
    ToolSpec("crlfuzz", "crlfuzz",
             lambda t, o, r: ["crlfuzz", "-u", http_url(t, "crlfuzz"), "-s"],
             crlf_line,
             options=frozenset(),
             proxy_flag="-x",
             http=True,
             notes="silent mode prints only the injected URL of a confirmed hit"),
    ToolSpec("graphw00f", "graphw00f",
             lambda t, o, r: ["graphw00f", "-d", "-t", http_url(t, "graphw00f")],
             graphw00f_line,
             parse_target=graphw00f_line,
             ignored_line=graphw00f_ignored,
             # Upstream exits 1 after this exact clean no-GraphQL verdict.
             clean_negative_line=re.compile(r"\[x\] Could not find GraphQL anywhere\."),
             options=frozenset(),
             proxy_flag="-p",
             http=True,
             notes="[!] Found GraphQL at <url> is the one positive line"),
    ToolSpec("wafw00f", "wafw00f",
             lambda t, o, r: ["wafw00f", "-f", "csv", "-o", "-", http_url(t, "wafw00f")],
             plain_line,
             parse_target=wafw00f_line,
             ignored_line=wafw00f_ignored,
             options=frozenset(),
             proxy_flag="-p",
             http=True,
             notes="only a '[+] The site ... is behind <waf>' line is a hit; the "
                   "'No WAF detected' line must never match"),
    # -p/-s bound the run to protocols and standard cipher categories: the full
    # test suite exceeds a fixture budget and says nothing extra about the adapter.
    ToolSpec("testssl", "testssl",
             testssl_argv,
             testssl_line,
             ignored_line=testssl_ignored,
             options=frozenset(),
             http=True,
             # A build that renamed a timeout switch must fail in the plan, not
             # in the target's first second.
             verify_flags=True,
             notes="TLS review of one host:port; protocols plus cipher categories only; "
                   "the socket/openssl timeouts are passed only when the installed "
                   "build's own help lists them"),
    # Evidence: against a self-signed fixture sslyze prints the full scan results
    # and then exits 1 (trust-store errors), so 1 means "scan done, problems seen".
    ToolSpec("sslyze", "sslyze",
             sslyze_argv,
             sslyze_line,
             ignored_line=sslyze_ignored,
             options=frozenset(),
             nonzero_ok=frozenset({1}),
             http=True,
             notes="TLS scan; sslyze takes host:port, not a URL"),
    ToolSpec("sslscan", "sslscan",
             sslscan_argv,
             sslscan_line,
             ignored_line=sslscan_ignored,
             options=frozenset(),
             http=True,
             notes="TLS scan of one host:port with bounded socket and connect timeouts; "
                   "set skip_cipher_suites for a faster protocol/certificate pass"),
    ToolSpec("kiterunner", "kiterunner",
             lambda t, o, r: ["kiterunner", "scan", http_url(t, "kiterunner"),
                              "-w", kite_wordlist(o, "kiterunner"), "-q",
                              "--fail-status-codes", "404"],
             plain_line,
             options=frozenset({"wordlist"}),
             http=True,
             notes="API route discovery is gated until a request-metered scan transport is implemented",
             blocked_reason="kiterunner scan uses a static HTTP client without a verified proxy route; "
                            "shared request metering is required, and proxychains cannot intercept this build"),
    # This build's help lists -json and -o but no -silent; passing an unknown
    # flag would abort the collector before it registers a callback host.
    ToolSpec("interactsh-client", "interactsh-client",
             lambda t, o, r: ["interactsh-client", "-json"],
             plain_line,
             options=frozenset(),
             long_running=True,
             notes="out-of-band collector; it registers a callback host rather than scanning, "
                   "and runs until the operator stops it"),
    # Dalfox and other scanners infer XSS from a reflected payload. This tool
    # drives headless Chromium instead and reports only a parameter where a
    # dialog carried this run's token, so a row is execution, not a guess.
    # The argv runs the module with this interpreter, so readiness must check
    # this exact path. A bare "python" made the card report PATH's interpreter,
    # which is not the one that imports playwright and launches Chromium.
    ToolSpec("xss-chrome", sys.executable,
             xss_chrome_argv,
             xss_chrome_line,
             options=frozenset({"params", "max_params", "max_payloads",
                                "request_timeout", "stop_after_first", "skip_forms", "insecure"}),
             option_meta={
                 "params": OptionMeta(
                     "str", "Extra parameter names to test",
                     help="Comma separated. Names already in the URL are tested too; a name "
                          "that is not present is added to the query string."),
                 "max_params": OptionMeta(
                     "int", "Maximum parameters tested (0 = no limit)", minimum=0,
                     maximum=None,
                     help="Each parameter costs one canary request, then one browser page per payload. "
                          "0 tests every query and POST form parameter."),
                 "max_payloads": OptionMeta(
                     "int", "Maximum payload attempts in total (0 = no limit)", minimum=0,
                     maximum=None,
                     help="0 tries every payload and encoding for each reflected parameter. "
                          "A confirmed parameter stops its own payload loop."),
                 "request_timeout": OptionMeta(
                     "int", "Page load timeout (seconds; 0 = no timeout)", minimum=0, maximum=None,
                     help="0 loads each page and canary request without a timeout."),
                 "stop_after_first": OptionMeta(
                     "bool", "Stop after the first confirmed parameter"),
                 "skip_forms": OptionMeta(
                     "bool", "Do not test POST forms on the page",
                     help="By default the page is read once, and every POST form field is "
                          "tested like a query parameter."),
                 "insecure": OptionMeta(
                     "bool", "Skip TLS verification for the canary fetch",
                     help="The browser still validates certificates; this only affects the "
                          "reflection probe used to pick a payload context."),
             },
             http=True,
             proxy_flag="--proxy",
             notes="headless Chrome proof: a finding needs a real dialog that carries the run "
                   "token; payloads and encodings come from the PortSwigger XSS material"),
)

__all__ = ["SPECS"]
