"""Enumeration band: content, JavaScript and parameter discovery specs."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .spec import (
    ToolSpec,
    http_url,
    json_line,
    plain_line,
    rate,
    threads,
    url_line,
    wordlist,
)

# The exact labels tracking_relations.py prints before each ID.
TRACKING_KINDS = frozenset({"google_analytics", "google_analytics4",
                            "google_tag_manager", "facebook_pixel"})


def tracking_relation_line(line: str, target: str):
    """Bind one tracking ID to the page it was read from.

    The tool prints only ``kind:value``, and that value is not a host, so a raw
    line is dropped by the scope check. The fetched page is the scoped
    candidate; core keeps the IDs from every line in that page's record.
    """
    from .base import ParsedLine

    kind, separator, value = line.strip().partition(":")
    identifier = value.strip()
    if not separator or kind not in TRACKING_KINDS or not identifier:
        return None
    return ParsedLine(target, {"tracking_ids": [f"{kind}:{identifier}"]})


DIRSEARCH_URL = re.compile(r"https?://[^\s\"'<>\\]+")
GOBUSTER_HIT = re.compile(r"^\s*(/\S+|[A-Za-z0-9._~-][^\s]*)\s+\(Status:\s*\d{3}\)")


DIRSEARCH_NOISE_PREFIXES = (
    "Extensions:", "Wordlist size:", "Output File:", "Log File:", "Target:",
    "Threads:", "HTTP method:", "Prefixes:", "Suffixes:",
    "Cannot ", "Couldn't ", "SSL ", "Too many ", "Error with ", "Invalid ",
    "Request timeout:", "Failed to ", "There was a problem in the request to:",
    "Could not ", "CTRL+C detected:", "Added to the queue:",
    "Skipped the target due to ", "Runtime for target exceeded",
    "Pickle session files",
)


def dirsearch_line(line: str):
    from .base import ParsedLine

    match = DIRSEARCH_URL.search(line)
    if match is None or dirsearch_ignored(line):
        return None
    return ParsedLine(match.group(0))


def dirsearch_ignored(line: str) -> bool:
    """Banner, progress and network-error lines are expected non-results."""
    text = line.strip()
    if not text:
        return True
    if text.startswith(("_|.", "(_|||")):
        return True
    if re.match(r"^\[\d{2}:\d{2}:\d{2}\]\s+(Starting|Scanning):", text):
        return True
    if text == "Task Completed":
        return True
    if re.match(r"^\[[#\s.]*\]\s*\d+%", text):
        # dirsearch writes progress with carriage returns; when stdout is a
        # pipe a result can share the same line after the progress prefix.
        return DIRSEARCH_URL.search(text) is None
    if text == "Force quit!":
        return True
    return text.startswith(DIRSEARCH_NOISE_PREFIXES)


def arjun_ignored(line: str) -> bool:
    """Arjun banners, chunk progress and skipped targets are not parse gaps."""
    text = line.strip()
    if not text:
        return True
    if re.match(r"^\[!\]\s*Processing chunks:", text):
        return True
    # The parser runs before this fallback, so a real finding line (for example
    # "[+] Parameters found: q") is already kept; remaining bracketed lines
    # are arjun's status, parameter-extraction and skip messages.
    if text.startswith(("[*]", "[+]", "[!]", "[-]")):
        return True
    if "(//) v" in text and re.search(r"\(//\)\s*v\d", text):
        return True
    return bool(re.fullmatch(r"[_/|'().\s-]+", text))


_LINKFINDER_NOISE = re.compile(
    r'^(?:Traceback \(most recent call last\):|Usage:\s+python\s+|'
    r'File "[^"]+", line \d+)'
)


def linkfinder_ignored(line: str) -> bool:
    text = line.strip()
    return bool(_LINKFINDER_NOISE.match(text)
                or re.match(r"^Error:\s*invalid input defined or SSL error:", text))


def gobuster_line(line: str, target: str):
    from .base import ParsedLine

    match = GOBUSTER_HIT.match(line)
    if not match:
        return None
    return ParsedLine(urljoin(target.rstrip("/") + "/", match.group(1).lstrip("/")))


_TERMINAL_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\([A-Za-z0-9]|[=>])")


def _visible_line(line: str) -> str:
    """Strip terminal colour/control residue without changing normal text."""
    text = _TERMINAL_ANSI.sub("", line)
    return "".join(char for char in text if char == "\t" or ord(char) >= 32).strip()


def secretfinder_line(line: str, target: str):
    from .base import ParsedLine

    text = _visible_line(line)
    if not text:
        return None
    # SecretFinder's CLI output is ``name\t->\tsecret``. Older builds also
    # separate with plain ``->`` and prefix the name with ``[+]``.
    match = re.match(r"^(?:\[\+\]\s*)?(.+?)\s*(?:\t->\t|\t->|\s+->\s+)\s*(\S.*?)\s*$", text)
    if not match:
        return None
    name, secret = match.group(1).strip(), match.group(2).strip()
    if not name or not secret or name.lower().startswith("[ + ]"):
        return None
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return ParsedLine(target, {"finding_type": "secret", "name": name,
                               "sha256": digest}, "FINDING")


def secretfinder_ignored(line: str) -> bool:
    """SecretFinder status, banner and progress lines are not parse gaps.

    The reviewed CLI contract prints one URL banner (``[ + ] URL: ...``) and
    ``name<TAB>-><TAB>value`` findings. Some wrappers also print a bare
    JavaScript asset/library label (for example ``SmoothScroll`` from
    ``SmoothScroll.js``). A bare PascalCase label or .js/.mjs filename is
    narration because it has no finding delimiter; malformed rows with spaces,
    arrow delimiters, digits or secret-like punctuation stay parse gaps.
    """
    text = _visible_line(line)
    if not text:
        return True
    if re.match(r"^\[\s*\+\s*\]\s*(?:URL:|Run this tool)", text, re.IGNORECASE):
        return True
    if re.match(r"^\[\s*[*+!-]\s*\]", text):
        return True
    if re.match(r"^(?:Usage:\s+python|Error:|URL to access output:|Output can't be saved in|"
                r"your python regex isn't valid)", text, re.IGNORECASE):
        return True
    if re.match(r"^(?:fetching|processing|checking|scanning|started|finished|loading)\b",
                text, re.IGNORECASE):
        return True
    # JavaScript source narration (for example a beautified ``return`` line)
    # has no secret delimiter. Do not hide finding-shaped or malformed rows.
    if ("->" not in text
            and re.match(r"^(?:return|break|continue|else|try|finally|const|let|var|"
                         r"function|if|for|while|do|switch|case|default|throw|yield|"
                         r"await|async|class|export|import|new|delete|typeof|void)\b",
                         text, re.IGNORECASE)):
        return True
    # Bare JS library/asset labels are non-findings, but do not hide malformed
    # secret-like values (digits/punctuation) or multi-word broken rows.
    if (re.fullmatch(r"(?:[A-Z][A-Za-z_$]{1,63}(?:\(\))?|"
                     r"[A-Za-z_$][A-Za-z0-9_$-]*\.(?:js|mjs))",
                     text) and not re.search(r"\d", text) and "->" not in text):
        return True
    return False


_URL_IN_LINE = re.compile(r"(?:https?://|//)[^\s\"'<>\\]+")
_PATH_IN_LINE = re.compile(r"(?<![\w.])(/[A-Za-z0-9._~%!$&'()*+,;=:@/-]+)")


def linkfinder_line(line: str, target: str):
    from .base import ParsedLine

    text = line.strip()
    if not text or text.startswith("#") or _LINKFINDER_NOISE.match(text):
        return None
    if text.startswith("//"):
        return ParsedLine(urljoin(target, text.split()[0].rstrip(".,;:)]}")))
    match = _URL_IN_LINE.search(text)
    if match:
        return ParsedLine(urljoin(target, match.group(0).rstrip(".,;:)]}")))
    if any(char.isspace() for char in text):
        # LinkFinder prints prefixes such as "[+] /api/v1/users" or
        # "Endpoint: /api/v1/users"; keep the path token, not the whole line.
        match = _PATH_IN_LINE.search(text)
        if not match:
            return None
        value = match.group(1)
    else:
        value = text
    if value.startswith("/") or "/" in value:
        return ParsedLine(urljoin(target, value.rstrip(".,;:)]}")))
    # Inline scripts also reference relative files such as "gtm.js",
    # "lazy.action" or cache-busted chunks like "app.js?dpl=abc". Resolve
    # those against the page, like a browser does.
    if re.fullmatch(r"[A-Za-z0-9._~-]+\.[A-Za-z0-9._~-]+(?:\?[^\s]*)?", value):
        return ParsedLine(urljoin(target, value))
    return None


def linkfinder_external(line: str, target: str) -> bool:
    """True when LinkFinder copied an external URL from JavaScript text."""
    parsed = linkfinder_line(line, target)
    if parsed is None:
        return False
    try:
        source = urlsplit(parsed.value)
        base = urlsplit(target)
    except ValueError:
        return False
    if (source.scheme not in {"http", "https"} or not source.hostname
            or not base.hostname):
        return False
    from warden.domains import registrable_domain

    return registrable_domain(source.hostname) != registrable_domain(base.hostname)


def subjs_line(line: str, target: str):
    """Accept full script URLs and relative paths from subjs or its batches."""
    from .base import ParsedLine

    text = line.strip()
    if not text or text.startswith("#"):
        return None
    if text.startswith("//"):
        return ParsedLine(urljoin(target, text.split()[0].rstrip(".,;:)]}")))
    match = _URL_IN_LINE.search(text)
    if match:
        return ParsedLine(match.group(0))
    if text.startswith("/") or "/" in text:
        token = text.split()[0].strip(".,;:)]}")
        return ParsedLine(urljoin(target, token))
    return None


def x8_line(line: str):
    """Keep concrete parameterized x8 results only.

    x8 mixes its config header (``urls:``, ``proxy:``), a fuzz status row
    with ``%s``, a per-parameter progress row and a bare target URL into the
    output stream. None of those are discovered parameters.
    """
    value = _visible_line(line)
    if (not value.startswith(("http://", "https://"))
            or any(char.isspace() for char in value)
            or re.search(r"(?i)(?:%s|FUZZ|FUZ\d+Z)", value)):
        return None
    parsed = url_line(value)
    if parsed is None:
        return None
    query = urlsplit(parsed.value).query
    if not any(name for name, _value in parse_qsl(query, keep_blank_values=True)):
        return None
    return parsed


def wfuzz_command(target: str, options: dict, cap: int) -> list[str]:
    command = ["wfuzz", "-u", http_url(target, "wfuzz").rstrip("/") + "/FUZZ",
               "-w", wordlist(options, "wfuzz"), "--hc", "404", "-t", str(threads(options, default=100)),
               '-o', 'field', '--field', 'url']
    if options.get("proxy"):
        from warden.core import Rejected

        proxy = urlsplit(options["proxy"])
        if proxy.scheme not in {"http", "socks5"}:
            raise Rejected("wfuzz native route requires an HTTP or SOCKS5 proxy")
        command.extend(["-p", f"{proxy.hostname}:{proxy.port}:{proxy.scheme.upper()}"])
    return command


def wfuzz_ignored(line: str) -> bool:
    return wfuzz_line(line) is None


def feroxbuster_ignored(line: str) -> bool:
    text = line.strip()
    return not text or not text.startswith("{")


def x8_ignored(line: str) -> bool:
    text = _visible_line(line)
    if not text:
        return True
    if x8_line(text) is not None:
        return False
    if text.startswith(("urls:", "methods:", "wordlist len:", "proxy:", "[info]", "GET ")):
        return True
    # x8 4.3 writes NUL padding before some status rows and prints the request
    # template as ``GET <url with %s> (<status>) [<size>] {<n>}``. The line is
    # normalised first, then accepted as configuration noise.
    if re.match(r"^GET\s+https?://\S+\s+\(\d{3}\)", text, re.IGNORECASE):
        return True
    # x8 4.x prints informational rows as ``<name>: page|code|text <n> -> <n>``
    # (also with a ``Response:`` / ``page :`` prefix or no name prefix), and
    # reason kinds such as ``reflects`` / ``changes reflections``.
    # Keep the accepted shapes explicit so unknown malformed rows stay gaps.
    if re.match(r"^(?:Response:\s*)?(?:page\s*:\s*)?(?:\S[^:]*:\s*)?"
                r"(?:page|code|text)\s+\d+\s*->\s*\d+(?:\s+.*)?$",
                text, re.IGNORECASE):
        return True
    if re.match(r"^(?:Response:\s*)?(?:\S[^:]*:\s*)?"
                r"(?:reflects|not reflected|changes reflections)\b(?::?\s+.*)?$",
                text, re.IGNORECASE):
        return True
    # YAML list rows from the printed configuration (urls/methods) are noise.
    if text.startswith("- "):
        return True
    if text.startswith(("[+]", "[*]", "[!]", "[-]", "[debug]", "[warn]",
                        "[warning]", "[error]", "[info]", "Error:", "error:",
                        "Warning:", "warning:", "WARN:", "warn:")):
        return True
    # x8 echoes the bare target (sometimes as a YAML list item) when no
    # parameter was found, or a template URL containing its fuzz marker.
    bare = text.lstrip("- ").strip()
    if bare.startswith(("http://", "https://")):
        if not any(c.isspace() for c in bare):
            return True
        if re.search(r"(?i)(?:%s|FUZZ|FUZ\d+Z)", bare):
            return True
    return False


def wfuzz_line(line: str):
    from .base import ParsedLine

    value = line.strip()
    if (not value.startswith(('http://', 'https://')) or any(char.isspace() for char in value)
            or re.search(r'FUZZ|FUZ\d+Z', value)):
        return None
    return ParsedLine(value)


_ARJUN_LAUNCH: list[str] | None = None


def launch_prefix(binary: str | None, wrapper) -> list[str]:
    """The command prefix for arjun: itself, or its interpreter and the wrapper.

    arjun's own stability probe crashes on a target that answers an error, so it
    runs through a wrapper that keeps its output and exit code.  The wrapper runs
    unbuffered (``-u``) so Warden sees its progress.  The wrapper must
    run under the interpreter from arjun's shebang: that is where its package is
    installed, and the daemon's virtualenv cannot import it.
    """
    if not binary or not Path(wrapper).is_file():
        return ["arjun"]
    try:
        with open(binary, "rb") as handle:
            shebang = handle.readline().decode("utf-8", "replace").strip()
    except OSError:
        return ["arjun"]
    if not shebang.startswith("#!"):
        return ["arjun"]
    parts = shebang[2:].split()
    if not parts or not Path(parts[0]).name.startswith("python"):
        return ["arjun"]
    # ``-u`` makes arjun's banner and chunk progress reach the pipe as they are
    # written: without it a long scan buffers everything, looks silent to the
    # stall watchdog and is killed at its bound with no report.
    # ``-I`` keeps the wrapper's own directory off sys.path: it lives beside a
    # module called ``enum``, which would otherwise shadow the stdlib one while
    # Python imports ``re``.  It also leaves arjun's system dist-packages intact.
    return [parts[0], "-u", "-I", str(wrapper)]


def arjun_launch() -> list[str]:
    """The arjun command prefix, decided once from the installed binary."""
    global _ARJUN_LAUNCH
    if _ARJUN_LAUNCH is None:
        _ARJUN_LAUNCH = launch_prefix(shutil.which("arjun"),
                                      Path(__file__).with_name("arjun_compat.py"))
    return _ARJUN_LAUNCH


def arjun_command(target: str, options: dict, cap: int) -> list[str]:
    # Conservative defaults: Arjun at 100 workers and an unlimited rate fills
    # the target's connection queue and then reports the resulting timeouts as
    # a rate limit. An explicit operator rate/thread count still wins.
    default_threads = 1 if options.get("stable_mode") or options.get("delay_seconds") else 5
    default_rate = min(cap, 20) if isinstance(cap, int) and cap > 0 else 20
    command = [*arjun_launch(), "-u", http_url(target, "arjun"),
               "-t", str(threads(options, default=default_threads)),
               "--disable-redirects", "--rate-limit", str(rate(options, cap, default_rate))]
    if options.get("wordlist"):
        command.extend(["-w", wordlist(options, "arjun")])
    if options.get("chunk_size") is None:
        # Arjun 2.2.7 defaults to 250 parameters per GET chunk (~3 KB of URL),
        # which servers with a 2 KB request-line limit reject with HTTP 400 or
        # 413 until Arjun aborts after 20 bad requests. A 100-parameter default
        # stays under the common limit; the compatibility wrapper halves it
        # again when a stricter server still rejects the chunks. An explicit
        # chunk_size is applied by native_options instead.
        command.extend(["-c", "100"])
    return command


def _arjun_json(line: str, target: str):
    """Read the compact record our arjun wrapper writes after -oJ."""
    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(record, dict):
        return None
    url = target
    params = None
    if isinstance(record.get("params"), list):
        url = record.get("url") or record.get("endpoint") or target
        params = record["params"]
    elif len(record) == 1:
        candidate_url, item = next(iter(record.items()))
        if isinstance(item, dict) and isinstance(item.get("params"), list):
            url, params = candidate_url, item["params"]
    if not isinstance(url, str) or not isinstance(params, list):
        return None
    names = [name for name in params if isinstance(name, str)
             and re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", name)]
    return (url, names) if names else None


def arjun_line(line: str, target: str):
    from .base import ParsedLine

    structured = _arjun_json(line, target)
    if structured is not None:
        target, names = structured
        parts = urlsplit(target)
        query = parse_qsl(parts.query, keep_blank_values=True)
        query.extend((name, "") for name in names if name not in {key for key, _value in query})
        return ParsedLine(urlunsplit(parts._replace(query=urlencode(query))), {"parameters": names})
    match = re.search(r"\bParameters found:\s*(.+?)\s*$", line, re.IGNORECASE)
    if match is not None:
        names = [name.strip() for name in match[1].split(",")]
    else:
        # Arjun >= 2.2 reports each detection on its own line instead of a
        # "Parameters found" summary: "parameter detected: q, based on: ...".
        match = re.search(r"\bparameter detected:\s*([A-Za-z0-9_.\[\]-]{1,128})(?=,|\s|$)",
                          line, re.IGNORECASE)
        if match is None:
            return None
        names = [match[1]]
    if not names or any(not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", name)
                        for name in names):
        return None
    parts = urlsplit(target)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.extend((name, "") for name in names if name not in {key for key, _value in query})
    return ParsedLine(urlunsplit(parts._replace(query=urlencode(query))), {"parameters": names})


def arjun_records(line: str, target: str):
    from .base import ParsedLine

    structured = _arjun_json(line, target)
    url = structured[0] if structured is not None else target
    parsed = arjun_line(line, target)
    if parsed is None:
        return []
    parts = urlsplit(url)
    original = parse_qsl(parts.query, keep_blank_values=True)
    return [ParsedLine(urlunsplit(parts._replace(query=urlencode([*original, (name, "")]))),
                       {"parameters": [name]}) for name in parsed.record["parameters"]]


SPECS = (
    ToolSpec("feroxbuster", "feroxbuster",
             lambda t, o, r: ["feroxbuster", "-u", http_url(t, "feroxbuster"),
                              "-w", wordlist(o, "feroxbuster"), "--json", "--silent",
                              "-t", str(threads(o, default=100)), "--rate-limit", str(rate(o, r, r)),
                              "--depth", "1"],
             json_line,
             ignored_line=feroxbuster_ignored,
             options=frozenset({"wordlist", "rate", "threads"}),
             proxy_flag="--proxy",
             progress_re=re.compile(r"Progress:\s*(\d+)\s*/\s*(\d+)"),
             http=True,
             notes="JSON line output; depth stays at one directory level"),
    ToolSpec("dirsearch", "dirsearch",
             lambda t, o, r: ["dirsearch", "-u", http_url(t, "dirsearch"),
                              "-w", wordlist(o, "dirsearch"), "--full-url", "--no-color",
                              "-t", str(threads(o, default=100)), "--max-rate", str(rate(o, r, r))],
             dirsearch_line,
             ignored_line=dirsearch_ignored,
             options=frozenset({"wordlist", "threads", "rate"}),
             proxy_flag="--proxy",
             http=True,
             notes="path lines are extracted from the plain table"),
    ToolSpec("gobuster", "gobuster",
             lambda t, o, r: ["gobuster", "dir", "-u", http_url(t, "gobuster"),
                              "-w", wordlist(o, "gobuster"), "-t", str(threads(o, default=100)),
                              "--no-error", "-q"],
             url_line,
             parse_target=gobuster_line,
             proxy_flag="--proxy",
             options=frozenset({"wordlist", "threads"}),
             progress_re=re.compile(r"Progress:\s*(\d+)\s*/\s*(\d+)"),
             http=True,
             notes="quiet mode; the progress line drives the progress column"),
    ToolSpec("wfuzz", "wfuzz",
             wfuzz_command,
             wfuzz_line,
             ignored_line=wfuzz_ignored,
             options=frozenset({"wordlist", "threads", "proxy"}),
             http=True,
             notes="the FUZZ marker is appended by Warden, never supplied by the operator"),
    ToolSpec("arjun", "arjun",
             arjun_command,
             url_line,
             parse_target=arjun_line,
             parse_many_target=arjun_records,
             ignored_line=arjun_ignored,
             progress_re=re.compile(r"Processing chunks:\s*(\d+)\s*/\s*(\d+)"),
             options=frozenset({"threads", "rate", "wordlist"}),
             proxy_env=True,
             http=True,
             notes="parameter discovery; results remain endpoint candidates"),
    ToolSpec("x8", "x8",
             lambda t, o, r: ["x8", "-u", http_url(t, "x8"),
                              "-w", wordlist(o, "x8"), "-c", str(threads(o, default=100)),
                              "--disable-colors", "--disable-progress-bar", "--disable-custom-parameters",
                              "-O", "url", "-o", "/dev/stdout"],
             x8_line,
             ignored_line=x8_ignored,
             options=frozenset({"wordlist", "threads"}),
             proxy_flag="-x",
             http=True,
             notes="parameter discovery against one URL"),
    ToolSpec("linkfinder", "linkfinder",
             lambda t, o, r: ["linkfinder", "-i", http_url(t, "linkfinder"), "-o", "cli"],
             url_line,
             parse_target=linkfinder_line,
             ignored_line=linkfinder_ignored,
             ignored_target=linkfinder_external,
             options=frozenset(),
             proxy_env=True,
             http=True,
             notes="extracts links and endpoints from JavaScript"),
    ToolSpec("secretfinder", "SecretFinder",
             lambda t, o, r: ["SecretFinder", "-i", http_url(t, "secretfinder"), "-o", "cli"],
             plain_line,
             parse_target=secretfinder_line,
             ignored_line=secretfinder_ignored,
             options=frozenset(),
             proxy_env=True,
             http=True,
             notes="cli output; secrets are candidates for manual review only"),
    ToolSpec("subjs", "subjs",
             lambda t, o, r: ["subjs"], url_line,
             parse_target=subjs_line,
             options=frozenset(), stdin=True, http=True,
             notes="Warden fetches the scoped page through the shared meter, then "
                   "SubJS extracts script URLs from a private local document"),
    # tracking-relations fetches one page and extracts any GA/GTM/Pixel
    # tracking IDs it embeds. Phase 1 only: it reports IDs found on
    # already-in-scope pages for the operator to correlate by eye; it never
    # searches the wider internet for other domains sharing an ID (that needs
    # a paid reverse-analytics API this tool deliberately does not fake).
    ToolSpec("tracking-relations", "warden-tracking-relations",
             lambda t, o, r: ["warden-tracking-relations", "-u", http_url(t, "tracking-relations")],
             plain_line,
             parse_target=tracking_relation_line,
             options=frozenset(),
             proxy_flag="-x",
             http=True,
             notes="extracts GA/GTM/Facebook-Pixel tracking IDs from one page; a shared "
                   "ID across already-discovered hosts is a same-organisation signal"),
)

__all__ = ["SPECS", "dirsearch_line"]
