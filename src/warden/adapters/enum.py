"""Enumeration band: content, JavaScript and parameter discovery specs."""

from __future__ import annotations

import hashlib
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


def dirsearch_line(line: str):
    from .base import ParsedLine

    match = DIRSEARCH_URL.search(line)
    return ParsedLine(match.group(0)) if match else None


def gobuster_line(line: str, target: str):
    from .base import ParsedLine

    match = GOBUSTER_HIT.match(line)
    if not match:
        return None
    return ParsedLine(urljoin(target.rstrip("/") + "/", match.group(1).lstrip("/")))


def secretfinder_line(line: str, target: str):
    from .base import ParsedLine

    name, separator, secret = line.partition("\t->\t")
    if not separator or not name.strip() or not secret.strip():
        return None
    digest = hashlib.sha256(secret.strip().encode("utf-8")).hexdigest()
    return ParsedLine(target, {"finding_type": "secret", "name": name.strip(),
                               "sha256": digest}, "FINDING")


def linkfinder_line(line: str, target: str):
    from .base import ParsedLine

    value = line.strip()
    if not value or any(char.isspace() for char in value) or value.startswith(("#", "//")):
        return None
    if value.startswith(("http://", "https://", "/")) or "/" in value:
        return ParsedLine(urljoin(target, value))
    return None


def x8_line(line: str):
    """Keep concrete x8 URLs; its status line uses %s as a fuzz placeholder."""
    parsed = url_line(line)
    if parsed is None or re.search(r"(?i)(?:%s|FUZZ|FUZ\d+Z)", parsed.value):
        return None
    return parsed


def wfuzz_command(target: str, options: dict, cap: int) -> list[str]:
    command = ["wfuzz", "-u", http_url(target, "wfuzz").rstrip("/") + "/FUZZ",
               "-w", wordlist(options, "wfuzz"), "--hc", "404", "-t", str(threads(options)),
               '-o', 'field', '--field', 'url']
    if options.get("proxy"):
        from warden.core import Rejected

        proxy = urlsplit(options["proxy"])
        if proxy.scheme not in {"http", "socks5"}:
            raise Rejected("wfuzz native route requires an HTTP or SOCKS5 proxy")
        command.extend(["-p", f"{proxy.hostname}:{proxy.port}:{proxy.scheme.upper()}"])
    return command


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
    command = [*arjun_launch(), "-u", http_url(target, "arjun"), "-t", str(threads(options, default=1)),
               "--disable-redirects", "--rate-limit", str(rate(options, cap))]
    if options.get("wordlist"):
        command.extend(["-w", wordlist(options, "arjun")])
    return command


def arjun_line(line: str, target: str):
    from .base import ParsedLine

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
    if not names or len(names) > 1000 or any(not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", name)
                                           for name in names):
        return None
    parts = urlsplit(target)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query.extend((name, "") for name in names if name not in {key for key, _value in query})
    return ParsedLine(urlunsplit(parts._replace(query=urlencode(query))), {"parameters": names})


def arjun_records(line: str, target: str):
    from .base import ParsedLine

    parsed = arjun_line(line, target)
    if parsed is None:
        return []
    parts = urlsplit(target)
    original = parse_qsl(parts.query, keep_blank_values=True)
    return [ParsedLine(urlunsplit(parts._replace(query=urlencode([*original, (name, "")]))),
                       {"parameters": [name]}) for name in parsed.record["parameters"]]


SPECS = (
    ToolSpec("feroxbuster", "feroxbuster",
             lambda t, o, r: ["feroxbuster", "-u", http_url(t, "feroxbuster"),
                              "-w", wordlist(o, "feroxbuster"), "--json", "--silent",
                              "-t", str(threads(o)), "--rate-limit", str(rate(o, r)), "--depth", "1"],
             json_line,
             options=frozenset({"wordlist", "rate", "threads"}),
             proxy_flag="--proxy",
             progress_re=re.compile(r"Progress:\s*(\d+)\s*/\s*(\d+)"),
             http=True,
             notes="JSON line output; depth stays at one directory level"),
    ToolSpec("dirsearch", "dirsearch",
             lambda t, o, r: ["dirsearch", "-u", http_url(t, "dirsearch"),
                              "-w", wordlist(o, "dirsearch"), "--full-url", "--no-color",
                              "-t", str(threads(o)), "--max-rate", str(rate(o, r))],
             dirsearch_line,
             options=frozenset({"wordlist", "threads", "rate"}),
             proxy_flag="--proxy",
             http=True,
             notes="path lines are extracted from the plain table"),
    ToolSpec("gobuster", "gobuster",
             lambda t, o, r: ["gobuster", "dir", "-u", http_url(t, "gobuster"),
                              "-w", wordlist(o, "gobuster"), "-t", str(threads(o)),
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
             options=frozenset({"wordlist", "threads", "proxy"}),
             http=True,
             notes="the FUZZ marker is appended by Warden, never supplied by the operator"),
    ToolSpec("arjun", "arjun",
             arjun_command,
             url_line,
             parse_target=arjun_line,
             parse_many_target=arjun_records,
             progress_re=re.compile(r"Processing chunks:\s*(\d+)\s*/\s*(\d+)"),
             options=frozenset({"threads", "rate", "wordlist"}),
             proxy_env=True,
             http=True,
             notes="parameter discovery; results remain endpoint candidates"),
    ToolSpec("x8", "x8",
             lambda t, o, r: ["x8", "-u", http_url(t, "x8"),
                              "-w", wordlist(o, "x8"), "-c", str(threads(o)),
                              "--disable-colors", "--disable-progress-bar", "--disable-custom-parameters",
                              "-O", "url", "-o", "/dev/stdout"],
             x8_line,
             options=frozenset({"wordlist", "threads"}),
             proxy_flag="-x",
             http=True,
             notes="parameter discovery against one URL"),
    ToolSpec("linkfinder", "linkfinder",
             lambda t, o, r: ["linkfinder", "-i", http_url(t, "linkfinder"), "-o", "cli"],
             url_line,
             parse_target=linkfinder_line,
             options=frozenset(),
             proxy_env=True,
             http=True,
             notes="extracts links and endpoints from JavaScript"),
    ToolSpec("secretfinder", "SecretFinder",
             lambda t, o, r: ["SecretFinder", "-i", http_url(t, "secretfinder"), "-o", "cli"],
             plain_line,
             parse_target=secretfinder_line,
             options=frozenset(),
             proxy_env=True,
             http=True,
             notes="cli output; secrets are candidates for manual review only"),
    ToolSpec("subjs", "subjs",
             lambda t, o, r: ["subjs"], url_line,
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
