"""Researched default prefix flags and wordlist-required directory tools.

``REVIEWED_PREFIX_FLAGS`` records the reviewed default native flags for each
tool. Every reviewed flag is editable before launch. A saved or workflow
prefix that names a reviewed flag is treated as a full replacement: reviewed
default flags left out of it are removed from the command. A shorter legacy
prefix (no reviewed flag names) is added on top of the reviewed defaults so
older saved defaults and presets keep working.

Directory brute-force tools require a wordlist path in the web form. FFUF is
the single directory brute-force tool used by the curated workflows, and its
default is the SecLists ``big.txt`` wordlist when that file exists.
"""

from __future__ import annotations

import shlex

DIRECTORY_BRUTEFORCE_TOOLS = frozenset({
    "ffuf",
    "feroxbuster",
    "dirsearch",
    "gobuster",
    "wfuzz",
})
DEFAULT_DIRECTORY_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/big.txt"

# Flags Warden's parser, stdin contract or safety model depends on. A custom
# prefix may change values for them, but omitting one must not remove it from
# the command: without -json/-jsonl the output is no longer parseable, and
# without -no-stdin or --batch the tool can block on a terminal. An explicit
# value in the custom prefix still overrides the default value.
PROTECTED_PREFIX_FLAGS = {
    "amass": frozenset({"-norecursive"}),
    "arjun": frozenset({"--disable-redirects"}),
    "commix": frozenset({"--batch", "--ignore-stdin"}),
    "crlfuzz": frozenset({"-s"}),
    "deep-crawler": frozenset({"--no-params"}),
    "dirsearch": frozenset({"--full-url", "--no-color"}),
    "dnsx": frozenset({"-j"}),
    "feroxbuster": frozenset({"--json", "--silent", "--depth"}),
    "ffuf": frozenset({"-json", "-noninteractive"}),
    "gau": frozenset({"--json"}),
    "ghauri": frozenset({"--batch"}),
    "gobuster": frozenset({"-q", "--no-error"}),
    "httpx": frozenset({"-json", "-v"}),
    "httpx-waf": frozenset({"-json", "-v"}),
    "katana": frozenset({"-jsonl", "-dr", "-omit-raw", "-omit-body"}),
    "naabu": frozenset({"-j", "-no-stdin"}),
    "nmap": frozenset({"-sT", "-Pn", "-n"}),
    "nuclei": frozenset({"-jsonl", "-ni", "-dr", "-omit-raw", "-stats"}),
    "sqlmap": frozenset({"--batch"}),
    "tlsx": frozenset({"-json"}),
    "waybackurls": frozenset({"-no-subs"}),
}

REVIEWED_PREFIX_FLAGS = {
    "alterx": "-silent",
    "amass": "-norecursive",
    "arjun": "--disable-redirects",
    "asnmap": "-silent",
    "assetfinder": "-subs-only",
    # cero's -d takes the target domain; the adapter supplies it, not a prefix.
    "cero": "",
    "cloud_enum": "",
    "commix": "--batch --ignore-stdin",
    "crlfuzz": "-s",
    "ctfr": "",
    "dalfox": "--silence",
    "deep-crawler": "--no-params",
    "dirsearch": "--full-url --no-color",
    "dmarc-recon": "",
    "dnsgen": "",
    "dnsx": "-silent -duc -j",
    "feroxbuster": "--json --silent --depth 1",
    "ffuf": "-json -noninteractive",
    "framework-playbooks": "",
    "gau": "--json",
    "git-dumper": "",
    "githack": "",
    "github-subdomains": "",
    "ghauri": "--batch",
    "gobuster": "--no-error -q",
    "gospider": "-q --no-redirect",
    "graphw00f": "-d",
    "hakrawler": "-u",
    "httpx": "-v -json -td -duc",
    "httpx-waf": "-v -json -td -title",
    "interactsh-client": "-json",
    "js-analyze": "",
    "katana": "-jsonl -omit-raw -omit-body -dr -duc",
    "kiterunner": "-q",
    "kxss": "",
    "linkfinder": "",
    "masscan": "--wait 10",
    "naabu": "-j -silent -duc -no-stdin",
    "nmap": "-sT -Pn -n",
    "nomore403": "--json --no-banner --unique --rate-limit",
    "nuclei": "-jsonl -omit-raw -ni -dr -duc -stats",
    "openintel-subs": "",
    "puredns": "-q",
    "rustscan": "--greppable",
    "secretfinder": "",
    "shuffledns": "-silent -duc",
    "smuggler": "-q --no-color",
    "sqlmap": "--batch --smart --flush-session",
    "sslscan": "--no-colour",
    "sslyze": "",
    "sstimap": "",
    "subfinder": "-silent -duc",
    "subjs": "",
    "subzy": "--hide_fails --verify_ssl",
    "testssl": "--quiet",
    "tlsx": "-silent -json -duc",
    "tracking-relations": "",
    "urlfinder": "-silent -duc",
    "wafw00f": "",
    "waybackurls": "-no-subs",
    "waymore": "",
    "wfuzz": "--hc 404",
    "whatweb": "--max-threads 1",
    "ws-fuzz": "",
    "x8": "--disable-colors --disable-progress-bar --disable-custom-parameters",
    "xss-chrome": "--max-params 20 --max-payloads 60 --timeout 15",
}

# The console shows one editable field per tool. These maps remain for API
# compatibility: there are no hidden pinned flags any more.
DEFAULT_PREFIX_FLAGS = dict(REVIEWED_PREFIX_FLAGS)
PINNED_PREFIX_FLAGS = {tool: "" for tool in REVIEWED_PREFIX_FLAGS}


def default_prefix_flags(tool: str) -> str:
    """Return the reviewed default prefix flags for one tool."""
    return REVIEWED_PREFIX_FLAGS.get(tool, "")


def pinned_prefix_flags(tool: str) -> str:
    """Return fixed Warden-managed switches (none; all flags are editable)."""
    return ""


def prefix_mode(tool: str, value) -> str:
    """Classify a prefix value: ``default``, ``custom`` or ``extend``.

    ``custom`` means the text names at least one reviewed default flag and is
    not exactly the default. It replaces the default: reviewed flags absent
    from the text are removed. ``extend`` keeps all reviewed defaults and adds
    the given flags, which preserves legacy saved prefix values such as
    ``-mc 200`` and ``-t 2``.
    """
    from .adapters.native_args import tokens

    default = tokens(REVIEWED_PREFIX_FLAGS.get(tool, ""))
    try:
        raw = tokens(value) if value else []
    except Exception:
        return "extend"
    if not raw:
        return "default"
    if raw == default:
        return "default"
    default_flags = {shlex.split(token)[0].partition("=")[0]
                     for token in default if token.startswith("-")}
    raw_flags = {token.partition("=")[0] for token in raw if token.startswith("-")}
    return "custom" if default_flags & raw_flags else "extend"


__all__ = [
    "DEFAULT_DIRECTORY_WORDLIST",
    "DEFAULT_PREFIX_FLAGS",
    "DIRECTORY_BRUTEFORCE_TOOLS",
    "PROTECTED_PREFIX_FLAGS",
    "PINNED_PREFIX_FLAGS",
    "REVIEWED_PREFIX_FLAGS",
    "default_prefix_flags",
    "pinned_prefix_flags",
    "prefix_mode",
]
