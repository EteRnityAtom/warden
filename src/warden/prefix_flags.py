"""Researched default prefix flags and wordlist-required directory tools.

``REVIEWED_PREFIX_FLAGS`` records the reviewed default native flags for each
tool. Warden splits them into two groups for the web console:

* ``DEFAULT_PREFIX_FLAGS`` contains editable defaults. Editing these values
  changes the command.
* ``PINNED_PREFIX_FLAGS`` contains Warden-managed switches handled by the
  adapter. The console shows them as read-only so they do not appear editable
  while being silently ignored.

Directory brute-force tools require a wordlist path in the web form.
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

REVIEWED_PREFIX_FLAGS = {
    "alterx": "-silent",
    "amass": "-norecursive",
    "arjun": "--disable-redirects",
    "asnmap": "-silent",
    "assetfinder": "-subs-only",
    "cero": "-d",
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
    "gau": "--json",
    "ghauri": "--batch",
    "gobuster": "--no-error -q",
    "gospider": "-q --no-redirect",
    "graphw00f": "-d",
    "hakrawler": "-u",
    "httpx": "-silent -json -td -duc",
    "httpx-waf": "-silent -json -td -title",
    "interactsh-client": "-json",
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
    "x8": "--disable-colors --disable-progress-bar --disable-custom-parameters",
    "xss-chrome": "--max-params 20 --max-payloads 60 --timeout 15",
}


def _split_prefix_flags(tool: str, value: str) -> tuple[str, str]:
    from .adapters.native_args import PINNED

    pinned = PINNED.get(tool, ())
    editable: list[str] = []
    locked: list[str] = []
    for token in shlex.split(value):
        if token.startswith("-") and token.partition("=")[0] in pinned:
            locked.append(token)
        else:
            editable.append(token)
    return shlex.join(editable), shlex.join(locked)


def _build_prefix_tables():
    editable, pinned = {}, {}
    for tool, value in REVIEWED_PREFIX_FLAGS.items():
        editable[tool], pinned[tool] = _split_prefix_flags(tool, value)
    return editable, pinned


DEFAULT_PREFIX_FLAGS, PINNED_PREFIX_FLAGS = _build_prefix_tables()


def default_prefix_flags(tool: str) -> str:
    """Return the editable default prefix flags for one tool."""
    return DEFAULT_PREFIX_FLAGS.get(tool, "")


def pinned_prefix_flags(tool: str) -> str:
    """Return fixed Warden-managed switches that are not editable."""
    return PINNED_PREFIX_FLAGS.get(tool, "")


__all__ = [
    "DEFAULT_PREFIX_FLAGS",
    "DIRECTORY_BRUTEFORCE_TOOLS",
    "PINNED_PREFIX_FLAGS",
    "REVIEWED_PREFIX_FLAGS",
    "default_prefix_flags",
    "pinned_prefix_flags",
]
