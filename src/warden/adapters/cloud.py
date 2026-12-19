"""Cloud band.

Only target-keyed cloud tooling becomes an adapter. The provider CLIs
(``aws``/``az``/``gcloud``), ``prowler``, ``scout``, ``pacu`` and ``cloudlist``
authenticate an account; they do not take a scan target, so they belong to
``doctor`` identity checks and to the operator's own credential context instead
of the job runner. ``cloud_enum`` remains blocked at launch unless native mode
is selected; in native mode its URL-bearing result lines become candidates.
"""

from __future__ import annotations

import re

from .base import ParsedLine
from .spec import ToolSpec, bare_host

CLOUD_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\([A-Za-z0-9]|[=>])")
CLOUD_URL = re.compile(r"https?://[^\s\"'<>\\]+")
CLOUD_NOISE = (
    "Keywords:", "Mutations:", "Brute-list:", "Error:", "Unknown status",
    "Timeout on ", "Connection error on", "Thanks for playing",
    "[+] All done", "[+] Checking", "[+] Mutations", "[+] Mutated",
    "Unknown status codes", "[!] ",
)


def cloud_clean(line: str) -> str:
    text = CLOUD_ANSI.sub("", line)
    return "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127).strip()


def cloud_enum_ignored(line: str) -> bool:
    """Banner, progress, status and error lines are expected cloud_enum noise."""
    text = cloud_clean(line)
    if not text:
        return True
    if text in {"cloud_enum", "##########################", "github.com/initstring"}:
        return True
    if text.startswith(CLOUD_NOISE) or text.startswith("    [!]"):
        return True
    if "complete..." in text and not CLOUD_URL.search(text):
        return True
    if text.startswith(("FILES:", "...empty bucket", "Checking for", "Brute-forcing",
                        "Testing across", "Testing ")):
        return True
    # Anything without a URL is narration (banners, progress, bucket-empty
    # notes). Only URL-bearing result lines can become candidates.
    return not CLOUD_URL.search(text)


def cloud_enum_line(line: str) -> ParsedLine | None:
    """Parse the URL carried by a cloud_enum bucket/app result line."""
    text = cloud_clean(line)
    if not text or cloud_enum_ignored(line):
        return None
    match = CLOUD_URL.search(text)
    if not match:
        return None
    url = match.group(0).rstrip(".,;)]}")
    if not url.startswith(("http://", "https://")):
        return None
    return ParsedLine(url, {"line": text[:200]})


SPECS = (
    ToolSpec("cloud_enum", "cloud_enum",
             lambda t, o, r: ["cloud_enum", "-k", bare_host(t, "cloud_enum")],
             cloud_enum_line,
             ignored_line=cloud_enum_ignored,
             options=frozenset(),
             notes="public bucket and app discovery for one keyword; URL-bearing result lines become candidates",
             blocked_reason="cloud_enum probes provider assets it derives from a keyword; "
                            "Warden cannot gate those outbound probes by its scope"),
)

__all__ = ["SPECS", "cloud_enum_ignored", "cloud_enum_line"]
