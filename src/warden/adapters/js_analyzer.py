"""Adapter for Warden's built-in, scope-gated JavaScript analysis bridge.

``js-analyze`` discovers and downloads inline, external, lazy and source-map
JavaScript through Warden's request meter, stores the artifacts under the
Warden data root, beautifies minified code and emits ordinary ENDPOINT,
FINDING and TECHNOLOGY records.  No secret value is emitted; findings carry a
digest and source location only.
"""

from __future__ import annotations

import sys

from .options import OptionMeta
from .spec import ToolSpec, http_url, json_line


def output_dir() -> str:
    from warden.environment import data_root

    return str(data_root() / "js-analysis")


def js_analyze_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    command = [
        sys.executable,
        "-u",
        "-m",
        "warden.js_analysis_bridge",
        "--target",
        http_url(target, "js-analyze"),
        "--output-dir",
        output_dir(),
    ]
    for domain in str(options.get("allow_domains") or "").split(","):
        domain = domain.strip()
        if domain:
            command.extend(["--allow-domain", domain])
    if options.get("no_subdomains"):
        command.append("--no-subdomains")
    if options.get("browser"):
        command.append("--browser")
    if "browser_wait" in options:
        command.extend(["--browser-wait", str(options.get("browser_wait"))])
    if options.get("no_browser_scroll"):
        command.append("--no-browser-scroll")
    for key, flag in (
        ("no_sourcemaps", "--no-sourcemaps"),
        ("no_lazy", "--no-lazy"),
        ("no_beautify", "--no-beautify"),
    ):
        if options.get(key):
            command.append(flag)
    command.extend(["--max-files", str(options.get("max_files", 0))])
    command.extend(["--max-file-bytes", str(options.get("max_file_bytes", 0))])
    command.extend(["--request-timeout", str(options.get("request_timeout", 20))])
    return command


SPECS = (
    ToolSpec(
        "js-analyze",
        "python3",
        js_analyze_argv,
        json_line,
        options=frozenset({
            "max_files", "max_file_bytes", "request_timeout", "allow_domains",
            "no_subdomains", "no_sourcemaps", "no_lazy", "no_beautify",
            "browser", "browser_wait", "no_browser_scroll",
        }),
        option_meta={
            "max_files": OptionMeta(
                "int", "Maximum resources to fetch", minimum=0, maximum=1_000_000,
                help="0 fetches every discovered in-scope page, script, source map and lazy chunk.",
            ),
            "max_file_bytes": OptionMeta(
                "int", "Maximum bytes per resource", minimum=0, maximum=1_000_000_000,
                help="0 reads each resource without a size cap.",
            ),
            "request_timeout": OptionMeta(
                "int", "Per-request timeout (seconds)", minimum=1, maximum=3600,
                help="Socket timeout for each fetched page, script or source map.",
            ),
            "allow_domains": OptionMeta(
                "str", "Authorized scope domains",
                help="Set automatically by Warden from the active scope filter.",
            ),
            "no_subdomains": OptionMeta(
                "bool", "Restrict fetching to exact hosts only",
                help="Set automatically by Warden when scope does not authorize subdomains.",
            ),
            "no_sourcemaps": OptionMeta(
                "bool", "Skip source-map downloads",
                help="Source-map references are still listed in the stored report.",
            ),
            "no_lazy": OptionMeta(
                "bool", "Skip lazy chunk and manifest discovery",
                help="External and inline scripts on the target page are still analyzed.",
            ),
            "no_beautify": OptionMeta(
                "bool", "Skip js-beautify formatting",
                help="Raw scripts are still stored and analyzed; only the readable copy is skipped.",
            ),
            "browser": OptionMeta(
                "bool", "Capture with headless Chromium (Playwright)",
                help="Optional browser mode for lazy-loaded or logged-in pages. Browser requests are scope-filtered and still pass through Warden's meter; plain HTTP fetch remains the default.",
            ),
            "browser_wait": OptionMeta(
                "int", "Browser wait after page load (seconds)", minimum=0, maximum=60,
                help="Extra time for lazy chunks or client-side redirects after load and scroll.",
            ),
            "no_browser_scroll": OptionMeta(
                "bool", "Skip scrolling in browser capture",
                help="Disable the scroll pass that triggers lazy route and chunk loading.",
            ),
        },
        http=True,
        proxy_env=True,
        notes=(
            "Warden JavaScript analysis: finds and downloads inline, external, lazy and "
            "source-map JavaScript within scope, stores private artifacts and report under "
            "the Warden data root, beautifies minified code, maps endpoints/routes/params, "
            "admin routes, feature flags, comments, dangerous functions/gadgets, API groups, "
            "libraries, frameworks and regex vs high-entropy secrets; always metered and "
            "secrets are emitted as redacted digests only"
        ),
    ),
)

__all__ = ["SPECS", "js_analyze_argv", "output_dir"]
