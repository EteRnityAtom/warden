"""Adapter for the Go deep crawler published at github.com/EteRnityAtom/deep_crawler.

The crawler writes its findings to timestamped files instead of URL lines on
stdout.  A small bridge (``warden.deep_crawler_bridge``) owns that artifact
contract, applies Warden's bounds, and emits one JSON record per URL for the
normal scope and candidate pipeline.
"""

from __future__ import annotations

import sys

from .options import OptionMeta
from .spec import ToolSpec, http_url, json_line, rate, threads


def deep_crawler_argv(target: str, options: dict, rate_cap: int) -> list[str]:
    max_urls = options.get("max_urls", 40)
    if type(max_urls) is not int or max_urls <= 0:
        max_urls = 40
    max_runtime = options.get("max_runtime", 1)
    if type(max_runtime) is not int or max_runtime <= 0:
        max_runtime = 1
    command = [
        sys.executable,
        "-u",
        "-m",
        "warden.deep_crawler_bridge",
        "--target",
        http_url(target, "deep-crawler"),
        "--max-urls",
        str(max_urls),
        "--max-runtime",
        str(max_runtime),
        "--param-max-endpoints",
        str(options.get("param_max_endpoints", 0)),
        "--concurrency",
        str(threads(options, default=5, ceiling=100)),
        "--rate-limit",
        str(rate(options, rate_cap, rate_cap)),
    ]
    # The crawler's native per-request timeout is 10s. Passing "--timeout 0"
    # disables it, so one stalled connection can block an unbounded probe
    # phase forever. Keep the native default unless the operator requests a
    # positive per-request timeout; job timeout/stall stay separate and 0.
    request_timeout = options.get("request_timeout", 0)
    if isinstance(request_timeout, int) and request_timeout > 0:
        command.extend(["--timeout", str(request_timeout)])
    for key, flag in (
        ("no_passive", "--no-passive"),
        ("no_subdomains", "--no-subdomains"),
        ("render_js", "--render-js"),
        ("method_probe", "--method-probe"),
    ):
        if options.get(key):
            command.append(flag)
    # The crawler's own parameter phase tests a 146-name wordlist against
    # every discovered endpoint after the crawl. It is on by default so a
    # direct deep-crawl run does not silently miss hidden parameters; set
    # no_params (or params_discovery=false) to skip it.
    if options.get("no_params") or options.get("params_discovery") is False:
        command.append("--no-params")
    for domain in str(options.get("allow_domains") or "").split(","):
        domain = domain.strip()
        if domain:
            command.extend(["--allow-domain", domain])
    return command


SPECS = (
    ToolSpec(
        "deep-crawler",
        "deep_crawler",
        deep_crawler_argv,
        json_line,
        options=frozenset({
            "max_urls", "max_runtime", "request_timeout", "threads",
            "no_passive", "no_params", "params_discovery", "param_max_endpoints",
            "no_subdomains", "render_js", "method_probe", "rate", "allow_domains",
        }),
        option_meta={
            "max_urls": OptionMeta(
                "int", "Maximum URLs crawled", minimum=0, maximum=10**9,
                help="0 uses the bounded default of 40 URLs.",
            ),
            "max_runtime": OptionMeta(
                "int", "Maximum crawl runtime (minutes)", minimum=0, maximum=10**9,
                help="0 uses the bounded default of 1 minute.",
            ),
            "allow_domains": OptionMeta(
                "str", "Authorized scope domains",
                help="Set automatically by Warden from the active scope filter.",
            ),
            "request_timeout": OptionMeta(
                "int", "Native request timeout (seconds; 0 = native 10s default)", minimum=0,
                maximum=86400,
                help="Per-request socket timeout inside the crawler. 0 uses the native 10s "
                     "default so a stalled socket cannot block the unbounded crawl; job "
                     "timeout/stall remain separate.",
            ),
            "no_passive": OptionMeta("bool", "Skip passive archive discovery"),
            "no_params": OptionMeta("bool", "Skip hidden-parameter discovery"),
            "params_discovery": OptionMeta(
                "bool", "Probe every endpoint for hidden parameters",
                help="On by default. The crawler tests its 146-name list against every "
                     "discovered endpoint; set to false or set no_params to skip. "
                     "arjun/x8 remain separate stages.",
            ),
            "param_max_endpoints": OptionMeta(
                "int", "Maximum endpoints probed for hidden parameters", minimum=0,
                maximum=10**9, help="0 probes every endpoint (the default).",
            ),
            "no_subdomains": OptionMeta("bool", "Restrict crawling to the target host"),
            "render_js": OptionMeta(
                "bool", "Render JavaScript with local Chrome/Chromium",
                help="Optional; requires a browser on PATH. Static JS extraction runs without it.",
            ),
            "method_probe": OptionMeta(
                "bool", "Retry 401/403 endpoints with every HTTP method",
                help="Active: sends POST/PUT/DELETE/PATCH/HEAD/OPTIONS to protected endpoints and "
                     "can change server state. Off by default; the crawler stays GET-only.",
            ),
        },
        http=True,
        # The bridge forwards this to deep-crawler-go; declaring it here lets
        # Warden choose a verified native proxy route instead of proxychains.
        proxy_flag="--proxy",
        notes=(
            "local Go crawler: recursive HTML/JavaScript/source-map crawl and passive URL recon; "
            "bounded by default to 40 URLs and 1 minute with 5 workers; every emitted URL is "
            "scope-checked by Warden. Hidden-parameter probing runs by default against every "
            "endpoint; set no_params to skip. arjun/x8 remain separate stages"
        ),
    ),
)
