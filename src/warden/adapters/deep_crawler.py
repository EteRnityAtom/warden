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
    command = [
        sys.executable,
        "-u",
        "-m",
        "warden.deep_crawler_bridge",
        "--target",
        http_url(target, "deep-crawler"),
        "--max-urls",
        str(options.get("max_urls", 2000)),
        "--max-runtime",
        str(options.get("max_runtime", 10)),
        "--param-max-endpoints",
        str(options.get("param_max_endpoints", 25)),
        "--concurrency",
        str(threads(options, default=5, ceiling=50)),
        "--rate-limit",
        str(rate(options, rate_cap)),
        "--timeout",
        str(options.get("request_timeout", 10)),
    ]
    for key, flag in (
        ("no_passive", "--no-passive"),
        ("no_subdomains", "--no-subdomains"),
        ("render_js", "--render-js"),
        ("method_probe", "--method-probe"),
    ):
        if options.get(key):
            command.append(flag)
    # The crawler's own parameter phase tests a 146-name wordlist against
    # EVERY discovered endpoint after the crawl; it is unbounded in the number
    # of endpoints and duplicates the bounded arjun/x8 stages, so it is
    # opt-in rather than on by default.
    if options.get("no_params") or not options.get("params_discovery"):
        command.append("--no-params")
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
            "no_subdomains", "render_js", "method_probe", "rate",
        }),
        option_meta={
            "max_urls": OptionMeta(
                "int", "Maximum URLs crawled", maximum=100000,
                help="Hard cap passed to the crawler; the default is 2000, not unbounded.",
            ),
            "max_runtime": OptionMeta(
                "int", "Maximum crawl runtime (minutes)", maximum=1440,
                help="The crawler stops itself after this many minutes; Warden's job timeout still applies.",
            ),
            "request_timeout": OptionMeta(
                "int", "Native request timeout (seconds)", maximum=300,
                help="Per-request timeout inside the crawler.",
            ),
            "no_passive": OptionMeta("bool", "Skip passive archive discovery"),
            "no_params": OptionMeta("bool", "Skip hidden-parameter discovery"),
            "params_discovery": OptionMeta(
                "bool", "Probe every endpoint for hidden parameters",
                help="Opt-in. The crawler tests 146 parameter names against endpoints that "
                     "answered; arjun/x8 remain available as separate bounded stages.",
            ),
            "param_max_endpoints": OptionMeta(
                "int", "Maximum endpoints probed for hidden parameters", maximum=10000,
                help="0 probes every endpoint. Only used when params_discovery is enabled.",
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
            "local Go crawler: HTML, JavaScript, source-map and passive URL recon; output is "
            "capped and every emitted URL is scope-checked by Warden. Hidden-parameter probing "
            "is opt-in; arjun/x8 are the bounded route"
        ),
    ),
)
