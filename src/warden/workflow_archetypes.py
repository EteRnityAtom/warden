"""Curated, reviewable workflow archetypes for profile-scoped operation.

An archetype is deliberately only data: the web builder loads its pipeline
nodes, the operator reviews and edits them, and the existing preset store
validates and persists the result.  No archetype launches work by itself.

The six shapes match the operator workflow this project is built around:

* ``haddix-deep-recon``: the broad Haddix-style enumeration baseline, followed
  by parameter-bucket review queues. It never launches exploitation tools.
* ``deep-recon-2026``: the research-backed full-surface recon loop. It adds
  CT-log discovery, takeover screening, TLS SAN scraping, tracking-ID
  correlation, canary content discovery and a second parameter engine (x8) to
  the same gated discovery chain.
* ``haddix-app-deep-dive``: the deep-application half of the same methodology
  for one authorized app: HTTP/technology/JS/GraphQL/content/parameter mapping
  and manual review queues.
* ``quick-urls-inject``: a deliberately small enumeration-only URL/parameter
  chain for a profile that wants only archive URLs, crawling, JavaScript
  discovery and parameter triage.
* ``continuous-asset-monitor``: a recon subset intended for the daemon's
  recurring pipeline scheduler, with no automatic exploitation.
* ``exploitation-only``: the separate exploitation workflow. It contains only
  exploitation tools and takes one parameterized URL, normally sent from the
  Web UI after recon discovers query parameters.

Recon archetypes keep full enumeration coverage with no stage target caps,
full port range, unlimited crawl depth, unlimited job time and result budgets,
and full wordlists. Each stage runs until the tool ends; a saved preset can add
caps when an engagement needs a time budget.

Directory and ASN discovery use Warden's existing local adapters. FFUF is the
single directory brute-force stage; each archetype names its reviewed SecLists
wordlist, and the readiness/preview path reports a missing wordlist instead of
silently skipping the stage. Every stage option can be edited in the builder
before launch.
"""

from __future__ import annotations

import copy
from urllib.parse import parse_qsl, urlsplit

ARCHETYPE_IDS = frozenset({"haddix-deep-recon", "haddix-app-deep-dive",
                           "quick-urls-inject", "continuous-asset-monitor",
                           "deep-recon-2026", "exploitation-only"})
MODES = frozenset({"oneshot", "continuous"})

# Exploitation tools live only in the exploitation-only archetype and in the
# Web UI "Send to exploitation" action. Recon archetypes must never contain
# any of them.
EXPLOITATION_TOOL_ORDER = (
    "sqlmap", "ghauri", "sstimap", "commix", "dalfox", "crlfuzz",
    "kxss", "xss-chrome", "nuclei",
)
EXPLOITATION_TOOLS = frozenset(EXPLOITATION_TOOL_ORDER)


def exploitation_spec(target: str, tools=None) -> dict:
    """Build an exploitation-only pipeline for one parameterized URL."""
    if not isinstance(target, str) or len(target) > 4096:
        raise ValueError("exploitation target must be a URL string")
    parts = urlsplit(target)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("exploitation target must be an http(s) URL")
    if not any(name for name, _value in parse_qsl(parts.query, keep_blank_values=True)):
        raise ValueError("exploitation requires a parameterized URL with at least one query parameter")
    if tools is None:
        selected = set(EXPLOITATION_TOOL_ORDER)
    else:
        if not isinstance(tools, (list, tuple)) or not tools:
            raise ValueError("select at least one exploitation tool")
        unknown = [tool for tool in tools if tool not in EXPLOITATION_TOOL_ORDER]
        if unknown:
            raise ValueError(f"unknown exploitation tool: {unknown[0]}")
        selected = set(tools)
    nodes = [copy.deepcopy(node) for node in _exploitation_nodes()
             if node["tool"] in selected]
    return {"version": 1, "name": "exploitation-url", "target": target,
            "max_targets": 0, "timeout": 0, "nodes": nodes}


# Bucket names shared with triage.py.  Keeping the map here makes the
# generated DAG auditable without importing the network layer.
PLAYBOOKS = {
    "xss": ("dalfox",),
    "sqli": ("sqlmap", "ghauri"),
    "ssti": ("sstimap",),
    "cmdi": ("commix",),
    "ssrf": (),
    "redirect": (),
    "traversal": (),
    "xxe": (),
    "crlf": ("crlfuzz",),
    "nosql": (),
    "idor": (),
    "generic": (),
}

# Review buckets are local url-triage filters, not exploit stages. They launch
# no process and only sort discovered parameter URLs for manual review.
_REVIEW_BUCKETS = ("sqli", "xss", "ssti", "cmdi", "crlf", "traversal",
                   "xxe", "nosql", "idor", "ssrf", "redirect", "generic")


# The HTTP probe is the pipeline's alive gate: only a host that answers with
# a 200-500 status leaves it. The bound is written as a range; the httpx
# adapter spells it out, because that binary rejects a range in -mc.
ALIVE_STATUS_CODES = "200-500"


def _handoff_nodes(source="triage"):
    return [_bucket_node("bucket-" + bucket, bucket, source)
            for bucket in _REVIEW_BUCKETS]


def _node(identity, tool, input_value="target", *, output=None, options=None,
          max_targets=None, on_upstream_failure=None):
    value = {"id": identity, "tool": tool, "input": input_value}
    if output is not None:
        value["output"] = output
    if options:
        value["options"] = options
    if max_targets is not None:
        value["max_targets"] = max_targets
    if on_upstream_failure is not None:
        value["on_upstream_failure"] = on_upstream_failure
    return value


def _from(*identities, kind=None, transform=None, params_only=False, include_target=False):
    value = {"from": list(identities)}
    if kind:
        value["kind"] = kind
    if transform:
        value["transform"] = transform
    if params_only:
        value["params_only"] = True
    if include_target:
        value["include_target"] = True
    return value


def _bucket_node(identity, bucket, source):
    """Create a local review filter; static assets and resize routes are dropped."""
    return _node(identity, "url-triage", _from(source, kind="endpoint"),
                 output="endpoint",
                 options={"unique": "param", "params_only": True,
                          "exclude_static": True, "bucket": bucket})


def _exploitation_nodes():
    """Exploitation-only stages for one parameterized URL target."""
    nodes = []
    for tool in EXPLOITATION_TOOL_ORDER:
        options = {"templates_approved": True} if tool == "nuclei" else None
        nodes.append(_node(tool, tool, "target",
                           output="endpoint" if tool == "kxss" else "finding_candidate",
                           options=options, on_upstream_failure="skip"))
    return _unlimited(nodes)


# Enumeration tools whose reviewed adapter has a native rate/thread control.
# The unlimited pass sets the configured ceiling explicitly so discovery is
# not silently throttled by the controller's small default rate.
_UNLIMITED_RATE_TOOLS = frozenset({
    "subfinder", "dnsx", "httpx", "ffuf", "katana", "nuclei", "naabu",
    "urlfinder", "arjun", "deep-crawler", "puredns", "dirsearch", "feroxbuster",
})
_UNLIMITED_THREADS_TOOLS = frozenset({
    "asnmap", "dnsx", "httpx", "ffuf", "katana", "nuclei", "naabu", "tlsx",
    "cero", "subzy", "arjun", "deep-crawler", "whatweb", "gospider",
    "hakrawler", "subjs", "x8", "dalfox", "crlfuzz", "puredns",
    "dirsearch", "feroxbuster", "gobuster", "wfuzz",
})


def _unlimited(nodes):
    """Remove every stage cap, rate throttle and time limit from a graph.

    No stage target caps, no result limits, no wall-clock or stall timeout on
    any job, no port or crawl-depth cap, no implicit rate/thread default, and
    explicit approval for the sensitive paths Warden's scanners may reach.
    Local url-triage filters take no job options and stay untouched.
    """
    from .capacity import MAX_RATE_CAP

    result = []
    for node in nodes:
        clean = {key: value for key, value in node.items() if key != "max_targets"}
        tool = node.get("tool")
        if tool != "url-triage":
            options = dict(clean.get("options") or {})
            options["timeout"] = 0
            options["stall_timeout"] = 0
            options["sensitive_approved"] = True
            if tool in {"alterx", "waymore"}:
                options.pop("result_limit", None)
            if tool == "deep-crawler":
                options["max_urls"] = 0
                options["max_runtime"] = 0
            if tool == "js-analyze":
                options["max_files"] = 0
                options["max_file_bytes"] = 0
            if tool == "framework-playbooks":
                options["max_paths"] = 0
            if tool == "naabu":
                options["top_ports"] = 0
            if tool in {"katana", "gospider", "hakrawler"}:
                options["depth"] = 0
            if tool == "gospider":
                options["delay_seconds"] = 0
            if tool == "waybackurls":
                options["include_subdomains"] = True
            if tool == "gau":
                options["threads"] = 100
            if tool == "whatweb":
                # WhatWeb 0.6.4 level 4 (heavy) can spin indefinitely on a
                # responsive target; level 3 is the highest reliable level.
                # The adapter still accepts explicit aggression 4 on a node.
                options["aggression"] = "3"
            if tool == "sqlmap":
                options["level"] = 5
                options["risk"] = 3
                options["threads"] = 10
            if tool == "ghauri":
                options["level"] = 3
                options["threads"] = 10
            if tool == "commix":
                options["level"] = 3
            if tool == "sstimap":
                options["level"] = 5
            if tool == "dalfox":
                options["skip_headless"] = False
            if tool == "xss-chrome":
                options["max_params"] = 0
                options["max_payloads"] = 0
                options["request_timeout"] = 300
            if tool in _UNLIMITED_RATE_TOOLS:
                options["rate"] = MAX_RATE_CAP
            if tool in _UNLIMITED_THREADS_TOOLS:
                options["threads"] = 100
            clean["options"] = options
        result.append(clean)
    return result


def _deep_recon_nodes():
    nodes = [
        _node("asn", "asnmap", output="asset", max_targets=1,
              on_upstream_failure="skip"),
        _node("subdomains", "subfinder", output="asset"),
        _node("amass", "amass", output="asset"),
        _node("assetfinder", "assetfinder", output="asset"),
        # Every discovered host, including amass output, feeds DNS. The
        # unlimited pass removes alterx result limits and stage target caps;
        # the stage stays optional so a slow or failed amass skips cleanly.
        _node("permutations", "alterx",
              _from("subdomains", "assetfinder", kind="asset", transform="host"),
              output="asset", max_targets=10, on_upstream_failure="skip",
              options={"result_limit": 100}),
        # A second, independent permutation generator: dnsgen uses a different
        # name grammar, so its guesses complement alterx's.
        _node("permutations2", "dnsgen",
              _from("subdomains", "assetfinder", kind="asset", transform="host"),
              output="asset", on_upstream_failure="skip"),
        _node("dns", "dnsx",
              _from("subdomains", "amass", "assetfinder", "permutations",
                    "permutations2", kind="asset"),
              output="asset", max_targets=1000),
        # The port scan runs behind the alive gate, not on every resolved name:
        # on the reviewed run it spent 98 s on 117 names, most of which never
        # answered HTTP. It now sees only the hosts the probe kept.
        _node("ports", "naabu", _from("probe", kind="endpoint", transform="host"),
              output="service",
              options={"top_ports": 1000, "scan_type": "connect"},
              max_targets=20),
        # Alive gate: only hosts that answer with a 200-500 status leave this
        # stage. Everything below reads it, so an unresolvable or
        # non-responding host costs one probe and never launches another tool.
        # gate_probe is the wide probe without -pa: on five reviewed hosts -pa
        # emitted 68 rows for the same 20 URLs at 239 s, against 20 rows at
        # 122 s without it, and -ports (the :8080/:8443 endpoints) stays on.
        _node("probe", "httpx", _from("dns", kind="asset"), output="endpoint",
              max_targets=100,
              options={"gate_probe": True, "body_hash": True,
                       "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 900, "stall_timeout": 300}),
        _node("tls", "tlsx", _from("probe", kind="endpoint", transform="url"),
              output="asset", max_targets=50),
        _node("tlsscan", "sslscan", _from("probe", kind="endpoint", transform="url"),
              output="service", on_upstream_failure="skip"),
        # Archive providers only index hosts that answered at some point; a
        # permutation set is ~99% NXDOMAIN, so feeding it here dispatched
        # thousands of jobs that could never return a URL. Consume the live
        # probe output instead, exactly like crawl does.
        # Both archive pipelines are kept and every provider runs in its own
        # bounded lane: gau keeps fast providers while slow ones time out, and
        # waymore covers its wider provider set without letting a rate-limit
        # wait or a dead archive hold the workflow stage open.
        _node("passive", "waymore", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", max_targets=100,
              options={"timeout": 900, "stall_timeout": 600}),
        _node("gau", "gau", _from("probe", kind="endpoint", transform="host"),
              output="endpoint",
              options={"providers": "wayback,commoncrawl,otx,urlscan"}),
        _node("waybackurls", "waybackurls", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", on_upstream_failure="continue"),
        _node("urlfinder", "urlfinder", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", max_targets=100, on_upstream_failure="skip"),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=100,
              options={"depth": 3, "js_crawl": True, "disable_unique_filter": True}),
        _node("gospider", "gospider", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        _node("hakrawler", "hakrawler", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        # The deep crawl starts from a probed URL, not the bare target.
        # Archive providers cover Wayback and arjun/x8 cover hidden parameters,
        # so skip duplicate passive lookups and the slow hidden-parameter
        # sweep. The unlimited pass removes its URL and runtime caps.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 0, "max_runtime": 0,
                       "no_passive": True, "no_params": True,
                       "timeout": 86400, "stall_timeout": 3600}),
        # Warden JavaScript analysis: download the page's inline, external, lazy
        # and source-map JavaScript, store and beautify it, then map routes,
        # parameters, feature flags, sinks/gadgets, APIs, libraries and secrets.
        _node("jsmap", "js-analyze",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        # JavaScript and secret extraction run on whatever the earlier stages
        # managed to produce: three stalled katana jobs out of 190 made crawl
        # partial, and a skip-on-any-upstream-failure gate then discarded the
        # 9,256 endpoints it had already crawled.
        _node("scripts", "subjs",
              _from("probe", "crawl", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30, on_upstream_failure="continue"),
        # Both script parsers read the .js URLs the crawl and the deep crawl
        # loaded, not only what subjs could fetch. subjs asks each page for its
        # script tags, and a host that answers 403 to those page requests hands
        # it nothing: a deep run on coderabbit.ai ran 30 subjs jobs and produced
        # zero scripts, so linkfinder and secretfinder had 0 input and ended
        # empty next to 155 script URLs the crawl had already reported.
        _node("jslinks", "linkfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="endpoint", max_targets=30, on_upstream_failure="continue"),
        _node("secrets", "secretfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="finding_candidate", max_targets=10, on_upstream_failure="continue"),
        _node("jsbundles", "js-analyze",
              _from("scripts", "crawl", "deepjs", "jslinks", "passive", "gau",
                    "waybackurls", "urlfinder", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        _node("tech", "whatweb",
              _from("passive", "crawl", "deepjs", "scripts", "jslinks",
                    kind="endpoint", transform="url"),
              output="endpoint", max_targets=50),
        _node("waf", "wafw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=10, on_upstream_failure="skip",
              options={"timeout": 180, "stall_timeout": 120}),
        _node("graphql", "graphw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=10, on_upstream_failure="skip",
              options={"timeout": 600, "stall_timeout": 300}),
        _node("githack", "githack", _from("probe", kind="endpoint", transform="url"),
              output="finding_candidate", on_upstream_failure="skip"),
        _node("dirs", "ffuf", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20,
              options={"wordlist": "/usr/share/seclists/Discovery/Web-Content/big.txt",
                       "autocalibration": True,
                       "threads": 4, "timeout": 7200, "stall_timeout": 1200}),
        _node("endpoints", "url-triage",
              _from("passive", "gau", "waybackurls", "urlfinder", "crawl",
                    "gospider", "hakrawler", "deepjs", "jsmap", "jsbundles", "tech",
                    "waf", "graphql", "scripts", "jslinks", "dirs", kind="endpoint"),
              output="endpoint", max_targets=200,
              options={"unique": "endpoint", "archive_fallback": True}),
        # The status pre-probe runs first: archive and crawl endpoints arrive
        # without a status, and arjun aborts on a base URL that answers
        # 4xx/5xx. It keeps the wide preset without -pa; only the alive gate
        # uses gate_probe.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=400,
              options={"rank_params": True, "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
        # Two independent parameter engines run over every probed endpoint.
        # The unlimited pass sets their maximum native rate and thread counts.
        _node("params", "arjun",
              _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=300,
              options={"rate": 2, "threads": 2}),
        _node("params2", "x8",
              _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=300,
              options={"threads": 10}),
        _node("triage", "url-triage",
              _from("passive", "gau", "waybackurls", "urlfinder", "crawl",
                    "gospider", "hakrawler", "deepjs", "jsmap", "jsbundles", "tech",
                    "waf", "graphql", "scripts", "jslinks", "dirs", "params", "params2", kind="endpoint"),
              output="endpoint", max_targets=500,
              options={"unique": "param", "params_only": True}),
        # Final active-status check over every collected endpoint (and any new
        # parameter URLs found by arjun/x8). HTTPX batches the URLs on stdin, so
        # thousands of endpoints become a few jobs instead of thousands.
        _node("verify", "httpx",
              _from("endpoints", "params", "params2", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
    ]
    return _unlimited(nodes + _handoff_nodes())


def _quick_nodes():
    nodes = [
        _node("gau", "gau", output="endpoint", max_targets=100,
              options={"providers": "wayback,commoncrawl,otx,urlscan"}),
        _node("katana", "katana", output="endpoint", max_targets=100),
        # gau covers Wayback and arjun/x8 cover hidden parameters; skip the
        # crawler's duplicate passive lookups and slow hidden-parameter sweep.
        _node("deepjs", "deep-crawler", output="endpoint", max_targets=1,
              options={"max_urls": 0, "max_runtime": 0,
                       "no_passive": True, "no_params": True,
                       "timeout": 86400, "stall_timeout": 3600}),
        _node("jsbundles", "js-analyze",
              _from("gau", "katana", "deepjs", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        _node("tech", "whatweb", _from("gau", "katana", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30),
        _node("endpoints", "url-triage", _from("gau", "katana", "deepjs", "jsbundles", "tech", kind="endpoint"),
              output="endpoint", max_targets=100,
              options={"unique": "endpoint", "archive_fallback": True}),
        # arjun aborts on a base URL that answers 4xx/5xx and crawled URLs
        # carry no status, so a bounded probe stamps every input first.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=40,
              options={"rank_params": True, "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("params", "arjun", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("params2", "x8", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("verify", "httpx",
              _from("endpoints", "params", "params2", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("triage", "url-triage",
              _from("gau", "katana", "deepjs", "jsbundles", "tech", "params", "params2", kind="endpoint"),
              output="endpoint", max_targets=100,
              options={"unique": "param", "params_only": True}),
    ]
    return _unlimited(nodes + _handoff_nodes())


def _app_deep_nodes():
    """One application, not a whole apex: map the app, then validate it."""
    nodes = [
        # Same alive gate as the apex workflow: an application that answers
        # outside 200-500 gets no technology, crawl, JavaScript, content or
        # parameter stage at all.
        _node("probe", "httpx", output="endpoint", max_targets=5,
              options={"gate_probe": True, "body_hash": True,
                       "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 900, "stall_timeout": 300}),
        _node("tls", "tlsx", _from("probe", kind="endpoint", transform="url"),
              output="asset", max_targets=5, on_upstream_failure="skip"),
        _node("tlsscan", "sslscan", _from("probe", kind="endpoint", transform="url"),
              output="service", on_upstream_failure="skip"),
        _node("tech", "whatweb", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=10, on_upstream_failure="skip"),
        _node("waf", "wafw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=5, on_upstream_failure="skip",
              options={"timeout": 180, "stall_timeout": 120}),
        _node("graphql", "graphw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=5, on_upstream_failure="skip",
              options={"timeout": 600, "stall_timeout": 300}),
        _node("githack", "githack", _from("probe", kind="endpoint", transform="url"),
              output="finding_candidate", on_upstream_failure="skip"),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=100,
              options={"depth": 3, "js_crawl": True, "disable_unique_filter": True}),
        # The deep crawl starts from a probed URL, not the bare target.
        # arjun/x8 cover hidden parameters, so skip the slow hidden-parameter
        # sweep and keep its recursive JS crawl and JS/URL extraction. The
        # unlimited pass removes its URL and runtime caps.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 0, "max_runtime": 0,
                       "no_params": True,
                       "timeout": 86400, "stall_timeout": 3600}),
        _node("jsmap", "js-analyze",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        # JavaScript and secret extraction run on whatever the earlier stages
        # managed to produce: three stalled katana jobs out of 190 made crawl
        # partial, and a skip-on-any-upstream-failure gate then discarded the
        # 9,256 endpoints it had already crawled.
        _node("scripts", "subjs",
              _from("probe", "crawl", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30, on_upstream_failure="continue"),
        # Both script parsers read the .js URLs the crawl and the deep crawl
        # loaded, not only what subjs could fetch. subjs asks each page for its
        # script tags, and a host that answers 403 to those page requests hands
        # it nothing: a deep run on coderabbit.ai ran 30 subjs jobs and produced
        # zero scripts, so linkfinder and secretfinder had 0 input and ended
        # empty next to 155 script URLs the crawl had already reported.
        _node("jslinks", "linkfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="endpoint", max_targets=30, on_upstream_failure="continue"),
        _node("secrets", "secretfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="finding_candidate", max_targets=10, on_upstream_failure="continue"),
        _node("jsbundles", "js-analyze",
              _from("scripts", "crawl", "deepjs", "jslinks", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        # Directory brute force belongs on the probed origins, not on every
        # crawled asset URL. FFUF is the single directory brute-force tool and
        # defaults to the SecLists big.txt wordlist.
        _node("dirs", "ffuf", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20,
              options={"wordlist": "/usr/share/seclists/Discovery/Web-Content/big.txt",
                       "autocalibration": True,
                       "threads": 2, "timeout": 7200, "stall_timeout": 1200}),
        _node("endpoints", "url-triage",
              _from("probe", "tech", "waf", "graphql", "crawl", "deepjs",
                    "jsmap", "jsbundles", "scripts", "jslinks", "dirs", kind="endpoint"),
              output="endpoint", max_targets=200, options={"unique": "endpoint"}),
        # arjun aborts on a base URL that answers 4xx/5xx and crawled URLs
        # carry no status, so a bounded probe stamps every input first.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=40,
              options={"rank_params": True, "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("params", "arjun", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("params2", "x8", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("triage", "url-triage",
              _from("probe", "tech", "waf", "graphql", "crawl", "deepjs", "jsmap",
                    "jsbundles", "scripts", "jslinks", "dirs", "params", "params2", kind="endpoint"),
              output="endpoint", max_targets=200,
              options={"unique": "param", "params_only": True}),
        _node("verify", "httpx",
              _from("endpoints", "params", "params2", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES,
                       "timeout": 1800, "stall_timeout": 600}),
    ]
    return _unlimited(nodes + _handoff_nodes())


def _research_recon_nodes():
    """Research-backed widest surface chain with every stage behind a gate.

    The extra stages close the blind spots the public recon methodologies keep
    repeating: a second independent passive source (CT logs), takeover
    screening as soon as names resolve, certificate SAN pivots from live
    hosts, analytics/pixel correlation, a fast 419-path canary pass before the
    full wordlist and a second parameter engine. Every active per-host stage
    consumes the live HTTP probe and every optional stage skips cleanly when
    its tool is not ready. Exploitation tools are not part of this recon graph.
    """
    nodes = [
        _node("asn", "asnmap", output="asset", on_upstream_failure="skip"),
        _node("subdomains", "subfinder", output="asset"),
        _node("amass", "amass", output="asset", on_upstream_failure="skip"),
        _node("assetfinder", "assetfinder", output="asset", on_upstream_failure="skip"),
        # CT logs are independent from passive API sources: a certificate
        # logged there can name a host no passive provider indexes.
        _node("ct", "ctfr", output="asset", on_upstream_failure="skip",
              options={"timeout": 300, "stall_timeout": 180}),
        # CT is deliberately not an upstream here: a partial CT provider must
        # not skip permutations when subfinder and assetfinder already returned
        # names. CT still feeds DNS directly.
        _node("permutations", "alterx",
              _from("subdomains", "assetfinder", kind="asset", transform="host"),
              output="asset", on_upstream_failure="skip"),
        _node("permutations2", "dnsgen",
              _from("subdomains", "assetfinder", kind="asset", transform="host"),
              output="asset", on_upstream_failure="skip"),
        # Extra optional passive seeds: GitHub code search, OpenINTEL snapshot
        # and reverse-DMARC. OpenINTEL and DMARC require an operator-supplied
        # SQLite path, so readiness skips them cleanly unless configured.
        _node("github", "github-subdomains", output="asset", on_upstream_failure="skip"),
        _node("openintel", "openintel-subs", output="asset", on_upstream_failure="skip"),
        _node("dmarc", "dmarc-recon", output="asset", on_upstream_failure="skip"),
        _node("dns", "dnsx",
              _from("subdomains", "amass", "assetfinder", "ct", "permutations",
                    "permutations2", "github", "openintel", "dmarc",
                    kind="asset", include_target=True),
              output="asset", options={"threads": 100}),
        # Takeover screening is cheap once names resolve and belongs before
        # the expensive crawl/content/parameter work. It needs the shared HTTP
        # meter, so the readiness preflight marks it skipped on daemons that
        # do not provide one instead of failing the run.
        _node("takeover", "subzy", _from("dns", kind="asset"),
              output="finding_candidate", on_upstream_failure="skip",
              options={"threads": 100, "timeout": 600, "stall_timeout": 300}),
        # Alive gate: only hosts answering with a 200-500 status feed every
        # later active stage. include_target keeps an exact-host engagement
        # runnable when passive sources return nothing.
        # The gate checks the default HTTP ports to keep the alive gate fast;
        # the dedicated naabu ports stage below scans all 65,535 ports on every
        # live host. Putting that full range on httpx made one host wait on tens
        # of thousands of filtered TCP connects, and one job per host exhausted
        # memory when 85 hosts ran together.
        _node("probe", "httpx", _from("dns", kind="asset", include_target=True),
              output="endpoint",
              options={"gate_probe": True, "body_hash": True,
                       "match_codes": ALIVE_STATUS_CODES, "threads": 100,
                       "timeout": 900, "stall_timeout": 300}),
        _node("tls", "tlsx", _from("probe", kind="endpoint", transform="url"),
              output="asset", on_upstream_failure="skip", options={"threads": 100}),
        _node("tlsscan", "sslscan", _from("probe", kind="endpoint", transform="url"),
              output="service", on_upstream_failure="skip"),
        # SAN hostnames from a live certificate are another independent source
        # of names. They are recorded as assets for correlation and scope-checked
        # by the controller; only the live hosts feed later HTTP stages.
        _node("san", "cero", _from("probe", kind="endpoint", transform="host"),
              output="asset", on_upstream_failure="skip",
              options={"threads": 100, "timeout": 120, "stall_timeout": 60}),
        _node("ports", "naabu", _from("probe", kind="endpoint", transform="host"),
              output="service",
              options={"top_ports": 1000, "scan_type": "connect",
                       "rate": 100000, "threads": 100}),
        _node("tech", "whatweb", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip", options={"threads": 100}),
        _node("waf", "wafw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"timeout": 180, "stall_timeout": 120}),
        _node("waf-probe", "httpx-waf", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"threads": 100, "timeout": 900, "stall_timeout": 300}),
        # cloud_enum is blocked in non-native mode; native operators can opt in
        # and unready environments skip it without failing the run.
        _node("cloud", "cloud_enum", output="endpoint", on_upstream_failure="skip",
              options={"timeout": 900, "stall_timeout": 300}),
        _node("graphql", "graphw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"timeout": 600, "stall_timeout": 300}),
        _node("playbooks", "framework-playbooks",
              _from("probe", "tech", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"max_paths": 25}),
        _node("tracking", "tracking-relations",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"timeout": 120, "stall_timeout": 60}),
        # Multiple archive providers because each has different retention and
        # every one can rate-limit or omit a host. Inputs are live probe hosts.
        _node("passive", "waymore", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", on_upstream_failure="skip",
              options={"timeout": 900, "stall_timeout": 600}),
        _node("gau", "gau", _from("probe", kind="endpoint", transform="host"),
              output="endpoint",
              options={"providers": "wayback,commoncrawl,otx,urlscan"}),
        _node("waybackurls", "waybackurls",
              _from("probe", kind="endpoint", transform="host"),
              output="endpoint", on_upstream_failure="continue"),
        _node("urlfinder", "urlfinder", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", on_upstream_failure="skip"),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint",
              options={"depth": 3, "js_crawl": True, "disable_unique_filter": True,
                       "threads": 100}),
        _node("gospider", "gospider", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue",
              options={"threads": 100}),
        _node("hakrawler", "hakrawler", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue",
              options={"threads": 100}),
        # Archive providers cover Wayback and arjun/x8 cover hidden parameters.
        # Keep the crawler's recursive JS crawl and JS/URL parameter
        # extraction; skip its slow 3-worker hidden-parameter sweep and passive
        # phase so neither holds the parameter stages behind it.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint",
              options={"max_urls": 0, "max_runtime": 0,
                       "no_params": True, "no_passive": True,
                       "threads": 100, "timeout": 86400, "stall_timeout": 3600}),
        _node("jsmap", "js-analyze",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        _node("scripts", "subjs",
              _from("probe", "crawl", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        _node("jslinks", "linkfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        _node("secrets", "secretfinder",
              _from("scripts", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="finding_candidate", on_upstream_failure="continue",
              options={"timeout": 300, "stall_timeout": 180}),
        _node("jsbundles", "js-analyze",
              _from("scripts", "crawl", "deepjs", "jslinks", "passive", "gau",
                    "waybackurls", "urlfinder", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        # High-signal canary pass first: 419 paths complete quickly and catch
        # admin/API/config/source-control paths before the big wordlist runs.
        _node("quickdirs", "ffuf", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="skip",
              options={"wordlist": "@quick-hits", "threads": 100,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("git", "git-dumper", _from("probe", kind="endpoint", transform="url"),
              output="finding_candidate", on_upstream_failure="skip"),
        _node("githack", "githack", _from("probe", kind="endpoint", transform="url"),
              output="finding_candidate", on_upstream_failure="skip"),
        _node("dirs", "ffuf", _from("probe", kind="endpoint", transform="url"),
              output="endpoint",
              options={"wordlist": "/usr/share/seclists/Discovery/Web-Content/combined_directories.txt",
                       "autocalibration": True,
                       "threads": 100, "timeout": 7200, "stall_timeout": 1200}),
        # Archive endpoints are verified and parameter-scanned as soon as the
        # archive providers finish. Waiting for the crawl, fingerprint and
        # content stages queued behind them left the console showing only the
        # probe rows while tens of thousands of archive URLs sat unprobed.
        _node("endpoints", "url-triage",
              _from("passive", "gau", "waybackurls", "urlfinder",
                    kind="endpoint"),
              output="endpoint", options={"unique": "endpoint", "archive_fallback": True}),
        # Every endpoint pool feeds the parameter engines: archive URLs plus
        # the crawled and JavaScript-discovered pools triaged above. Reading
        # only the archive pool left crawled/JS routes untested by arjun/x8.
        _node("preparams", "httpx",
              _from("endpoints", "endpoints2", "endpoints3",
                    kind="endpoint", transform="url"),
              output="endpoint",
              options={"rank_params": True, "match_codes": ALIVE_STATUS_CODES,
                       "threads": 100, "timeout": 1800, "stall_timeout": 600}),
        _node("params", "arjun", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", options={"threads": 100}),
        # Two parameter engines: x8's different inference model catches
        # parameters arjun's single stability probe misses.
        _node("params2", "x8", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue",
              options={"threads": 100, "timeout": 1800, "stall_timeout": 600}),
        _node("triage", "url-triage",
              _from("passive", "gau", "waybackurls", "urlfinder", "crawl",
                    "gospider", "hakrawler", "deepjs", "jsmap", "jsbundles", "tech",
                    "waf", "graphql", "tracking", "scripts", "jslinks", "quickdirs", "dirs",
                    "params", "params2", kind="endpoint"),
              output="endpoint",
              options={"unique": "param", "params_only": True}),
        _node("endpoints2", "url-triage",
              _from("deepjs", "jsmap", "jsbundles", "scripts", "jslinks", "quickdirs", "dirs",
                    kind="endpoint"),
              output="endpoint", options={"unique": "endpoint"}),
        _node("endpoints3", "url-triage",
              _from("crawl", "gospider", "hakrawler", "tech", "waf",
                    "graphql", "tracking", kind="endpoint"),
              output="endpoint", options={"unique": "endpoint"}),
        # Probe the archive endpoint pool as soon as the triage stage finishes,
        # before the slow parameter engines complete. This fills the live
        # 200-500 endpoint and parameter views from stored archive URLs even
        # when every remote archive provider is rate-limited.
        _node("verify_archive", "httpx",
              _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES, "threads": 100,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("verify", "httpx",
              _from("endpoints", "params", "params2", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES, "threads": 100,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("verify2", "httpx", _from("endpoints2", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES, "threads": 100,
                       "timeout": 1800, "stall_timeout": 600}),
        _node("verify3", "httpx", _from("endpoints3", kind="endpoint", transform="url"),
              output="endpoint",
              options={"match_codes": ALIVE_STATUS_CODES, "threads": 100,
                       "timeout": 1800, "stall_timeout": 600}),
    ]
    return _unlimited(nodes + _handoff_nodes())


def _continuous_nodes():
    nodes = [
        _node("asn", "asnmap", output="asset", max_targets=1,
              on_upstream_failure="skip"),
        _node("subdomains", "subfinder", output="asset"),
        _node("dns", "dnsx", _from("subdomains", kind="asset"), output="asset"),
        # The seed is always probed: a single-host target has no subdomains,
        # so a dns-only handoff used to leave probe, katana and tech empty.
        # Same 200-500 alive gate as the other templates: a scheduled tick must
        # not spend its crawl and archive stages on a name that answered
        # nothing.
        _node("probe", "httpx", _from("dns", kind="asset", include_target=True),
              output="endpoint", max_targets=100,
              options={"gate_probe": True, "body_hash": True,
                       "match_codes": ALIVE_STATUS_CODES,
                       "timeout": 900, "stall_timeout": 300}),
        _node("passive", "gau", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", max_targets=100, options={"providers": "wayback,commoncrawl,otx,urlscan"}),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=100),
        # The deep crawl starts from the probe's live endpoint, not the raw
        # target: started on the seed it crawled a host that answered nothing.
        # gau covers Wayback; this workflow has no arjun/x8 stage, so keep the
        # crawler's hidden-parameter discovery on. Skip duplicate passive
        # lookups so they do not hold the deep crawl.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 0, "max_runtime": 0,
                       "no_passive": True,
                       "timeout": 86400, "stall_timeout": 3600}),
        _node("jsmap", "js-analyze",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", on_upstream_failure="continue"),
        _node("jsbundles", "js-analyze",
              _from("passive", "crawl", "deepjs", kind="endpoint", transform="javascript"),
              output="endpoint", on_upstream_failure="continue"),
        _node("tech", "whatweb",
              _from("passive", "crawl", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30),
        _node("triage", "url-triage",
              _from("passive", "crawl", "deepjs", "jsmap", "jsbundles", "tech", kind="endpoint"),
              output="endpoint", max_targets=100,
              options={"unique": "param", "params_only": True}),
        _bucket_node("bucket-idor", "idor", "triage"),
    ]
    return _unlimited(nodes)


_ARCHETYPES = (
    {
        "id": "haddix-deep-recon",
        "name": "Haddix Deep Recon",
        "mode": "oneshot",
        "interval": 86400,
        "description": (
            "Enumeration-only discovery baseline: ASN/CIDR, subdomains, DNS, ports, "
            "TLS/CT, HTTP fingerprints, archive URLs, crawl/JS, content discovery, "
            "parameter discovery and parameter-bucket review queues."
        ),
        "phases": (
            {"id": "seeds", "name": "Seeds, ASN and certificate metadata", "nodes": (
                "asn", "subdomains", "amass", "assetfinder", "permutations",
                "permutations2", "dns")},
            {"id": "surface", "name": "Ports, HTTP, technology and edge", "nodes": (
                "ports", "probe", "tls", "tlsscan", "tech", "waf", "graphql")},
            {"id": "urls", "name": "Archive, crawl, JavaScript and secrets", "nodes": (
                "passive", "gau", "waybackurls", "urlfinder", "crawl", "gospider",
                "hakrawler", "deepjs", "jsmap", "jsbundles", "scripts", "jslinks", "secrets")},
            {"id": "content", "name": "Directory and parameter discovery", "nodes": (
                "githack", "dirs", "endpoints", "preparams", "params", "params2")},
            {"id": "triage", "name": "Normalise, deduplicate and classify", "nodes": ("triage",)},
            {"id": "verify", "name": "Active status verification", "nodes": ("verify",)},
            {"id": "review", "name": "Manual review queues", "nodes": (
                "bucket-sqli", "bucket-xss", "bucket-ssti", "bucket-cmdi", "bucket-crlf",
                "bucket-traversal", "bucket-xxe", "bucket-nosql", "bucket-idor",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
        ),
        "playbooks": {
            "sqli": ["manual review; send a parameterized URL to Exploitation Only"],
            "xss": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssti": ["manual review; send a parameterized URL to Exploitation Only"],
            "cmdi": ["manual review; send a parameterized URL to Exploitation Only"],
            "crlf": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssrf": ["manual review; no automatic validator is prefilled"],
            "redirect": ["manual review; no automatic validator is prefilled"],
            "generic": ["manual review; no automatic validator is prefilled"],
            "idor": ["manual two-identity comparison; no automatic IDOR scanner"],
        },
        "notes": (
            ("This archetype is enumeration-only. It contains no sqlmap, ghauri, dalfox, "
             "sstimap, commix, crlfuzz, kxss or nuclei stage. Use the separate Exploitation "
             "Only workflow or the endpoint Send to exploitation action for an approved "
             "parameterized URL."),
            ("Archive, crawl, JavaScript, technology, WAF and GraphQL stages are separate so an "
             "operator can remove any source that is not authorized or not installed before preview."),
            "FFUF uses the SecLists big.txt wordlist; replace it in the builder if desired.",
            ("Only endpoints that answer with a 200-500 status are used after the HTTP probe: "
             "the port scan, archives, crawl, JavaScript, content and parameter stages never "
             "launch against a host that answered nothing."),
            ("Coverage and job time stay unlimited: no stage target caps, no result limit and no "
             "wall-clock or stall timeout on any stage. Scope and rate caps remain daemon-enforced; "
             "save a preset if an engagement needs a tighter budget."),
            ("SSRF, open-redirect, IDOR and generic review queues are manual; no exploitation "
             "tool is part of this recon workflow."),
            "Every finding remains a candidate until manual verification.",
        ),
        # No stage target truncation and no run-wide job budget.
        "pipeline": {"version": 1, "name": "haddix-deep-recon", "max_targets": 0,
                     "timeout": 0, "nodes": _deep_recon_nodes()},
    },
    {
        "id": "haddix-app-deep-dive",
        "name": "Haddix Application Deep Dive",
        "mode": "oneshot",
        "interval": 3600,
        "description": (
            "The enumeration half of the Haddix loop for one authorized application: "
            "HTTP/TLS/technology/WAF/GraphQL mapping, crawl and JavaScript endpoint "
            "extraction, hidden-parameter discovery and parameter-bucket review queues."
        ),
        "phases": (
            {"id": "surface", "name": "HTTP, TLS, technology and edge", "nodes": (
                "probe", "tls", "tlsscan", "tech", "waf", "graphql")},
            {"id": "routes", "name": "Crawl, JavaScript and secrets", "nodes": (
                "crawl", "deepjs", "jsmap", "jsbundles", "scripts", "jslinks", "secrets")},
            {"id": "content", "name": "Content and parameter discovery", "nodes": (
                "githack", "dirs", "endpoints", "preparams", "params", "params2")},
            {"id": "triage", "name": "Normalise and classify", "nodes": ("triage",)},
            {"id": "verify", "name": "Active status verification", "nodes": ("verify",)},
            {"id": "review", "name": "Manual application-review queues", "nodes": (
                "bucket-sqli", "bucket-xss", "bucket-ssti", "bucket-cmdi", "bucket-crlf",
                "bucket-traversal", "bucket-xxe", "bucket-nosql", "bucket-idor",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
        ),
        "playbooks": {
            "sqli": ["manual review; send a parameterized URL to Exploitation Only"],
            "xss": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssti": ["manual review; send a parameterized URL to Exploitation Only"],
            "cmdi": ["manual review; send a parameterized URL to Exploitation Only"],
            "crlf": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssrf": ["manual review; no automatic validator is prefilled"],
            "redirect": ["manual review; no automatic validator is prefilled"],
            "generic": ["manual review; no automatic validator is prefilled"],
            "idor": ["manual two-identity comparison; no automatic IDOR scanner"],
        },
        "notes": (
            ("Use an in-scope application URL and an authorized auth profile. The workflow "
             "maps the app; it does not authenticate for you or decide that a route is vulnerable."),
            ("JavaScript stages use subjs, linkfinder and secretfinder. SecretFinder output is a "
             "finding candidate, not a verified credential or vulnerability."),
            ("This archetype is enumeration-only; use Exploitation Only with a parameterized URL "
             "for validation. Findings still require candidate-verify for any report."),
            ("Screenshots are opt-in on the HTTPX stage and require a local browser runtime."),
        ),
        "pipeline": {"version": 1, "name": "haddix-app-deep-dive", "max_targets": 0,
                     "timeout": 0, "nodes": _app_deep_nodes()},
    },
    {
        "id": "quick-urls-inject",
        "name": "Quick URLs Recon",
        "mode": "oneshot",
        "interval": 3600,
        "description": (
            "A small enumeration-only chain for profiles that need only archive URLs, "
            "crawling, JavaScript discovery, endpoint/parameter sorting and review queues."
        ),
        "phases": (
            {"id": "urls", "name": "Archive and crawl", "nodes": (
                "gau", "katana", "deepjs", "jsbundles", "tech")},
            {"id": "sort", "name": "Sort endpoints and parameters", "nodes": (
                "endpoints", "preparams", "params", "params2", "verify", "triage",
                "bucket-sqli", "bucket-xss", "bucket-ssti", "bucket-cmdi", "bucket-crlf",
                "bucket-traversal", "bucket-xxe", "bucket-nosql", "bucket-idor",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
        ),
        "playbooks": {
            "sqli": ["manual review; send a parameterized URL to Exploitation Only"],
            "xss": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssti": ["manual review; send a parameterized URL to Exploitation Only"],
            "cmdi": ["manual review; send a parameterized URL to Exploitation Only"],
            "crlf": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssrf": ["manual review; no automatic validator is prefilled"],
            "redirect": ["manual review; no automatic validator is prefilled"],
            "generic": ["manual review; no automatic validator is prefilled"],
        },
        "notes": (
            "No subdomain brute force, ports, ASN or directory enumeration run in this chain.",
            ("This archetype is enumeration-only and contains no exploitation tools. Use the "
             "separate Exploitation Only workflow for an approved parameterized URL."),
        ),
        "pipeline": {"version": 1, "name": "quick-urls-inject", "max_targets": 0,
                     "timeout": 0, "nodes": _quick_nodes()},
    },
    {
        "id": "continuous-asset-monitor",
        "name": "Continuous Asset Monitor",
        "mode": "continuous",
        "interval": 86400,
        "description": (
            "A recon-only workflow designed for the daemon's recurring scheduler. "
            "Each tick records newly observed assets and emits a set-level diff event; "
            "it never launches validation automatically."
        ),
        "phases": (
            {"id": "surface", "name": "ASN, subdomains, DNS and HTTP", "nodes": ("asn", "subdomains", "dns", "probe")},
            {"id": "urls", "name": "Archive, crawl and JavaScript", "nodes": (
                "passive", "crawl", "deepjs", "jsmap", "jsbundles")},
            {"id": "sort", "name": "Technology and parameter triage", "nodes": ("tech", "triage", "bucket-idor")},
        ),
        "playbooks": {},
        "notes": (
            ("Use 'Schedule continuous' in the web console; the daemon repeats the workflow "
             "on the selected interval and attaches last_diff to the schedule view."),
            ("HTTPX records a SHA-256 body hash and ASN label here, so the same-URL ~changed "
             "dimension covers JavaScript body drift and network-owner changes; new/removed "
             "values still cover new subdomains, URLs and CIDR assets."),
            ("IDOR is a manual two-identity review bucket; no automatic IDOR scanner is claimed."),
        ),
        "pipeline": {"version": 1, "name": "continuous-asset-monitor", "max_targets": 0,
                     "timeout": 0, "nodes": _continuous_nodes()}
    },
    {
        "id": "deep-recon-2026",
        "name": "Deep Recon 2026 (Research-Backed)",
        "mode": "oneshot",
        "interval": 86400,
        "description": (
            "Enumeration-only full-surface methodology from public recon playbooks: ASN, "
            "passive and CT discovery, DNS, takeover screening, an HTTP alive gate, "
            "TLS/SAN, ports, technology, WAF/GraphQL, tracking-ID correlation, "
            "multi-provider archives, crawl, deep JavaScript and secrets, canary then full "
            "content discovery, Arjun plus x8 parameters, triage and parameter-bucket review queues."
        ),
        "phases": (
            {"id": "seeds", "name": "ASN, passive/CT, GitHub/OpenINTEL/DMARC seeds; DNS and takeover screening", "nodes": (
                "asn", "subdomains", "amass", "assetfinder", "ct", "permutations",
                "permutations2", "github", "openintel", "dmarc", "dns", "takeover")},
            {"id": "surface", "name": "Alive gate, TLS/SAN, ports, technology, WAF/httpx-waf, cloud_enum, GraphQL, framework playbooks and tracking", "nodes": (
                "probe", "tls", "tlsscan", "san", "ports", "tech", "waf", "waf-probe", "cloud", "graphql", "playbooks", "tracking")},
            {"id": "urls", "name": "Archives, crawl, JavaScript and secrets", "nodes": (
                "passive", "gau", "waybackurls", "urlfinder", "crawl", "gospider",
                "hakrawler", "deepjs", "jsmap", "jsbundles", "scripts", "jslinks", "secrets")},
            {"id": "content", "name": "Canary, .git exposure, deep content and parameter engines", "nodes": (
                "quickdirs", "git", "githack", "dirs", "endpoints", "preparams", "params", "params2",
                "endpoints2", "endpoints3")},
            {"id": "triage", "name": "Normalise, deduplicate and classify", "nodes": ("triage",)},
            {"id": "verify", "name": "Active status verification", "nodes": ("verify_archive", "verify", "verify2", "verify3")},
            {"id": "review", "name": "Manual review queues", "nodes": (
                "bucket-sqli", "bucket-xss", "bucket-ssti", "bucket-cmdi", "bucket-crlf",
                "bucket-traversal", "bucket-xxe", "bucket-nosql", "bucket-idor",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
        ),
        "playbooks": {
            "sqli": ["manual review; send a parameterized URL to Exploitation Only"],
            "xss": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssti": ["manual review; send a parameterized URL to Exploitation Only"],
            "cmdi": ["manual review; send a parameterized URL to Exploitation Only"],
            "crlf": ["manual review; send a parameterized URL to Exploitation Only"],
            "ssrf": ["manual review; no automatic validator is prefilled"],
            "redirect": ["manual review; no automatic validator is prefilled"],
            "generic": ["manual review; no automatic validator is prefilled"],
            "idor": ["manual two-identity comparison; no automatic IDOR scanner"],
        },
        "notes": (
            ("Every active stage consumes the 200-500 HTTP probe or the endpoint triage; the "
             "seed is probed even when passive sources return nothing."),
            ("CT logs, takeover screening, SAN scraping, tracking IDs and the second parameter "
             "engine are optional stages: an unready tool is skipped with its readiness reason."),
            ("Coverage and job time stay unlimited: no stage target caps cut discovered hosts, URLs "
             "or results, and no stage has a wall-clock or stall timeout. Content discovery runs "
             "the bundled @quick-hits canary list before the SecLists combined_directories.txt "
             "list. Scope and rate caps remain daemon-enforced."),
            ("This archetype is enumeration-only and contains no sqlmap, ghauri, dalfox, sstimap, "
             "commix, crlfuzz, kxss or nuclei stage. Use Exploitation Only or the endpoint Send "
             "to exploitation action after recon discovers parameterized URLs."),
            ("Every finding remains a candidate until manual verification."),
        ),
        "pipeline": {"version": 1, "name": "deep-recon-2026", "max_targets": 0,
                     "timeout": 0, "nodes": _research_recon_nodes()},
    },
    {
        "id": "exploitation-only",
        "name": "Exploitation Only",
        "mode": "oneshot",
        "interval": 3600,
        "description": (
            "Exploitation-only workflow for one parameterized URL: sqlmap, ghauri, "
            "sstimap, commix, dalfox, crlfuzz, kxss, xss-chrome and nuclei. It contains "
            "no discovery or enumeration stages."
        ),
        "phases": (
            {"id": "exploit", "name": "Exploitation probes", "nodes": tuple(EXPLOITATION_TOOL_ORDER)},
        ),
        "playbooks": {
            "sqli": ["sqlmap", "ghauri"],
            "xss": ["kxss", "dalfox", "xss-chrome"],
            "ssti": ["sstimap"],
            "cmdi": ["commix"],
            "crlf": ["crlfuzz"],
            "generic": ["nuclei with reviewed templates"],
        },
        "notes": (
            ("Use this workflow only after recon finds a parameterized URL and the engagement "
             "authorizes exploitation. The Web UI endpoint detail action sends that URL here."),
            ("Every stage takes the parameterized URL directly with no wall-clock or stall timeout "
             "and no stage target cap. Unready tools are skipped with their readiness reason."),
            ("Stages use Warden's maximum native levels and thread counts, with no limit on tested "
             "parameters, payloads or playbook paths (xss-chrome max_params=0 and max_payloads=0). "
             "Per-request transport timeouts, the platform thread/rate caps and tool-native maxima "
             "still apply; save a preset if the engagement needs tighter limits."),
            "Every finding remains a candidate until manual verification.",
        ),
        "pipeline": {"version": 1, "name": "exploitation-only", "max_targets": 0,
                     "timeout": 0, "nodes": _exploitation_nodes()},
    },
)


def list_archetypes() -> list[dict]:
    """Return deep copies so callers can edit a template without mutating it."""
    return copy.deepcopy(list(_ARCHETYPES))


def get_archetype(identity: str) -> dict:
    for archetype in list_archetypes():
        if archetype["id"] == identity:
            return archetype
    raise ValueError("unknown workflow archetype")


__all__ = ["ARCHETYPE_IDS", "MODES", "PLAYBOOKS", "EXPLOITATION_TOOLS",
           "exploitation_spec", "get_archetype", "list_archetypes"]
