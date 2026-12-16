"""Curated, reviewable workflow archetypes for profile-scoped operation.

An archetype is deliberately only data: the web builder loads its pipeline
nodes, the operator reviews and edits them, and the existing preset store
validates and persists the result.  No archetype launches work by itself.

The four shapes match the operator workflow this project is built around:

* ``haddix-deep-recon``: the broad Haddix-style discovery baseline, followed
  by parameter-bucket triage and the matching validation playbooks.
* ``haddix-app-deep-dive``: the deep-application half of the same methodology
  for one authorized app: HTTP/technology/JS/GraphQL/content/parameter mapping
  followed by bounded validation.
* ``quick-urls-inject``: a deliberately small URL/parameter chain for a
  profile that wants only archive URLs, crawling, JavaScript discovery and
  injection checks.
* ``continuous-asset-monitor``: a recon subset intended for the daemon's
  recurring pipeline scheduler, with no automatic exploitation.

Directory and ASN discovery use Warden's existing local adapters. The bundled
``@quick-hits`` wordlist keeps the default recon templates runnable without a
SecLists checkout; a SecLists name such as ``@common`` may be selected in the
builder when that larger list is installed. The readiness/preview path reports
a missing wordlist instead of silently skipping the stage.
"""

from __future__ import annotations

import copy

ARCHETYPE_IDS = frozenset({"haddix-deep-recon", "haddix-app-deep-dive",
                           "quick-urls-inject", "continuous-asset-monitor"})
MODES = frozenset({"oneshot", "continuous"})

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

# The regular validation handoffs. Manual buckets are created as local
# url-triage stages with no validator, so operators can review them without a
# false claim that Warden has an automatic IDOR/SSRF/redirect scanner.
_HANDOFFS = (
    ("sqli", "sqlmap", 5),
    ("xss", "dalfox", 20),
    ("ssti", "sstimap", 5),
    ("cmdi", "commix", 5),
    ("crlf", "crlfuzz", 10),
    ("traversal", None, 50),
    ("xxe", None, 50),
    ("nosql", None, 50),
    ("idor", None, 50),
    ("ssrf", None, 50),
    ("redirect", None, 50),
    ("generic", None, 50),
)


# A validator that hangs must fail inside the run: one commix job produced
# no output for 666 s and left an otherwise finished run partial, and one
# sstimap job against an app page ran past 1,100 s against the run's 3,600 s
# wall clock. Both get a 10-minute ceiling and a 5-minute stall bound.
_VALIDATION_LIMITS = {"commix": {"timeout": 600, "stall_timeout": 300},
                      "sstimap": {"timeout": 600, "stall_timeout": 300}}


# The HTTP probe is the pipeline's alive gate: only a host that answers with
# a 200-500 status leaves it. The bound is written as a range; the httpx
# adapter spells it out, because that binary rejects a range in -mc.
ALIVE_STATUS_CODES = "200-500"


def _handoff_nodes(source="triage"):
    nodes = []
    for bucket, tool, cap in _HANDOFFS:
        bucket_id = "bucket-" + bucket
        nodes.append(_bucket_node(bucket_id, bucket, source))
        if tool is not None:
            nodes.append(_validation_node(bucket, tool, bucket_id, max_targets=cap))
    return nodes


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


def _bucket_node(identity, bucket, source, *, max_targets=50):
    """Create a local bucket filter over the shared parameter triage.

    Static assets and asset-transformer routes (/_next/image, /_ipx/, …) are
    dropped here: their query parameters are resize instructions, not inputs,
    and one validator job against such a URL ran 3,600 s before timing out.
    """
    return _node(identity, "url-triage", _from(source, kind="endpoint"),
                 output="endpoint", max_targets=max_targets,
                 options={"unique": "param", "params_only": True,
                          "exclude_static": True, "bucket": bucket})


def _validation_node(identity, tool, source, *, max_targets=5):
    # on_upstream_failure=skip keeps an empty bucket from turning the whole run
    # into a failure; the triage node itself still records its counts.
    return _node(identity, tool, _from(source, kind="endpoint", params_only=True),
                 output="finding_candidate", max_targets=max_targets,
                 on_upstream_failure="skip", options=_VALIDATION_LIMITS.get(tool))


def _unbounded(nodes, keep=()):
    """Ship archetypes without per-stage caps; the builder can add them back.

    ``keep`` names the stages whose cap must survive: an uncapped permutation
    stage multiplies every seed into hundreds of names, and an uncapped DNS
    stage then dispatches one job per name. On a real target that spent the
    whole candidate budget before the probe ran and queued tens of thousands
    of jobs at the daemon's job rate.
    """
    return [{key: value for key, value in node.items()
             if key != "max_targets" or node.get("id") in keep}
            for node in nodes]


def _deep_recon_nodes():
    nodes = [
        _node("asn", "asnmap", output="asset", max_targets=1,
              on_upstream_failure="skip"),
        _node("subdomains", "subfinder", output="asset"),
        _node("amass", "amass", output="asset"),
        _node("assetfinder", "assetfinder", output="asset"),
        # Ten seeds expand into a few thousand permutations; the full seed set
        # expanded into ~74k names on a 127-host target, which consumed the
        # whole candidate buffer and made the dns stage take hours. The tool's
        # own -limit bounds each seed's output, so the stage cannot outgrow the
        # dns budget (10 seeds x 100 permutations) before DNS sees it.
        # amass spent 325 s on the reviewed target and returned no host
        # subfinder had not already found, but DNS still reads it, because a
        # discovered host must never lose its lookup to a permutation. The
        # stage is optional, so a slow or failed amass skips instead of
        # holding DNS forever.
        _node("permutations", "alterx",
              _from("subdomains", "assetfinder", kind="asset", transform="host"),
              output="asset", max_targets=10, on_upstream_failure="skip",
              options={"result_limit": 100}),
        # Every reported host feeds DNS, including amass's, because a bounded
        # stage that reads only some discovery stages spends its cap on the
        # permutations that follow. The pipeline sorts reported hosts ahead of
        # generated ones, so the 1000 lookups go to real names first.
        # One DNS job per name: ~1000 lookups finish inside a normal run at
        # the daemon's observed job rate, while an uncapped stage queued 74k.
        _node("dns", "dnsx",
              _from("subdomains", "amass", "assetfinder", "permutations", kind="asset"),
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
        # Archive providers only index hosts that answered at some point; a
        # permutation set is ~99% NXDOMAIN, so feeding it here dispatched
        # thousands of jobs that could never return a URL. Consume the live
        # probe output instead, exactly like crawl does.
        # waymore replaces gau here: all four gau lanes exit 0 with zero rows
        # on this target (its CDX page loop stops at the first 429 and still
        # reports success), while waymore pages the same API, retries the 429
        # and prints each provider failure.
        _node("passive", "waymore", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", max_targets=100,
              options={"timeout": 900, "stall_timeout": 600}),
        _node("urlfinder", "urlfinder", _from("probe", kind="endpoint", transform="host"),
              output="endpoint", max_targets=100, on_upstream_failure="skip"),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=100,
              options={"depth": 3, "js_crawl": True, "disable_unique_filter": True}),
        # No rate override: the crawler keeps Warden's 1 req/s adapter default.
        # That flag does not bound the stage. With a 300-URL cap and a
        # 1-minute runtime bound, rate=1/concurrency=5 finished in 72 s and
        # rate=15/concurrency=5 in 70 s, both emitting the same 300 records:
        # the time goes on emitting what passive discovery already found, not
        # on request pacing. Higher concurrency is worse, not faster: at
        # rate=15 with 20 threads the crawler ignored its 3-minute runtime
        # bound, burned CPU for over half an hour and wrote no artifact.
        # The deep crawl starts from a probed URL rather than the bare target,
        # so it cannot spend its runtime crawling a host that answered nothing.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 2000, "max_runtime": 10}),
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
        # 4.9x on a measured job: the 419-entry @quick-hits list took 454 s at
        # the adapter's 1 req/s default and 92 s at rate 5 with four threads,
        # same target and the same one hit. The daemon's per-host cap still
        # bounds every job, so the stage stays inside the reviewed limit.
        # dirsearch prints the banner, one "Scanning:" line and then nothing
        # until "Task Completed"; a measured local scan of 12 words showed no
        # line in between. A target on a port that never answers spends the
        # scan in connect timeouts, so 300 s of silence was a healthy scan, and
        # 3 of 28 jobs were killed by it and made the stage partial. The same
        # jobs passed at 600 s when a retry doubled the window, and the slowest
        # finished scan took 481 s, so the window is 600 s and the 900 s budget
        # still bounds each job.
        _node("dirs", "dirsearch", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20,
              options={"wordlist": "@quick-hits", "threads": 4, "rate": 5,
                       "timeout": 900, "stall_timeout": 600}),
        _node("endpoints", "url-triage",
              _from("passive", "urlfinder", "crawl", "deepjs", "tech",
                    "waf", "graphql", "scripts", "jslinks", "dirs", kind="endpoint"),
              output="endpoint", max_targets=200, options={"unique": "endpoint"}),
        # Filtered and spread across hosts in warden.params_inputs: the old
        # 50-target budget went to the apex's assets and redirects only.
        # The status pre-probe runs first. Endpoints arrive from archives and
        # crawls, where no HTTP probe ever stamped a status, and arjun aborts
        # with an upstream traceback on a base URL that answers 4xx/5xx. It is
        # capped above the params cap so the 4xx filter can still fill the
        # stage after dropping what would only have crashed.
        # The status pre-probe keeps the full wide preset. Dropping -pa here
        # measured no saving at all: 781.5 s for the 400-job stage against
        # 542.9 s and 798.5 s on earlier ticks that still had it, because each
        # job is dominated by process start, redirects and slow hosts rather
        # than by its per-IP request count. The alive gate above is where -pa
        # actually costs minutes, so only it runs the gate probe.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=400,
              options={"haddix_preset": True, "rank_params": True,
                       "timeout": 900, "stall_timeout": 300}),
        # The stage ranks the whole endpoint pool, not just what was probed:
        # re-ranking the probe's own rewritten output shifted the 300 slots
        # towards generated static chunks and away from application routes
        # (measured: 83 static paths and 14 query routes, 7 parameters, against
        # 54/19 and 18 before).  Both sources feed the same ranking, so the
        # probed 400 still cover the first 300 slots and every one of them
        # arrives with a status this run observed.
        # One request per second: arjun's stability probe sends its first few
        # requests back to back, and on the reviewed target an unthrottled
        # probe was answered with an error, which arjun reports as "no
        # parameters" after 54 s. The same page answered the same probe at
        # rate 1 and arjun found two parameters there. Arjun has no native
        # thread-safe rate above one worker, so threads stay at 1.
        # Two threads at 2 req/s: the 300-endpoint stage ran at about 2 jobs a
        # minute with one thread and 4 job slots, which is 2.5 hours of wall
        # clock for one stage. arjun spends each job waiting on slow hosts, so
        # two probes in flight per job halve that without a larger fan-out.
        _node("params", "arjun",
              _from("preparams", "endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=300,
              options={"rate": 2, "threads": 2}),
        _node("triage", "url-triage",
              _from("passive", "urlfinder", "crawl", "deepjs", "tech",
                    "waf", "graphql", "scripts", "jslinks", "dirs", "params", kind="endpoint"),
              output="endpoint", max_targets=500,
              options={"unique": "param", "params_only": True}),
    ]
    # Archive and parameter stages keep their caps too: both launch one job
    # per input and were spending the run on the seed's own URLs. The status
    # pre-probe in front of params keeps its cap for the same reason. So does
    # the deep crawl: it now reads the probe's live endpoints instead of the
    # bare target, and an uncapped stage would run one 10-minute crawl per
    # live host.
    # The per-host stages keep their caps for the same reason: read from the
    # probe's live endpoints (210 measured) each of them launched one job per
    # endpoint. The written caps bound that fan-out instead: TLS 50, crawl
    # 100, WAF 10, GraphQL 10, urlfinder 100, port scan 20, dirsearch 20 and
    # the deep crawl 1.
    # Triage keeps a cap the way the continuous monitor's does, but a larger
    # one: it is the only gate in front of thirteen buckets, so a 200-cap left
    # ssti, cmdi, crlf, traversal and xxe with no URLs at all (627 parameter
    # URLs were available on a reviewed run). 500 restores the buckets while
    # still bounding what they rank. The buckets themselves carry no run-time
    # cap - they are local filters that launch no jobs - so their written 50
    # bounds the operator's review list, not the job fan-out.
    # The validators keep the caps written in _HANDOFFS (5/20/5/5/10) rather
    # than depending on the run-time repair, which is skipped as soon as a
    # preset sets a pipeline-wide max_targets.
    return _unbounded(nodes + _handoff_nodes())


def _quick_nodes():
    nodes = [
        _node("gau", "gau", output="endpoint", max_targets=100,
              options={"providers": "wayback,commoncrawl,otx,urlscan"}),
        _node("katana", "katana", output="endpoint", max_targets=100),
        _node("deepjs", "deep-crawler", output="endpoint", max_targets=1,
              options={"max_urls": 1500, "max_runtime": 5}),
        _node("tech", "whatweb", _from("gau", "katana", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30),
        _node("endpoints", "url-triage", _from("gau", "katana", "deepjs", "tech", kind="endpoint"),
              output="endpoint", max_targets=100, options={"unique": "endpoint"}),
        # arjun aborts on a base URL that answers 4xx/5xx and crawled URLs
        # carry no status, so a bounded probe stamps every input first.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=40,
              options={"rank_params": True, "timeout": 900, "stall_timeout": 300}),
        _node("params", "arjun", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("triage", "url-triage",
              _from("gau", "katana", "deepjs", "tech", "params", kind="endpoint"),
              output="endpoint", max_targets=100,
              options={"unique": "param", "params_only": True}),
    ]
    return _unbounded(nodes + _handoff_nodes())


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
        _node("tech", "whatweb", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=10, on_upstream_failure="skip"),
        _node("waf", "wafw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=5, on_upstream_failure="skip",
              options={"timeout": 180, "stall_timeout": 120}),
        _node("graphql", "graphw00f", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=5, on_upstream_failure="skip",
              options={"timeout": 600, "stall_timeout": 300}),
        _node("crawl", "katana", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=100,
              options={"depth": 3, "js_crawl": True, "disable_unique_filter": True}),
        # No rate override: the crawler keeps Warden's 1 req/s adapter default.
        # That flag does not bound the stage. With a 300-URL cap and a
        # 1-minute runtime bound, rate=1/concurrency=5 finished in 72 s and
        # rate=15/concurrency=5 in 70 s, both emitting the same 300 records:
        # the time goes on emitting what passive discovery already found, not
        # on request pacing. Higher concurrency is worse, not faster: at
        # rate=15 with 20 threads the crawler ignored its 3-minute runtime
        # bound, burned CPU for over half an hour and wrote no artifact.
        # The deep crawl starts from a probed URL rather than the bare target,
        # so it cannot spend its runtime crawling a host that answered nothing.
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 2000, "max_runtime": 10}),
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
        # Directory brute force belongs on the probed origins, not on every
        # crawled asset URL. A live app run launched 29 dirsearch jobs from
        # probe+crawl; ten stalled on /gtm.js and hashed JS/CSS paths and the
        # stage ended partial. The crawl already supplies those files.
        _node("dirs", "dirsearch", _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20,
              options={"wordlist": "@quick-hits", "threads": 2,
                       "timeout": 900, "stall_timeout": 300}),
        _node("endpoints", "url-triage",
              _from("probe", "tech", "waf", "graphql", "crawl", "deepjs",
                    "scripts", "jslinks", "dirs", kind="endpoint"),
              output="endpoint", max_targets=200, options={"unique": "endpoint"}),
        # arjun aborts on a base URL that answers 4xx/5xx and crawled URLs
        # carry no status, so a bounded probe stamps every input first.
        _node("preparams", "httpx", _from("endpoints", kind="endpoint", transform="url"),
              output="endpoint", max_targets=40,
              options={"rank_params": True, "timeout": 900, "stall_timeout": 300}),
        _node("params", "arjun", _from("preparams", kind="endpoint", transform="url"),
              output="endpoint", max_targets=20),
        _node("triage", "url-triage",
              _from("probe", "tech", "waf", "graphql", "crawl", "deepjs", "scripts",
                    "jslinks", "dirs", "params", kind="endpoint"),
              output="endpoint", max_targets=200,
              options={"unique": "param", "params_only": True}),
    ]
    return _unbounded(nodes + _handoff_nodes())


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
        _node("deepjs", "deep-crawler",
              _from("probe", kind="endpoint", transform="url"),
              output="endpoint", max_targets=1,
              options={"max_urls": 1500, "max_runtime": 5}),
        _node("tech", "whatweb",
              _from("passive", "crawl", "deepjs", kind="endpoint", transform="url"),
              output="endpoint", max_targets=30),
        _node("triage", "url-triage",
              _from("passive", "crawl", "deepjs", "tech", kind="endpoint"),
              output="endpoint", max_targets=100,
              options={"unique": "param", "params_only": True}),
        _bucket_node("bucket-idor", "idor", "triage", max_targets=50),
    ]
    # The per-host stages keep the caps written on them, the way the deep recon
    # template does: each launches one job per live endpoint, so a scheduled
    # tick would otherwise fan out one archive query, one 1500-URL crawl, one
    # technology scan and one deep crawl per live host, every interval.
    # Triage keeps its cap too: it ranks every endpoint the stages above emit,
    # and on a reviewed tick the uncapped stage read 15,140 inputs while the
    # bucket filter then kept only its own first 50. Bounding the ranking at 100
    # keeps the same review value for a fraction of the input.
    return _unbounded(nodes)


_ARCHETYPES = (
    {
        "id": "haddix-deep-recon",
        "name": "Haddix Deep Recon -> Exploit",
        "mode": "oneshot",
        "interval": 86400,
        "description": (
            "Broad discovery baseline: ASN/CIDR, subdomains, DNS, ports, TLS/CT, "
            "HTTP fingerprints, archive URLs, crawl/JS, content discovery, "
            "parameter discovery, then parameter-bucket validation."
        ),
        "phases": (
            {"id": "seeds", "name": "Seeds, ASN and certificate metadata", "nodes": (
                "asn", "subdomains", "amass", "assetfinder", "permutations", "dns")},
            {"id": "surface", "name": "Ports, HTTP, technology and edge", "nodes": (
                "ports", "probe", "tls", "tech", "waf", "graphql")},
            {"id": "urls", "name": "Archive, crawl, JavaScript and secrets", "nodes": (
                "passive", "urlfinder", "crawl", "deepjs", "scripts", "jslinks", "secrets")},
            {"id": "content", "name": "Directory and parameter discovery", "nodes": (
                "dirs", "endpoints", "preparams", "params")},
            {"id": "triage", "name": "Normalise, deduplicate and classify", "nodes": ("triage",)},
            {"id": "review", "name": "Manual review queues", "nodes": (
                "bucket-idor", "bucket-traversal", "bucket-xxe", "bucket-nosql",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
            {"id": "exploit", "name": "Bucket-matched validation", "nodes": (
                "bucket-sqli", "sqli", "bucket-xss", "xss", "bucket-ssti", "ssti",
                "bucket-cmdi", "cmdi", "bucket-crlf", "crlf")},
        ),
        "playbooks": {
            "xss": ["dalfox"],
            "sqli": ["sqlmap", "ghauri"],
            "ssti": ["sstimap"],
            "cmdi": ["commix"],
            "crlf": ["crlfuzz"],
            "ssrf": ["nuclei with reviewed SSRF templates (optional; not enabled by default)"],
            "redirect": ["nuclei with reviewed redirect templates (optional; not enabled by default)"],
            "generic": ["nuclei DAST with reviewed templates (optional; not enabled by default)"],
        },
        "notes": (
            ("The default template validates SQLi, XSS, SSTI, command injection and CRLF only. "
             "SSRF, open redirect and generic Nuclei DAST require an explicitly reviewed local "
             "template directory and are intentionally not prefilled."),
            ("Archive, crawl, JavaScript, technology, WAF and GraphQL stages are separate so an "
             "operator can remove any source that is not authorized or not installed before preview."),
            "dirsearch uses the bundled @quick-hits wordlist; replace it with @common in the builder if desired.",
            ("Only endpoints that answer with a 200-500 status are used after the HTTP probe: "
             "the port scan, archives, crawl, JavaScript, content and parameter stages never "
             "launch against a host that answered nothing."),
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
            "The deep half of the Haddix loop for one authorized application: "
            "HTTP/TLS/technology/WAF/GraphQL mapping, crawl and JavaScript endpoint "
            "extraction, hidden-parameter discovery, then bounded validation."
        ),
        "phases": (
            {"id": "surface", "name": "HTTP, TLS, technology and edge", "nodes": (
                "probe", "tls", "tech", "waf", "graphql")},
            {"id": "routes", "name": "Crawl, JavaScript and secrets", "nodes": (
                "crawl", "deepjs", "scripts", "jslinks", "secrets")},
            {"id": "content", "name": "Content and parameter discovery", "nodes": (
                "dirs", "endpoints", "preparams", "params")},
            {"id": "triage", "name": "Normalise and classify", "nodes": ("triage",)},
            {"id": "review", "name": "Manual application-review queues", "nodes": (
                "bucket-idor", "bucket-traversal", "bucket-xxe", "bucket-nosql",
                "bucket-ssrf", "bucket-redirect", "bucket-generic")},
            {"id": "exploit", "name": "Bounded validation", "nodes": (
                "bucket-sqli", "sqli", "bucket-xss", "xss", "bucket-ssti", "ssti",
                "bucket-cmdi", "cmdi", "bucket-crlf", "crlf")},
        ),
        "playbooks": {
            "xss": ["dalfox"],
            "sqli": ["sqlmap", "ghauri"],
            "ssti": ["sstimap"],
            "cmdi": ["commix"],
            "crlf": ["crlfuzz"],
            "ssrf": ["manual review; add reviewed Nuclei SSRF templates only if approved"],
            "redirect": ["manual review; add reviewed Nuclei redirect templates only if approved"],
            "generic": ["manual review; add reviewed Nuclei DAST templates only if approved"],
            "idor": ["manual two-identity comparison; no automatic IDOR scanner"],
        },
        "notes": (
            ("Use an in-scope application URL and an authorized auth profile. The workflow "
             "maps the app; it does not authenticate for you or decide that a route is vulnerable."),
            ("JavaScript stages use subjs, linkfinder and secretfinder. SecretFinder output is a "
             "finding candidate, not a verified credential or vulnerability."),
            ("IDOR, SSRF, open redirect and generic buckets are manual queues. Validation "
             "stages are bounded and still require candidate-verify for any report."),
            ("Screenshots are opt-in on the HTTPX stage and require a local browser runtime."),
        ),
        "pipeline": {"version": 1, "name": "haddix-app-deep-dive", "max_targets": 0,
                     "timeout": 0, "nodes": _app_deep_nodes()},
    },
    {
        "id": "quick-urls-inject",
        "name": "Quick URLs -> Inject",
        "mode": "oneshot",
        "interval": 3600,
        "description": (
            "A small, explicit chain for profiles that need only archive URLs, "
            "crawling, JavaScript discovery, endpoint/parameter sorting and "
            "matched injection checks."
        ),
        "phases": (
            {"id": "urls", "name": "Archive and crawl", "nodes": ("gau", "katana", "deepjs", "tech")},
            {"id": "sort", "name": "Sort endpoints and parameters", "nodes": (
                "endpoints", "preparams", "params", "triage", "bucket-idor", "bucket-traversal",
                "bucket-xxe", "bucket-nosql", "bucket-ssrf", "bucket-redirect", "bucket-generic")},
            {"id": "inject", "name": "Bucket-matched injection checks", "nodes": (
                "bucket-sqli", "sqli", "bucket-xss", "xss", "bucket-ssti", "ssti",
                "bucket-cmdi", "cmdi", "bucket-crlf", "crlf")},
        ),
        "playbooks": {
            "xss": ["dalfox"],
            "sqli": ["sqlmap", "ghauri"],
            "ssti": ["sstimap"],
            "cmdi": ["commix"],
            "crlf": ["crlfuzz"],
            "ssrf": ["nuclei with reviewed SSRF templates (optional; not enabled by default)"],
            "redirect": ["nuclei with reviewed redirect templates (optional; not enabled by default)"],
            "generic": ["nuclei DAST with reviewed templates (optional; not enabled by default)"],
        },
        "notes": (
            "No subdomain brute force, ports, ASN or directory enumeration run in this chain.",
            ("SSRF and open-redirect stages are not prefilled because Warden has no reviewed "
             "default template bundle for them; add a reviewed Nuclei stage if you have one."),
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
            {"id": "urls", "name": "Archive, crawl and JavaScript", "nodes": ("passive", "crawl", "deepjs")},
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
)


def list_archetypes() -> list[dict]:
    """Return deep copies so callers can edit a template without mutating it."""
    return copy.deepcopy(list(_ARCHETYPES))


def get_archetype(identity: str) -> dict:
    for archetype in list_archetypes():
        if archetype["id"] == identity:
            return archetype
    raise ValueError("unknown workflow archetype")


__all__ = ["ARCHETYPE_IDS", "MODES", "PLAYBOOKS", "get_archetype", "list_archetypes"]
