"""Explicit typed data-flow over the existing scoped job runner.

Pipelines are data, never shell programs. Only listed tools run; each derived
target passes submit() again. Intermediate candidates stay available, while a
run-specific view can return only parameter URLs.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import math
import re
import shutil
import time
import uuid
from contextlib import nullcontext
from urllib.parse import parse_qsl, urlsplit

from .adapters.options import probe_preset_conflict

LOGGER = logging.getLogger(__name__)

# These scanners place a payload into a named query parameter. Warden still
# rejects a bare endpoint at the adapter boundary; this keeps a hand-written
# graph from silently handing them non-parameter URLs in the first place.
PARAMETER_ONLY_TOOLS = frozenset({"dalfox", "sqlmap", "ghauri", "commix", "sstimap",
                                 "xss-chrome"})
# Tools that require a TLS endpoint. Filtering here prevents an HTTP port 80
# endpoint from being launched and then reported as a TLS configuration scan.
TLS_ONLY_STAGE_TOOLS = frozenset({"sslscan", "testssl", "sslyze"})
# HTTP-facing stages must still see the operator's seed when a passive upstream
# (for example subfinder on an exact-host scope) returns nothing. Otherwise a
# single-host engagement silently starts probe, crawl and tech with zero inputs.
SEED_FALLBACK_TOOLS = frozenset({"httpx", "katana", "tlsx", "whatweb"})
# An empty answer from one of these probes is the alive gate: later stages
# must stay empty instead of being refilled with the raw seed. Fallback is only
# for passive upstream sources that legitimately return nothing on a host seed.
SEED_FALLBACK_GATE_TOOLS = frozenset({"httpx", "httpx-waf", "katana", "tlsx",
                                      "whatweb", "wafw00f"})
# Validation stages are what the graph is for, so a discovery stage may not run
# through the whole remaining budget: a share is kept until they have had their
# turn.
VALIDATION_STAGE_TOOLS = frozenset({"sqlmap", "ghauri", "dalfox", "commix", "sstimap",
                                    "crlfuzz", "nuclei"})
VALIDATION_TAIL_SHARE = 0.4


JAVASCRIPT_SUFFIXES = (".js", ".mjs")


def is_javascript_url(value: str) -> bool:
    """True for a URL whose path names a script file."""
    try:
        path = urlsplit(str(value)).path.lower()
    except (TypeError, ValueError):
        return False
    return path.endswith(JAVASCRIPT_SUFFIXES)


def missing_executable(tool: str, command) -> str:
    """The reason a stage cannot launch because its binary is absent, else "".

    Without this check a stage whose tool is not installed still submits every
    job, and each one dies at spawn with "tool executable is missing". A deep
    recon run spent all 100 urlfinder jobs that way. The lookup matches what the
    launcher and readiness use, so a tool that is only in the managed bin
    directory is still found, and an intentional internal tool never counts.
    """
    from .environment import installed_binary

    if tool == 'url-triage' or not command:
        return ''
    binary = str(command[0])
    if shutil.which(binary) or installed_binary(binary):
        return ''
    if binary == 'deep_crawler':
        # The bridge also accepts a reviewed local build, which is not on PATH.
        from .deep_crawler_bridge import find_binary

        if find_binary():
            return ''
    return f"{binary} is not installed on the daemon PATH; run setup"


def stage_deadline(run, spec, node):
    """Latest time this stage may still be running, given the run's deadline.

    ``None`` means no bound: the run has no deadline, or the stage is local and
    instant. A discovery stage stops at the point that leaves
    ``VALIDATION_TAIL_SHARE`` of the remaining time for validation, so one slow
    parameter or fingerprint stage cannot consume the whole budget and leave the
    exploit half of the graph blocked with no work done.
    """
    deadline = spec.get('_deadline_at')
    if deadline is None or node['tool'] == 'url-triage':
        return None
    now = time.monotonic()
    if deadline <= now:
        return now
    if node['tool'] in VALIDATION_STAGE_TOOLS:
        return deadline
    views = run['nodes']
    waiting = any(other['tool'] in VALIDATION_STAGE_TOOLS
                  and views.get(other['id'], {}).get('state') == 'queued'
                  for other in spec['nodes'])
    if not waiting:
        return deadline
    return deadline - (deadline - now) * VALIDATION_TAIL_SHARE
# A stage can carry tens of thousands of inputs. One task per input kept every
# job object and checkpoint write alive at once and starved the daemon loop, so
# launches follow the configured parallel limit instead.


# Tools whose stdin contract is one independent target per line. One job per
# name queued thousands of jobs on DNS and JavaScript before the probe could
# run, so a stage hands several names to one job unless the operator sets
# batch_size. subjs is smaller because every URL in a batch is first fetched
# through the job's meter to build its local document.
# dnsx batches stay modest so one batch failure/dropped-name report cannot
# wipe out a thousand generated names at once and resolver fan-out stays bounded.
BATCH_STDIN_TOOLS = {"dnsx": 200, "httpx": 100, "subjs": 10, "naabu": 25}
# Options that configure a stage rather than one job. They are removed before
# an adapter validates a launch, so they never reach prepare() or submit().
STAGE_ONLY_OPTIONS = frozenset({"batch_size", "rank_params"})


EMPTY_STAGE_REASONS = {
    "waybackurls": "waybackurls returned no archived URLs (clean exit, no output)",
    "urlfinder": "urlfinder found no archived URLs for the target (clean exit, no output)",
    "githack": "githack found no exposed .git repository on the target",
    "naabu": "naabu found no open ports on the target",
    "asnmap": "asnmap returned no ASN or CIDR ranges for the target",
    "tlsx": "tlsx found no TLS certificates or certificate transparency entries",
    "sslscan": "sslscan found no TLS service with certificate data",
    "wafw00f": "wafw00f detected no WAF fingerprint on the target",
    "graphw00f": "graphw00f detected no GraphQL endpoint on the target",
    "dnsx": "dnsx resolved no queried DNS names",
    "alterx": "alterx generated no hostname permutations",
    "dnsgen": "dnsgen generated no DNS name variants",
    "subfinder": "subfinder found no subdomains for the target",
    "amass": "amass found no subdomains for the target",
    "assetfinder": "assetfinder found no subdomains for the target",
    "gau": "gau returned no archived URLs",
    "katana": "katana crawled the target but found no usable URLs",
    "httpx": "httpx probed the inputs but found no live HTTP service",
    "nuclei": "nuclei ran without matching any template on the target",
    "ffuf": "ffuf completed without matching any path on the target",
    "arjun": "arjun found no parameters on the target",
    "waymore": "waymore returned no archived URLs",
    "gospider": "gospider crawled the target but found no usable URLs",
    "deep-crawler": "deep-crawler crawled the target but found no usable URLs",
    "ws-fuzz": "no WebSocket endpoint accepted the upgrade",
}

# Stage and run reasons keep every failed-job error for ordinary runs. The old
# 1,000-character cut hid the last hosts of a partial stage (for example
# sslscan stopped after 7 of 8 errors). The limit is only a storage guard.
REASON_LIMIT = 20_000
DNSX_RETRY_CHUNK = 50


def empty_stage_reason(tool: str, jobs: int) -> str:
    """Explain a clean empty stage in tool terms instead of a generic phrase."""
    detail = EMPTY_STAGE_REASONS.get(tool)
    if detail:
        return detail if jobs <= 1 else f"{detail} ({jobs} jobs)"
    return "every input job exited without usable output"


def stage_batch_size(tool: str, options: dict) -> int | None:
    """Chunk size for a batched stdin stage, or None to launch per input."""
    from .core import Rejected

    value = options.get("batch_size") if isinstance(options, dict) else None
    if tool not in BATCH_STDIN_TOOLS:
        if value is not None:
            raise Rejected("batch_size is only valid for "
                           + ", ".join(sorted(BATCH_STDIN_TOOLS)))
        return None
    if value is None:
        return BATCH_STDIN_TOOLS[tool]
    if type(value) is not int or value < 1:
        raise Rejected("batch_size must be a positive integer")
    return value


def launch_options(options: dict) -> dict:
    """The options one job launches with: stage-only knobs are not tool options."""
    return {key: value for key, value in (options or {}).items()
            if key not in STAGE_ONLY_OPTIONS}


# Stages whose per-job fan-out is high enough that launching every batch at
# once saturates a small target or its resolver. An unlimited workspace still
# removes the stage/result caps, but these stages keep a bounded concurrent-job
# pool so one target is not hit by hundreds of simultaneous process scans.
UNBOUNDED_STAGE_SAFE_WIDTH = {
    # Four 25-request/s dnsx workers stay within dnsx's 20-thread ceiling
    # while halving the wall time of a large permutation stage.
    "dnsx": 4,
    "deep-crawler": 2,
    "ffuf": 4,
    "nuclei": 4,
    "naabu": 2,
    "httpx": 6,
    "katana": 4,
    "sslscan": 4,
    "wafw00f": 4,
    "graphw00f": 4,
    "tlsx": 6,
    "testssl": 2,
}


def stage_width(controller, tool: str | None = None) -> int:
    """Concurrent launches allowed for one stage.

    This follows the workspace's configured parallel limit, so raising
    ``--parallel`` also widens the stage pool instead of hitting a fixed ceiling.
    Zero keeps its configured meaning (unlimited) for ordinary stages. For
    tools with large per-job fan-out, zero uses a bounded protocol-safety pool.
    """
    try:
        parallel = int(getattr(controller, "parallel", 1))
    except (TypeError, ValueError):
        parallel = 1
    if parallel <= 0:
        return UNBOUNDED_STAGE_SAFE_WIDTH.get(tool or "", 0)
    return parallel


async def bounded_gather(factory, values, width: int, *, return_exceptions: bool = False):
    """Run ``factory(value)`` over ``values`` with at most ``width`` tasks.

    ``asyncio.gather`` over every stage input created one task per target; a
    stage with 130k hosts held the whole result set and the daemon's loop at
    once. Workers pull from the iterator, so only ``width`` coroutines exist.
    """
    pending = iter(values)
    results: list = []

    async def worker():
        while True:
            try:
                value = next(pending)
            except StopIteration:
                return
            try:
                results.append(await factory(value))
            except asyncio.CancelledError:
                raise
            except BaseException as exc:  # noqa: BLE001 - mirrors gather(return_exceptions=True)
                if not return_exceptions:
                    raise
                results.append(exc)

    width = int(width)
    if width <= 0:
        values = list(values)
        count = len(values)
        workers = max(1, count)
    else:
        try:
            count = len(values)
        except TypeError:
            count = width
        workers = max(1, min(width, count))
    if not count:
        return results
    await asyncio.gather(*(worker() for _ in range(workers)))
    return results


def bounded_job_options(options: dict, deadline_at: float | None) -> dict:
    """Cap a job's timeout so a hung tool fails before the pipeline deadline.

    One second is reserved for the controller to reap the job and record its
    failure; otherwise the run-wide timeout would cancel the stage and hide
    which tool consumed the budget. ``None`` means the run has no deadline.
    """
    capped = dict(options)
    if deadline_at is None:
        return capped
    remaining = max(0.0, deadline_at - time.monotonic())
    budget = max(1, math.ceil(remaining - 1.0))
    configured = capped.get("timeout", 0)
    if isinstance(configured, int) and not isinstance(configured, bool):
        capped["timeout"] = budget if configured == 0 else min(configured, budget)
    return capped


def observed_statuses(controller, run) -> dict[str, int]:
    """HTTP status each URL answered, as seen by this run's own jobs.

    arjun aborts with an upstream traceback on a target whose base URL answers
    4xx/5xx, so a bounded params stage must not spend a slot there.  The map is
    limited to this run's jobs: a status from an earlier run says nothing about
    what the target answers now.
    """
    statuses: dict[str, int] = {}
    for job_id in run.get("job_ids") or ():
        job = controller.jobs.get(job_id)
        observed = getattr(job, "observed_status", None) if job is not None else None
        if isinstance(observed, dict):
            statuses.update(observed)
    return statuses


def _host_key(value) -> str:
    if not isinstance(value, str):
        return ""
    from .core import host_of

    try:
        return host_of(value)
    except Exception:
        try:
            return (urlsplit(value).hostname or "").lower()
        except ValueError:
            return ""


def live_http_hosts(controller, run) -> set[str]:
    """Hosts this run proved alive with an HTTP 200-500 answer."""
    job_ids = set(run.get("job_ids") or ())
    for node in (run.get("nodes") or {}).values():
        if isinstance(node, dict):
            job_ids.update(node.get("jobs") or ())
    hosts: set[str] = set()
    for job_id in job_ids:
        job = controller.jobs.get(job_id)
        statuses = getattr(job, "observed_status", None) if job is not None else None
        if not isinstance(statuses, dict):
            continue
        for url, code in statuses.items():
            if (isinstance(code, int) and not isinstance(code, bool)
                    and 200 <= code <= 500):
                host = _host_key(url)
                if host:
                    hosts.add(host)
    return hosts


def crawlable_urls(probes) -> set[str]:
    """Probe URLs that answered 2xx/3xx and are worth crawling.

    A wildcard DNS record or a CDN error page can answer a name that has no
    real site. httpx reports that as a live 403/404, and the crawl stage used
    to spend a slot on it for no endpoints. A 4xx/5xx root is still scanned by
    other stages (Nuclei findings often live there); it is just not crawled.
    """
    accepted = set()
    for job in probes:
        statuses = getattr(job, "observed_status", None)
        if not isinstance(statuses, dict):
            statuses = {}
        for url in getattr(job, "observed", ()):
            code = statuses.get(url)
            # An unknown status is not evidence of a dead host: a custom
            # adapter or a hash-only probe emits URLs without one, and those
            # are crawled exactly as before. Only a known 4xx/5xx is skipped.
            if code is None or (isinstance(code, int) and 200 <= code < 400):
                accepted.add(url)
    return accepted


def target_priority(value: str, seed: str):
    """Rank discovered inputs for bounded stages without network lookups.

    The operator's seed host wins, then its apex/www form, then shallower
    subdomains and short paths. This keeps a 50-target technology stage on the
    main site instead of spending it alphabetically on an unrelated host.
    """
    from .core import host_of

    try:
        host = host_of(value)
    except Exception:
        return (9, 99, 99, 1, len(str(value)), str(value))
    try:
        base = host_of(seed)
    except Exception:
        base = ""
    apex = base[4:] if base.startswith("www.") else base
    if host == base:
        rank = 0
    elif apex and host == apex:
        rank = 1
    elif apex and host == "www." + apex:
        rank = 2
    elif apex and host.endswith("." + apex):
        rank = 3
    else:
        rank = 4
    try:
        parts = urlsplit(value)
        path_depth = parts.path.rstrip("/").count("/")
        query = 1 if parts.query else 0
    except ValueError:
        path_depth, query = 99, 1
    # Keep the previous lexical tie-break so deterministic stage order does not
    # change for URLs on the same host.
    return (rank, host.count("."), path_depth, query, str(value))


def seed_domain(value: str, scope) -> str:
    """Use the registrable domain for a passive subdomain seed.

    ``subfinder www.example.com`` enumerates subdomains of that host and
    returns nothing, which used to starve every downstream DNS/HTTP stage.
    When the engagement covers the apex, seed the enumerator with the apex
    instead; otherwise leave the operator's exact target untouched so an
    exact-host engagement never widens its own scope.
    """
    from .core import host_of
    from .domains import registrable_domain

    try:
        host = host_of(value)
        apex = registrable_domain(host)
    except Exception:
        return value
    if apex and apex != host and scope.allows(apex):
        return apex
    return value


def validate(controller, specification: dict, *, check_tools=True,
             skip_tool_ids=()) -> dict:
    from .adapters.registry import get
    from .core import Rejected, limit_int

    if not controller.authorized:
        raise Rejected("authorization gate is closed")
    allowed = {"version", "target", "nodes", "max_targets", "max_jobs", "timeout", "params_only", "name", "confirm_attack_repairs", "rotate_ip"}
    if not isinstance(specification, dict) or set(specification) - allowed:
        raise Rejected("pipeline contains unknown fields")
    spec = copy.deepcopy(specification)
    if type(spec.get("version")) is not int or spec["version"] != 1:
        raise Rejected("pipeline version must be 1")
    target = spec.get("target")
    if target is None:
        raise Rejected("pipeline target is required")
    if not isinstance(target, str) or not controller.scope.allows(target):
        raise Rejected("pipeline target is invalid or out of scope")
    nodes = spec.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        raise Rejected("pipeline needs at least one node")
    if "max_jobs" in spec:
        # The run-wide job budget was removed. Accept the retired field so old
        # presets still load, validate it as an integer, then drop it so it can
        # never limit a run.
        limit_int(spec.get("max_jobs"), "max_jobs")
        spec.pop("max_jobs")
    for field, default in (("max_targets", 0), ("timeout", 0)):
        spec[field] = limit_int(spec.get(field, default), field)
    if type(spec.get("params_only", False)) is not bool:
        raise Rejected("params_only must be a boolean")
    spec.setdefault("params_only", False)
    if type(spec.get("rotate_ip", False)) is not bool:
        raise Rejected("rotate_ip must be a boolean")
    if spec.get("rotate_ip") is not True:
        spec.pop("rotate_ip", None)
    if type(spec.get("confirm_attack_repairs", False)) is not bool:
        raise Rejected("confirm_attack_repairs must be a boolean")
    if not isinstance(spec.get("name", "pipeline"), str) or len(spec.get("name", "pipeline")) > 120:
        raise Rejected("pipeline name must be short text")
    ids = set()
    for node in nodes:
        if not isinstance(node, dict) or set(node) - {"id", "tool", "input", "options", "output", "max_targets", 'on_upstream_failure'}:
            raise Rejected("pipeline nodes contain only id, tool, input, options, output, max_targets and on_upstream_failure")
        identity = node.get("id")
        if not isinstance(identity, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", identity) or identity in ids:
            raise Rejected("pipeline IDs must be unique short names")
        ids.add(identity)
        if not isinstance(node.get('tool'), str):
            raise Rejected('pipeline tool must be a name')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', node['tool']):
            raise Rejected('pipeline tool must be a short name')
        virtual = node['tool'] == 'url-triage'
        if virtual:
            if node.get('output') not in (None, 'endpoint'):
                raise Rejected('url-triage output must be endpoint')
            node['output'] = 'endpoint'
        elif check_tools and node['id'] not in skip_tool_ids:
            adapter = get(node['tool'])
            tool_spec = getattr(adapter, "spec", None)
            if adapter is None or (getattr(tool_spec, "blocked_reason", "") and not controller.native_mode) or getattr(tool_spec, "long_running", False):
                raise Rejected("pipeline tools need a finite launchable target adapter")
        if not isinstance(node.get('on_upstream_failure', 'continue'), str) or node.get('on_upstream_failure', 'continue') not in {'continue', 'skip'}:
            raise Rejected('on_upstream_failure must be continue or skip')
        if not isinstance(node.get("options", {}), dict):
            raise Rejected("node options must be an object")
        node.setdefault("options", {})
        # httpx refuses a contradictory preset pair when it builds a command,
        # but a submitted pipeline must fail here instead of after its stage
        # has launched jobs and half the run exists. One shared predicate keeps
        # this check and the argv builder from drifting.
        conflict = probe_preset_conflict(node["options"])
        if conflict:
            raise Rejected(f"node {identity}: {conflict}")
        if type(node["options"].get("rank_params", False)) is not bool:
            raise Rejected("rank_params must be a boolean")
        if not virtual:
            # Stage-level knobs are accepted only where they mean something,
            # and are stripped in launch_options() before any adapter sees them.
            stage_batch_size(node["tool"], node["options"])
        if 'max_targets' in node:
            node['max_targets'] = limit_int(node['max_targets'], 'node max_targets')
        if node.get("output") not in (None, "asset", "endpoint", "service", "finding_candidate"):
            raise Rejected("invalid pipeline output kind")
        source = node.get("input", "target")
        node["input"] = source
        if virtual and source == "target":
            raise Rejected('url-triage needs an upstream node')
        if source == "target":
            continue
        if not isinstance(source, dict) or set(source) - {"from", "kind", "transform", "include_target", "params_only"}:
            raise Rejected("invalid pipeline input binding")
        refs = source.get("from")
        if (not isinstance(refs, list) or (not refs and source.get('include_target') is not True)
                or any(not isinstance(ref, str) for ref in refs)):
            raise Rejected("input.from needs node IDs")
        if source.get("kind") not in (None, "asset", "endpoint", "service", "finding_candidate"):
            raise Rejected("invalid pipeline input kind")
        if source.get("transform", "identity") not in ("identity", "host", "url", "javascript"):
            raise Rejected("unknown input transform")
        if any(type(source.get(field, False)) is not bool for field in ("include_target", "params_only")):
            raise Rejected("pipeline input switches must be booleans")
        if node['tool'] in PARAMETER_ONLY_TOOLS:
            # Parameter-only validation is a property of the handoff, not an
            # optional hint the builder can forget. It is still a local filter;
            # the adapter independently rejects a direct bare URL.
            source['params_only'] = True
        if virtual:
            from .triage import UNIQUE_MODES
            if source.get('transform', 'identity') != 'identity':
                raise Rejected('url-triage cannot transform its input twice')
            options = node['options']
            if set(options) - {'unique', 'params_only', 'drop_tracking', 'bucket', 'extension', 'exclude_static', 'archive_fallback'}:
                raise Rejected('url-triage options are unique, params_only, drop_tracking, bucket, extension, exclude_static and archive_fallback')
            if options.get('unique', 'url') not in UNIQUE_MODES:
                raise Rejected('url-triage unique must be url, endpoint, param or host')
            if any(type(options.get(field, False)) is not bool for field in ('params_only', 'drop_tracking', 'archive_fallback')):
                raise Rejected('url-triage switches must be booleans')
            if type(options.get('exclude_static', False)) is not bool:
                raise Rejected('url-triage exclude_static must be a boolean')
            if options.get('extension') is not None and (not isinstance(options['extension'], str)
                                                         or not options['extension'].strip()):
                raise Rejected('url-triage extension must be a known suffix or family')
            from .triage import BUCKETS, EXTENSION_GROUPS, EXTENSION_TO_FAMILY

            if 'bucket' in options and (not isinstance(options['bucket'], str)
                                        or options['bucket'] not in ({'all'} | BUCKETS)):
                raise Rejected('url-triage bucket must be all or a known attack bucket')
            if options.get('extension') is not None:
                selected = options['extension'].strip().lower().lstrip('.')
                if selected not in EXTENSION_GROUPS and selected not in EXTENSION_TO_FAMILY:
                    raise Rejected('url-triage extension must be a known suffix or extension family')
    graph = {node["id"]: ([] if node["input"] == "target" else node["input"]["from"]) for node in nodes}
    visiting, done = set(), set()

    def visit(identity):
        if identity not in graph:
            raise Rejected(f"pipeline references an unknown node: {identity}")
        if identity in visiting:
            raise Rejected("pipeline contains a cycle")
        if identity in done:
            return
        visiting.add(identity)
        for dependency in graph[identity]:
            visit(dependency)
        visiting.remove(identity)
        done.add(identity)

    for identity in graph:
        visit(identity)
    return spec


def with_tool_defaults(spec: dict, controller=None) -> dict:
    """Apply each stage's saved tool defaults beneath its explicit options.

    Every node still passes the same prepare/submit validation; this only
    supplies the operator's saved wordlist, templates, resolvers and reviewed
    flags so a workflow does not have to repeat them. Explicit node options
    win, so a preset can override one field without losing the rest.
    """
    from .tool_defaults import apply_defaults

    for node in spec.get('nodes', ()):
        if node.get('tool') == 'url-triage':
            continue
        node['options'] = apply_defaults(node.get('tool'), node.get('options') or {}, controller)
    return spec


# URL-history tools that query third-party archives by host name. They can only
# return URLs for hosts that answered, so their input is the HTTP probe, never
# the raw seed set (which is mostly permutations that never resolve).
ARCHIVE_TOOLS = frozenset({"gau", "waybackurls", "waymore", "urlfinder"})

# A parameter-discovery stage spends one job per URL. The generic seed-first
# priority handed arjun the apex's static assets, redirect-only http:// values
# and crawler artifacts first, so a 50-target stage never reached an
# application host. These stages pick their inputs with warden.params_inputs.
PARAMS_INPUT_TOOLS = frozenset({"arjun", "x8"})


def repair_archive_inputs(spec: dict) -> tuple[dict, list[dict], list[dict]]:
    """Rewire archive stages of a stored graph onto its live probe stage.

    A preset keeps the graph it was saved with, so presets written before the
    0.2.9 fix still hand gau/waybackurls/urlfinder the seed nodes and spend
    thousands of jobs on NXDOMAIN permutations. Rather than rewriting the
    operator's file, the run (and preview) repairs the binding when the graph
    has an HTTP probe that does not already depend on the archive stage, and
    reports each change. Without a usable probe the stage is left alone and a
    warning is returned instead.
    """
    nodes = spec.get("nodes") or []
    probes = [node for node in nodes if node.get("tool") == "httpx"]
    upstream = {node.get("id"): ([] if node.get("input") == "target"
                               else list((node.get("input") or {}).get("from") or ()))
                for node in nodes}

    def ancestors(identity):
        seen, stack = set(), list(upstream.get(identity, ()))
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(upstream.get(current, ()))
        return seen

    rewired, warnings = [], []
    for node in nodes:
        if node.get("tool") not in ARCHIVE_TOOLS:
            continue
        source = node.get("input")
        if (not isinstance(source, dict) or source.get("kind") == "endpoint"
                or not source.get("from")):
            continue
        probe = next((item for item in probes
                      if node.get("id") not in ancestors(item.get("id"))), None)
        if probe is None:
            warnings.append({
                "node": node.get("id"), "tool": node.get("tool"),
                "reason": ("no HTTP probe stage can feed this archive stage; "
                           "wire it to httpx on live endpoints before running"),
            })
            continue
        previous = list(source.get("from") or ())
        node["input"] = {"from": [probe["id"]], "kind": "endpoint", "transform": "host"}
        rewired.append({"node": node.get("id"), "tool": node.get("tool"),
                        "from": previous, "to": probe["id"]})
    return spec, rewired, warnings


# Stages that invent names instead of reporting them. A bounded stage must
# spend its cap on discovered hosts before it spends it on these guesses.
GENERATED_STAGE_TOOLS = frozenset({"alterx", "dnsgen", "gotator"})
# One job per service origin is the useful unit for these tools: a fingerprint,
# TLS handshake, crawl or directory scan does not change per URL path. Without
# collapsing duplicate paths first, a site with thousands of discovered pages
# queued thousands of identical jobs.
ORIGIN_STAGE_TOOLS = frozenset({"whatweb", "wafw00f", "graphw00f", "tlsx",
                                "sslscan", "testssl", "sslyze", "katana",
                                "deep-crawler", "dirsearch", "ffuf"})


def repair_stage_budgets(spec: dict) -> tuple[dict, list[dict]]:
    """Leave stage inputs alone; only the operator's preset caps apply.

    Warden used to add hidden max_targets, result limits, FFUF wordlist/thread
    locks and deep-crawler URL/runtime caps at run time, which silently cut
    discovered inputs and made the stored preset describe a different graph
    from the one that ran. There is no run-wide job budget: every stage input
    is launched unless the preset or builder sets its own max_targets.
    """
    return spec, []


def require_repair_confirmation(spec: dict, repairs: list[dict]) -> None:
    """Refuse a run whose attack-tool limits were lowered without consent.

    The preview shows the proposed repairs; a run applies them only after the
    operator sets ``confirm_attack_repairs``. Non-attack repairs (archive
    rewiring, crawl/DNS caps) stay automatic.
    """
    from .core import Rejected

    unconfirmed = [row for row in repairs if row.get("requires_confirmation")]
    if unconfirmed and spec.get("confirm_attack_repairs") is not True:
        detail = ", ".join(
            f"{row.get('node')} ({row.get('tool')}) max_targets={row.get('max_targets')}"
            for row in unconfirmed)
        raise Rejected(
            "attack-tool limit repairs need operator confirmation before launch: "
            + detail + ". Review pipeline-preview, then set confirm_attack_repairs: true")


def url_params(target: str, tools: list[str], options=None, max_targets=0, timeout=0) -> dict:
    from .adapters.native_args import expand
    from .core import Rejected

    seeds = {"subfinder", "amass", "assetfinder"}
    crawlers = {"katana", "deep-crawler", "gau", "waybackurls", "waymore", "urlfinder", "gospider", "hakrawler", "ffuf"}
    parameters = {"arjun", "x8"}
    tech = {"whatweb"}
    validation = {"dalfox", "sqlmap", "ghauri", "commix", "sstimap", "nuclei", "crlfuzz", "xss-chrome"}
    permitted = seeds | crawlers | parameters | tech | validation | {"httpx"}
    if not isinstance(tools, list) or not tools:
        raise Rejected("url-params needs explicitly selected discovery/crawl/tech/parameter/validation tools")
    unknown = [tool for tool in tools if not isinstance(tool, str) or tool not in permitted]
    if unknown:
        raise Rejected("url-params does not accept: " + ", ".join(str(tool) for tool in unknown)
                       + ". Select discovery, crawl, technology, parameter or validation tools.")
    selected = list(dict.fromkeys(tools))
    if not set(selected) & (crawlers | parameters | tech):
        raise Rejected("select a crawler, technology or parameter tool for url-params")
    options = options or {}
    if not isinstance(options, dict) or set(options) - set(selected):
        raise Rejected("recipe options must refer only to selected tools")
    nodes = []
    seed_ids = []
    for tool in selected:
        if tool in seeds:
            seed_ids.append(tool)
            nodes.append({"id": tool, "tool": tool, "input": "target", "options": options.get(tool, {}), "output": "asset"})
    base = {"from": seed_ids, "kind": "asset", "include_target": True}
    if "httpx" in selected:
        nodes.append({"id": "httpx", "tool": "httpx", "input": base if seed_ids else "target",
                      "options": options.get("httpx", {}), "output": "endpoint"})
    collector_ids = []
    parameter_ids = []
    for tool in selected:
        if tool not in crawlers:
            continue
        # Archive providers query hostnames that are already known to answer;
        # handing them raw seeds sent them after permutations that never
        # resolve. Every crawler now consumes the live probe output when httpx
        # is selected, and the conversion below keeps their host-only input.
        source = ({"from": ["httpx"], "kind": "endpoint"} if "httpx" in selected
                  else dict(base) if seed_ids else {"from": [], "include_target": True})
        if not source["from"]:
            # A literal transform is represented by a target input plus the
            # runner's per-tool URL conversion, without adding a probe tool.
            source = "target"
        else:
            source["transform"] = "host" if tool in {"gau", "waybackurls", "waymore", "urlfinder"} else "url"
        values = options.get(tool, {})
        if tool == 'katana':
            # Katana otherwise hides fetched URLs with identical response bodies,
            # which silently removes parameter URLs from this recipe's results.
            values = expand(tool, values)
            values.setdefault('disable_unique_filter', True)
        nodes.append({"id": tool, "tool": tool, "input": source, "options": values, "output": "endpoint"})
        collector_ids.append(tool)
    tech_ids = []
    for tool in selected:
        if tool not in tech:
            continue
        refs = collector_ids or (["httpx"] if "httpx" in selected else seed_ids)
        source = {"from": refs, "transform": "url"} if refs else "target"
        value = {"id": tool, "tool": tool, "input": source,
                 "options": options.get(tool, {}), "output": "endpoint"}
        if max_targets:
            value["max_targets"] = max_targets
        nodes.append(value)
        tech_ids.append(tool)
    for tool in selected:
        if tool in parameters:
            parameter_refs = collector_ids + tech_ids
            refs = parameter_refs or (["httpx"] if "httpx" in selected else seed_ids)
            source = {"from": refs, "kind": "endpoint" if parameter_refs or "httpx" in selected else "asset", "transform": "url"} if refs else "target"
            nodes.append({"id": tool, "tool": tool, "input": source, "options": options.get(tool, {}), "output": "endpoint"})
            parameter_ids.append(tool)
    if "httpx" in selected:
        probe_refs = collector_ids + parameter_ids + tech_ids
        if probe_refs:
            # Final status check over everything the selected discovery and
            # parameter tools produced; HTTPX batches the URLs on stdin.
            nodes.append({"id": "active", "tool": "httpx",
                          "input": {"from": probe_refs, "kind": "endpoint", "transform": "url"},
                          "options": {"match_codes": "200-500"},
                          "output": "endpoint"})
    for tool in selected:
        if tool not in validation:
            continue
        refs = collector_ids + tech_ids + parameter_ids
        if not refs and "httpx" in selected:
            refs = ["httpx"]
        if not refs:
            raise Rejected("validation tools need a crawler, technology, parameter stage or httpx")
        value = {"id": tool, "tool": tool,
                 "input": {"from": refs, "kind": "endpoint", "params_only": True},
                 "options": options.get(tool, {}), "output": "finding_candidate",
                 "on_upstream_failure": "skip"}
        if max_targets:
            value["max_targets"] = max_targets
        nodes.append(value)
    return {"version": 1, "name": "url-params", "target": target, "nodes": nodes,
            "params_only": True, "max_targets": max_targets, "timeout": timeout}


# Local filters and snapshot readers that open no network connection, so
# strict rotation can run them without a proxy. Every other stage that cannot
# meter through mubeng is skipped instead of leaking a direct request.
LOCAL_ONLY_TOOLS = frozenset({"url-triage", "openintel-subs"})


def _bypass_skipped_inputs(spec: dict, skipped: dict[str, str]) -> None:
    """Feed later stages from the live inputs of stages strict rotation skipped."""
    nodes = {node["id"]: node for node in spec.get("nodes", ())}

    def expand(ref: str, seen: frozenset[str]) -> tuple[list[str], bool]:
        node = nodes.get(ref, {})
        if ref not in skipped:
            return [ref], False
        if ref in seen or ref not in nodes:
            return [], False
        source = node.get("input", "target")
        if source == "target":
            return [], True
        live: list[str] = []
        needs_target = source.get("include_target") is True
        for parent in source.get("from") or ():
            found, target = expand(parent, seen | {ref})
            for item in found:
                if item not in live:
                    live.append(item)
            needs_target = needs_target or target
        return live, needs_target

    for node in spec.get("nodes", ()):
        if node["id"] in skipped:
            continue
        source = node.get("input")
        if not isinstance(source, dict):
            continue
        refs = source.get("from") or []
        if not any(ref in skipped for ref in refs):
            continue
        live: list[str] = []
        needs_target = source.get("include_target") is True
        for ref in refs:
            found, target = expand(ref, frozenset())
            for item in found:
                if item not in live:
                    live.append(item)
            needs_target = needs_target or target
        source["from"] = live
        if needs_target:
            source["include_target"] = True


def apply_strict_rotation(controller, spec: dict) -> tuple[dict, dict[str, str]]:
    """Enable rotation on every metered stage and skip unrouteable leak paths.

    A skipped stage produces no rows, so later HTTP stages are rewired to the
    skipped stage's own live inputs (or the target). This keeps deep recon
    useful without ever running a direct, unmetered network request.
    """
    from .core import ROTATION_GATEWAY_TOOLS

    skipped: dict[str, str] = {}
    for node in spec.get("nodes", ()):
        tool = node.get("tool")
        if tool in GENERATED_STAGE_TOOLS:
            # Name guesses need a DNS resolver, and every resolver is
            # unrouteable under strict rotation.
            skipped[node["id"]] = (f"{tool} generates names that need DNS "
                                   "resolution; skipped by strict rotation")
        elif tool in LOCAL_ONLY_TOOLS:
            continue
        elif controller._metered(tool, {"rotate_ip": True}) or tool in ROTATION_GATEWAY_TOOLS:
            node.setdefault("options", {})["rotate_ip"] = True
        else:
            skipped[node["id"]] = (f"{tool} cannot be routed through mubeng; "
                                   "skipped by strict rotation")
    if skipped:
        _bypass_skipped_inputs(spec, skipped)
    return spec, skipped


async def start(controller, specification, *, resume=None, resume_of=None):
    from .core import Rejected
    from .pipeline_inspect import sample_target

    preserved = resume or {}
    timeout = (specification.get('timeout', 0)
               if isinstance(specification, dict) else 0)
    if type(timeout) is not int or timeout < 0:
        timeout = 0
    # A zero timeout means run until the work finishes; per-job timeouts still
    # bound a single hung tool.
    deadline = None if timeout == 0 else time.monotonic() + timeout
    # A preserved stage must not block a resume just because its tool is no
    # longer installed; only stages that will actually launch are validated.
    spec = with_tool_defaults(validate(controller, specification, skip_tool_ids=preserved),
                              controller)
    rotation_skips = {}
    if spec.get("rotate_ip") is True:
        spec, rotation_skips = apply_strict_rotation(controller, spec)
        for node_id, reason in rotation_skips.items():
            controller.event("pipeline_warning", node=node_id, reason=reason)
    spec, archive_repairs, archive_warnings = repair_archive_inputs(spec)
    spec, budget_repairs = repair_stage_budgets(spec)
    repairs = archive_repairs + budget_repairs
    require_repair_confirmation(spec, budget_repairs)
    if repairs:
        controller.event("pipeline_repaired",
                         nodes=[row["node"] for row in repairs], detail=repairs,
                         reason="stored preset stages repaired for this run")
    for row in archive_warnings:
        controller.event("pipeline_warning", node=row["node"], reason=row["reason"])
    unready = dict(rotation_skips)
    try:
        async with (asyncio.timeout(max(0, deadline - time.monotonic()))
                    if deadline is not None else nullcontext()):
            for node in spec['nodes']:
                if (node['id'] in preserved or node['id'] in rotation_skips
                        or node['tool'] == 'url-triage'):
                    continue
                target = sample_target(controller, spec, node)
                try:
                    options, _command, _addresses = await controller._prepare_target(
                        node['tool'], target, launch_options(node['options']))
                    await controller._check_wordlist(node['tool'], options)
                    absent = missing_executable(node['tool'], _command)
                    if absent:
                        # Raise it here so the stage takes the readiness path
                        # below: an optional node is skipped with this one
                        # reason instead of submitting jobs that then fail.
                        raise Rejected(absent)
                except Rejected as error:
                    # An optional stage (on_upstream_failure=skip) whose tool
                    # is not launchable is skipped with its reason. asnmap
                    # without a PDCP key is the reviewed case: the graph must
                    # still run its other twenty stages.
                    from .planning import readiness
                    state = readiness(controller, node['tool'],
                                      launch_options(node['options']))
                    if state['ready'] or node.get('on_upstream_failure') != 'skip':
                        raise
                    unready[node['id']] = str(error) or f"{node['tool']} is not ready"
    except TimeoutError:
        raise Rejected('pipeline preparation exceeded its total budget') from None
    # Unready stages travel on the run, not the spec: a stored spec is
    # revalidated field-by-field when a run is resumed.
    spec['_deadline_at'] = deadline
    controller._check_state_room("runs")
    identity = uuid.uuid4().hex[:12]
    started = time.time()
    views = {}
    for node in spec["nodes"]:
        entry = preserved.get(node["id"])
        if entry is None:
            views[node["id"]] = {"tool": node["tool"], "state": "queued", "jobs": [], "reason": "",
                                 'dependencies': [] if node['input'] == 'target' else node['input']['from'],
                                 'started': None, 'ended': None,
                                 'max_targets': node.get('max_targets')}
        else:
            views[node["id"]] = {"tool": node["tool"], "state": entry["state"], "jobs": [],
                                 "reason": f"preserved from run {resume_of}",
                                 'dependencies': [] if node['input'] == 'target' else node['input']['from'],
                                 'started': started, 'ended': started,
                                 "output_count": len(entry.get("outputs") or ()),
                                 'max_targets': node.get('max_targets')}
    run = {"id": identity, "kind": "pipeline", "recipe": spec.get("name", "pipeline"),
           "target": spec["target"], "state": "running", "started": started, "ended": None,
           "params_only": spec["params_only"], "job_ids": [], "max_hosts": spec["max_targets"],
           "summary": {"submitted": 0, "truncated": 0, "held": 0,
                       "params_only": spec['params_only']},
           "nodes": views}
    if repairs:
        run["repairs"] = repairs
    if archive_warnings or unready:
        run["warnings"] = archive_warnings + [
            {"node": identity, "reason": reason}
            for identity, reason in unready.items()]
    if resume_of:
        run["resume_of"] = resume_of
    if unready:
        run["unready"] = unready
    controller._checkpoint_start_run(run, spec)
    controller.runs[identity] = run
    run["task"] = asyncio.create_task(execute(controller, run, spec, resume=preserved))
    controller.event("run_started", run=identity, recipe=run["recipe"])
    return controller._run_view(run)


def as_url(value: str) -> str:
    if '://' in value:
        return value
    if value.startswith('//'):
        return 'https:' + value
    authority = '[' + value + ']' if value.count(':') > 1 and not value.startswith('[') else value
    return 'https://' + authority


def _stored_endpoint_values(controller) -> list[str]:
    """Stored endpoint URLs for the archive-probe fallback."""
    store = getattr(controller, "_candidate_store", None)
    getter = getattr(store, "endpoint_values", None)
    if callable(getter):
        try:
            return getter()
        except Exception:
            pass
    values = []
    seen = set()
    for row in getattr(controller, "candidates", ()) or ():
        if not isinstance(row, dict) or row.get("kind") != "endpoint":
            continue
        value = row.get("value")
        if isinstance(value, str) and value and value not in seen:
            seen.add(value)
            values.append(value)
    return values


def adapt_input(tool: str, value: str) -> str:
    """Coerce one upstream value into the shape the next adapter expects.

    Pipelines deliberately allow a user to connect any output to any selected
    stage.  Some handoffs are syntactically different rather than incompatible:
    a port scanner emits ``host:port`` while an HTTP adapter needs a URL, and a
    crawler emits URLs while DNS/port adapters need a bare host.  Apply the
    smallest reversible conversion.  The adapter still validates the result,
    and ``url-triage`` is left untouched because it has its own URL-only
    contract.
    """
    from .core import HTTP_TOOLS, host_of

    if tool == 'url-triage' or not isinstance(value, str) or not value:
        return value
    if tool == 'subzy':
        # Subzy is flagged as an HTTP adapter because it makes HTTP probes, but
        # its command contract takes a bare host. Turning an asset into a URL
        # here made the preview and every pipeline run reject the handoff.
        return host_of(value)
    if '://' in value:
        return value if tool in HTTP_TOOLS else host_of(value)
    if value.startswith('//'):
        return as_url(value) if tool in HTTP_TOOLS else host_of(value)
    if tool in HTTP_TOOLS:
        return as_url(value)
    # A service row (host:port) is a host for DNS/port adapters.
    if ':' in value and not value.startswith('['):
        return host_of(value)
    return value


async def execute(controller, run, spec, *, resume=None):
    from .core import Rejected, host_of, network_of, valid_dns_name

    outputs = {}
    tasks = {}
    active = set()
    stage_failures = []
    stage_tools = {node["id"]: node["tool"] for node in spec["nodes"]}
    node_inputs = {node["id"]: node.get("input") for node in spec["nodes"]}
    preserved = resume or {}
    unready = run.get('unready') or {}

    async def run_stage(node):
        identity, tool, source = node["id"], node["tool"], node["input"]
        view = run["nodes"][identity]
        entry = preserved.get(identity)
        if entry is not None:
            outputs[identity] = set(entry.get("outputs") or ())
            view.update(state=entry["state"], reason=f"preserved from run {run.get('resume_of')}",
                        input_count=None, output_count=len(outputs[identity]),
                        started=time.time(), ended=time.time())
            await controller._checkpoint_node_finished_async(
                run["id"], identity, view["state"], outputs[identity],
                producer_job="resume", reason=view["reason"])
            controller.event("pipeline_stage", run=run["id"], node=identity,
                             state=view["state"], output_count=view["output_count"],
                             preserved=True)
            return
        if identity in unready:
            # The stage never launched because its tool is not ready. This
            # is not a tool failure: the node is optional and its reason is
            # the readiness gap, so dependents see an empty, skipped stage.
            view.update(state='skipped', reason=unready[identity], ended=time.time())
            outputs[identity] = set()
            controller.event('pipeline_stage', run=run['id'], node=identity,
                             state='skipped', reason=view['reason'])
            controller._checkpoint_node_finished(run['id'], identity, 'skipped',
                                                 reason=view['reason'])
            return
        upstream_failed: list[str] = []
        if source == "target":
            inputs = {spec["target"]}
        else:
            await asyncio.gather(*(tasks[ref] for ref in source["from"]))
            failed = [ref for ref in source['from'] if run['nodes'][ref]['state'] not in {'succeeded', 'empty'}]
            upstream_failed = [
                f"{ref}={run['nodes'][ref]['state']}"
                for ref in source['from']
                if run['nodes'][ref]['state']
                in {'failed', 'partial', 'killed', 'blocked', 'skipped', 'quarantined'}
            ]
            if failed and node.get('on_upstream_failure') == 'skip':
                view.update(state='skipped', reason='upstream did not succeed: ' + ', '.join(failed), ended=time.time())
                outputs[identity] = set()
                stage_failures.append(view['reason'])
                controller._checkpoint_node_finished(run['id'], identity, 'skipped',
                                                     reason=view['reason'])
                controller.event('pipeline_stage', run=run['id'], node=identity, state='skipped', reason=view['reason'])
                return
            # No reviewed stage takes a bare range: the host and url transforms
            # cannot use one, and probing it would invent a host from the first
            # octet. A range stays an observation; it is never a stage input.
            # A best-effort upstream (amass) that failed contributes nothing
            # instead of failing every stage that reads it.
            inputs = {value for ref in source["from"] for kind, value in outputs.get(ref, ())
                      if (source.get("kind") is None or kind == source["kind"])
                      and network_of(value) is None}
            if source.get("include_target"):
                inputs.add(spec["target"])
            if source.get("params_only"):
                inputs = {value for value in inputs
                          if any(name for name, _value in parse_qsl(
                              urlsplit(value).query, keep_blank_values=True))}
        # Values an expansion stage invented are guesses, not discoveries. The
        # deep recon run showed why that matters: ~1000 alterx permutations
        # sorted ahead of the 133 hosts subfinder, amass and assetfinder had
        # reported, so the DNS cap of 1000 kept 6 real hosts and looked up
        # permutations instead. Guesses now sort after every reported host.
        generated_raw = set()
        if isinstance(source, dict):
            generators = {ref for ref in source.get("from", ())
                          if stage_tools.get(ref) in GENERATED_STAGE_TOOLS}
            generated_raw = {value for ref in generators
                             for kind, value in outputs.get(ref, ())
                             if (source.get("kind") is None or kind == source["kind"])}
        generated = set()
        transformed = set()
        tls_filtered = 0
        invalid_dns = 0
        for value in inputs:
            reported = value
            if not controller.scope.allows(value):
                controller.event("pipeline_input_dropped", run=run["id"], node=identity, reason="out of scope")
                continue
            transform = source.get("transform", "identity") if isinstance(source, dict) else "identity"
            if transform == "host":
                value = host_of(value)
            elif transform == "url":
                value = as_url(value) if "://" not in value else value
            elif transform == "javascript":
                # A JS stage needs a script file, not a page. subjs is the only
                # page-to-script stage, and it yields nothing on a host that
                # answers 403 to every page it fetches. The crawl and the deep
                # JavaScript crawl already report the scripts they loaded, so
                # those hand a real .js URL to linkfinder and secretfinder.
                value = as_url(value) if "://" not in value else value
                if not is_javascript_url(value):
                    continue
            else:
                value = adapt_input(tool, value)
                if tool in {"subfinder", "amass", "assetfinder"}:
                    value = seed_domain(value, controller.scope)
            if tool == "waymore":
                # waymore queries a bare domain's subdomains, so one apex job
                # covers every live host the probe found. One archive query per
                # host made archive.org rate-limit all 98 jobs and the stage
                # stored almost nothing.
                value = seed_domain(value, controller.scope)
            transformed.add(value)
            if reported in generated_raw:
                generated.add(value)
        if tool in TLS_ONLY_STAGE_TOOLS and transformed:
            from .adapters.spec import tls_endpoint

            kept = set()
            for value in transformed:
                try:
                    tls_endpoint(value, tool)
                except (Rejected, ValueError):
                    tls_filtered += 1
                else:
                    kept.add(value)
            if tls_filtered:
                controller.event("pipeline_tls_inputs_filtered", run=run["id"],
                                 node=identity, tool=tool, dropped=tls_filtered,
                                 kept=len(kept))
            transformed = kept
        if tool == "dnsx" and transformed:
            kept_dns = set()
            for value in transformed:
                try:
                    name = host_of(value).rstrip(".").lower()
                except Rejected:
                    invalid_dns += 1
                    continue
                if valid_dns_name(name):
                    kept_dns.add(name)
                else:
                    invalid_dns += 1
            if invalid_dns:
                controller.event("pipeline_invalid_dns_inputs", run=run["id"],
                                 node=identity, dropped=invalid_dns, kept=len(kept_dns))
            transformed = kept_dns
        if (tool == 'url-triage' and isinstance(source, dict)
                and node.get('options', {}).get('archive_fallback')):
            # Archive providers rate-limit or go offline, and a partial provider
            # can return a handful of URLs while the stored archive still holds
            # tens of thousands. Merge the stored endpoint pool into this early
            # triage stage so those URLs are probed now instead of waiting
            # behind long crawl stages or never being verified at all.
            added = 0
            for value in _stored_endpoint_values(controller):
                if (isinstance(value, str) and controller.scope.allows(value)
                        and value not in transformed):
                    transformed.add(value)
                    added += 1
            if added:
                controller.event("pipeline_archive_fallback", run=run["id"],
                                 node=identity, stored=added, inputs=len(transformed))
        if tool in ORIGIN_STAGE_TOOLS and transformed:
            from .triage import normalize as normalize_url

            origins = {}
            for value in transformed:
                normalized = normalize_url(value) if isinstance(value, str) and "://" in value else None
                parts = urlsplit(normalized or value)
                key = (parts.scheme.lower(), (parts.hostname or "").lower(),
                       parts.port or (443 if parts.scheme.lower() == "https" else 80))
                previous = origins.get(key)
                rank = (len(parts.path.rstrip("/")), len(parts.query), len(value))
                if previous is None or rank < previous[0]:
                    origins[key] = (rank, value)
            collapsed = {item[1] for item in origins.values()}
            if len(collapsed) < len(transformed):
                controller.event("pipeline_inputs_collapsed", run=run["id"], node=identity,
                                 tool=tool, inputs=len(transformed), kept=len(collapsed))
            transformed = collapsed
        # Fallback is blocked when any ancestor stage is an alive gate, not
        # only a direct parent: a later probe behind triage or another helper
        # must not restart the scan on the raw seed after the gate answered
        # nothing.
        upstream_ids = set()
        stack = list(source.get("from") or ()) if isinstance(source, dict) else []
        while stack:
            ref = stack.pop()
            if ref in upstream_ids:
                continue
            upstream_ids.add(ref)
            parent = node_inputs.get(ref)
            if isinstance(parent, dict):
                stack.extend(parent.get("from") or ())
        upstream_tools = {stage_tools.get(ref, "") for ref in upstream_ids}
        gate_upstream = bool(upstream_tools & SEED_FALLBACK_GATE_TOOLS)
        if (not transformed and isinstance(source, dict) and source.get("from")
                and not source.get("params_only") and not gate_upstream
                and tool in SEED_FALLBACK_TOOLS):
            seed = adapt_input(tool, spec["target"])
            if controller.scope.allows(seed):
                transformed.add(seed)
                controller.event("pipeline_seed_fallback", run=run["id"],
                                 node=identity, tool=tool)
        limits = [value for value in (spec['max_targets'], node.get('max_targets')) if value]
        limit = min(limits) if limits else None
        triage_summary = None
        if tool == 'url-triage':
            from .triage import triage
            options = node.get('options', {})
            triage_summary = triage(transformed, unique=options.get('unique', 'url'),
                                    params_only=options.get('params_only', False),
                                    drop_tracking=options.get('drop_tracking', False),
                                    bucket=options.get('bucket'),
                                    extension=options.get('extension'),
                                    exclude_static=options.get('exclude_static', False))
            ordered = triage_summary['urls']
        elif tool in PARAMS_INPUT_TOOLS or node.get('options', {}).get('rank_params'):
            # Filter static/redirect-only inputs and interleave the rest across
            # hosts; the truncation below still records "kept N of M".
            # A status pre-probe sets rank_params so it spends its own cap on
            # the same URLs the params stage would draw, and arjun then reads
            # its output with a real status code behind every input.
            from .params_inputs import select as select_params_inputs

            ordered, params_summary = select_params_inputs(
                transformed, limit, statuses=observed_statuses(controller, run))
            view['params_inputs'] = params_summary
            if (params_summary['static_asset'] or params_summary['escaped']
                    or params_summary['redirect_only'] or params_summary['unanswered']
                    or params_summary['duplicate_route']):
                controller.event("pipeline_params_inputs", run=run["id"], node=identity,
                                 **params_summary)
        else:
            # Alphabetical order put a deep subdomain ahead of the seed and its
            # www host. Prefer the operator's seed, its apex and www host, then
            # shallow hosts and short URLs, so a bounded stage spends its budget
            # on the main site. Reported hosts come before invented ones; inside
            # each group the same ranking applies.
            ordered = sorted(transformed, key=lambda value: (
                value in generated, target_priority(value, spec['target'])))
        if limit is not None and len(ordered) > limit:
            dropped = len(ordered) - limit
            run["summary"]["truncated"] += dropped
            run["summary"].setdefault("truncated_stages", {})[identity] = {
                "kept": limit, "dropped": dropped, "available": len(ordered)}
            controller.event("recipe_truncated", run=run["id"], stage=identity, total=len(ordered), limit=limit)
        # Both numbers land on the stage view: url-triage collapses thousands of
        # endpoints into a few hundred parameter URLs and only then applies its
        # cap, so input_count (everything it read) makes a capped stage look
        # uncapped. available_count is what the stage would have emitted and
        # kept_count is what it actually emitted.
        view["available_count"] = len(ordered)
        if limit is not None:
            ordered = ordered[:limit]
        view["kept_count"] = len(ordered)
        input_ids = await controller._checkpoint_inputs_async(run['id'], identity, ordered)
        blocked_stage = False
        if not ordered:
            if (not inputs and upstream_failed
                    and not (isinstance(source, dict) and source.get('include_target'))):
                view['reason'] = ('prerequisite stage(s) did not complete: '
                                  + ', '.join(upstream_failed))
                blocked_stage = True
            elif triage_summary is not None:
                view['reason'] = 'no URLs matched the triage filters'
            elif tool in TLS_ONLY_STAGE_TOOLS and tls_filtered:
                view['reason'] = ('no HTTPS/TLS endpoints from upstream; '
                                  f'{tls_filtered} plain HTTP endpoint(s) excluded from TLS scanning')
            elif tool == 'dnsx' and invalid_dns:
                view['reason'] = (f'no valid DNS names from upstream; {invalid_dns} malformed '
                                  'generated name(s) were filtered before resolution')
            elif transformed:
                view['reason'] = 'all stage inputs were dropped by the stage filters'
            elif isinstance(source, dict) and source.get('from'):
                upstream = ', '.join(
                    f"{ref}={run['nodes'].get(ref, {}).get('state', 'unknown')}"
                    for ref in source['from'])
                view['reason'] = f'no inputs from upstream stage(s): {upstream}'
            else:
                view['reason'] = 'no inputs were available for this stage'
        input_count = triage_summary['input'] if triage_summary else len(ordered)
        if blocked_stage:
            outputs[identity] = set()
            now = time.time()
            view.update(state="blocked", input_count=input_count, output_count=0,
                        started=now, ended=now)
            stage_failures.append(f"{tool}: {view['reason']}")
            controller._checkpoint_node_finished(run['id'], identity, 'blocked',
                                                 reason=view['reason'])
            controller.event('pipeline_stage_blocked', run=run['id'], node=identity,
                             tool=tool, reason=view['reason'], upstream=upstream_failed)
            controller.event('pipeline_stage', run=run['id'], node=identity,
                             state='blocked', output_count=0,
                             input_count=input_count)
            return
        view.update(state="running" if ordered else "empty",
                    input_count=input_count,
                    # A running stage has produced nothing yet; the final
                    # output_count is written once its jobs have been read.
                    output_count=0, started=time.time())
        if ordered:
            controller._checkpoint_node_state(run['id'], identity, 'running')
        if triage_summary is not None:
            view.update(samples=triage_summary['samples'], parameters=triage_summary['parameters'],
                        collapsed=triage_summary['collapsed'], invalid=triage_summary['invalid'],
                        without_params=triage_summary['without_params'],
                        bucket=triage_summary['bucket'], bucket_counts=triage_summary['bucket_counts'],
                        bucket_filtered=triage_summary['bucket_filtered'],
                        extension=triage_summary['extension'],
                        exclude_static=triage_summary['exclude_static'],
                        extension_counts=triage_summary['extension_counts'],
                        extension_families=triage_summary['extension_families'],
                        static_count=triage_summary['static_count'],
                        parameterized=triage_summary['parameterized'],
                        endpoint_count=triage_summary['endpoint_count'],
                        extension_filtered=triage_summary['extension_filtered'],
                        static_filtered=triage_summary['static_filtered'])
            outputs[identity] = {("endpoint", value) for value in ordered}
            view.update(state='succeeded' if ordered else 'empty',
                        ended=time.time(), output_count=len(ordered))
            if not ordered:
                controller.event('pipeline_stage_empty', run=run['id'], node=identity,
                                 tool=tool, reason=view.get('reason', ''))
            await controller._checkpoint_node_finished_async(
                run['id'], identity, view['state'], outputs[identity],
                producer_job='url-triage', reason=view.get('reason', ''))
            controller.event('pipeline_triage', run=run['id'], node=identity,
                             input=triage_summary['input'], output=len(ordered),
                             collapsed=triage_summary['collapsed'],
                             invalid=triage_summary['invalid'],
                             params=triage_summary['param_count'])
            controller.event('pipeline_stage', run=run['id'], node=identity,
                             state=view['state'], output_count=len(ordered))
            return
        controller.event('pipeline_stage', run=run['id'], node=identity, state=view['state'], input_count=len(ordered))
        # A discovery stage yields the reserved tail instead of consuming the
        # rest of the run; its jobs inherit the same bound so a tool times out
        # before the stage is cancelled out from under it.
        boundary = stage_deadline(run, spec, node)
        job_deadline = spec["_deadline_at"]
        if boundary is not None and (job_deadline is None or boundary < job_deadline):
            job_deadline = boundary
        if boundary is not None and boundary <= time.monotonic() and ordered:
            view.update(state="skipped", ended=time.time(),
                        reason="stage budget exhausted; the reserved validation share is protected")
            outputs[identity] = set()
            stage_failures.append(f"{tool}: {view['reason']}")
            controller._checkpoint_node_finished(run['id'], identity, 'skipped',
                                                 reason=view['reason'])
            controller.event('pipeline_stage_budget', run=run['id'], node=identity,
                             reason=view['reason'], input_count=len(ordered))
            return

        # A per-name stdin tool takes many names per job; a per-target tool
        # still gets one job per input.
        size = stage_batch_size(tool, node.get("options") or {}) or 1
        units = [ordered[start:start + size] for start in range(0, len(ordered), size)]

        async def launch_one(unit):
            run["summary"]["submitted"] += 1
            value = unit[0]
            checkpoint_kwargs = ({}
                if getattr(controller, 'checkpoints', None) is None else {
                    'checkpoint_run_id': run['id'],
                    'checkpoint_node_id': identity,
                    'checkpoint_input_id': input_ids.get(value),
                })
            submitted = await controller.submit(
                tool, value, bounded_job_options(launch_options(node["options"]), job_deadline),
                stdin_values=unit if len(unit) > 1 else None,
                run_id=run["id"], generated=tool in GENERATED_STAGE_TOOLS,
                **checkpoint_kwargs)
            job = controller.jobs[submitted["id"]]
            view["jobs"].append(job.id)
            run["job_ids"].append(job.id)
            active.add(job.id)
            try:
                await asyncio.shield(job.task)
            finally:
                if job.task.done():
                    active.discard(job.id)
            return job

        async def launch(unit):
            job = await launch_one(unit)
            if job.state != "succeeded":
                # A failed dnsx batch used to drop every name in it after three
                # attempts. Split a failed batch into smaller fresh batches so
                # a transient resolver problem loses at most one small chunk.
                if (tool == "dnsx" and len(unit) > DNSX_RETRY_CHUNK
                        and job.state == "failed"
                        and job.cause in {"network", "rate_limit"}):
                    chunks = [unit[start:start + DNSX_RETRY_CHUNK]
                              for start in range(0, len(unit), DNSX_RETRY_CHUNK)]
                    controller.event("dnsx_batch_split", run=run["id"], node=identity,
                                     job=job.id, inputs=len(unit), parts=len(chunks))
                    split_errors = []
                    for chunk in chunks:
                        try:
                            await launch(chunk)
                        except Rejected as exc:
                            split_errors.append(str(exc))
                    if split_errors:
                        raise Rejected("; ".join(split_errors))
                    return
                raise Rejected(f"{tool}: {job.reason or job.state}")
            if job.bounded_negative:
                negatives.append(job.id)
            if job.bounded_timeout:
                partials.append(job.id)

        negatives: list[str] = []
        partials: list[str] = []
        timed_out = False
        try:
            async with (asyncio.timeout(max(0, boundary - time.monotonic()))
                        if boundary is not None else nullcontext()):
                results = await bounded_gather(launch, units, stage_width(controller, tool),
                                               return_exceptions=True)
        except TimeoutError:
            timed_out = True
            results = []
            for job_id in list(view["jobs"]):
                try:
                    await controller.kill(job_id)
                except Exception:  # noqa: BLE001 - a job that already finished cannot be killed
                    pass
        errors = [str(result) for result in results
                  if isinstance(result, BaseException)]
        if timed_out:
            view.update(state="partial" if view["jobs"] else "failed",
                        reason="stage deadline share exhausted; reserved time kept for later stages")
            stage_failures.append(f"{tool}: {view['reason']}")
            controller.event('pipeline_stage_budget', run=run['id'], node=identity,
                             reason=view['reason'], jobs=len(view['jobs']))
        elif errors:
            reason = "; ".join(errors)[:REASON_LIMIT]
            limited = (boundary is not None and spec["_deadline_at"] is not None
                       and boundary < spec["_deadline_at"])
            if limited and any("timeout" in error.lower() or "deadline" in error.lower()
                                for error in errors):
                # The jobs were stopped by this stage's slice of the run deadline
                # rather than by their own option: name the limit that did it.
                reason = ("stage deadline share exhausted; reserved time kept for later "
                          f"stages ({reason})")
                controller.event('pipeline_stage_budget', run=run['id'], node=identity,
                                 reason=reason, jobs=len(view['jobs']))
            stage_failures.append(f"{tool}: {reason}")
            view.update(state="partial" if view["jobs"] else "failed", reason=reason)
        elif ordered:
            view["state"] = "succeeded"
        job_ids = set(view["jobs"])
        collected: set[tuple[str, str]] = set()

        normalize = getattr(controller, "_normalized_candidate_value", None)

        def output_row(kind: str, value: str) -> tuple[str, str]:
            # Job outputs use the normalized candidate form while persisted
            # rows keep the first raw value seen. Normalize both before the
            # union so one URL with reordered query parameters is not handed
            # to the next stage twice.
            if kind == "finding_candidate" or normalize is None:
                return kind, value
            try:
                return kind, normalize(value)
            except (Rejected, ValueError):
                return kind, value

        for job_id in job_ids:
            job = controller.jobs.get(job_id)
            if job is not None:
                collected.update(output_row(kind, value) for kind, value in getattr(job, "outputs", ())
                                 if node.get("output") is None or kind == node["output"])
        read_candidates = getattr(controller.candidates, "for_jobs", None)
        if read_candidates is not None:
            # Stream this stage's results from the durable candidate log. The
            # per-job handoff set is capped, so it cannot be the only source
            # when a stage produces a very large result set.
            collected.update(output_row(candidate["kind"], candidate["value"])
                             for candidate in read_candidates(job_ids, node.get("output")))
        else:
            collected.update(output_row(candidate["kind"], candidate["value"])
                             for candidate in controller.candidates
                             if (candidate["job"] in job_ids or any(
                                 row.get("job") in job_ids
                                 for row in candidate.get("observations", [])))
                             and (node.get("output") is None
                                  or candidate["kind"] == node["output"]))
        outputs[identity] = collected
        view.update(ended=time.time(), output_count=len(outputs[identity]))
        archive_errors = []
        if tool == "waymore":
            # waymore exits 0 even when every provider failed, so its exit code
            # is not the failure signal: its stderr status lines are.
            from .archive import provider_errors

            for job_id in view["jobs"]:
                job = controller.jobs.get(job_id)
                if job is not None:
                    archive_errors.extend(provider_errors(getattr(job, "stderr", ())))
            archive_errors = list(dict.fromkeys(archive_errors))[:6]
            if archive_errors:
                controller.event("archive_provider_errors", run=run["id"], node=identity,
                                 errors=archive_errors, output_count=len(collected))
                if collected:
                    # Keep usable URLs from healthy providers, but make the
                    # provider outage visible on the stage instead of hiding it
                    # behind an unqualified success.
                    warning = "archive provider warnings: " + "; ".join(archive_errors)
                    view["reason"] = "; ".join(filter(None, [view.get("reason"), warning]))
        if view["state"] == "succeeded" and not collected:
            # The tool exited cleanly but produced nothing usable (an empty
            # subfinder on a host seed, or every result dropped by policy).
            # "succeeded" hides that from the stage board; "empty" does not.
            view["state"] = "empty"
            if archive_errors:
                # An external archive outage is observable and named, but it
                # must not fail the run: other archive and crawl stages still
                # run, and waymore's own exit code was clean.
                view["reason"] = "archive providers unavailable: " + "; ".join(archive_errors)
            elif view["jobs"]:
                # A clean exit with no usable rows is not coverage. Name the
                # stage so an empty result (an archive API timeout, a probe
                # that returned nothing) is visible instead of silent.
                view["reason"] = empty_stage_reason(tool, len(view["jobs"]))
        if view["state"] == "empty":
            if not view.get("reason"):
                view["reason"] = "no inputs were available for this stage"
            controller.event("pipeline_stage_empty", run=run["id"], node=identity,
                             tool=node["tool"], reason=view["reason"])
        # A bound Warden set itself is not a stage error: a findings-only scanner
        # that printed nothing found nothing, and a job that printed until its
        # budget ran out keeps what it printed. Both are still named in the
        # stage reason and in an event, so the gap stays visible in the run view.
        def bounded_notes(job_ids, attribute, fallback):
            """Say what each bounded job did, not only how many were bounded."""
            notes = []
            for job_id in job_ids:
                job = controller.jobs.get(job_id)
                note = getattr(job, attribute, "") if job is not None else ""
                if note and note not in notes:
                    notes.append(note)
            if not notes:
                return fallback
            if len(job_ids) == 1:
                return notes[0]
            return f"{len(job_ids)} job(s): " + "; ".join(notes)

        for jobs, kind, note in (
                (negatives, "bounded_negative",
                 bounded_notes(negatives, "bounded_negative",
                               f"{len(negatives)} job(s) stopped at a bound "
                               "with no findings")),
                (partials, "bounded_timeout",
                 f"{len(partials)} job(s) kept the output they printed before "
                 "their configured budget ran out"),
        ):
            if not jobs:
                continue
            view["reason"] = "; ".join(filter(None, [view.get("reason"), note]))
            controller.event(f"pipeline_stage_{kind}", run=run["id"], node=identity,
                             jobs=len(jobs), note=note)
        await controller._checkpoint_node_finished_async(
            run['id'], identity, view['state'], collected,
            producer_job=view['jobs'][0] if view['jobs'] else 'stage',
            reason=view.get('reason', ''))
        controller.event('pipeline_stage', run=run['id'], node=identity, state=view['state'], output_count=view['output_count'])

    async def stage(node):
        """Isolate any stage-wide failure so sibling stages still finish."""
        identity = node["id"]
        try:
            await run_stage(node)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate one optional stage
            LOGGER.exception("pipeline stage %s failed", identity)
            view = run["nodes"][identity]
            reason = f"{node['tool']}: stage failed: {type(exc).__name__}: {exc}"[:REASON_LIMIT]
            if view.get("ended") is None:
                view.update(state="partial" if view.get("jobs") else "failed",
                            reason=reason, ended=time.time())
            elif not view.get("reason"):
                view["reason"] = reason
            outputs.setdefault(identity, set())
            stage_failures.append(reason)
            controller.event("pipeline_stage_failed", run=run["id"], node=identity,
                             tool=node.get("tool"), reason=reason)
            try:
                controller._checkpoint_node_finished(run["id"], identity,
                                                     view.get("state", "failed"),
                                                     reason=reason)
            except Exception:  # noqa: BLE001 - checkpointing must not stop the run
                LOGGER.exception("could not checkpoint failed stage %s", identity)

    try:
        async with (asyncio.timeout(max(0, spec['_deadline_at'] - time.monotonic()))
                    if spec['_deadline_at'] is not None else nullcontext()):
            for node in spec["nodes"]:
                tasks[node["id"]] = asyncio.create_task(stage(node))
            await asyncio.gather(*tasks.values())
        # A preset's own stage caps bound the fan-out by design, so a stage that
        # kept 500 of 5,034 inputs is not a gap: every truncation is already
        # recorded per stage in truncated_stages and reported by its own event.
        # Only a stage error or a request held by policy turns the run partial.
        run["state"] = ("partial" if stage_failures
                         or run['summary']['held']
                         else "succeeded")
        if run["state"] == "partial":
            reasons = []
            if stage_failures:
                reasons.append("stage error: " + "; ".join(stage_failures)[:REASON_LIMIT])
            if run["summary"]["truncated"]:
                stages = run["summary"].get("truncated_stages") or {}
                if stages:
                    detail = "; ".join(
                        f"{name} kept {row['kept']} of {row['available']}"
                        for name, row in stages.items())
                    reasons.append("stage target caps: " + detail)
                else:
                    reasons.append(f"target limit truncated {run['summary']['truncated']} input(s)")
            if run["summary"]["held"]:
                reasons.append(f"{run['summary']['held']} request(s) held by policy")
            run["reason"] = "; ".join(reasons)[:REASON_LIMIT]
    except TimeoutError:
        run.update(state="failed", reason="pipeline total deadline exceeded")
    except asyncio.CancelledError:
        run.update(state="killed", reason="cancelled by user")
        raise
    except Exception as exc:  # noqa: BLE001 - isolate one pipeline
        LOGGER.exception("pipeline %s failed", run.get("id"))
        run.update(state="failed", reason=str(exc)[:REASON_LIMIT])
    finally:
        for task in tasks.values():
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
        await asyncio.gather(*(controller.kill(identity) for identity in tuple(active)), return_exceptions=True)
        for identity, view in run['nodes'].items():
            if view['state'] in {'queued', 'running'}:
                # A queued stage never started, even when the operator stopped
                # the run; a running stage was interrupted and is killed.
                reason = run.get('reason') or 'pipeline stopped'
                if view['state'] == 'queued':
                    state = 'blocked'
                    reason += '; stage did not start'
                else:
                    state = 'killed'
                view.update(state=state, reason=reason, ended=time.time())
            if run.get('state') != 'running':
                controller._checkpoint_node_finished(
                    run['id'], identity, view['state'],
                    reason=view.get('reason', ''))
        run["ended"] = time.time()
        controller._finish_run_probe_coverage(
            controller.jobs[job_id] for job_id in run["job_ids"]
            if job_id in controller.jobs)
        controller._checkpoint_finish_run(run)
        # The automatic OSINT sweep follows a recon run; once the last active
        # run ends it must not keep fetching hosts in the background.
        osint = getattr(controller, "osint", None)
        if osint is not None and osint.auto:
            other_active = any(other is not run and other.get("state") in {"running", "queued"}
                               for other in controller.runs.values())
            crawler_active = getattr(osint, "state", "") == "running"
            crawler_queued = bool(getattr(osint, "queue", None))
            if not other_active and (crawler_active or crawler_queued):
                try:
                    # Finish the queued hosts instead of cancelling the sweep
                    # with live hosts still waiting in the queue.
                    drain = getattr(osint, "drain", None)
                    if callable(drain):
                        drain(keep_auto=True)
                    else:
                        await osint.stop(keep_auto=True)
                except Exception:  # noqa: BLE001 - shutdown must finish the run
                    LOGGER.warning("pipeline finalizer could not stop OSINT crawler",
                                   exc_info=True)
        controller.event("run_finished", run=run["id"], state=run["state"])
