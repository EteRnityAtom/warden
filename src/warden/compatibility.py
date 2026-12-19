"""Pairwise, no-traffic handoff compatibility for every registered tool.

This is intentionally a *contract matrix*, not a claim that every binary was
executed against every other binary.  It answers the question a workflow
builder needs before launch: given the kind of value producer A emits, can
consumer B accept the shape after Warden's small input adaptation?  The matrix
never starts a subprocess, opens a socket or sends a request.

Actual adapter readiness still comes from the recorded smoke evidence in
``warden.adapters.registry.compatibility``.  A row here says only that the
data shape is compatible (or why it is not); it does not claim tool readiness,
scope approval or a successful scan.
"""

from __future__ import annotations

from .adapters import registry
from .core import HTTP_TOOLS, SERVICE_TOOLS
from .pipelines import PARAMETER_ONLY_TOOLS, adapt_input

VIRTUAL_TRIAGE = "url-triage"
SAMPLE_VALUES = {
    "asset": "lab.invalid",
    "endpoint": "https://lab.invalid/item?id=1",
    "service": "lab.invalid:443",
    "finding_candidate": "https://lab.invalid/item?id=1",
}
ASSET_OUTPUT = frozenset({
    "alterx", "amass", "asnmap", "assetfinder", "cero", "ctfr", "dnsgen",
    "dnsx", "puredns", "shuffledns", "subfinder", "openintel-subs",
})
FINDING_OUTPUT = frozenset({
    "commix", "crlfuzz", "dalfox", "ghauri", "kxss", "nomore403", "nuclei",
    "secretfinder", "smuggler", "sqlmap", "sstimap", "subzy", "xss-chrome",
})
# A few HTTP=True adapters take a bare host, not a URL, despite the broad flag.
HOST_INPUT_SPECIAL = frozenset({"subzy"})
URL_INPUT_SPECIAL = frozenset({"ffuf", "httpx", "httpx-waf", "katana", "nuclei", "whatweb"})
EXCLUDED_REASONS = {}


def _spec(name: str):
    return getattr(registry.get(name), "spec", None)


def _excluded(name: str) -> str:
    spec = _spec(name)
    if getattr(spec, "blocked_reason", ""):
        return "blocked: " + spec.blocked_reason
    if getattr(spec, "long_running", False):
        return "long-running collector has no finite target handoff"
    return ""


def _tools():
    names = set(registry.names()) | {VIRTUAL_TRIAGE}
    active = []
    for name in sorted(names):
        reason = _excluded(name)
        if reason:
            EXCLUDED_REASONS[name] = reason
        else:
            active.append(name)
    return sorted(names), active


def _output_kind(name: str) -> str:
    if name == VIRTUAL_TRIAGE:
        return "endpoint"
    if name in ASSET_OUTPUT:
        return "asset"
    if name in SERVICE_TOOLS:
        return "service"
    if name in FINDING_OUTPUT:
        return "finding_candidate"
    return "endpoint"


def _url_input(name: str) -> bool:
    if name in HOST_INPUT_SPECIAL:
        return False
    return name in URL_INPUT_SPECIAL or name in HTTP_TOOLS or name in registry.http_tools()


def _input_kind(name: str) -> str:
    if name == VIRTUAL_TRIAGE:
        return "endpoint"
    if name in PARAMETER_ONLY_TOOLS:
        return "parameterized_endpoint"
    return "url" if _url_input(name) else "host"


def _pair(producer: str, consumer: str) -> dict:
    output = _output_kind(producer)
    value = SAMPLE_VALUES[output]
    if consumer == VIRTUAL_TRIAGE:
        if output == "endpoint":
            status, reason = "compatible", "url-triage accepts endpoint URLs"
        else:
            status, reason = "incompatible", "url-triage needs an endpoint URL, not " + output
    elif consumer in PARAMETER_ONLY_TOOLS:
        if output == "endpoint":
            status, reason = "compatible_with_parameter_filter", (
                "the consumer requires named query parameters; upstream parameter-bearing "
                "endpoints pass, bare endpoints are filtered")
        else:
            status, reason = "requires_parameterized_endpoint", (
                "the consumer needs a URL with a named query parameter; " + output +
                " output has no query parameter")
    elif _url_input(consumer):
        status, reason = "compatible", "endpoint/asset/service shape is adapted to a URL"
    else:
        status, reason = "compatible", "URL/endpoint shape is adapted to a bare host"
    try:
        adapted = adapt_input(consumer, value)
    except Exception as exc:  # adapters reject malformed shapes at their boundary
        status, reason = "incompatible", type(exc).__name__ + ": " + str(exc)[:240]
        adapted = ""
    return {
        "producer": producer,
        "producer_output": output,
        "consumer": consumer,
        "consumer_input": _input_kind(consumer),
        "sample": value,
        "adapted": adapted,
        "status": status,
        "reason": reason,
    }


def compatibility_matrix() -> dict:
    """Return every ordered producer/consumer pair plus exclusions.

    The result is cached by the web layer; it is cheap to rebuild and contains
    no process, target or network state.
    """
    names, active = _tools()
    tools = []
    for name in names:
        reason = EXCLUDED_REASONS.get(name, "")
        tools.append({
            "name": name,
            "output": _output_kind(name) if name in active else None,
            "input": _input_kind(name) if name in active else None,
            "excluded": bool(reason),
            "reason": reason,
        })
    pairs = [_pair(producer, consumer) for producer in active for consumer in active
             if producer != consumer]
    counts = {}
    for row in pairs:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {
        "schema": 1,
        "mode": "contract-shape",
        "traffic": False,
        "dynamic_execution": False,
        "note": ("All registered launchable adapters are checked for handoff shape. "
                 "This does not launch tools; use pipeline-preview/smoke for readiness "
                 "and run the named lab chain for execution evidence."),
        "tool_count": len(names),
        "active_tool_count": len(active),
        "excluded_tool_count": len(names) - len(active),
        "pair_count": len(pairs),
        "status_counts": dict(sorted(counts.items())),
        "tools": tools,
        "pairs": pairs,
    }


__all__ = ["SAMPLE_VALUES", "compatibility_matrix"]
