"""Remediation policy: retry rules, backoff and the circuit breaker.

The policy is deliberately conservative. Anything that may change server state
(nuclei templates, non-idempotent ffuf verbs) is never retried automatically,
and a tool that keeps failing is quarantined instead of being relaunched in a
loop.
"""

from __future__ import annotations

import time

# Transient causes only: a per-attempt or wall-clock timeout inside a job with
# budget left can succeed on a second try; a total job deadline is handled by
# the retry loop before this policy decides, and malformed output, bad input,
# auth failures, crashes and missing binaries are deterministic and never retry.
RETRYABLE_CAUSES = frozenset({"rate_limit", "waf", "network", "stall", "resource",
                              "timeout"})
SAFE_VERBS = frozenset({"GET", "HEAD", "OPTIONS"})
SAFE_RETRY_TOOLS = frozenset({
    "subfinder", "assetfinder", "gau", "waybackurls", "dnsx", "httpx", "whatweb",
    "naabu", "nmap", "masscan", "rustscan", "puredns", "shuffledns", "dnsgen", "alterx",
    "asnmap", "tlsx", "urlfinder", "waymore", "gospider", "hakrawler", "feroxbuster",
    "dirsearch", "gobuster", "wfuzz", "linkfinder", "secretfinder", "subjs",
    "sslyze", "sslscan", "testssl", "wafw00f", "katana", "arjun",
})
CIRCUIT_THRESHOLD = 3
# A tripped circuit is half-open after this cooldown so a later job can verify
# recovery. Failures are partitioned by tool/host/cause; success clears them.
CIRCUIT_COOLDOWN = 300.0


def backoff(base: float, attempt: int) -> float:
    """Exponential delay before retry number ``attempt`` (1-based)."""
    if attempt < 1:
        raise ValueError("attempt must be at least 1")
    return base * 2 ** (attempt - 1)


def request_may_change_state(tool: str, options: dict) -> bool:
    if tool == "ffuf":
        return options.get("verb", "GET") not in SAFE_VERBS
    return tool not in SAFE_RETRY_TOOLS


def retryable(tool: str, options: dict, cause: str) -> bool:
    """Only idempotent, transient failures are retried automatically."""
    return not request_may_change_state(tool, options) and cause in RETRYABLE_CAUSES


def circuit_open(failures: dict, tool: str, host: str,
                 threshold: int = CIRCUIT_THRESHOLD, *, opened: dict | None = None,
                 now: float | None = None, cooldown: float = CIRCUIT_COOLDOWN) -> bool:
    """Quarantine only the tool and host combination that failed.

    Legacy callers that do not track open times keep the original latch
    semantics. The controller passes ``opened`` timestamps and a cooldown so
    the circuit becomes half-open instead of blocking the host forever.
    """
    if now is None:
        now = time.monotonic()
    for (name, failed_host, cause), count in failures.items():
        if name != tool or failed_host != host or count < threshold:
            continue
        if opened is None:
            return True
        key = (name, failed_host, cause)
        opened_at = opened.get(key)
        if opened_at is None:
            # A restored or pre-existing count with no timestamp records the
            # moment this check first observed it, so it also becomes half-open
            # after one cooldown instead of latching forever.
            opened[key] = now
            return True
        if now - opened_at < cooldown:
            return True
    return False


def halve_rate(rate: int) -> int:
    return max(1, rate // 2)


def thread_flag(tool: str) -> str | None:
    """The concurrency flag each tool family understands, for resource relief."""
    return {"httpx": "-t", "ffuf": "-t", "dnsx": "-t", "feroxbuster": "-t",
            "gobuster": "-t", "naabu": "-c", "nuclei": "-c", "katana": "-c",
            "arjun": "-t"}.get(tool)


__all__ = ["CIRCUIT_COOLDOWN", "CIRCUIT_THRESHOLD", "RETRYABLE_CAUSES", "SAFE_VERBS",
           "backoff", "circuit_open", "halve_rate", "request_may_change_state",
           "retryable", "thread_flag"]
