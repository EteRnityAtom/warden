"""Remediation policy: retry rules, backoff and the circuit breaker.

The policy is deliberately conservative. Anything that may change server state
(nuclei templates, non-idempotent ffuf verbs) is never retried automatically,
and a tool that keeps failing is quarantined instead of being relaunched in a
loop.
"""

from __future__ import annotations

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
    "sslyze", "sslscan", "testssl", "wafw00f",
})
CIRCUIT_THRESHOLD = 3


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
                 threshold: int = CIRCUIT_THRESHOLD) -> bool:
    """Quarantine only the tool and host combination that failed."""
    return any(name == tool and failed_host == host and count >= threshold
               for (name, failed_host, _cause), count in failures.items())


def halve_rate(rate: int) -> int:
    return max(1, rate // 2)


def thread_flag(tool: str) -> str | None:
    """The concurrency flag each tool family understands, for resource relief."""
    return {"httpx": "-t", "ffuf": "-t", "dnsx": "-t", "feroxbuster": "-t",
            "gobuster": "-t", "naabu": "-c", "nuclei": "-c", "katana": "-c"}.get(tool)


__all__ = ["CIRCUIT_THRESHOLD", "RETRYABLE_CAUSES", "SAFE_VERBS", "backoff",
           "circuit_open", "halve_rate", "request_may_change_state", "retryable",
           "thread_flag"]
