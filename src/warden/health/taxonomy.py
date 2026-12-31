"""Failure taxonomy: turn a dead tool into a cause and a remediation.

The classification order matters. A missing binary that also printed
"connection refused" is a missing binary, not a network fault, so the checks
run from most specific to most general. Every entry is re-checkable: the cause
comes from the captured stderr tail and return code, never from a narrative.
"""

from __future__ import annotations

import re

# A bare "403" substring is not evidence of a WAF: it appears in printed URLs,
# ports and paths. Only a status code in a response-shaped context counts.
STATUS = re.compile(
    r"(?:http/\d(?:\.\d)?\s+|\bhttp\s+|\bstatus(?:[_ ]?code)?\s*[:=]?\s*|"
    r"\bcode\s*[:=]\s*|\b(?:returned|received)\s+(?:http\s+)?|^\s*)(\d{3})\b",
    re.IGNORECASE | re.MULTILINE)
WAF_WORDS = ("cloudflare", "akamai", "incapsula", "imperva", "sucuri",
             "waf block", "web application firewall")
AUTH_WORDS = ("unauthorized", "api key", "invalid token", "auth failure",
              "authentication failed", "not logged in")
NETWORK_WORDS = ("timed out", "deadline exceeded", "i/o timeout",
                 "connection refused", "network unreachable", "network is unreachable",
                 "nxdomain", "no such host", "temporary failure in name resolution",
                 "could not resolve", "failed to resolve", "unable to resolve",
                 "connection reset", "connection closed", "unexpected eof",
                 "handshake failed", "ssl_connect failed", "tls negotiation",
                 "no route to host", "execution expired", "request failure")
RESOURCE_WORDS = ("out of memory", "cannot allocate memory",
                  "resource temporarily unavailable", "too many open files")
BAD_INPUT_WORDS = ("invalid input", "invalid target", "invalid wordlist",
                   "unsupported option")

# Request-failure signatures are shared with the job runner so the line that
# forces a failed job and the line that classifies it come from one table.
REQUEST_FAILURE_PATTERNS: dict[str, re.Pattern] = {
    # httpx exits 0 and prints nothing with -silent when every request fails.
    # The verbose debug line names the real transport error; only a transient
    # failure counts, so an ordinary refused/dead port stays a clean negative.
    "httpx": re.compile(
        r"request failure|\[dbg\]\s+failed\b.*['\"]:\s*.*(?:timed out|timeout|deadline exceeded|"
        r"connection reset|reset by peer|temporary failure|network is unreachable|"
        r"no route to host|unexpected eof|connection closed)", re.IGNORECASE),
    "katana": re.compile(r"request failure|\"error\"\s*:", re.IGNORECASE),
    # Newer naabu releases report DNS/exclusion outcomes with this wording
    # instead of "could not resolve"; it is still a target-resolution or
    # transport failure, not a crash. Explicit invalid-input evidence and crash
    # frames are separated in SIGNATURES below.
    "naabu": re.compile(
        r"no valid ipv4 or ipv6 targets were found|no ip addresses? found for host|"
        r"could not resolve (?:the )?(?:host|ip)|failed to resolve|"
        r"unable to resolve|no such host|name or service not known|"
        r"temporary failure in name resolution|no route to host|"
        r"network is unreachable|i/o timeout|connection timed out|"
        r"request failure", re.IGNORECASE),
    "whatweb": re.compile(r"error opening|execution expired|request failure", re.IGNORECASE),
    "wafw00f": re.compile(
        r"site appears (?:to be )?down|(?:https? )?connection timed out|"
        r"connection refused|connection reset|max retries exceeded|failed to connect|"
        r"timed out|timeout|no such host|name or service not known|failed to resolve|"
        r"temporary failure|network is unreachable|ssl error|certificate verify failed|"
        r"request failure", re.IGNORECASE),
    # sslscan exits 0 when a TLS handshake failed at the transport layer. Only
    # the error line tells the difference between a negative certificate check
    # and a target that was never reached.
    "sslscan": re.compile(
        r"connection timed out|connect timed out|timed out|timeout|"
        r"connection refused|no route to host|network is unreachable|"
        r"name or service not known|no such host|failed to resolve|could not resolve|"
        r"unable to resolve|temporary failure in name resolution|unable to connect|"
        r"failed to connect|ssl_connect failed|tls handshake failed|"
        r"handshake failed|i/o timeout|connection reset", re.IGNORECASE),
    # testssl and sslyze often exit 0/1 after printing scan rows; only an
    # explicit resolution/connect/handshake error makes that run a failure.
    "testssl": re.compile(
        r"unable to resolve|dns resolution|could not resolve|failed to resolve|"
        r"name or service not known|no such host|temporary failure in name resolution|"
        r"connection timed out|connect timed out|connection refused|connection reset|"
        r"network is unreachable|no route to host|unable to connect|failed to connect|"
        r"i/o timeout|request failure|cannot connect|couldn't connect|"
        r"fatal error:.*(?:resolve|connect|socket)|handshake failed", re.IGNORECASE),
    "sslyze": re.compile(
        r"could not resolve|failed to resolve|unable to resolve|name or service not known|"
        r"no such host|temporary failure in name resolution|connection refused|"
        r"connection timed out|connect timed out|timed out|network is unreachable|"
        r"no route to host|unable to connect|failed to connect|request failure|"
        r"tls handshake failed|handshake failed|ssl handshake failed", re.IGNORECASE),
    "ffuf": re.compile(r"(?:^|\s)::\s*error\b|request failure", re.IGNORECASE),
    "graphw00f": re.compile(
        r"connection refused|connection reset|no such host|timed out|timeout|"
        r"temporary failure|network is unreachable|dial tcp|failed to connect|"
        r"request failure|name or service not known|failed to resolve|"
        r"max retries exceeded|httpsconnectionpool|sslerror|connectionerror|"
        r"remotedisconnected|unexpected eof", re.IGNORECASE),
    # dnsx exits 0 after warning that a resolver refused or failed a query. A
    # batch with only those lines did not complete a clean negative scan. The
    # summary warning "N domains failed to resolve" is not itself a transport
    # error: dnsx prints it for lookups that got no reply at all, while ordinary
    # NXDOMAIN and NOERROR-without-records answers are valid negative results.
    # Those are counted from JSON status_code; only an explicit per-name failure
    # or resolver error matches here.
    "dnsx": re.compile(
        r"\brefused\b|\bservfail\b|\bformerr\b|\bnotimp\b|i/o timeout|"
        r"connection timed out|timed out|no route to host|"
        r"network is unreachable|temporary failure|no servers could be reached|"
        r"failed\s+to\s+resolve\s+[A-Za-z0-9_.*-]|request failure", re.IGNORECASE),
    # arjun 2.2.7 exits 0 after its chunk requests hit HTTP 400/413 (bad
    # request), rate limits or transport errors and prints a skip line. Those
    # terminal lines mean the target was not scanned, not a clean negative.
    # The per-request bad-request warnings are left out: the wrapper retries
    # with smaller chunks and a completed retry can legitimately find nothing.
    "arjun": re.compile(
        r"skipped\s+.*\s+due to errors|"
        r"target has (?:a )?rate limit(?:ing)? in place|"
        r"target might have a rate limit in place|"
        r"hit rate limit|rate limit exceeded|too many requests|"
        r"target is unable to process requests|"
        r"connection timed out, unable to increase timeout|"
        r"encountered an error:", re.IGNORECASE),
}

# Per-tool signatures. Generic words are ambiguous across tools - "invalid" is
# printed by successful runs - so a signature is only added here from output this
# build actually produced, and it wins over the generic vocabulary below.
SIGNATURES: dict[str, tuple[tuple[re.Pattern, str], ...]] = {
    "ctfr": ((re.compile(r"^\[x\]\s+information not available", re.IGNORECASE | re.MULTILINE), "network"),),
    "kiterunner": ((re.compile(r"failed to decode kite file", re.IGNORECASE), "bad_input"),),
    "sqlmap": ((re.compile(r"unable to connect to the target url", re.IGNORECASE), "network"),
               (re.compile(r"target url is not reachable", re.IGNORECASE), "network")),
    "nuclei": ((re.compile(r"could not load templates", re.IGNORECASE), "bad_input"),),
    **{tool: ((pattern, "network"),) for tool, pattern in REQUEST_FAILURE_PATTERNS.items()},
    "httpx-waf": ((REQUEST_FAILURE_PATTERNS["httpx"], "network"),),
    # Naabu's target-resolution wording can also mean every target was
    # excluded. Explicit bad-input evidence and crash frames must win over the
    # network signature so invalid configs and panics stay distinguishable.
    "naabu": (
        (re.compile(r"\bpanic:|\bgoroutine\s+\d+|\bruntime error:|\bfatal error:",
                    re.IGNORECASE), "crash"),
        (re.compile(r"\binvalid\s+(?:input|target|targets|host|hosts|ip|cidr|port|range|wordlist)|"
                    r"\bno\s+(?:valid\s+)?targets?\s+(?:were\s+)?(?:specified|provided)|"
                    r"\berror parsing|\bfailed to parse|\bunsupported option",
                    re.IGNORECASE), "bad_input"),
        (REQUEST_FAILURE_PATTERNS["naabu"], "network"),
        (re.compile(r"could not resolve (?:the )?(?:host|ip)", re.IGNORECASE), "network"),
        (re.compile(r"no valid ipv4 or ipv6 targets were found", re.IGNORECASE), "network"),
    ),
    "testssl": (
        (re.compile(r"engine problem|openssl (?:is )?not (?:installed|found)",
                    re.IGNORECASE), "missing"),
        (REQUEST_FAILURE_PATTERNS["testssl"], "network"),
    ),
    "sslyze": ((REQUEST_FAILURE_PATTERNS["sslyze"], "network"),),
    "arjun": ((re.compile(r"server received a bad request", re.IGNORECASE), "bad_input"),
              # Only an explicit rate-limit report is a confirmed rate limit.
              # "Target might have a rate limit in place, try --stable switch"
              # is Arjun's timeout hint after repeated connection timeouts, not
              # an HTTP 429 or a verified limiter response. Status codes count
              # only in response-shaped context; bare numbers in URLs do not.
              (re.compile(r"target has (?:a )?rate limit(?:ing)? in place|"
                          r"hit rate limit|rate limit exceeded|too many requests",
                          re.IGNORECASE), "rate_limit"),
              (re.compile(r"\bhttp(?:/\d(?:\.\d)?)?\s+(?:418|429)\b|"
                          r"\bstatus(?:[_ ]?code)?\s*[:=]?\s*(?:418|429)\b|"
                          r"\b(?:returned|received)\s+(?:http\s+)?(?:418|429)\b",
                          re.IGNORECASE), "rate_limit"),
              (re.compile(r"target might have a rate limit in place", re.IGNORECASE),
               "network"),
              (REQUEST_FAILURE_PATTERNS["arjun"], "network")),
}

# A crash whose circumstances are known: the cause stays "crash" so the job is
# not retried, but "tool exited with code 2" alone leaves an operator guessing
# at whether the target, the meter or the tool is at fault. The note reports what
# the captured stderr shows; the circumstance it was measured in stays an example,
# not a precondition, because the same panic can arrive by another route.
CRASH_NOTES: dict[str, tuple[tuple[re.Pattern, str], ...]] = {
    "dalfox": ((re.compile(r"chromedp", re.IGNORECASE),
                "dalfox panicked inside chromedp, its headless browser step; a measured "
                "case is a metered target that answered only with proxy errors, where the "
                "answers did arrive and the crash was still inside dalfox"),),
}

# A crash that produces no work at all, measured on a real target: arjun 2.2.7
# dies inside its own stability probe when the base URL answers an error, before
# it tests a single parameter, so the job has discovered exactly nothing. That is
# an empty result, not a stage failure: the tool never reached the target.
# The whole probe frame chain is required, in order: the ``initialize`` frame,
# then the print of the bad status, then the AttributeError it dies on. A crash
# that merely quotes one of those lines, or fails somewhere else in arjun, does
# not match and stays a failure.
TOLERATED_CRASHES: dict[str, tuple[tuple[re.Pattern, str], ...]] = {
    "dalfox": ((re.compile(r"chromedp", re.IGNORECASE),
                "dalfox panicked inside its headless browser step after the request "
                "scan; only that browser verification failed, so there is no result "
                "to report"),),
    "arjun": ((re.compile(
        r"in initialize\s*\n"
        r"(?=[\s\S]*target returned http[\s\S]*"
        r"'dict' object has no attribute 'status_code')",
        re.IGNORECASE), "arjun crashed in its own stability probe on a base URL "
        "that answered an error, before testing a parameter; there was nothing "
        "to discover"),),
    # Measured on sqlmap 1.10.11.88: www.coderabbit.ai/change-stack/mock?view=overview
    # answers 404, so sqlmap quits during its connection test with code 1. The
    # [CRITICAL] line is printed only for that pre-flight, not for a 404 met while
    # injecting, and the HTTP error summary alone stays a failure.
    "sqlmap": ((re.compile(r"\[CRITICAL\]\s+page not found\s*\((?:404|410)\)",
                           re.IGNORECASE), "sqlmap found the target page gone (404/410) "
                "when it tested the connection, before it tested a parameter; there "
                "was no input to inject into"),),
}

# Both markers below are written by Warden itself when it bounds a job: the
# stall watchdog and the job's own wall-clock allowance. Neither is the tool
# reporting trouble.
STALL_MARKER = "stalled: no output within configured interval"
TIMEOUT_MARKER = "wall clock timeout"

# A findings-only scanner reports what it finds and nothing else: arjun writes
# output when it discovers a parameter, sstimap when it confirms an injected
# template. Reaching either bound without a line therefore means no finding on
# that target, and the job has nothing left to retry for. Letting such a job
# fail marked the stage and an otherwise complete deep recon run partial on a
# target that simply had nothing to find. Every other tool keeps its bound as a
# failure: a discovery tool that streams progress is hung or over budget.
BOUNDED_NEGATIVES: dict[str, str] = {
    "arjun": "no parameter to report on this target",
    # commix prints a confirmed command injection and nothing else, so a job
    # that spends its whole 600 s budget on a target with no injectable
    # parameter has a finished negative. Without this entry the job retried
    # until its deadline, and 39 of 40 cmdi jobs marked the stage and the run
    # partial.
    "commix": "no command injection to report on this target",
    "sstimap": "no injected template to report on this target",
}


def bounded_negative(stderr, tool: str | None) -> str:
    """The note for a bounded job that leaves nothing to report, or ``""``.

    Only a marker Warden appends itself counts, and only as the last thing the
    job wrote: an earlier attempt's stall followed by another failure is that
    failure, not a completed negative. Tools outside BOUNDED_NEGATIVES keep
    their bound as a failure.
    """
    subject = BOUNDED_NEGATIVES.get(tool or "")
    if not subject:
        return ""
    lines = list(stderr or ())
    if not lines:
        return ""
    last = lines[-1].strip()
    if last == STALL_MARKER:
        return f"{tool} went quiet without a finding; there was {subject}"
    if last == TIMEOUT_MARKER:
        return f"{tool} used its whole configured budget without a finding; there was {subject}"
    return ""


REMEDIATIONS = {
    "missing": "Install or repair the executable, then run fix",
    "rate_limit": "Lower the rate and retry after backoff",
    "waf": "Review WAF policy, lower the rate or configure an approved proxy",
    "network": "Check DNS or connectivity, then retry",
    "stall": "Increase the stall interval or inspect the target/tool",
    "auth": "Refresh the required API key or session before retrying",
    "bad_input": "Correct the target, wordlist or tool option before retrying",
    "resource": "Reduce parallel jobs and tool threads before retrying",
    "crash": "Inspect stderr and tool version before retrying",
    "output": "Inspect the tool version and output format before retrying",
    "timeout": "Increase the job timeout or reduce work per job",
    "runner": "Inspect runner error and retry after correction",
}


def tail_of(stderr) -> str:
    return "\n".join(stderr).lower()


def statuses(tail: str) -> set[int]:
    return {int(match) for match in STATUS.findall(tail)}


def has(tail: str, words) -> bool:
    return any(word in tail for word in words)


ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _clean_line(raw, limit: int = 240) -> str:
    text = ANSI.sub("", str(raw))
    text = " ".join(text.split())
    text = re.sub(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\s+", "", text)
    return text[:limit]


def first_message(stderr, limit: int = 160) -> str:
    """The tool's own first line, without the log prefix Go tools prepend.

    A recognised cause wins over this text; it is the fallback for a failure the
    vocabulary does not name, where "tool exited with code 1" alone leaves the
    operator with no idea whether the target, the argv or the tool is at fault.
    """
    for raw in stderr or ():
        text = _clean_line(raw, limit)
        if text:
            return text
    return ""


def signature_line(stderr, tool: str | None, limit: int = 240) -> str:
    """The captured line that matched the tool's own failure signature."""
    for raw in stderr or ():
        text = _clean_line(raw, 4000)
        if not text:
            continue
        lowered = text.lower()
        for pattern, _cause in SIGNATURES.get(tool or "", ()):
            if pattern.search(lowered):
                return text[:limit]
    return ""


def network_line(stderr, limit: int = 240) -> str:
    """The captured line that names the transport error, not a banner notice."""
    for raw in stderr or ():
        text = _clean_line(raw, 4000)
        if not text:
            continue
        if has(text.lower(), NETWORK_WORDS):
            return text[:limit]
    return ""


def diagnose(returncode: int | None, stderr, tool: str | None = None) -> str:
    """Human-readable diagnosis recorded on the job and printed by ``why``."""
    tail = tail_of(stderr)
    codes = statuses(tail)
    known = signature(tail, tool)
    if tool == "ctfr" and known == "network":
        return "Certificate Transparency provider did not return usable data"
    if "stalled" in tail:
        return "stalled with no output"
    if "wall clock timeout" in tail:
        return "wall clock timeout"
    # After Warden's own control markers, whose lines it appends itself, and
    # before words a crash dump could quote from a response.
    note = crash_note(tail, tool)
    if note:
        return note
    if "malformed output" in tail:
        return "tool output was malformed; inspect the parser and tool version"
    if known == "crash":
        detail = signature_line(stderr, tool) or first_message(stderr)
        return f"tool crashed: {detail}" if detail else "tool crashed"
    if known == "network":
        detail = signature_line(stderr, tool) or network_line(stderr)
        if tool in {"sslscan", "testssl", "sslyze"} and detail:
            lowered = detail.lower()
            if any(word in lowered for word in
                   ("resolve", "no such host", "name or service", "name resolution", "dns")):
                return f"DNS resolution failure: {detail}"
            if any(word in lowered for word in
                   ("handshake", "ssl_connect", "ssl connect", "tls error",
                    "certificate verify")):
                return f"TLS negotiation failure: {detail}"
        return f"network failure: {detail}" if detail else "network failure"
    if known == "bad_input":
        detail = signature_line(stderr, tool)
        return f"invalid input: {detail}" if detail else "invalid input"
    if known == "rate_limit":
        detail = signature_line(stderr, tool)
        return (f"rate limited; reduce rate and retry: {detail}" if detail
                else "rate limited; reduce rate and retry")
    if tool != "arjun" and (429 in codes or "rate limit" in tail):
        return "rate limited; reduce rate and retry"
    if 403 in codes or has(tail, WAF_WORDS):
        return "WAF or forbidden response; review access policy and rate"
    if 401 in codes or has(tail, AUTH_WORDS):
        return "authentication or API key failure"
    if has(tail, NETWORK_WORDS):
        detail = network_line(stderr)
        return f"network failure: {detail}" if detail else "network failure"
    message = first_message(stderr)
    if message:
        return f"tool exited with code {returncode}: {message}"
    return f"tool exited with code {returncode}"


def signature(tail: str, tool: str | None) -> str:
    """The tool's own failure signature, when one matches its captured stderr."""
    for pattern, cause in SIGNATURES.get(tool or "", ()):
        if pattern.search(tail):
            return cause
    return ""


def tolerated_crash(stderr, tool: str | None) -> str:
    """The note for a crash that leaves nothing to test, or an empty string.

    Only the measured signature counts, and only for the tool it was measured
    on: the same words in another tool's output are that tool's own failure.
    """
    tail = tail_of(stderr)
    for pattern, note in TOLERATED_CRASHES.get(tool or "", ()):
        if pattern.search(tail):
            return note
    return ""


def crash_note(tail: str, tool: str | None) -> str:
    """The known circumstance behind a crash, when the tool has one measured."""
    for pattern, note in CRASH_NOTES.get(tool or "", ()):
        if pattern.search(tail):
            return note
    return ""


def classify(returncode: int | None, stderr, tool: str | None = None) -> str:
    """Map a failure onto one cause in :data:`REMEDIATIONS`.

    A known per-tool signature is decided first: it is the most specific evidence
    available and cannot be confused with prose that mentions a status code.
    """
    tail = tail_of(stderr)
    codes = statuses(tail)
    known = signature(tail, tool)
    if known:
        return known
    if (returncode == 127 or "command not found" in tail or "no such file or directory" in tail
            or "modulenotfounderror:" in tail or "importerror:" in tail):
        return "missing"
    if tool != "arjun" and (429 in codes or "rate limit" in tail):
        return "rate_limit"
    if 403 in codes or has(tail, WAF_WORDS):
        return "waf"
    if has(tail, NETWORK_WORDS):
        return "network"
    if "stalled" in tail:
        return "stall"
    if "wall clock timeout" in tail:
        return "timeout"
    if 401 in codes or has(tail, AUTH_WORDS):
        return "auth"
    if has(tail, RESOURCE_WORDS):
        return "resource"
    if has(tail, BAD_INPUT_WORDS):
        return "bad_input"
    if "malformed output" in tail:
        return "output"
    return "crash"


__all__ = ["BOUNDED_NEGATIVES", "CRASH_NOTES", "REMEDIATIONS", "REQUEST_FAILURE_PATTERNS",
           "SIGNATURES", "STALL_MARKER", "TIMEOUT_MARKER", "TOLERATED_CRASHES",
           "bounded_negative", "classify", "crash_note", "diagnose", "signature",
           "statuses", "tail_of", "tolerated_crash"]
