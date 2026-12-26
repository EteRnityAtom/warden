"""Explicit workspace/job capacity; zero means no limit for every knob."""

# Kept as names for backward imports. They are not hard validation ceilings:
# parallel/rate values above these numbers are accepted, and 0 is unlimited.
MAX_PARALLEL = 0
DEFAULT_NATIVE_RATE = 100_000
MAX_RATE_CAP = DEFAULT_NATIVE_RATE
# Discovery and per-job output are unlimited by default: 0 keeps every
# candidate and every output line. A positive operator value sets a cap.
DEFAULT_MAX_CANDIDATES = 0
DEFAULT_MAX_OUTPUT_LINES = 0
DEFAULT_LIMITS = {'parallel': 0, 'host_parallel': 0, 'rate_cap': 0,
                  'host_rate_cap': 0, 'max_candidates': DEFAULT_MAX_CANDIDATES,
                  'max_output_lines': DEFAULT_MAX_OUTPUT_LINES}
# The documented startup values for a workspace with every opt-out enabled:
# 0 disables the parallel, host-parallel, rate, host-rate, candidate and
# per-job output limits.
UNLIMITED_WORKSPACE_LIMITS = {'parallel': 0, 'host_parallel': 0,
                              'rate_cap': 0, 'host_rate_cap': 0,
                              'max_candidates': 0, 'max_output_lines': 0}

# Candidate kinds share a full buffer. A kind can borrow idle capacity while
# the store has room, but once it is full the over-quota kind is pruned first.
CANDIDATE_KIND_SHARES = {'asset': 0.50, 'endpoint': 0.35,
                         'service': 0.075, 'finding_candidate': 0.075}
# When pruning, lower-value kinds make room for higher-value kinds. Findings
# stay highest and assets are the first to go.
CANDIDATE_KIND_PRIORITY = {'asset': 1, 'service': 2,
                           'endpoint': 3, 'finding_candidate': 4}


def candidate_kind_limits(max_candidates):
    """Per-kind ceilings that sum to the global candidate cap.

    ``None`` (unlimited) returns ``None``. Tiny caps get one slot per kind so
    an operator cap below four still keeps the normal global behavior.
    """
    if not max_candidates:
        return None
    kinds = list(CANDIDATE_KIND_SHARES)
    if max_candidates <= len(kinds):
        return {kind: 1 for kind in kinds}
    limits = {kind: max(1, int(max_candidates * share))
              for kind, share in CANDIDATE_KIND_SHARES.items()}
    difference = max_candidates - sum(limits.values())
    order = sorted(kinds, key=lambda kind: (-CANDIDATE_KIND_SHARES[kind], kind))
    while difference > 0:
        for kind in order:
            if difference <= 0:
                break
            limits[kind] += 1
            difference -= 1
    while difference < 0:
        for kind in reversed(order):
            if difference >= 0:
                break
            if limits[kind] > 1:
                limits[kind] -= 1
                difference += 1
    return limits


def workspace_limits(values=None):
    from .core import Rejected, limit_int

    if values is None:
        values = {}
    if not isinstance(values, dict) or set(values) - set(DEFAULT_LIMITS):
        raise Rejected('invalid workspace execution limits')
    result = {**DEFAULT_LIMITS, **values}
    if 'rate_cap' in values and 'host_rate_cap' not in values:
        result['host_rate_cap'] = values['rate_cap']
    for key, value in result.items():
        limit_int(value, key)
    return result
