"""Explicit workspace/job capacity; defaults remain suitable for a small machine."""

MAX_WORKSPACES = 64
MAX_PARALLEL = 256
MAX_RATE_CAP = 100_000
# Discovery and per-job output are bounded by default so a wide engagement
# cannot grow the candidate log or a job's output without limit. An explicit 0
# is the documented opt-out for a workspace that must keep every row.
DEFAULT_MAX_CANDIDATES = 50_000
DEFAULT_MAX_OUTPUT_LINES = 200_000
DEFAULT_LIMITS = {'parallel': 3, 'host_parallel': 3, 'rate_cap': 5,
                  'host_rate_cap': 5, 'max_candidates': DEFAULT_MAX_CANDIDATES}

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
    from .core import Rejected, limit_int, positive_int

    if values is None:
        values = {}
    if not isinstance(values, dict) or set(values) - set(DEFAULT_LIMITS):
        raise Rejected('invalid workspace execution limits')
    result = {**DEFAULT_LIMITS, **values}
    if 'rate_cap' in values and 'host_rate_cap' not in values:
        result['host_rate_cap'] = values['rate_cap']
    for key, value in result.items():
        maximum = MAX_PARALLEL if key.endswith('parallel') else 10_000_000 if key == 'max_candidates' else MAX_RATE_CAP
        if key == 'max_candidates':
            limit_int(value, key, maximum)
        else:
            positive_int(value, key, maximum)
    return result
