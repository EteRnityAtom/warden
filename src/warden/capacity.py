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
