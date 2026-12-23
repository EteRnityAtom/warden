"""Read-only workflow plans and observed run progress, without launching scans."""

import asyncio
import time
from collections import Counter
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .errors import Rejected

TERMINAL = {'succeeded', 'failed', 'partial', 'blocked', 'skipped', 'empty', 'killed', 'quarantined'}


def sample_target(controller, spec, node):
    from .adapters.registry import get
    from .core import host_of
    from .pipelines import adapt_input, as_url

    if node['tool'] == 'url-triage':
        return spec['target']
    adapter = get(node['tool'])
    if hasattr(adapter, 'definition') and adapter.definition['input']['kind'] in {'path', 'text'}:
        return spec['target']
    source = node['input']
    target = spec['target'] if source == 'target' else host_of(spec['target'])
    if isinstance(source, dict) and source.get('kind') == 'endpoint':
        target = as_url(target)
    transform = source.get('transform', 'identity') if isinstance(source, dict) else 'identity'
    if transform == 'host':
        target = host_of(target)
    elif transform == 'url':
        target = as_url(target) if '://' not in target else target
    else:
        target = adapt_input(node['tool'], target)
    if isinstance(source, dict) and source.get('params_only'):
        # The seed is only an example for preview/preflight. Parameter-only
        # stages still need a syntactically testable example instead of being
        # rejected before their real upstream URLs exist.
        target = as_url(target)
        parts = urlsplit(target)
        if not any(name for name, _value in parse_qsl(parts.query, keep_blank_values=True)):
            target = urlunsplit((parts.scheme, parts.netloc, parts.path, 'id=1', ''))
    return target


async def preview(controller, specification):
    from .pipelines import (apply_strict_rotation, launch_options, repair_archive_inputs,
                           repair_stage_budgets, validate, with_tool_defaults)
    from .planning import prepare, readiness

    try:
        spec = with_tool_defaults(validate(controller, specification), controller)
    except (ValueError, TypeError, KeyError) as error:
        return {'valid': False, 'errors': [str(error)], 'nodes': [], 'execution_performed': False}
    # Show the graph that will actually run: strict rotation skips unrouteable
    # stages before validation and rewires their consumers, and stored presets
    # that still feed archive tools from seed nodes are repaired here too.
    rotation_skips = {}
    if spec.get('rotate_ip') is True:
        spec, rotation_skips = apply_strict_rotation(controller, spec)
    spec, repairs, warnings = repair_archive_inputs(spec)
    spec, budget_repairs = repair_stage_budgets(spec)
    repairs = repairs + budget_repairs
    rows, completed, layers = [], set(), []
    pending = {node['id']: node for node in spec['nodes']}
    while pending:
        layer = [key for key, node in pending.items() if node['input'] == 'target' or set(node['input']['from']) <= completed]
        layers.append(layer)
        for key in layer:
            completed.add(key)
            pending.pop(key)
    # Zero means no workflow time limit; the preview follows the same setting.
    budget = spec.get('timeout') or 0
    deadline = time.monotonic() + budget if budget > 0 else None
    skip_warnings = [{'node': node['id'], 'tool': node['tool'], 'reason': reason}
                     for node in spec['nodes']
                     if (reason := rotation_skips.get(node['id']))]
    for node in spec['nodes']:
        virtual = node['tool'] == 'url-triage'
        if virtual:
            plan = {'valid': True, 'virtual': True, 'execution_performed': False,
                    'note': 'normalises and sorts discovered URLs; no process or request is created'}
        elif node['id'] in rotation_skips:
            plan = {'valid': True, 'skipped': True,
                    'skip_reason': rotation_skips[node['id']], 'errors': [],
                    'note': 'skipped by strict rotation; no request is sent'}
        else:
            options = launch_options(node['options'])
            try:
                remaining = None if deadline is None else max(0, deadline - time.monotonic())
                async with asyncio.timeout(remaining):
                    target = sample_target(controller, spec, node)
                    plan = await prepare(controller, node['tool'], target, options)
            except (ValueError, OSError, TypeError, KeyError) as error:
                plan = {'valid': False, 'errors': [str(error) or 'pipeline preview budget exhausted']}
            if not plan.get('valid') and node.get('on_upstream_failure') == 'skip':
                state = readiness(controller, node['tool'], options)
                if not state.get('ready'):
                    reason = ('; '.join(plan.get('errors') or [])
                              or '; '.join(state.get('reasons') or [])
                              or 'stage tool is not ready')
                    plan = {**plan, 'valid': True, 'skipped': True,
                            'skip_reason': reason, 'errors': []}
                    skip_warnings.append({'node': node['id'], 'tool': node['tool'],
                                          'reason': reason})
        source = node['input']
        rows.append({'id': node['id'], 'tool': node['tool'], 'dependencies': [] if source == 'target' else source['from'],
                     'dynamic_input': source != 'target', 'virtual': virtual,
                     'on_upstream_failure': node.get('on_upstream_failure', 'continue'),
                     'skipped': bool(plan.get('skipped')),
                     'example_plan': plan})
    errors = [{'node': row['id'], 'errors': row['example_plan'].get('errors', [])} for row in rows if not row['example_plan']['valid']]
    # A rough pre-run estimate: per-stage caps are the only known upper bound
    # before discovery runs. There is no run-wide job budget to compare against.
    estimated_jobs = sum((node.get('max_targets') or (1 if node['input'] == 'target' else 0))
                         for node in spec['nodes'])
    result = {'valid': not errors, 'name': spec.get('name', 'pipeline'), 'target': spec['target'],
              'layers': layers, 'nodes': rows, 'errors': errors, 'execution_performed': False,
              'note': 'Dependent nodes show example argv for the seed. Discovered inputs are validated again at runtime.',
              'limits': {key: spec[key] for key in ('max_targets', 'timeout')},
              'estimate': {'jobs': estimated_jobs,
                           'note': 'Estimated jobs = sum of stage caps; actual fan-out depends on discovery.'}}
    if repairs:
        result['repairs'] = repairs
    needs_confirmation = [row for row in repairs if row.get('requires_confirmation')]
    if needs_confirmation:
        result['confirmation_required'] = needs_confirmation
    warnings = warnings + skip_warnings
    if warnings:
        result['warnings'] = warnings
    return result


def _drop_summary(jobs) -> tuple[int, dict[str, int]]:
    """Dropped-record total and bucket counts for a stage or a whole run."""
    from .core import drop_buckets

    return sum(job.dropped for job in jobs), drop_buckets(jobs)


def _line_counts(jobs) -> dict:
    """Lines read, values kept, parser failures and short unparsed samples."""
    from .core import drop_details

    samples = []
    for job in jobs:
        for sample in job.unparsed_samples:
            if sample not in samples:
                samples.append(sample)
            if len(samples) >= 5:
                break
        if len(samples) >= 5:
            break
    lines_read = sum(job.lines for job in jobs)
    lines_kept = sum(job.candidates for job in jobs)
    observations = sum(job.observations for job in jobs)
    generated = sum(job.generated_count for job in jobs)
    ignored = sum(job.ignored for job in jobs)
    dropped = sum(job.dropped for job in jobs)
    accounted = lines_kept + observations + generated + ignored + dropped
    return {"lines_read": lines_read,
            "lines_kept": lines_kept,
            "lines_observations": observations,
            "lines_generated": generated,
            "lines_ignored": ignored,
            "lines_accounted": accounted,
            "lines_unaccounted": max(0, lines_read - accounted),
            "parse_failed": sum(job.parse_failed for job in jobs),
            "unparsed_samples": samples,
            "drop_details": drop_details(jobs)}


def progress(controller, identity):
    run = controller.runs.get(identity)
    if run is None:
        raise Rejected('unknown run')
    job_ids = set(run.get('job_ids', []))
    rows = []
    now = time.time()
    for key, node in run['nodes'].items():
        ids = set(node.get('jobs', []))
        if node.get('job'):
            ids.add(node['job'])
        if key in controller.jobs:
            ids.add(key)
        job_ids.update(ids)
        jobs = [controller.jobs[job] for job in ids if job in controller.jobs]
        counts = dict(Counter(job.state for job in jobs))
        start, end = node.get('started'), node.get('ended')
        row = {'id': key, 'tool': node.get('tool', jobs[0].tool if jobs else None), 'state': node['state'],
            'dependencies': node.get('dependencies', []), 'job_states': counts, 'jobs': sorted(ids),
            'input_count': node.get('input_count'), 'output_count': node.get('output_count'),
            'elapsed_seconds': round(max(0, (end or now) - start), 2) if start else None, 'reason': node.get('reason', '')}
        dropped, dropped_reasons = _drop_summary(jobs)
        row.update(dropped=dropped, dropped_reasons=dropped_reasons, **_line_counts(jobs))
        if node.get('max_targets') is not None:
            row['max_targets'] = node['max_targets']
        if node.get('available_count') is not None and node.get('kept_count') is not None:
            row['limited'] = node['kept_count'] < node['available_count']
        # available_count/kept_count: a stage that dedups before it bounds
        # (url-triage) reads far more than it emits, so both numbers travel
        # with the row instead of only inside the run summary.
        for field in ('bucket', 'bucket_counts', 'bucket_filtered', 'extension',
                      'exclude_static', 'extension_counts', 'extension_families',
                      'static_count', 'parameterized', 'endpoint_count',
                      'extension_filtered', 'static_filtered',
                      'available_count', 'kept_count'):
            if node.get(field) is not None:
                row[field] = node[field]
        rows.append(row)
    terminal = sum(row['state'] in TERMINAL for row in rows)
    jobs = [controller.jobs[job] for job in job_ids if job in controller.jobs]
    candidates = controller._filtered_candidates(run=identity)
    dropped, dropped_reasons = _drop_summary(jobs)
    totals = _line_counts(jobs)
    candidate_capacity = {
        'used': len(controller.candidates),
        'limit': controller.max_candidates,
        'percent': (round(len(controller.candidates) * 100 / controller.max_candidates, 1)
                    if controller.max_candidates else None),
        'kinds': controller.candidates.kind_counts(),
        'evicted': getattr(controller, 'candidate_evictions', 0),
    }
    from .capacity import candidate_kind_limits
    kind_limits = candidate_kind_limits(controller.max_candidates)
    if kind_limits is not None:
        candidate_capacity['kind_limits'] = kind_limits
    osint = getattr(controller, 'osint', None)
    osint_status = None
    if osint is not None:
        osint_status = {
            'state': osint.state, 'running': osint.state == 'running', 'auto': osint.auto,
            'queued': len(osint.queue), 'pages': osint.stats.get('pages', 0),
            'hosts': len(osint.host_pages), 'records': len(osint.records),
            'limits': {'max_hosts': getattr(osint, 'max_hosts', None),
                       'max_seconds': getattr(osint, 'max_seconds', None),
                       'max_pages': osint.max_pages},
        }
    return {'id': identity, 'state': run['state'], 'reason': run.get('reason', ''),
            'name': run.get('recipe', run.get('kind', 'DAG')),
            'stages': rows, 'stage_states': dict(Counter(row['state'] for row in rows)),
            'stages_completed': terminal, 'stages_total': len(rows),
            'stage_completion_percent': round(terminal * 100 / len(rows), 1) if rows else None,
            'job_states': dict(Counter(job.state for job in jobs)), 'jobs_total': len(jobs), 'candidates': len(candidates),
            'dropped': dropped, 'dropped_reasons': dropped_reasons,
            'lines_read': totals['lines_read'], 'lines_kept': totals['lines_kept'],
            'lines_observations': totals['lines_observations'],
            'lines_generated': totals['lines_generated'],
            'lines_ignored': totals['lines_ignored'],
            'lines_accounted': totals['lines_accounted'],
            'lines_unaccounted': totals['lines_unaccounted'],
            'parse_failed': totals['parse_failed'], 'unparsed_samples': totals['unparsed_samples'],
            'drop_details': totals['drop_details'],
            'repairs': run.get('repairs', []), 'warnings': run.get('warnings', []),
            'candidate_capacity': candidate_capacity, 'osint': osint_status,
            'elapsed_seconds': round(max(0, (run.get('ended') or now) - run['started']), 2) if run.get('started') else None,
            'note': 'Stage completion is orchestration progress, not requests/packets scanned. Completed includes failed and skipped stages.'}
