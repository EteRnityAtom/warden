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
    from .pipelines import (launch_options, repair_archive_inputs,
                           repair_stage_budgets, validate, with_tool_defaults)
    from .planning import prepare, readiness

    try:
        spec = with_tool_defaults(validate(controller, specification), controller)
    except (ValueError, TypeError, KeyError) as error:
        return {'valid': False, 'errors': [str(error)], 'nodes': [], 'execution_performed': False}
    # Show the graph that will actually run: a stored preset that still feeds
    # archive tools from the seed nodes is repaired here exactly as on run.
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
    deadline = time.monotonic() + min(spec['timeout'], 60)
    skip_warnings = []
    for node in spec['nodes']:
        virtual = node['tool'] == 'url-triage'
        if virtual:
            plan = {'valid': True, 'virtual': True, 'execution_performed': False,
                    'note': 'normalises and sorts discovered URLs; no process or request is created'}
        else:
            options = launch_options(node['options'])
            try:
                async with asyncio.timeout(max(0, deadline - time.monotonic())):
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
    result = {'valid': not errors, 'name': spec.get('name', 'pipeline'), 'target': spec['target'],
              'layers': layers, 'nodes': rows, 'errors': errors, 'execution_performed': False,
              'note': 'Dependent nodes show example argv for the seed. Discovered inputs are validated again at runtime.',
              'limits': {key: spec[key] for key in ('max_targets', 'max_jobs', 'timeout')}}
    if repairs:
        result['repairs'] = repairs
    warnings = warnings + skip_warnings
    if warnings:
        result['warnings'] = warnings
    return result


def _drop_summary(jobs) -> tuple[int, dict[str, int]]:
    """Dropped-record total and bucket counts for a stage or a whole run."""
    from .core import drop_buckets

    return sum(job.dropped for job in jobs), drop_buckets(jobs)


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
        row.update(dropped=dropped, dropped_reasons=dropped_reasons)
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
    return {'id': identity, 'state': run['state'], 'name': run.get('recipe', run.get('kind', 'DAG')),
            'stages': rows, 'stage_states': dict(Counter(row['state'] for row in rows)),
            'stages_completed': terminal, 'stages_total': len(rows),
            'stage_completion_percent': round(terminal * 100 / len(rows), 1) if rows else None,
            'job_states': dict(Counter(job.state for job in jobs)), 'jobs_total': len(jobs), 'candidates': len(candidates),
            'dropped': dropped, 'dropped_reasons': dropped_reasons,
            'elapsed_seconds': round(max(0, (run.get('ended') or now) - run['started']), 2) if run.get('started') else None,
            'note': 'Stage completion is orchestration progress, not requests/packets scanned. Completed includes failed and skipped stages.'}
