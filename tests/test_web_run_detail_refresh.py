"""Regression: the run-detail resume plan must follow a live run to its final state.

The detail page loads the resume plan once.  Polling used to refresh only the
run progress, so a run that finished after the page opened kept the plan's
``running`` snapshot and hid the explicit Resume button until a reload.
"""

import re
from importlib.resources import files


def console_script():
    return files('warden').joinpath('data/web-console.js').read_text()


def function_body(script, name):
    start = script.index('function ' + name + '(')
    end = re.search(r'\n(?:async )?function ', script[start + 1:])
    return script[start:] if end is None else script[start:start + 1 + end.start()]


def test_polling_refresh_reloads_the_run_detail_resume_plan():
    script = console_script()
    refresh = function_body(script, 'refresh')
    assert "state.page === 'run-detail'" in refresh
    assert 'await refreshResumePlan(' in refresh
    assert 'renderPage()' in refresh


def test_resume_plan_refreshes_only_when_the_run_state_moves():
    script = console_script()
    sync = function_body(script, 'refreshResumePlan')
    assert 'state.resumePlan.run_id !== run.id' in sync
    assert 'state.resumePlan.state === run.state' in sync
    assert 'await get(resumePlanUrl(run.id))' in sync
    assert 'if (run.id !== state.selectedRunId) return;' in sync
    assert 'error instanceof StaleResponse' in sync


def test_truncated_plan_rows_show_their_sample_size():
    body = function_body(console_script(), 'renderResumePlan')
    assert 'entry.inputs_truncated' in body
    assert "' of ' + entry.input_count + ' inputs'" in body
    assert 'entry.jobs_truncated' in body
    assert "' of ' + entry.job_count + ' jobs'" in body


def test_durable_only_runs_request_the_console_plan():
    script = console_script()
    detail = function_body(script, 'loadRunDetail').replace('\r\n', '\n')
    assert 'const liveRun = state.runs.some' in detail
    # A checkpoint-only run is absent from /api/runs but still has a plan.
    assert 'get(resumePlanUrl(id))' in detail
    assert 'Durable run' not in detail


def test_run_detail_and_refresh_share_one_plan_request():
    script = console_script()
    url = function_body(script, 'resumePlanUrl')
    assert "'/api/resume-plan?run=' + encodeURIComponent(id)" in url
    assert "'&fresh_budget=1&retry_failed=1'" in url
    assert 'get(resumePlanUrl(id))' in function_body(script, 'loadRunDetail')
    assert 'resumePlanUrl(run.id)' in function_body(script, 'refreshResumePlan')
