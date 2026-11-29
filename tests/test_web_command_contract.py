"""Client command metadata must match the executable dispatch surfaces."""

import ast
import base64
import inspect
from pathlib import Path

import pytest

from warden import daemon, web


def _compared_strings(node, variable):
    values = set()
    for condition in ast.walk(node):
        if not isinstance(condition, ast.Compare) or not isinstance(condition.left, ast.Name):
            continue
        if condition.left.id != variable or len(condition.ops) != 1:
            continue
        right = condition.comparators[0]
        if isinstance(condition.ops[0], ast.Eq) and isinstance(right, ast.Constant) and isinstance(right.value, str):
            values.add(right.value)
        elif isinstance(condition.ops[0], ast.In) and isinstance(right, (ast.Set, ast.Tuple, ast.List)):
            values.update(item.value for item in right.elts if isinstance(item, ast.Constant) and isinstance(item.value, str))
    return values


def test_daemon_command_catalog_is_exactly_the_implemented_dispatcher():
    tree = ast.parse(inspect.getsource(daemon))
    dispatch = next(node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef) and node.name == 'dispatch')
    implemented = _compared_strings(dispatch, 'cmd')
    assert daemon.COMMANDS == implemented
    assert all(isinstance(command, str) and command for command in daemon.COMMANDS)


def test_web_action_and_read_contracts_are_supported_by_the_daemon():
    assert web.ACTIONS == frozenset(web.ACTION_COMMANDS) | web.LOCAL_ACTIONS
    assert not (set(web.ACTION_COMMANDS) & web.LOCAL_ACTIONS)
    for commands in (*web.ACTION_COMMANDS.values(), *web.GET_COMMANDS.values()):
        assert isinstance(commands, frozenset) and commands
        assert commands <= daemon.COMMANDS
    assert not (set(web.GET_COMMANDS) & web.LOCAL_GET_ROUTES)
    declared_branches = _compared_strings(ast.parse(inspect.getsource(web.Handler)), 'action')
    assert declared_branches <= web.ACTIONS


class CaptureDashboard:
    """Capture IPC only; never launch a process or touch an operator's data."""

    def __init__(self):
        self.calls = []
        self.audit = []
        self.socket = Path('/captured-fixture.sock')

    def fetch(self, payload, timeout=90, **kwargs):
        assert payload['cmd'] in daemon.COMMANDS
        self.calls.append(payload)
        result = {}
        if payload['cmd'] == 'tool-list':
            result = {'tools': [{'name': 'fixture', 'definition': {'name': 'fixture', 'executable': 'echo'}}]}
        elif payload['cmd'] == 'readiness':
            result = []
        elif payload['cmd'] == 'tool-output':
            result = {'base64': base64.b64encode(b'fixture output').decode()}
        return {'ok': True, 'result': result}

    def record(self, *args):
        self.audit.append(args)


def _handler():
    handler = object.__new__(web.Handler)
    handler.dashboard = CaptureDashboard()
    handler.bound_socket = handler.dashboard.socket
    return handler


def _payload(action):
    return {'action': action, 'tool': 'httpx', 'target': 'https://lab.invalid/', 'options': {},
        'job': 'fixture-job', 'run': 'fixture-run', 'monitor': 'fixture-monitor',
        'path': '/review/report.json', 'source_root': '/review', 'format': 'ndjson',
        'expected': 'endpoint', 'name': 'url-params', 'tools': ['httpx', 'katana'],
        'spec': {'version': 1, 'target': 'https://lab.invalid/', 'nodes': []}, 'nodes': [],
        'index': 0, 'number': 1, 'status': 'attempted', 'proof': 'manual reproduction from an owned fixture',
        'headers_file': '/review/headers.txt', 'config': '/review/notifications.yaml',
        'definition': {'schema': 1, 'name': 'fixture', 'executable': 'echo', 'args': ['{target}']},
        'value': 'fixture-secret', 'urls': ['https://lab.invalid/'], 'binding': '/review/binding.yaml',
        'seeds': ['lab.invalid'], 'client_signoff': 'owned fixture', 'cloud_approved': True,
        'approved': True, 'workflow': 'fixture', 'space': 'fixture', 'profile': 'passive-subdomains'}


@pytest.mark.parametrize('action', sorted(web.ACTION_COMMANDS))
def test_each_web_action_emits_its_declared_ipc_command(action):
    handler = _handler()
    payload = _payload(action)
    if action == 'set-parallel':
        payload['value'] = 3
    handler._action(action, payload)
    assert handler.dashboard.calls, action
    assert {call['cmd'] for call in handler.dashboard.calls} == web.ACTION_COMMANDS[action]


def test_notify_disable_action_uses_the_daemon_command():
    handler = _handler()
    handler._action('notify-disable', {'action': 'notify-disable'})
    assert handler.dashboard.calls == [{'cmd': 'notify-disable'}]


def test_checkpoint_runs_read_route_is_bounded_and_read_only():
    handler = _handler()
    assert handler._api('/api/checkpoint-runs', {'limit': ['25']}) == {}
    assert handler.dashboard.calls == [{'cmd': 'checkpoint-runs', 'limit': 25}]
    assert handler._api('/api/checkpoint-runs', {}) == {}
    assert handler.dashboard.calls[-1] == {'cmd': 'checkpoint-runs', 'limit': 100}


def test_checkpoint_run_delete_action_forwards_the_run():
    handler = _handler()
    handler._action('checkpoint-run-delete', _payload('checkpoint-run-delete'))
    assert handler.dashboard.calls == [
        {'cmd': 'checkpoint-run-delete', 'run': 'fixture-run'}]


def test_resume_plan_read_route_is_read_only_and_forwards_the_run():
    handler = _handler()
    assert handler._api('/api/resume-plan', {'run': ['fixture-run']}) == {}
    assert handler.dashboard.calls == [
        {'cmd': 'resume-plan', 'run': 'fixture-run', 'fresh_budget': False,
         'retry_failed': False, 'timeout': None, 'max_jobs': None}]
    assert handler._api('/api/resume-plan',
                        {'run': ['fixture-run'], 'timeout': ['300']}) == {}
    assert handler.dashboard.calls[-1]['timeout'] == 300
    assert handler._api('/api/resume-plan',
                        {'run': ['fixture-run'], 'max_jobs': ['0']}) == {}
    assert handler.dashboard.calls[-1]['max_jobs'] == 0
    with pytest.raises(ValueError, match='timeout'):
        handler._api('/api/resume-plan', {'run': ['fixture-run'], 'timeout': ['0']})
    with pytest.raises(ValueError, match='run is required'):
        handler._api('/api/resume-plan', {})


def test_resume_run_action_forwards_an_explicit_budget():
    handler = _handler()
    payload = _payload('resume-run')
    payload['fresh_budget'] = True
    payload['timeout'] = 300
    payload['max_jobs'] = 0
    handler._action('resume-run', payload)
    assert handler.dashboard.calls[-1] == {
        'cmd': 'resume-run', 'run': 'fixture-run', 'fresh_budget': True,
        'timeout': 300, 'max_jobs': 0}
    payload['max_jobs'] = -1
    with pytest.raises(ValueError, match='max_jobs'):
        handler._action('resume-run', payload)


@pytest.mark.parametrize('path', sorted(web.GET_COMMANDS))
def test_each_web_read_route_emits_its_declared_ipc_commands(path):
    handler = _handler()
    query = {'job': ['fixture-job'], 'id': ['fixture-evidence'], 'run': ['fixture-run'],
             'name': ['fixture'], 'target': ['lab.invalid'], 'index': ['0'], 'tool': ['httpx']}
    handler._api(path, query)
    assert {call['cmd'] for call in handler.dashboard.calls} == web.GET_COMMANDS[path]
