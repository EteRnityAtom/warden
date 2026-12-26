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


def test_exploit_url_local_action_builds_a_parameterized_pipeline():
    handler = _handler()
    reply = handler._action('exploit-url', {
        'action': 'exploit-url', 'url': 'https://lab.invalid/item?id=1',
        'tools': ['sqlmap', 'dalfox']})
    assert reply['ok'] is True
    assert handler.dashboard.calls[-1]['cmd'] == 'run-pipeline'
    spec = handler.dashboard.calls[-1]['spec']
    assert spec['target'] == 'https://lab.invalid/item?id=1'
    assert [node['tool'] for node in spec['nodes']] == ['sqlmap', 'dalfox']
    assert all(node['input'] == 'target' for node in spec['nodes'])
    assert handler.dashboard.audit and handler.dashboard.audit[-1][0] == 'exploit-url'


def test_exploit_url_local_action_requires_query_parameters_and_known_tools():
    handler = _handler()
    with pytest.raises(ValueError, match='query parameter'):
        handler._action('exploit-url', {'action': 'exploit-url',
                                        'url': 'https://lab.invalid/item',
                                        'tools': ['sqlmap']})
    with pytest.raises(ValueError, match='unknown exploitation tool'):
        handler._action('exploit-url', {'action': 'exploit-url',
                                        'url': 'https://lab.invalid/item?id=1',
                                        'tools': ['ffuf']})
    with pytest.raises(ValueError, match='at least one exploitation tool'):
        handler._action('exploit-url', {'action': 'exploit-url',
                                        'url': 'https://lab.invalid/item?id=1',
                                        'tools': []})
    assert handler.dashboard.calls == []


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
         'retry_failed': False, 'timeout': None}]
    assert handler._api('/api/resume-plan',
                        {'run': ['fixture-run'], 'timeout': ['300']}) == {}
    assert handler.dashboard.calls[-1]['timeout'] == 300
    assert handler._api('/api/resume-plan',
                        {'run': ['fixture-run'], 'max_jobs': ['0']}) == {}
    assert 'max_jobs' not in handler.dashboard.calls[-1]
    assert handler._api('/api/resume-plan',
                        {'run': ['fixture-run'], 'timeout': ['86401']}) == {}
    assert handler.dashboard.calls[-1]['timeout'] == 86401
    with pytest.raises(ValueError, match='timeout'):
        handler._api('/api/resume-plan', {'run': ['fixture-run'], 'timeout': ['-1']})
    with pytest.raises(ValueError, match='run is required'):
        handler._api('/api/resume-plan', {})


def test_resume_run_action_forwards_an_explicit_timeout_without_job_budget():
    handler = _handler()
    payload = _payload('resume-run')
    payload['fresh_budget'] = True
    payload['timeout'] = 300
    payload['max_jobs'] = 1
    handler._action('resume-run', payload)
    assert handler.dashboard.calls[-1] == {
        'cmd': 'resume-run', 'run': 'fixture-run', 'fresh_budget': True,
        'timeout': 300}
    assert 'max_jobs' not in handler.dashboard.calls[-1]


def test_results_session_routes_use_the_bound_socket_without_dashboard_bound_socket(tmp_path, monkeypatch):
    import sqlite3

    from warden.store.model import SCHEMA

    data = tmp_path / 'managed-data'
    results = data / 'warden' / 'results'
    results.mkdir(parents=True)
    database = sqlite3.connect(results / 'current.sqlite')
    database.executescript(SCHEMA)
    database.execute("INSERT INTO targets(rule) VALUES ('lab.invalid')")
    database.execute("INSERT INTO jobs(id, tool, target, state) VALUES ('j1','subfinder','lab.invalid','succeeded')")
    database.execute("INSERT INTO candidates(job, tool, profile, kind, value) "
                     "VALUES ('j1','subfinder','unauth','asset','api.lab.invalid')")
    database.commit()
    database.close()
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'fallback'))
    socket_path = tmp_path / 'lab.sock'

    class Sessions:
        profiles = {'lab': socket_path}

        def managed_name(self, name):
            if name not in self.profiles:
                raise ValueError('unknown workspace connection')
            return 'lab' if name == 'lab' else None

    class Manager:
        def records(self):
            return {'lab': {'data': str(data)}}

    class ResultsDashboard:
        sessions = Sessions()
        socket = socket_path

    ResultsDashboard.sessions.manager = Manager()
    handler = object.__new__(web.Handler)
    handler.dashboard = ResultsDashboard()
    handler.bound_socket = socket_path
    listed = handler._api('/api/results-sessions', {})
    assert listed['root'] == str(results)
    assert [row['name'] for row in listed['sessions']] == ['current.sqlite']
    assert listed['sessions'][0]['counts']['candidates'] == 1
    page = handler._api('/api/results-session', {'file': ['current.sqlite'], 'limit': ['10']})
    assert [row['value'] for row in page['rows']] == ['api.lab.invalid']
    assert handler._api('/api/results-sessions', {'workspace': ['lab']})['root'] == str(results)
    with pytest.raises(ValueError, match='unknown workspace'):
        handler._api('/api/results-sessions', {'workspace': ['missing']})


class _ScreenshotSessions:
    def __init__(self, profiles, managed):
        self.profiles = profiles
        self._managed = managed

    def managed_name(self, name):
        if name not in self.profiles:
            raise ValueError('unknown workspace connection')
        return name if name in self._managed else None


class _ScreenshotManager:
    def __init__(self, records):
        self._records = records

    def records(self):
        return self._records


class _ScreenshotDashboard:
    def __init__(self, socket_path, profiles, managed, records):
        self.socket = socket_path
        self.sessions = _ScreenshotSessions(profiles, managed)
        self.sessions.manager = _ScreenshotManager(records)


def test_screenshot_root_uses_the_selected_managed_workspace(tmp_path, monkeypatch):
    data_a, data_b = tmp_path / 'data-a', tmp_path / 'data-b'
    socket_a, socket_b = tmp_path / 'a.sock', tmp_path / 'b.sock'
    external = tmp_path / 'external.sock'
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'fallback'))
    dashboard = _ScreenshotDashboard(
        socket_a, {'a': socket_a, 'b': socket_b, 'ext': external}, {'a', 'b'},
        {'a': {'socket': str(socket_a), 'data': str(data_a)},
         'b': {'socket': str(socket_b), 'data': str(data_b)}})
    assert web.screenshot_root(dashboard) == data_a / 'warden' / 'screenshots'
    assert web.screenshot_root(dashboard, socket=socket_b) == data_b / 'warden' / 'screenshots'
    assert web.screenshot_root(dashboard, workspace='b') == data_b / 'warden' / 'screenshots'
    assert web.screenshot_root(dashboard, workspace='ext') == tmp_path / 'fallback' / 'warden' / 'screenshots'
    with pytest.raises(ValueError, match='unknown workspace'):
        web.screenshot_root(dashboard, workspace='missing')


def test_screenshot_route_serves_from_the_managed_workspace_root(tmp_path, monkeypatch):
    data = tmp_path / 'managed-data'
    relative = 'abcdef012345/0123456789abcdef0123.png'
    target = data / 'warden' / 'screenshots' / relative
    target.parent.mkdir(parents=True)
    target.write_bytes(b'\x89PNG\r\n\x1a\nfixture')
    socket_path = tmp_path / 'lab.sock'
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'fallback'))
    dashboard = _ScreenshotDashboard(
        socket_path, {'lab': socket_path}, {'lab'},
        {'lab': {'socket': str(socket_path), 'data': str(data)}})
    handler = object.__new__(web.Handler)
    handler.dashboard = dashboard
    handler.bound_socket = socket_path
    handler.path = '/api/screenshot?path=' + relative
    handler._host_ok = lambda: True
    handler._authorized = lambda query: True
    responses = []
    handler._respond = lambda status, headers, body: responses.append((status, headers, body))
    handler._send = lambda status, payload, **kwargs: responses.append((status, payload, kwargs))
    handler._dispatch(body=True)
    assert responses[-1][0] == 200
    assert responses[-1][1]['Content-Type'] == 'image/png'
    assert responses[-1][2].startswith(b'\x89PNG')


def test_screenshot_payload_contains_a_supplied_root(tmp_path):
    root = tmp_path / 'root'
    relative = 'abcdef012345/0123456789abcdef0123.png'
    target = root / relative
    target.parent.mkdir(parents=True)
    target.write_bytes(b'\x89PNG\r\n\x1a\nfixture')
    assert web._screenshot_payload(relative, root)[1] == 'image/png'
    with pytest.raises(ValueError):
        web._screenshot_payload('../outside.png', root)


def test_results_session_falls_back_to_dashboard_socket_without_bound_socket(tmp_path, monkeypatch):
    data = tmp_path / 'managed-data'
    results = data / 'warden' / 'results'
    results.mkdir(parents=True)
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'fallback'))
    socket_path = tmp_path / 'lab.sock'

    class Sessions:
        profiles = {'lab': socket_path}

        def managed_name(self, name):
            return 'lab' if name == 'lab' else None

    class Manager:
        def records(self):
            return {'lab': {'data': str(data)}}

    class ResultsDashboard:
        sessions = Sessions()
        socket = socket_path

    ResultsDashboard.sessions.manager = Manager()
    handler = object.__new__(web.Handler)
    handler.dashboard = ResultsDashboard()
    assert not hasattr(handler, 'bound_socket')
    assert handler._api('/api/results-sessions', {})['root'] == str(results)
    handler.bound_socket = None
    assert handler._api('/api/results-sessions', {})['root'] == str(results)


@pytest.mark.parametrize('path', sorted(web.GET_COMMANDS))
def test_each_web_read_route_emits_its_declared_ipc_commands(path):
    handler = _handler()
    query = {'job': ['fixture-job'], 'id': ['fixture-evidence'], 'run': ['fixture-run'],
             'name': ['fixture'], 'target': ['lab.invalid'], 'index': ['0'], 'tool': ['httpx']}
    handler._api(path, query)
    assert {call['cmd'] for call in handler.dashboard.calls} == web.GET_COMMANDS[path]
