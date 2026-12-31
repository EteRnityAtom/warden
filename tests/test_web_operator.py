import asyncio
import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from test_web_dashboard import _get, _post

from warden.core import Controller, Scope
from warden.daemon import request, serve
from warden.planning import readiness
from warden.presets import PresetStore
from warden.web import Dashboard, Handler
from warden.web_sessions import WebSessions
from warden.workspaces import WorkspaceManager


def post(dashboard, payload, token=None):
    connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=90)
    connection.request('POST', '/api/action', json.dumps(payload), headers={
        'Content-Type': 'application/json', 'X-Warden-Token': token or dashboard.token})
    response = connection.getresponse()
    body = json.loads(response.read())
    connection.close()
    return response.status, body


def isolated_dashboard(tmp_path, **kwargs):
    return Dashboard(tmp_path / 'external.sock', workspace_manager=WorkspaceManager(tmp_path / 'managed'),
                     profiles={'external': tmp_path / 'external.sock'}, preset_store=PresetStore(tmp_path / 'presets'), **kwargs).start()


def test_browser_assets_are_authenticated_and_origin_matches_host(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        status, _, _ = _get(dashboard, '/console.js')
        assert status == 401
        status, _, body = _get(dashboard, '/console.js', token=dashboard.token)
        assert status == 200 and b'workspace-switch' in body
        for origin in ('http://127.0.0.1:1', 'https://127.0.0.1:1',
                       f'http://localhost:{dashboard.port}', 'null'):
            status, _ = _post(dashboard, {'action': 'pause'}, origin=origin)
            assert status == 403, origin
        # A TLS-terminating proxy sends an https Origin for the same host.
        status, _ = _post(dashboard, {'action': 'pause'},
                          origin=f'https://127.0.0.1:{dashboard.port}')
        assert status in {200, 503}
        # A proxy may rewrite Host; the browser still marks the request same-origin.
        status, _ = _post(dashboard, {'action': 'pause'},
                          origin='https://warden.tunnel.example', fetch_site='same-origin')
        assert status in {200, 503}
        status, _ = _post(dashboard, {'action': 'pause'},
                          origin='https://attacker.example', fetch_site='cross-site')
        assert status == 403
        status, _ = _post(dashboard, {'action': 'pause'},
                          origin='https://warden.tunnel.example', fetch_site='same-site')
        assert status == 403
        # Strict Host allowlisting accepts loopback names/addresses and rejects
        # unlisted tunnels or rewritten ports even when the token is valid.
        for host in ('127.0.0.1:1', '127.0.0.1', 'warden.tunnel.example'):
            status, _, _ = _get(dashboard, '/api/status', token=dashboard.token, host=host)
            assert status in ({200, 503} if host == '127.0.0.1' else {403}), host
        status, _, _ = _get(dashboard, '/api/status', host='warden.tunnel.example')
        assert status == 403
        status, _, _ = _get(dashboard, '/api/status', host='localhost')
        assert status == 401
        status, _, _ = _get(dashboard, '/api/status', token='\xff')
        assert status == 401
        connection = http.client.HTTPConnection('127.0.0.1', dashboard.port)
        connection.request('GET', '/', headers={'X-Warden-Token': dashboard.token})
        response = connection.getresponse()
        assert "script-src 'self'" in response.getheader('Content-Security-Policy')
        assert b'<script src="/console.js"' in response.read()
        connection.close()
    finally:
        dashboard.stop()


def test_shortcut_delete_keeps_profile_when_preference_save_fails(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    socket = tmp_path / 'external.sock'
    sessions = WebSessions(socket, manager=WorkspaceManager(tmp_path / 'managed'),
                           profiles={'external': socket})
    inspected = asyncio.run(sessions.inspect_delete('external'))
    calls = []

    def fail_hide(target, hide=True):
        calls.append((Path(target), hide))
        raise OSError('read-only preference directory')

    monkeypatch.setattr('warden.web_sessions.hide_profile', fail_hide)
    with pytest.raises(OSError, match='read-only'):
        asyncio.run(sessions.delete('external', inspected['revision']))
    assert 'external' in sessions.profiles
    assert calls == [(socket, True)]

    saved = []
    monkeypatch.setattr('warden.web_sessions.hide_profile',
                        lambda target, hide=True: saved.append((Path(target), hide)))
    result = asyncio.run(sessions.delete('external', inspected['revision']))
    assert result == {'removed_shortcut': 'external', 'daemon_retained': True}
    assert 'external' not in sessions.profiles
    assert saved == [(socket, True)]


def test_workspace_token_rotation_binds_queued_actions_and_old_reads(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    other = tmp_path / 'second.sock'
    dashboard.sessions.profiles['second'] = other
    try:
        old = dashboard.token
        handler = object.__new__(Handler)
        handler.dashboard, handler.bound_socket = dashboard, dashboard.socket
        status, body = post(dashboard, {'action': 'workspace-switch', 'name': 'second'})
        assert status == 200 and body['session_token'] != old and dashboard.socket == other
        status, _ = post(dashboard, {'action': 'pause'}, token=old)
        assert status == 401
        with pytest.raises(ValueError, match='selection changed'):
            handler._locked_action('pause', {}, old)
        calls = []
        original = dashboard.fetch

        def capture(payload, timeout=90, **kwargs):
            calls.append(kwargs['socket'])
            return {'ok': True, 'result': {}}

        dashboard.fetch = capture
        handler._fetch({'cmd': 'status'})
        assert calls == [tmp_path / 'external.sock']
        dashboard.fetch = original
        with pytest.raises(ValueError, match='no workspace'):
            dashboard.fetch({'cmd': 'status'}, socket=None)
        assert all(body['session_token'] not in str(entry) for entry in dashboard.audit_view())
    finally:
        dashboard.stop()


def test_real_web_workspace_save_delete_preserves_external_session_and_reports(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))

    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wweb-') as temporary:
            root = Path(temporary)
            manager = WorkspaceManager(root / 'workspaces')
            external = root / 'external.sock'
            daemon = asyncio.create_task(serve(external, None, True, 3, 5, native_mode=True, enforce_scope=False))
            dashboard = Dashboard(external, workspace_manager=manager, profiles={'external': external},
                                  preset_store=PresetStore(root / 'presets')).start()

            async def action(action_name, **payload):
                return await asyncio.to_thread(post, dashboard, {'action': action_name, **payload})

            try:
                for _ in range(200):
                    if external.exists():
                        break
                    await asyncio.sleep(.02)
                original_token = dashboard.token
                code, reply = await action('workspace-new', name='lab', scope_lines=[], auto_setup=False)
                assert code == 200, reply
                assert reply['session_token'] != original_token
                selected = manager.records()['lab']
                assert dashboard.socket == Path(selected['socket'])
                script = root / 'echo.py'
                script.write_text('import sys\nprint(sys.argv[1])\n')
                definition = {'name': 'web-fixture', 'executable': sys.executable, 'args': [str(script), '{target}'],
                              'input': {'kind': 'url'}, 'output': {'format': 'lines', 'kind': 'endpoint'}}
                code, reply = await action('custom-tool-save', definition=definition)
                assert code == 200, reply
                code, _, raw = await asyncio.to_thread(_get, dashboard, '/api/tool-schema?tool=web-fixture', token=dashboard.token)
                assert code == 200 and 'native_args' in json.loads(raw)['options']
                code, _, raw = await asyncio.to_thread(_get, dashboard, '/api/custom-tool?name=web-fixture', token=dashboard.token)
                assert code == 200 and 'web-fixture' in json.loads(raw)['text']
                spec = {'version': 1, 'target': 'https://lab.invalid/admin/',
                        'nodes': [{'id': 'custom', 'tool': 'web-fixture', 'input': 'target'}]}
                code, reply = await action('preset-save', name='new-custom', spec=spec)
                assert code == 200, reply
                code, reply = await action('preset-preview', name='new-custom')
                assert code == 200 and reply['result']['valid'], reply
                assert (await request(dashboard.socket, {'cmd': 'status'}))['result']['jobs'] == 0
                code, reply = await action('run', tool='web-fixture', target='https://lab.invalid/admin/', native='--literal one')
                assert code == 200, reply
                for _ in range(200):
                    state = (await request(dashboard.socket, {'cmd': 'status'}))['result']
                    if state['candidates'] == 1 and not state['running_jobs']:
                        break
                    await asyncio.sleep(.02)
                assert state['candidates'] == 1
                assert (await request(external, {'cmd': 'status'}))['result']['jobs'] == 0
                code, reply = await action('workspace-inspect-delete', name='lab')
                inspected = reply['result']
                assert code == 200 and inspected['unsaved']
                code, _ = await action('workspace-delete', name='lab', revision=inspected['revision'])
                assert code == 400 and manager.records()['lab']['pid']
                snapshot = root / 'saved.sqlite'
                code, reply = await action('workspace-delete', name='lab', revision=inspected['revision'], save_path=str(snapshot))
                assert code == 200, reply
                assert reply['result']['files_retained'] and Path(reply['result']['archive']).is_dir()
                assert 'lab' not in manager.records() and dashboard.socket == external
                with sqlite3.connect(snapshot) as database:
                    assert database.execute('SELECT count(*) FROM candidates').fetchone()[0] == 1
                code, reply = await action('workspace-inspect-delete', name='external')
                assert code == 200 and not reply['result']['managed']
                code, reply = await action('workspace-delete', name='external', revision=reply['result']['revision'])
                assert code == 200 and reply['result']['daemon_retained'] and dashboard.socket is None
                assert (await request(external, {'cmd': 'status'}))['ok']
                code, _, raw = await asyncio.to_thread(_get, dashboard, '/api/workspaces', token=dashboard.token)
                assert code == 200 and json.loads(raw) == {'selected': None, 'profiles': [], 'busy': False}
                code, reply = await action('workspace-new', name='recovered', scope_lines=[], auto_setup=False)
                assert code == 200 and dashboard.socket is not None, reply
            finally:
                for name in list(manager.records()):
                    await asyncio.to_thread(dashboard.call, manager.stop(name, discard=True))
                dashboard.stop()
                daemon.cancel()
                await asyncio.gather(daemon, return_exceptions=True)
    asyncio.run(scenario())


def test_preset_api_uses_the_selected_daemon_without_implicit_execution(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        spec = {'version': 1, 'target': 'https://lab.invalid/', 'nodes': [{'id': 'seed', 'tool': 'httpx'}]}
        code, reply = post(dashboard, {'action': 'preset-save', 'name': 'web', 'spec': spec})
        assert code == 200, reply
        code, _, raw = _get(dashboard, '/api/presets', token=dashboard.token)
        assert code == 200 and json.loads(raw)[0]['name'] == 'web'
        code, _, raw = _get(dashboard, '/api/preset?name=web', token=dashboard.token)
        assert code == 200 and json.loads(raw)['nodes'][0]['tool'] == 'httpx'
        captured = []

        def fake(payload, timeout=90, **kwargs):
            captured.append((payload, kwargs['socket']))
            return {'ok': True, 'result': {'valid': True, 'execution_performed': False}}

        dashboard.fetch = fake
        code, reply = post(dashboard, {'action': 'preset-preview', 'name': 'web'})
        assert code == 200 and not reply['result']['execution_performed']
        assert captured[0][0]['cmd'] == 'pipeline-preview' and captured[0][1] == tmp_path / 'external.sock'
        code, reply = post(dashboard, {'action': 'preset-run', 'name': 'web', 'target': 'https://other.invalid/'})
        assert code == 200 and captured[1][0]['spec']['target'] == 'https://other.invalid/'
        code, _ = post(dashboard, {'action': 'preset-remove', 'name': 'web'})
        assert code == 200 and not dashboard.preset_store.list()
    finally:
        dashboard.stop()


def test_exploit_url_action_requires_a_parameterized_url_and_forwards_selected_tools(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        calls = []

        def fake(payload, timeout=90, **kwargs):
            calls.append(payload)
            return {'ok': True, 'result': {'id': 'run-fixture', 'state': 'running'}}

        dashboard.fetch = fake
        code, reply = post(dashboard, {
            'action': 'exploit-url', 'url': 'https://lab.invalid/item', 'tools': ['sqlmap']})
        assert code == 400 and 'query parameter' in reply['error']
        assert calls == []
        code, reply = post(dashboard, {
            'action': 'exploit-url', 'url': 'https://lab.invalid/item?id=1',
            'tools': ['sqlmap', 'dalfox']})
        assert code == 200, reply
        assert calls[-1]['cmd'] == 'run-pipeline'
        spec = calls[-1]['spec']
        assert spec['target'] == 'https://lab.invalid/item?id=1'
        assert [node['tool'] for node in spec['nodes']] == ['sqlmap', 'dalfox']
        assert all(node['input'] == 'target' for node in spec['nodes'])
    finally:
        dashboard.stop()


def test_tool_default_api_uses_tool_field_and_validates(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    dashboard = isolated_dashboard(tmp_path)
    try:
        code, reply = post(dashboard, {'action': 'tool-default-save', 'tool': 'sqlmap',
                                       'options': {'level': 5, 'risk': 3, 'random_agent': True}})
        assert code == 200 and reply['result']['options']['level'] == 5, reply
        code, _, raw = _get(dashboard, '/api/tool-defaults?tool=sqlmap', token=dashboard.token)
        assert code == 200 and json.loads(raw)['options']['risk'] == 3
        code, reply = post(dashboard, {'action': 'tool-default-save', 'tool': 'sqlmap',
                                       'options': {'not_an_option': True}})
        assert code == 400 and 'unknown tool options' in reply['error']
        code, _ = post(dashboard, {'action': 'tool-default-remove', 'tool': 'sqlmap'})
        assert code == 200
        code, _, raw = _get(dashboard, '/api/tool-defaults?tool=sqlmap', token=dashboard.token)
        assert code == 200 and json.loads(raw)['options'] == {}
    finally:
        dashboard.stop()


def test_web_tool_defaults_persist_prefix_flags_and_directory_wordlists(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    dashboard = isolated_dashboard(tmp_path)
    first = tmp_path / 'first.txt'
    second = tmp_path / 'second.txt'
    first.write_text('admin\n')
    second.write_text('login\n')
    try:
        code, reply = post(dashboard, {
            'action': 'tool-default-save', 'tool': 'ffuf',
            'options': {'wordlist': str(first), 'prefix_flags': '-mc 200 -t 2'}})
        assert code == 200, reply
        assert reply['result']['options']['prefix_flags'] == '-mc 200 -t 2'
        code, _, raw = _get(dashboard, '/api/tool-defaults?tool=ffuf', token=dashboard.token)
        saved = json.loads(raw)
        assert code == 200
        assert saved['options']['prefix_flags'] == '-mc 200 -t 2'
        assert saved['default_prefix_flags'] == '-json -noninteractive'
        assert saved['pinned_prefix_flags'] == ''
        assert saved['directory_bruteforce'] is True
        code, reply = post(dashboard, {'action': 'tool-default-save', 'tool': 'ffuf',
                                       'options': {'wordlist': str(first),
                                                   'prefix_flags': '-json -noninteractive -mc 200'}})
        assert code == 200, reply
        assert reply['result']['options']['prefix_flags'] == '-json -noninteractive -mc 200'
        # Entering a replacement wordlist keeps the saved prefix flags.
        code, reply = post(dashboard, {'action': 'tool-wordlist-save', 'tool': 'ffuf',
                                       'wordlist': str(second)})
        assert code == 200, reply
        assert reply['result']['options']['wordlist'] == str(second.resolve())
        assert reply['result']['options']['prefix_flags'] == '-json -noninteractive -mc 200'
        code, reply = post(dashboard, {'action': 'tool-wordlist-save', 'tool': 'httpx',
                                       'wordlist': str(second)})
        assert code == 400 and 'directory brute-force' in reply['error']
        code, reply = post(dashboard, {'action': 'tool-wordlist-save', 'tool': 'ffuf',
                                       'wordlist': str(tmp_path / 'missing.txt')})
        assert code == 400
        code, reply = post(dashboard, {'action': 'tool-default-remove', 'tool': 'ffuf'})
        assert code == 200
        code, _, raw = _get(dashboard, '/api/tool-defaults?tool=ffuf', token=dashboard.token)
        assert json.loads(raw)['options'] == {}
    finally:
        dashboard.stop()


def test_ffuf_web_schema_defaults_and_prepare_keep_custom_wordlist_and_threads(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    from warden import inputs

    default_wordlist = inputs.default_input('ffuf', 'wordlist')
    words = tmp_path / 'words.txt'
    words.write_text('admin\nlogin\n')
    custom_wordlist = str(words.resolve())

    async def scenario():
        sock = tmp_path / 'external.sock'
        daemon = asyncio.create_task(serve(sock, None, True, 3, 5, native_mode=True,
                                           enforce_scope=False))
        dashboard = None
        try:
            for _ in range(300):
                if sock.exists():
                    break
                await asyncio.sleep(.02)
            assert sock.exists(), 'daemon socket did not appear'
            dashboard = Dashboard(
                sock, workspace_manager=WorkspaceManager(tmp_path / 'managed'),
                profiles={'external': sock}, preset_store=PresetStore(tmp_path / 'presets')).start()

            code, _, raw = await asyncio.to_thread(
                _get, dashboard, '/api/tool-schema?tool=ffuf', token=dashboard.token)
            schema = json.loads(raw)
            assert code == 200
            assert schema['default_inputs']['wordlist'] == default_wordlist
            assert schema['default_prefix_flags'] == '-json -noninteractive'
            assert schema['pinned_prefix_flags'] == ''

            async def action(payload):
                return await asyncio.to_thread(post, dashboard, payload)

            code, reply = await action({'action': 'tool-wordlist-save', 'tool': 'ffuf',
                                        'wordlist': custom_wordlist})
            assert code == 200 and reply['result']['options']['wordlist'] == custom_wordlist
            code, reply = await action({'action': 'tool-default-save', 'tool': 'ffuf',
                                        'options': {'wordlist': custom_wordlist,
                                                    'prefix_flags': '-mc 200 -t 2'}})
            assert code == 200 and reply['result']['options']['prefix_flags'] == '-mc 200 -t 2'

            code, reply = await action({
                'action': 'prepare', 'tool': 'ffuf', 'target': 'https://example.com/',
                'native': '-mc 201 -t 3', 'options': {'wordlist': custom_wordlist},
                'timeout': 3600})
            assert code == 200, reply
            receipt = reply['result']
            assert receipt['options']['wordlist'] == custom_wordlist
            assert receipt['options']['threads'] == 3
            argv = receipt['argv']
            assert argv[argv.index('-mc') + 1] == '201'
            assert argv[argv.index('-w') + 1] == custom_wordlist
            assert argv[argv.index('-t') + 1] == '3'

            code, reply = await action({'action': 'tool-default-remove', 'tool': 'ffuf'})
            assert code == 200
            code, _, raw = await asyncio.to_thread(
                _get, dashboard, '/api/tool-defaults?tool=ffuf', token=dashboard.token)
            assert code == 200 and json.loads(raw)['options'] == {}
            code, _, raw = await asyncio.to_thread(
                _get, dashboard, '/api/tool-schema?tool=ffuf', token=dashboard.token)
            assert code == 200 and json.loads(raw)['default_inputs']['wordlist'] == default_wordlist
        finally:
            if dashboard is not None:
                dashboard.stop()
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    asyncio.run(scenario())


def test_workspace_action_waits_for_a_routine_workspace_list_refresh(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    other = tmp_path / 'second.sock'
    dashboard.sessions.profiles['second'] = other
    try:
        dashboard.operation_lock.acquire()

        def finish_view():
            time.sleep(0.1)
            dashboard.operation_lock.release()

        worker = threading.Thread(target=finish_view)
        worker.start()
        code, reply = post(dashboard, {'action': 'workspace-switch', 'name': 'second'})
        worker.join(5)
        assert code == 200, reply
        assert dashboard.socket == other
    finally:
        if dashboard.operation_lock.locked():
            dashboard.operation_lock.release()
        dashboard.stop()


def test_workspace_busy_never_blocks_stop_and_invalid_switch_creates_nothing(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        dashboard.operation_lock.acquire()
        calls = []

        def capture(payload, timeout=90, **kwargs):
            calls.append(payload)
            return {'ok': True, 'result': {'state': 'killed'}}

        dashboard.fetch = capture
        code, reply = post(dashboard, {'action': 'stop-job', 'job': 'fixture-job'})
        assert code == 200 and calls == [{'cmd': 'kill', 'job': 'fixture-job'}]
        code, reply = post(dashboard, {'action': 'workspace-switch', 'name': 'external'})
        assert code == 400 and 'in progress' in reply['error']
        code, _, raw = _get(dashboard, '/api/workspaces', token=dashboard.token)
        assert code == 200 and json.loads(raw)['busy']
        dashboard.operation_lock.release()
        code, reply = post(dashboard, {'action': 'workspace-new', 'name': 'bad', 'scope_lines': [], 'switch': 'false'})
        assert code == 400 and not dashboard.sessions.manager.records()
    finally:
        if dashboard.operation_lock.locked():
            dashboard.operation_lock.release()
        dashboard.stop()


def test_inflight_html_cannot_receive_the_next_workspace_token(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        handler = object.__new__(Handler)
        handler.dashboard, handler.path = dashboard, '/'
        old = dashboard.token
        handler.headers = {'Host': f'127.0.0.1:{dashboard.port}', 'X-Warden-Token': old}
        original = handler._authorized

        def authenticate_then_switch(query):
            result = original(query)
            dashboard.select(tmp_path / 'new.sock')
            return result

        handler._authorized = authenticate_then_switch
        captured = []
        handler._respond = lambda status, headers, body: captured.append((status, headers))
        handler._dispatch(body=True)
        assert captured[0][0] == 200
        assert old in captured[0][1]['Set-Cookie']
        assert dashboard.token not in captured[0][1]['Set-Cookie']
    finally:
        dashboard.stop()


def test_readiness_reports_effective_native_or_explicit_meter_mode():
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    direct = readiness(controller, 'whatweb')
    assert direct['traffic']['mode'] == 'native' and not direct['traffic']['http_requests_measured']
    metered = readiness(controller, 'whatweb', {'meter_http': True})
    assert metered['traffic']['mode'] == 'shared-http-meter' and metered['traffic']['http_requests_measured']
    exact = readiness(controller, 'whatweb', {'meter_http': True, 'exact_args': '{target}'})
    assert exact['traffic']['mode'] == 'native' and not exact['traffic']['http_requests_measured']


def test_readiness_keeps_a_route_blocker_when_the_meter_is_selected():
    # smuggler has no proxy flag and its own socket transport, so it cannot use
    # the shared meter. Its card must not say ready and measured when a run
    # with --meter-http is rejected for having no verified proxy route.
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    metered = readiness(controller, 'smuggler', {'meter_http': True})
    assert metered['ready'] is False
    assert metered['blocked_reason']
    assert metered['blocked_reason'] in metered['reasons']
    assert metered['traffic']['mode'] == 'blocked'
    assert metered['traffic']['http_requests_measured'] is False
    direct = readiness(controller, 'smuggler')
    assert direct['ready'] is True and direct['traffic']['mode'] == 'native'


def test_cookie_reload_bootstraps_the_authenticated_page_token(tmp_path):
    dashboard = isolated_dashboard(tmp_path)
    try:
        connection = http.client.HTTPConnection('127.0.0.1', dashboard.port)
        connection.request('GET', '/', headers={'Cookie': 'warden_token=' + dashboard.token})
        response = connection.getresponse()
        assert response.status == 200
        page = response.read().decode()
        assert '__WARDEN_SESSION_TOKEN__' not in page
        assert 'content="' + dashboard.token + '"' in page
        connection.close()
    finally:
        dashboard.stop()


def test_closing_web_client_keeps_owned_daemon_alive_until_explicit_stop(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    with tempfile.TemporaryDirectory(prefix='wdetach-') as temporary:
        manager = WorkspaceManager(Path(temporary) / 'workspaces')
        dashboard = Dashboard(Path(temporary) / 'external.sock', workspace_manager=manager,
                              profiles={'external': Path(temporary) / 'external.sock'}).start()
        try:
            code, body = post(dashboard, {'action': 'workspace-new', 'name': 'owned', 'auto_setup': False})
            assert code == 200, body
            dashboard.stop()
            observer = WorkspaceManager(manager.root)
            assert asyncio.run(observer.status('owned'))['state'] == 'running'
            assert dashboard.async_thread.is_alive()
            asyncio.run(observer.stop('owned', discard=True))
            dashboard.async_thread.join(timeout=5)
            assert not dashboard.async_thread.is_alive()
        finally:
            if manager.records().get('owned', {}).get('pid'):
                asyncio.run(WorkspaceManager(manager.root).stop('owned', discard=True))
            dashboard.stop()
