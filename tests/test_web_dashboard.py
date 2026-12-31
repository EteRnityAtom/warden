import asyncio
import http.client
import json
import socket
from unittest.mock import patch

import pytest

from warden.adapters.base import ParsedLine
from warden.core import Controller, Job, Scope
from warden.daemon import serve
from warden.web import MAX_BODY, Dashboard, Handler, _bool_field
from warden.workspaces import WorkspaceManager


def _get(dashboard, path, *, token=None, host=None, method='GET'):
    connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=30)
    headers = {}
    if token:
        headers['X-Warden-Token'] = token
    if host:
        headers['Host'] = host
    connection.request(method, path, headers=headers)
    response = connection.getresponse()
    body = response.read()
    cookie = response.getheader('Set-Cookie')
    connection.close()
    return response.status, cookie, body


def _post(dashboard, payload, *, header=True, cookie=None, origin=None,
          content_type='application/json', path='/api/action', fetch_site=None):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=60)
    headers = {'Content-Type': content_type}
    if header:
        headers['X-Warden-Token'] = dashboard.token
    if cookie:
        headers['Cookie'] = 'warden_token=' + cookie
    if origin:
        headers['Origin'] = origin
    if fetch_site:
        headers['Sec-Fetch-Site'] = fetch_site
    connection.request('POST', path, body=body, headers=headers)
    response = connection.getresponse()
    reply = response.read()
    connection.close()
    return response.status, reply


def _start(tmp_path):
    scope = tmp_path / 'scope.txt'
    scope.write_text('lab.invalid\n')
    socket = tmp_path / 'daemon.sock'
    dashboard = Dashboard(socket)
    dashboard.start()
    return scope, socket, dashboard


async def _wait_for_socket(socket):
    for _ in range(600):
        if socket.exists():
            return
        await asyncio.sleep(.02)
    raise AssertionError('daemon socket did not appear')


def test_dashboard_requires_a_token_and_serves_views(tmp_path):
    scope, socket, dashboard = _start(tmp_path)

    async def scenario():
        daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
        try:
            await _wait_for_socket(socket)

            status, _cookie, body = await asyncio.to_thread(_get, dashboard, '/api/status')
            assert status == 401 and b'token' in body

            status, _cookie, _body = await asyncio.to_thread(
                _get, dashboard, '/api/status', token='wrong')
            assert status == 401

            status, _cookie, body = await asyncio.to_thread(
                _get, dashboard, '/api/status', token=dashboard.token)
            assert status == 200
            result = json.loads(body)
            assert result['protocol']['version'] >= 2 and 'capabilities' in result
            assert result['capabilities']['tool_write'] is True

            status, _cookie, body = await asyncio.to_thread(
                _get, dashboard, '/api/status', token=dashboard.token, method='HEAD')
            assert status == 200 and body == b''

            status, _cookie, body = await asyncio.to_thread(
                _get, dashboard, '/', token=dashboard.token)
            assert status == 200 and b'Launch' in body and b'Read-only view' not in body

            status, _cookie, icon = await asyncio.to_thread(
                _get, dashboard, '/favicon.svg', token=dashboard.token)
            assert status == 200 and icon.startswith(b'<svg')
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    try:
        asyncio.run(scenario())
    finally:
        dashboard.stop()


def test_dashboard_html_sets_an_httponly_cookie_and_limits_methods(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    dashboard.start()
    try:
        status, cookie, body = _get(dashboard, '/?token=' + dashboard.token)
        assert status == 200 and b'Warden console' in body
        assert cookie and 'HttpOnly' in cookie and 'SameSite=Strict' in cookie

        status, _cookie, _body = _get(dashboard, '/api/jobs?limit=10',
                                      token=cookie.split(';', 1)[0].split('=', 1)[1])
        # The daemon is intentionally absent; the dashboard reports the outage.
        assert status in {200, 503}

        status, _cookie, _body = _get(dashboard, '/', method='POST')
        assert status == 405
        status, _cookie, _body = _get(dashboard, '/', method='DELETE')
        assert status == 405
        status, _cookie, _body = _get(dashboard, '/api/status', method='POST')
        assert status == 405
    finally:
        dashboard.stop()


def test_dashboard_enforces_strict_host_allowlist_and_configured_hosts(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    dashboard.start()
    try:
        for host in (f'127.0.0.1:{dashboard.port}', '127.0.0.1',
                     f'localhost:{dashboard.port}', 'localhost',
                     f'[::1]:{dashboard.port}', '[::1]'):
            status, _cookie, _body = _get(dashboard, '/api/status', token=dashboard.token,
                                          host=host)
            assert status in {200, 503}, host
        # A valid allowlisted Host still needs the token before it can read.
        status, _cookie, _body = _get(dashboard, '/api/status', host='localhost')
        assert status == 401
        # Unlisted names and port manipulation are rejected before auth.
        for host in ('127.0.0.1:9999', f'localhost:{dashboard.port + 1}',
                     'warden.tunnel.example', 'attacker.invalid',
                     '127.0.0.1:bad', '127.0.0.1:', 'user@127.0.0.1',
                     '127.0.0.1/path', '127.0.0.1?x', '127.0.0.1#x',
                     'localhost.', '[::1]bad'):
            status, _cookie, _body = _get(dashboard, '/api/status', token=dashboard.token,
                                          host=host)
            assert status == 403, host
        status, _cookie, _body = _get(dashboard, '/api/status', host='warden.tunnel.example')
        assert status == 403
        status, _cookie, _body = _get(dashboard, '/api/nope', token=dashboard.token)
        assert status == 404
        status, _cookie, _body = _get(dashboard, '/api/candidates?limit=5000',
                                      token=dashboard.token)
        assert status == 400
        status, _cookie, _body = _get(dashboard, '/api/candidates?kind=unknown',
                                      token=dashboard.token)
        assert status == 400
    finally:
        dashboard.stop()

    configured = Dashboard(tmp_path / 'configured.sock',
                           allowed_hosts=['warden.tunnel.example'])
    configured.start()
    try:
        for host in ('warden.tunnel.example', f'warden.tunnel.example:{configured.port}'):
            status, _cookie, _body = _get(configured, '/api/status',
                                          token=configured.token, host=host)
            assert status in {200, 503}, host
        for host in ('warden.tunnel.example:9999', 'other.example'):
            status, _cookie, _body = _get(configured, '/api/status',
                                          token=configured.token, host=host)
            assert status == 403, host
        with pytest.raises(ValueError, match='invalid allowed host'):
            Dashboard(tmp_path / 'bad.sock', allowed_hosts=['bad host/path'])
    finally:
        configured.stop()


def test_dashboard_auth_file_is_private_rotated_redacted_and_removed(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    auth_file = tmp_path / 'web.url'
    assert dashboard.auth_file == auth_file
    assert auth_file.read_text().strip() == dashboard.url
    assert auth_file.stat().st_mode & 0o777 == 0o600
    old_token = dashboard.token
    dashboard.select(tmp_path / 'other.sock')
    assert dashboard.token != old_token
    written = auth_file.read_text().strip()
    assert written == dashboard.url and dashboard.token in written and old_token not in written
    dashboard.record('probe', False,
                     f'failed {old_token} {dashboard.url} ?token=secret123')
    entry = dashboard.audit_view()[-1]
    assert old_token not in entry['result'] and dashboard.token not in entry['result']
    assert 'secret123' not in entry['result'] and '[redacted]' in entry['result']
    dashboard.stop()
    assert not auth_file.exists()

    victim = tmp_path / 'victim.txt'
    victim.write_text('keep', encoding='utf-8')
    link = tmp_path / 'link.url'
    link.symlink_to(victim)
    with pytest.raises(ValueError, match='symlink'):
        Dashboard(tmp_path / 'missing.sock', auth_file=link)
    assert victim.read_text(encoding='utf-8') == 'keep'


def test_api_with_retry_retries_connection_reset_and_broken_pipe(monkeypatch):
    handler = object.__new__(Handler)
    calls = []
    errors = [ConnectionResetError('daemon restarting'), BrokenPipeError('daemon restarting')]

    def fake_api(path, query):
        calls.append(path)
        if errors:
            raise errors.pop(0)
        return {'ok': True}

    handler._api = fake_api
    monkeypatch.setattr('warden.web.time.sleep', lambda _delay: None)
    assert handler._api_with_retry('/api/status', {}) == {'ok': True}
    assert calls == ['/api/status', '/api/status', '/api/status']

    def slow_api(path, query):
        raise ConnectionError('daemon did not reply within 60 seconds')

    handler._api = slow_api
    with pytest.raises(ConnectionError, match='did not reply'):
        handler._api_with_retry('/api/status', {})


def test_bool_field_treats_explicit_null_as_default():
    assert _bool_field({'flag': None}, 'flag') is False
    assert _bool_field({'flag': None}, 'flag', True) is True
    assert _bool_field({}, 'flag', True) is True
    with pytest.raises(ValueError, match='true or false'):
        _bool_field({'flag': 'true'}, 'flag')


def test_dashboard_starts_when_target_restore_hangs(tmp_path, monkeypatch):
    import warden.web as web

    manager = WorkspaceManager(tmp_path / 'managed')

    async def hang(_timeout=120):
        await asyncio.sleep(60)
        return []

    monkeypatch.setattr(manager, 'restore_targets', hang, raising=False)
    monkeypatch.setattr(web, 'TARGET_RESTORE_WAIT', 0.05)
    dashboard = Dashboard(tmp_path / 'external.sock', workspace_manager=manager,
                          profiles={'external': tmp_path / 'external.sock'})
    try:
        assert 'did not finish' in dashboard.target_restore_error
        assert dashboard.target_restore == []
    finally:
        dashboard.stop()


def test_dashboard_action_api_rejects_untrusted_requests(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    dashboard.start()
    try:
        status, body = _post(dashboard, {'action': 'pause'}, header=False)
        assert status == 401 and b'token header' in body

        status, body = _post(dashboard, {'action': 'pause'}, header=False, cookie=dashboard.token)
        assert status == 401

        status, body = _post(dashboard, {'action': 'pause'}, origin='https://attacker.example')
        assert status == 403 and b'same-origin' in body

        status, body = _post(dashboard, {'action': 'pause'}, content_type='text/plain')
        assert status == 415

        status, body = _post(dashboard, {'action': 'launch-everything'})
        assert status == 400 and b'unknown action' in body

        status, body = _post(dashboard, b'[' * 8, path='/api/action')
        assert status in {400, 413}

        status, body = _post(dashboard, {'action': 'pause', 'pad': 'x' * (MAX_BODY + 24)})
        assert status == 413 and str(MAX_BODY).encode() in body

        status, body = _post(dashboard, {'action': 'pause'}, path='/api/other')
        assert status == 405
    finally:
        dashboard.stop()


def test_dashboard_rejects_without_waiting_for_the_request_body(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    dashboard.start()
    try:
        with socket.create_connection(('127.0.0.1', dashboard.port), timeout=5) as connection:
            connection.sendall(
                f"POST /api/action HTTP/1.1\r\nHost: 127.0.0.1:{dashboard.port}\r\n"
                "Content-Type: application/json\r\nContent-Length: 1000000\r\n\r\n".encode())
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                response += chunk
        assert b" 401 " in response
    finally:
        dashboard.stop()


def test_dashboard_rejected_post_closes_the_connection(tmp_path):
    dashboard = Dashboard(tmp_path / 'missing.sock')
    dashboard.start()
    try:
        cases = [
            ('POST', '/api/action', {'Content-Type': 'application/json'}, 401),
            ('POST', '/api/action', {'Content-Type': 'text/plain', 'X-Warden-Token': dashboard.token}, 415),
            ('POST', '/api/other', {'Content-Type': 'application/json', 'X-Warden-Token': dashboard.token}, 405),
            ('PUT', '/api/action', {'Content-Type': 'application/json', 'X-Warden-Token': dashboard.token}, 405),
        ]
        for method, path, headers, expected in cases:
            connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=30)
            connection.request(method, path, body=json.dumps({'action': 'pause'}).encode(), headers=headers)
            response = connection.getresponse()
            assert response.status == expected
            assert response.getheader('Connection', '').lower() == 'close'
            assert response.read()
            connection.close()

        # The rejected socket is closed; a fresh connection still works.
        status, _cookie, _body = _get(dashboard, '/api/status', token=dashboard.token)
        assert status in {200, 503}
    finally:
        dashboard.stop()


def test_dashboard_refuses_non_loopback_binding():
    with pytest.raises(ValueError, match='loopback'):
        Dashboard('unused.sock', '0.0.0.0')
    with pytest.raises(ValueError, match='port'):
        Dashboard('unused.sock', '127.0.0.1', 70000)


def test_dashboard_actions_reach_the_daemon(tmp_path, monkeypatch):
    monkeypatch.setattr('warden.custom_tools.directory', lambda: tmp_path / 'custom-tools')
    scope, socket, dashboard = _start(tmp_path)

    async def scenario():
        daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
        try:
            await _wait_for_socket(socket)

            # Non-executing preparation returns the daemon's readiness verdict.
            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'prepare', 'tool': 'httpx', 'target': 'lab.invalid', 'options': {}})
            assert status == 200, body
            prepared = json.loads(body)['result']
            assert 'valid' in prepared and prepared['tool'] == 'httpx'

            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'set-parallel', 'value': 2, 'host_parallel': 1})
            assert status == 200, body
            assert json.loads(body)['result']['parallel'] == 2

            status, body = await asyncio.to_thread(_post, dashboard, {'action': 'pause'})
            assert status == 200, body
            status, body = await asyncio.to_thread(_post, dashboard, {'action': 'resume'})
            assert status == 200, body

            snapshot = tmp_path / 'state.sqlite'
            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'save', 'path': str(snapshot)})
            assert status == 200, body
            assert snapshot.exists()
            assert json.loads(body)['result']['path'] == str(snapshot)

            export = tmp_path / 'candidates.ndjson'
            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'export', 'path': str(export), 'format': 'ndjson'})
            assert status == 200, body
            assert export.exists()

            definition = {'schema': 1, 'name': 'webprobe', 'executable': 'echo',
                          'args': ['{target}'], 'input': {'kind': 'url', 'mode': 'argument'},
                          'output': {'format': 'lines', 'kind': 'auto', 'source': 'stdout'}}
            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'custom-tool-save', 'definition': definition})
            assert status == 200, body
            saved = json.loads(body)['result']
            assert (tmp_path / 'custom-tools' / 'webprobe.yaml').exists()
            assert saved['reload']

            status, _cookie, body = await asyncio.to_thread(_get, dashboard, '/api/tools',
                                                            token=dashboard.token)
            assert status == 200, body
            assert 'webprobe' in [row['name'] for row in json.loads(body)['custom']]

            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'custom-tool-remove', 'name': 'webprobe'})
            assert status == 200, body
            assert not (tmp_path / 'custom-tools' / 'webprobe.yaml').exists()

            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'custom-tool-save', 'definition': {'schema': 1, 'name': 'bad'}})
            assert status == 400 and b'Custom tool' in body

            status, body = await asyncio.to_thread(_post, dashboard, {
                'action': 'candidate-verify', 'index': 0, 'proof': 'x'})
            assert status == 400

            status, _cookie, body = await asyncio.to_thread(_get, dashboard, '/api/audit',
                                                            token=dashboard.token)
            entries = json.loads(body)
            assert status == 200 and any(row['action'] == 'save' and row['ok'] for row in entries)
            assert all('secret' not in json.dumps(row) for row in entries)
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    try:
        asyncio.run(scenario())
    finally:
        dashboard.stop()


def test_web_candidates_api_includes_canonical_finding_metadata(tmp_path):
    record = {"template-id": "exposed-panel", "severity": "high"}
    source = Controller(Scope(["lab.invalid"]), True)
    job = Job("source-job", "nuclei", "https://lab.invalid", [], state="succeeded")
    source.jobs[job.id] = job
    source._candidate(job, json.dumps(record), ParsedLine(
        "https://lab.invalid/app", record, "FINDING"))
    source.candidate_triage(0, "accepted", "reviewed in saved report")
    snapshot = tmp_path / "finding.sqlite"
    source.save(str(snapshot))

    controller = Controller(Scope(["lab.invalid"]), True)
    asyncio.run(controller.restore_async(str(snapshot)))
    scope, socket, dashboard = _start(tmp_path)

    async def scenario():
        with patch("warden.daemon.Controller", return_value=controller):
            daemon = asyncio.create_task(serve(socket, scope, True, 2, 5))
            try:
                await _wait_for_socket(socket)
                status, _cookie, body = await asyncio.to_thread(
                    _get, dashboard, "/api/candidates?kind=finding_candidate",
                    token=dashboard.token)
                assert status == 200, body
                row = json.loads(body)["rows"][0]
                assert row["finding_id"] == controller.candidates[0]["finding_id"]
                assert row["triage"]["state"] == "accepted"
                assert row["provenance"]["origin"] == "restored"
                assert row["provenance"]["snapshot_sha256"]
            finally:
                daemon.cancel()
                await asyncio.gather(daemon, return_exceptions=True)

    try:
        asyncio.run(scenario())
    finally:
        dashboard.stop()
