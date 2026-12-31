"""Playwright regressions for the web console host, delete, state and tool fixes."""

from __future__ import annotations

import http.client
import http.server
import ipaddress
import json
import ssl
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from browser_support import browser_available

from warden.environment import data_root
from warden.presets import PresetStore
from warden.web import Dashboard
from warden.workspaces import WorkspaceManager

pytestmark = pytest.mark.skipif(
    not browser_available(), reason='Playwright and Chromium are required')

SCRIPT_ROW = {
    'index': 10, 'job': 'job-js', 'tool': 'js-analyze', 'profile': 'unauth',
    'kind': 'asset', 'value': 'https://lab.invalid/app.js',
    'raw': 'https://lab.invalid/app.js', 'verified': False,
    'evidence': {}, 'anomalies': [],
}
FINDING_ONE = {
    'index': 20, 'job': 'job-js', 'tool': 'js-analyze', 'profile': 'unauth',
    'kind': 'finding_candidate', 'value': 'https://lab.invalid/app.js [redacted]',
    'raw': json.dumps({'name': 'aws_access_key_id', 'severity': 'high'}),
    'verified': False, 'evidence': {'severity': 'high'}, 'anomalies': [],
}
FINDING_TWO = {
    'index': 21, 'job': 'job-js-2', 'tool': 'js-analyze', 'profile': 'unauth',
    'kind': 'finding_candidate', 'value': 'https://lab.invalid/config.js [redacted]',
    'raw': json.dumps({'name': 'generic_api_key', 'severity': 'medium'}),
    'verified': False, 'evidence': {'severity': 'medium'}, 'anomalies': [],
}
RUN = {
    'id': 'run1', 'state': 'partial', 'recipe': 'deep-recon-2026',
    'kind': 'deep-recon-2026', 'name': 'deep-recon-2026',
    'target': 'https://lab.invalid', 'node_count': 4,
    'reason': 'stage error: partial', 'summary': {'truncated': 0, 'held': 0},
    'job_ids': [], 'nodes': {},
}
PROGRESS = {
    'id': 'run1', 'stages_total': 4, 'stages_completed': 3,
    'stages': [
        {'id': 'dns', 'tool': 'subfinder', 'state': 'succeeded',
         'input_count': 1, 'output_count': 2, 'elapsed_seconds': 1.2,
         'jobs': [], 'dependencies': [], 'job_states': {'succeeded': 1}},
        {'id': 'crawl', 'tool': 'katana', 'state': 'empty', 'reason': 'no input',
         'input_count': 0, 'output_count': 0, 'elapsed_seconds': 0,
         'jobs': [], 'dependencies': [], 'job_states': {}},
        {'id': 'map', 'tool': 'httpx', 'state': 'queued',
         'input_count': 0, 'output_count': 0, 'elapsed_seconds': 0,
         'jobs': [], 'dependencies': [], 'job_states': {}},
        {'id': 'validate', 'tool': 'nuclei', 'state': 'partial',
         'reason': '2 of 3 jobs failed', 'input_count': 2, 'output_count': 0,
         'elapsed_seconds': 3.1, 'jobs': [], 'dependencies': [],
         'job_states': {'succeeded': 1, 'failed': 2}},
    ],
}
SURFACE = {
    'hosts': [{'host': 'lab.invalid', 'status': 200, 'assets': 2, 'services': 1,
               'endpoints': 1, 'findings': 1, 'parameters': 1, 'priority': 0,
               'technologies': [], 'asn': [], 'waf': []}],
    'endpoints': [{
        'url': 'https://lab.invalid/search?q=test', 'host': 'lab.invalid',
        'status': 200, 'params': ['q'], 'methods': ['GET'], 'technologies': [],
        'size': 1234, 'sources': ['httpx'], 'first_seen': 1700000000,
        'last_seen': 1700000010,
    }],
    'endpoints_total': 1, 'endpoints_active': 1,
    'endpoints_active_with_params': 1, 'parameters_total': 1,
    'parameters': [], 'total': 1, 'assets': 1, 'building': False,
    'endpoints_truncated': False, 'subdomains': [], 'domains': [],
}
READINESS = [
    {'tool': 'httpx', 'binary': 'httpx', 'installed': True, 'ready': True,
     'launch_command': 'run', 'execution': 'verified', 'reasons': [],
     'required_options': [], 'optional': False},
    {'tool': 'subfinder', 'binary': 'subfinder', 'installed': True, 'ready': True,
     'launch_command': 'run', 'execution': 'verified', 'reasons': [],
     'required_options': [], 'optional': False},
    {'tool': 'katana', 'binary': 'katana', 'installed': True, 'ready': True,
     'launch_command': 'run', 'execution': 'verified', 'reasons': [],
     'required_options': [], 'optional': False},
]


class FakeFetch:
    def __init__(self):
        self.calls = []
        self.schema_calls = []
        self.findings = [FINDING_ONE]
        self.readiness = list(READINESS)

    def __call__(self, payload, timeout=90, **kwargs):
        payload = dict(payload)
        self.calls.append(payload)
        cmd = payload.get('cmd')
        if cmd == 'status':
            return {'ok': True, 'result': {
                'workspace_id': 'ws-one', 'scope_enforced': True,
                'scope_rules': ['lab.invalid'], 'scope_warnings': [],
                'assets': 2, 'endpoints': 1, 'candidates': 4, 'jobs': 1,
                'profiles': 0, 'paused': False, 'closing': False,
                'native_mode': True, 'capabilities': {'tool_write': True},
                'limits': {'parallel': 2, 'host_parallel': 1},
                'protocol': {'version': 2}, 'key_storage': [],
                'notifications': {'enabled': False, 'sent': 0, 'queued': 0,
                                  'failed': 0},
                'daemon_pid': 4321,
            }}
        if cmd == 'jobs':
            return {'ok': True, 'result': {'jobs': []}}
        if cmd == 'candidates':
            if payload.get('scripts'):
                return {'ok': True, 'result': [SCRIPT_ROW]}
            if payload.get('kind') == 'finding_candidate':
                return {'ok': True, 'result': list(self.findings)}
            return {'ok': True, 'result': []}
        if cmd == 'surface':
            return {'ok': True, 'result': SURFACE}
        if cmd == 'runs':
            return {'ok': True, 'result': [RUN]}
        if cmd in {'monitors', 'events', 'pipeline-schedules'}:
            return {'ok': True, 'result': []}
        if cmd == 'osint':
            return {'ok': True, 'result': {'records': [], 'records_total': 0,
                                           'totals': {}}}
        if cmd == 'iprotator':
            return {'ok': True, 'result': {'available': False, 'running': False,
                                           'state': 'off'}}
        if cmd == 'run-progress':
            return {'ok': True, 'result': PROGRESS}
        if cmd == 'resume-plan':
            return {'ok': True, 'result': {'run_id': payload.get('run'),
                                           'state': 'partial',
                                           'resumable': False, 'nodes': []}}
        if cmd == 'tool-list':
            return {'ok': True, 'result': {'tools': []}}
        if cmd == 'readiness':
            return {'ok': True, 'result': self.readiness}
        if cmd == 'tool-schema':
            tool = payload.get('tool')
            self.schema_calls.append(tool)
            if tool == 'httpx':
                return {'ok': True, 'result': {
                    'options': {
                        'threads': {'kind': 'int', 'label': 'Threads', 'minimum': 1, 'maximum': None},
                        'rate': {'kind': 'int', 'label': 'Rate', 'minimum': 1, 'maximum': 40},
                        'status_codes': {'kind': 'string', 'label': 'Status codes'},
                    },
                    'defaults': {'threads': 50}, 'default_inputs': {},
                    'default_prefix_flags': '-json', 'pinned_prefix_flags': '',
                }}
            return {'ok': False, 'error': 'unknown tool'}
        if cmd in {'pause', 'resume'}:
            return {'ok': True, 'result': {'paused': cmd == 'pause'}}
        return {'ok': True, 'result': {}}


class TlsForwardProxy:
    """Local HTTPS reverse proxy that forwards to the console with a new Host."""

    # The forwarded name must be in the console's allowlist. No port means the
    # default HTTPS port, the usual tunnel shape.
    host = 'forwarded.example'

    def __init__(self, backend_port, cert, key):
        self.logs = []
        outer = self

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                return

            def _forward(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                headers = {'Host': outer.host}
                for name in ('Content-Type', 'Accept', 'X-Warden-Token', 'Cookie',
                             'Origin', 'Sec-Fetch-Site', 'Sec-Fetch-Mode',
                             'Sec-Fetch-Dest', 'Referer'):
                    value = self.headers.get(name)
                    if value is not None:
                        headers[name] = value
                outer.logs.append({
                    'method': self.command, 'path': self.path,
                    'host': headers['Host'], 'origin': headers.get('Origin', ''),
                    'fetch_site': headers.get('Sec-Fetch-Site', ''),
                })
                connection = http.client.HTTPConnection('127.0.0.1', backend_port, timeout=30)
                try:
                    connection.request(self.command, self.path,
                                       body=body if body else None, headers=headers)
                    response = connection.getresponse()
                    data = response.read()
                    status = response.status
                    response_headers = [(name, value) for name, value in response.getheaders()
                                        if name.lower() not in {'server', 'date', 'connection',
                                                                'keep-alive', 'transfer-encoding',
                                                                'content-length'}]
                finally:
                    connection.close()
                try:
                    self.send_response(status)
                    for name, value in response_headers:
                        self.send_header(name, value)
                    self.send_header('Content-Length', str(len(data)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    if self.command != 'HEAD':
                        self.wfile.write(data)
                except OSError:
                    pass
                self.close_connection = True

            do_GET = _forward
            do_POST = _forward
            do_HEAD = _forward

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), ProxyHandler)
        self.server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


@pytest.fixture(scope='module')
def browser():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        instance = playwright.chromium.launch(args=['--no-sandbox'])
        try:
            yield instance
        finally:
            instance.close()


@contextmanager
def _page(browser, **context_options):
    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, **context_options)
    page = context.new_page()
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    try:
        yield page, errors
    finally:
        context.close()


@contextmanager
def _dashboard(tmp_path, monkeypatch, profiles=('one', 'two'), allowed_hosts=None):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    sockets = {name: tmp_path / f'{name}.sock' for name in profiles}
    fake = FakeFetch()
    dashboard = Dashboard(
        sockets[profiles[0]],
        workspace_manager=WorkspaceManager(tmp_path / 'managed'),
        profiles=sockets,
        preset_store=PresetStore(tmp_path / 'presets'),
        allowed_hosts=allowed_hosts,
    )
    dashboard.fetch = fake
    dashboard.start()
    try:
        yield dashboard, fake
    finally:
        dashboard.stop()


def _wait(page, predicate, label, timeout=15):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as exc:  # noqa: BLE001 - keep polling browser state
            last = exc
        page.wait_for_timeout(100)
    raise AssertionError(f'timed out waiting for {label}: {last!r}')


def _tls_certificate(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, '127.0.0.1')])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / 'proxy-cert.pem', tmp_path / 'proxy-key.pem'
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return cert_path, key_path


def test_browser_console_works_through_a_tls_proxy_and_forwarded_host(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',),
                    allowed_hosts=[TlsForwardProxy.host]) as (dashboard, _fake):
        cert, key = _tls_certificate(tmp_path)
        with TlsForwardProxy(dashboard.port, cert, key) as proxy:
            base = f'https://127.0.0.1:{proxy.port}/'
            with _page(browser, ignore_https_errors=True) as (page, errors):
                page.goto(base + '?token=' + dashboard.token, wait_until='domcontentloaded')
                _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                      'console connected through the TLS proxy')
                _wait(page, lambda: page.locator('#btn-pause').is_enabled(),
                      'pause button enabled')
                with page.expect_response(
                        lambda response: response.url.endswith('/api/action')
                        and response.request.method == 'POST') as response_info:
                    page.locator('#btn-pause').click()
                response = response_info.value
                assert response.status == 200
                assert response.json().get('ok') is True
                _wait(page, lambda: 'done: pause' in (page.locator('#toast-text').text_content() or ''),
                      'pause action toast')
                posts = [entry for entry in proxy.logs
                         if entry['method'] == 'POST' and entry['path'] == '/api/action']
                assert posts, 'no POST reached the forwarded proxy'
                assert posts[-1]['host'] == TlsForwardProxy.host
                assert posts[-1]['origin'] == base.rstrip('/')
                assert posts[-1]['origin'].startswith('https://')
                assert posts[-1]['fetch_site'] == 'same-origin'
                assert not errors, errors


def test_browser_partial_tool_name_sends_no_schema_request_or_error_toast(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, fake):
        with _page(browser) as (page, errors):
            page.goto(dashboard.url, wait_until='domcontentloaded')
            _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                  'console connected')
            page.locator('button.nav-item[data-nav="tools"]').click()
            _wait(page, lambda: page.locator('#page-tools.active').count() == 1, 'tools page')
            page.locator('#tool-launch-open').click()
            _wait(page, lambda: page.locator('#tool-launch-dialog').evaluate('el => el.open'),
                  'tool dialog open')
            page.locator('#a-tool').fill('htt')
            page.wait_for_timeout(600)
            assert fake.schema_calls == []
            assert 'bad' not in (page.locator('#toast').get_attribute('class') or '')
            assert 'unknown tool' not in (page.locator('#toast-text').text_content() or '').lower()
            assert 'Choose a tool' in (page.locator('#schema-note').text_content() or '')
            page.locator('#a-tool').fill('httpx')
            page.wait_for_selector('#tool-option-threads')
            assert fake.schema_calls == ['httpx']
            assert 'Structured controls for httpx' in (page.locator('#schema-note').text_content() or '')
            assert page.locator('#a-native').input_value() == '-json'
            page.locator('#tool-launch-close').click()
            assert not errors, errors


def test_browser_unbounded_integer_controls_have_no_null_max_attribute(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, _fake):
        with _page(browser) as (page, errors):
            page.goto(dashboard.url, wait_until='domcontentloaded')
            _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                  'console connected')
            page.locator('button.nav-item[data-nav="tools"]').click()
            _wait(page, lambda: page.locator('#page-tools.active').count() == 1, 'tools page')
            page.locator('#tool-launch-open').click()
            page.locator('#a-tool').fill('httpx')
            page.wait_for_selector('#tool-option-threads')
            assert page.locator('#tool-option-threads').get_attribute('max') is None
            assert page.locator('#tool-option-rate').get_attribute('max') == '40'
            assert not errors, errors


def test_browser_unsupported_card_does_not_offer_attach(tmp_path, monkeypatch, browser):
    unsupported = {
        'tool': '400ok', 'binary': '400ok', 'installed': False, 'ready': False,
        'launch_command': None, 'execution': 'unverified',
        'reasons': ['not launchable (unsupported): active bypass probing duplicates supported nomore403; needs explicit controls'],
        'required_options': [], 'optional': False,
    }
    adapter = {
        'tool': 'cero', 'binary': 'cero', 'installed': False, 'ready': False,
        'launch_command': 'run', 'execution': 'unverified',
        'reasons': ['cero is not installed on the daemon PATH; run setup'],
        'required_options': [], 'optional': False,
    }
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, fake):
        fake.readiness = list(READINESS) + [unsupported, adapter]
        with _page(browser) as (page, errors):
            dialogs = []
            page.on('dialog', lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
            page.goto(dashboard.url, wait_until='domcontentloaded')
            _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                  'console connected')
            page.locator('button.nav-item[data-nav="tools"]').click()
            _wait(page, lambda: page.locator('#page-tools.active').count() == 1
                  and 'adapter tools' in (page.locator('#readiness-note').text_content() or ''),
                  'tools page')
            assert '3 of 4 adapter tools' in page.locator('#readiness-note').text_content()
            page.evaluate("""() => {
                const card = [...document.querySelectorAll('#deck-groups .tool-card')]
                    .find(item => item.querySelector('.name')?.textContent === '400ok');
                if (!card) throw new Error('unsupported tool card missing');
                card.click();
            }""")
            _wait(page, lambda: 'not launchable' in (page.locator('#toast-text').text_content() or ''),
                  'unsupported tool message')
            assert dialogs == []
            assert not any(call.get('cmd') == 'attach' for call in fake.calls)
            page.evaluate("""() => {
                const card = [...document.querySelectorAll('#deck-groups .tool-card')]
                    .find(item => item.querySelector('.name')?.textContent === 'cero');
                if (!card) throw new Error('not-ready adapter card missing');
                card.click();
            }""")
            _wait(page, lambda: dialogs, 'attach confirmation for an adapter')
            assert 'Run it outside Warden' in dialogs[0]
            assert not errors, errors


def test_browser_connects_before_slow_tool_readiness(tmp_path, monkeypatch, browser):
    gate = threading.Event()
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, fake):
        original = fake.__call__

        def gated(payload, timeout=90, **kwargs):
            if payload.get('cmd') == 'readiness':
                gate.wait(timeout=20)
            return original(payload, timeout, **kwargs)

        dashboard.fetch = gated
        try:
            with _page(browser) as (page, errors):
                page.goto(dashboard.url, wait_until='domcontentloaded')
                _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                      'console connected while /api/tools is pending', timeout=5)
                page.locator('button.nav-item[data-nav="tools"]').click()
                _wait(page, lambda: page.locator('#page-tools.active').count() == 1,
                      'tools page active while readiness loads', timeout=5)
                gate.set()
                _wait(page, lambda: page.locator('#deck-groups .tool-card').count() >= 3,
                      'tools deck loaded')
                assert not errors, errors
        finally:
            gate.set()


def test_browser_phase_status_shows_partial_as_failed_and_empty_as_done(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, _fake):
        with _page(browser) as (page, errors):
            page.goto(dashboard.url + '#/runs/run1', wait_until='domcontentloaded')
            _wait(page, lambda: page.locator('#run-detail-board .stage-card').count() == 4
                  and 'failed' in (page.locator('#run-detail-phases .phase-step').nth(4)
                                   .get_attribute('class') or ''),
                  'run detail with stage progress')
            phases = page.eval_on_selector_all(
                '#run-detail-phases .phase-step',
                'els => els.map(el => ({cls: el.className, text: el.innerText}))')
            assert 'done' in phases[0]['cls'], phases[0]
            discover, map_phase, enumerate, validate, review = phases[1:6]
            assert 'done' in discover['cls'] and '2/2 stages' in discover['text'], discover
            assert 'queued' in map_phase['cls'] and '0/1 stages' in map_phase['text'], map_phase
            assert 'queued' in enumerate['cls'] and 'not in run' in enumerate['text'], enumerate
            assert 'failed' in validate['cls'] and '0/1 stages' in validate['text'], validate
            assert 'queued' in review['cls'], review
            cards = page.eval_on_selector_all(
                '#run-detail-board .stage-card',
                'els => els.map(el => ({cls: el.className, tool: el.querySelector(".sc-tool").textContent,'
                ' foot: el.querySelector(".sc-foot").textContent,'
                ' bar: el.querySelector(".sc-bar i").style.width}))')
            by_tool = {card['tool']: card for card in cards}
            assert 'done' in by_tool['subfinder']['cls'] and by_tool['subfinder']['bar'] == '100%', by_tool
            assert 'done' in by_tool['katana']['cls'] and by_tool['katana']['foot'].startswith('empty'), by_tool
            assert by_tool['katana']['bar'] == '100%', by_tool
            assert 'queued' in by_tool['httpx']['cls'] and by_tool['httpx']['bar'] == '0%', by_tool
            assert 'failed' in by_tool['nuclei']['cls'] and by_tool['nuclei']['foot'].startswith('partial'), by_tool
            assert by_tool['nuclei']['bar'] == '100%', by_tool
            groups = page.eval_on_selector_all(
                '#run-detail-board .stage-group-head', 'els => els.map(el => el.innerText)')
            assert any('DISCOVER' in text.upper() and '2/2' in text for text in groups), groups
            assert any('VALIDATE' in text.upper() and '0/1' in text for text in groups), groups
            assert not errors, errors


def test_browser_workspace_reset_keeps_checkbox_defaults_and_exploit_defaults(tmp_path, monkeypatch, browser):
    expected_checked = {'sqlmap': True, 'ghauri': True, 'sstimap': True,
                        'commix': True, 'dalfox': True, 'crlfuzz': False,
                        'kxss': False, 'xss-chrome': False, 'nuclei': False}
    with _dashboard(tmp_path, monkeypatch) as (dashboard, _fake):
        with _page(browser) as (page, errors):
            page.goto(dashboard.url, wait_until='domcontentloaded')
            _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                  'console connected')
            _wait(page, lambda: page.locator('#ws-select option').count() == 2,
                  'workspace choices')
            page.evaluate("location.hash = '#/integrations'")
            _wait(page, lambda: page.locator('#page-integrations.active').count() == 1,
                  'integrations page')
            _wait(page, lambda: page.locator('#bbot-skip-keyless').is_checked(),
                  'BBOT default checkbox')
            page.locator('#bbot-skip-keyless').uncheck()
            page.locator('#bbot-target').fill('dirty.invalid')
            page.locator('button.nav-item[data-nav="endpoints"]').click()
            _wait(page, lambda: page.locator('#page-endpoints.active').count() == 1,
                  'endpoints page')
            _wait(page, lambda: page.locator(
                '#endpoint-detail button:has-text("Send to exploitation")').count() == 1,
                  'exploit button')
            page.locator('#endpoint-detail button:has-text("Send to exploitation")').click()
            _wait(page, lambda: page.locator('#exploit-dialog').evaluate('el => el.open'),
                  'exploit dialog open')
            states = page.eval_on_selector_all(
                '#exploit-tools input[name="exploit-tool"]',
                'els => Object.fromEntries(els.map(el => [el.value, el.checked]))')
            assert states == expected_checked, states
            page.locator('#exploit-tools input[value="sqlmap"]').uncheck()
            page.locator('#exploit-cancel').click()
            _wait(page, lambda: not page.locator('#exploit-dialog').evaluate('el => el.open'),
                  'exploit dialog closed')
            page.locator('#endpoint-detail button:has-text("Send to exploitation")').click()
            _wait(page, lambda: page.locator('#exploit-dialog').evaluate('el => el.open'),
                  'exploit dialog reopened')
            assert page.locator('#exploit-tools input[value="sqlmap"]').is_checked()
            page.locator('#exploit-cancel').click()
            page.evaluate("location.hash = '#/integrations'")
            _wait(page, lambda: page.locator('#page-integrations.active').count() == 1,
                  'integrations page before switch')
            page.locator('#bbot-skip-keyless').uncheck()
            page.locator('#bbot-target').fill('dirty.invalid')
            page.locator('#ws-select').select_option('two')
            _wait(page, lambda: 'Switched to two.' in (page.locator('#toast-text').text_content() or ''),
                  'workspace switch')
            _wait(page, lambda: page.locator('#sidebar-workspace').inner_text().strip() == 'two',
                  'sidebar workspace two')
            assert page.locator('#bbot-skip-keyless').is_checked(), 'BBOT skip-keyless lost its default'
            assert page.locator('#bbot-target').input_value() == '', 'BBOT target was not cleared'
            page.locator('button.nav-item[data-nav="endpoints"]').click()
            _wait(page, lambda: page.locator(
                '#endpoint-detail button:has-text("Send to exploitation")').count() == 1,
                  'exploit button after switch')
            page.locator('#endpoint-detail button:has-text("Send to exploitation")').click()
            _wait(page, lambda: page.locator('#exploit-dialog').evaluate('el => el.open'),
                  'exploit dialog after switch')
            states = page.eval_on_selector_all(
                '#exploit-tools input[name="exploit-tool"]',
                'els => Object.fromEntries(els.map(el => [el.value, el.checked]))')
            assert states == expected_checked, states
            page.locator('#exploit-cancel').click()
            assert not errors, errors


def test_browser_javascript_page_loads_and_refreshes_findings(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, fake):
        with _page(browser) as (page, errors):
            def finding_requests():
                return sum(1 for call in fake.calls
                           if call.get('cmd') == 'candidates'
                           and call.get('kind') == 'finding_candidate')

            page.goto(dashboard.url, wait_until='domcontentloaded')
            _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                  'console connected')
            before = finding_requests()
            page.locator('button.nav-item[data-nav="javascript"]').click()
            _wait(page, lambda: page.locator('#page-javascript.active').count() == 1,
                  'javascript page')
            _wait(page, lambda: 'aws_access_key_id' in page.locator('#js-secret-rows').inner_text(),
                  'initial JavaScript finding')
            _wait(page, lambda: 'app.js' in page.locator('#js-rows').inner_text(),
                  'initial JavaScript script row')
            assert 'app.js' in page.locator('#js-rows').inner_text()
            assert '1 secret-shaped' in page.locator('#js-secret-note').inner_text()
            assert finding_requests() > before
            fake.findings = [FINDING_TWO]
            page.locator('button.nav-item[data-nav="endpoints"]').click()
            _wait(page, lambda: page.locator('#page-endpoints.active').count() == 1
                  and page.locator('#endpoint-list .entity-row').count() == 1,
                  'endpoints page loaded')
            before_refresh = finding_requests()
            page.locator('button.nav-item[data-nav="javascript"]').click()
            _wait(page, lambda: 'generic_api_key' in page.locator('#js-secret-rows').inner_text()
                  and 'aws_access_key_id' not in page.locator('#js-secret-rows').inner_text(),
                  'refreshed JavaScript finding')
            refresh_text = page.locator('#js-secret-rows').inner_text()
            assert 'config.js' in refresh_text
            assert finding_requests() > before_refresh
            assert not errors, errors


def test_browser_shortcut_delete_failure_keeps_profile_dialog_and_preferences(tmp_path, monkeypatch, browser):
    with _dashboard(tmp_path, monkeypatch, profiles=('external',)) as (dashboard, _fake):
        hidden = data_root() / 'tui-profile-hidden.json'
        root = hidden.parent
        root.mkdir(parents=True, exist_ok=True)
        root.chmod(0o700)
        hidden.mkdir()
        try:
            with _page(browser) as (page, errors):
                page.goto(dashboard.url, wait_until='domcontentloaded')
                _wait(page, lambda: 'connected' in page.locator('#state').inner_text().lower(),
                      'console connected')
                page.locator('button.nav-item[data-nav="scope"]').click()
                _wait(page, lambda: page.locator('#page-scope.active').count() == 1,
                      'scope page')
                _wait(page, lambda: page.locator('#workspace-list tr').count() == 1,
                      'workspace list')
                page.locator('#ws-delete').click()
                _wait(page, lambda: page.locator('#workspace-delete-dialog').evaluate('el => el.open'),
                      'delete dialog open')
                assert 'Remove this connection shortcut only' in page.locator('#delete-description').inner_text()
                with page.expect_response(
                        lambda response: response.url.endswith('/api/action')
                        and response.request.method == 'POST') as response_info:
                    page.locator('#delete-confirm').click()
                response = response_info.value
                assert response.status == 400
                assert 'profile preferences must be an owned private file' in response.json().get('error', '')
                _wait(page, lambda: 'profile preferences' in (page.locator('#toast-text').text_content() or ''),
                      'delete failure toast')
                assert 'bad' in (page.locator('#toast').get_attribute('class') or '')
                assert page.locator('#workspace-delete-dialog').evaluate('el => el.open')
                assert 'external' in dashboard.sessions.profiles
                assert page.locator('#workspace-list tr').count() == 1
                assert 'external' in page.locator('#workspace-list').inner_text()
                assert hidden.is_dir()
                page.locator('#delete-cancel').click()
                _wait(page, lambda: not page.locator('#workspace-delete-dialog').evaluate('el => el.open'),
                      'delete dialog closed')
                assert not errors, errors
        finally:
            if hidden.is_dir():
                hidden.rmdir()
