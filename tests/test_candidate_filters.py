import asyncio
import csv
import json
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from warden.cli import parser
from warden.core import Controller, Job, Rejected, Scope, url_has_parameters
from warden.daemon import request, serve
from warden.tui import WardenApp
from warden.tui_profiles import load_profiles
from warden.workspaces import WorkspaceManager


def populated():
    controller = Controller(Scope(['lab.invalid']), True)
    for identity in ('a', 'b'):
        controller.jobs[identity] = Job(identity, 'katana', 'https://lab.invalid', [])
    for index, (kind, value) in enumerate([
        ('asset', 'lab.invalid'), ('endpoint', 'https://lab.invalid/plain'),
        ('endpoint', 'https://lab.invalid/search?q=one'),
        ('finding_candidate', 'https://lab.invalid/hit?q=one'),
        ('endpoint', 'https://lab.invalid/fragment#q=one'),
        ('endpoint', 'https://lab.invalid/search?id='),
        ('endpoint', 'https://lab.invalid/search?flag'),
        ('endpoint', 'https://lab.invalid/other?q=two'),
    ]):
        controller.candidates.append({'job': 'b' if index == 7 else 'a', 'tool': 'katana',
            'profile': 'unauth', 'kind': kind, 'value': value, 'raw': value,
            'verified': False, 'evidence': {}, 'anomalies': []})
    return controller


def test_filter_pagination_keeps_canonical_ids_and_does_not_change_snapshot(tmp_path):
    controller = populated()
    result = controller.candidates_view(1, 1, params_only=True, job='a')
    assert result['total'] == 4 and result['overall_total'] == 8
    assert result['rows'][0]['index'] == 3 and result['next_offset'] == 2 and result['has_more']
    assert controller.candidate_get(3)['value'] == result['rows'][0]['value']
    assert 'q=one' in controller.candidate_handoff(3)['request']
    assert [r['index'] for r in controller.candidates_view(params_only=True)['rows']] == [2, 3, 5, 6, 7]
    assert controller.candidates_view(kind='finding_candidate')['rows'][0]['index'] == 3
    assert controller.candidates_view(kind='asset', params_only=True)['total'] == 0
    controller.save(str(tmp_path / 'all.sqlite'))
    with sqlite3.connect(tmp_path / 'all.sqlite') as db:
        assert db.execute('SELECT COUNT(*) FROM candidates').fetchone()[0] == 8


@pytest.mark.parametrize('fmt', ['ndjson', 'csv', 'markdown', 'html'])
def test_explicit_filtered_export_contains_exact_slice(fmt, tmp_path):
    controller = populated()
    output = tmp_path / ('filtered.' + fmt)
    result = controller.export(str(output), fmt, params_only=True, job='a')
    assert result['candidates'] == 4 and len(controller.candidates) == 8
    content = output.read_text()
    assert '/plain' not in content and '/other' not in content
    assert '/hit?q=one' in content
    if fmt == 'ndjson':
        assert len([json.loads(line) for line in content.splitlines()]) == 4
    elif fmt == 'csv':
        with output.open() as stream:
            assert len(list(csv.DictReader(stream))) == 4
    elif fmt == 'html':
        assert content.startswith('<!doctype html>') and '<script' not in content
        assert 'Warden candidate report' in content and 'manual verification' in content
        assert content.count('https://lab.invalid/search?q=one') == 1
    with pytest.raises(Rejected, match='already exists'):
        controller.export(str(output), fmt, params_only=True)


def test_script_filter_selects_only_javascript_urls():
    controller = populated()
    for value in ('https://lab.invalid/app.js', 'https://lab.invalid/app.js?ver=2',
                  'https://lab.invalid/app.mjs?v=3', 'https://lab.invalid/lib/app.cjs',
                  'https://lab.invalid/_static/??a.js,b.css', 'https://lab.invalid/report.JSON'):
        controller.candidates.append({'job': 'a', 'tool': 'deep-crawler', 'profile': 'unauth',
            'kind': 'endpoint', 'value': value, 'raw': value, 'verified': False,
            'evidence': {}, 'anomalies': []})
    rows = controller.candidates_view(scripts=True)['rows']
    assert [row['value'] for row in rows] == ['https://lab.invalid/app.js',
                                              'https://lab.invalid/app.js?ver=2',
                                              'https://lab.invalid/app.mjs?v=3',
                                              'https://lab.invalid/lib/app.cjs']
    assert rows[0]['tool'] == 'deep-crawler'
    assert controller.candidates_view(scripts=True)['filters']['scripts'] is True
    with pytest.raises(Rejected):
        controller.candidates_view(scripts=1)


def test_parameter_url_predicate_covers_findings_and_fragments():
    assert url_has_parameters('https://lab.invalid/hit?q=one')
    assert url_has_parameters('https://lab.invalid/hit#/route?q=one')
    assert url_has_parameters('https://lab.invalid/search?id=')
    assert url_has_parameters('https://lab.invalid/search?flag')
    assert not url_has_parameters('https://lab.invalid/hit#q=one')
    assert not url_has_parameters('https://lab.invalid/search?')
    assert not url_has_parameters('not a URL?q=one')


def test_params_only_uses_the_original_value_when_normalization_drops_a_fragment():
    controller = populated()
    value = 'https://lab.invalid/#/route?q=one'
    controller.candidates.append({'job': 'a', 'tool': 'katana', 'profile': 'unauth',
        'kind': 'endpoint', 'value': value, 'raw': value, 'verified': False,
        'evidence': {}, 'anomalies': []}, normalized='https://lab.invalid/')
    rows = controller.candidates_view(params_only=True)['rows']
    assert [row['value'] for row in rows].count(value) == 1


def test_sarif_export_is_manual_verification_notes(tmp_path):
    controller = populated()
    controller.candidates[3]['verified'] = True
    output = tmp_path / 'filtered.sarif'
    result = controller.export(str(output), 'sarif', params_only=True, job='a')
    document = json.loads(output.read_text())
    assert result['format'] == 'sarif' and len(document['runs']) == 1
    run = document['runs'][0]
    assert document['version'] == '2.1.0' and run['tool']['driver']['name'] == 'Warden'
    assert len(run['results']) == 4
    assert {row['ruleId'] for row in run['results']} == {'warden/endpoint', 'warden/finding_candidate'}
    assert all(row['level'] == 'note' for row in run['results'])
    assert all('Manual verification is required' in row['message']['text']
               for row in run['results'])
    assert all(row['partialFingerprints']['wardenIdentity/v1']
               for row in run['results'])
    assert run['properties']['manual_verification_required'] is True
    assert run['properties']['filters']['job'] == 'a'


def test_html_export_escapes_candidate_values(tmp_path):
    controller = populated()
    controller.candidates.append({'job': 'a', 'tool': 'ffuf', 'profile': 'unauth',
        'kind': 'endpoint', 'value': 'https://lab.invalid/?q=<script>alert(1)</script>',
        'raw': 'x', 'verified': False, 'evidence': {}, 'anomalies': ['SSWLR']})
    output = tmp_path / 'report.html'
    controller.export(str(output), 'html')
    content = output.read_text()
    assert '<script>alert' not in content and '&lt;script&gt;alert' in content
    assert 'SSWLR' in content


@pytest.mark.parametrize('filters', [{'kind': []}, {'kind': 'bad'}, {'params_only': 1},
                                    {'params_only': None}, {'job': []}, {'job': 'missing'}])
def test_bad_filters_rejected_before_file_creation(filters, tmp_path):
    controller = populated()
    with pytest.raises(Rejected):
        controller.candidates_view(**filters)
    with pytest.raises(Rejected):
        controller.export(str(tmp_path / 'no-file'), 'ndjson', **filters)
    assert not (tmp_path / 'no-file').exists()


def test_cli_and_tui_filters_parse():
    args = parser().parse_args(['candidates', '--params-only', '--kind', 'endpoint', '--job', 'a'])
    assert args.params_only and args.kind == 'endpoint' and args.job == 'a'
    assert parser().parse_args(['export', '/tmp/out', 'ndjson', '--params-only']).params_only
    assert parser().parse_args(['export', '/tmp/out', 'sarif']).format == 'sarif'
    assert WardenApp._parse_command('candidates 1 params_only=true job=a') == {
        'cmd': 'candidates', 'offset': 1, 'limit': 100, 'params_only': True, 'job': 'a'}
    assert WardenApp._parse_command('export /tmp/out ndjson params_only=true')['params_only']
    with pytest.raises(ValueError):
        WardenApp._parse_command('candidates params_only=maybe')


def test_live_ipc_filters_and_filtered_export(tmp_path):
    async def scenario():
        controller = populated()
        scope = tmp_path / 'scope'
        scope.write_text('lab.invalid\n')
        socket = tmp_path / 'test.sock'
        with patch('warden.daemon.Controller', return_value=controller):
            server = asyncio.create_task(serve(socket, scope, True, 2, 5))
            try:
                for _ in range(100):
                    if socket.exists():
                        break
                    await asyncio.sleep(.01)
                result = await request(socket, {'cmd': 'candidates', 'params_only': True, 'offset': 1, 'limit': 1})
                assert result['ok'] and result['result']['rows'][0]['index'] == 3
                controller.runs['r'] = {'job_ids': ['a', 'b'], 'nodes': {}}
                result = await request(socket, {'cmd': 'run-results', 'run': 'r', 'params_only': True})
                assert result['ok'] and result['result']['total'] == 5
                assert any(row['kind'] == 'finding_candidate' for row in result['result']['rows'])
                output = tmp_path / 'out.ndjson'
                result = await request(socket, {'cmd': 'export', 'path': str(output),
                                               'format': 'ndjson', 'params_only': True, 'job': 'b'})
                assert result['ok'] and result['result']['candidates'] == 1
                assert json.loads(output.read_text())['job'] == 'b'
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
    asyncio.run(scenario())


def test_old_daemon_cannot_silently_export_unfiltered_data(tmp_path):
    async def scenario():
        with (patch('warden.daemon.request', new=AsyncMock(return_value={'ok': True, 'result': {}})),
              patch('asyncio.open_unix_connection', new=AsyncMock()) as connection):
            with pytest.raises(ConnectionError, match='updated daemon'):
                await request(Path('/unused.sock'), {'cmd': 'export', 'path': str(tmp_path / 'out'),
                                                    'format': 'ndjson', 'params_only': True})
            connection.assert_not_called()
        assert not (tmp_path / 'out').exists()
    asyncio.run(scenario())


def test_profile_file_resolves_distinct_named_sockets(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    manager = WorkspaceManager(tmp_path / 'managed')
    config = tmp_path / 'profiles.json'
    config.write_text(json.dumps({'recon': 'recon.sock', 'sqli': 'sqli.sock'}), encoding='utf-8-sig')
    with patch('warden.workspaces.WorkspaceManager', side_effect=AssertionError('default registry accessed')):
        profiles = load_profiles(tmp_path / 'recon.sock', config, manager=manager)
    assert list(profiles) == ['recon', 'sqli']
    assert profiles['sqli'] == tmp_path / 'sqli.sock'
    assert parser().parse_args(['tui', '--profiles', str(config)]).profiles == config
    config.write_text('{"one":"same.sock","two":"same.sock"}')
    with pytest.raises(Rejected):
        load_profiles(tmp_path / 'current.sock', config, manager=manager)
