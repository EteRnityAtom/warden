"""Persistent per-target folders: discovery, restart safety and CLI wiring."""

import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from warden.capacity import workspace_limits
from warden.cli import main, parser
from warden.core import Rejected
from warden.daemon import request
from warden.targets import (
    UnifiedWorkspaceManager,
    TargetManager,
    normalize_target,
    ensure_rotator_ready,
    target_folder_key,
    target_pipeline,
    target_recon_pipeline,
    target_scope_lines,
)
from warden.tui_profiles import load_profiles


def test_target_normalization_scope_and_folder_keys():
    assert normalize_target(' Apple.COM. ') == 'apple.com'
    assert normalize_target('https://Lab.Invalid/') == 'lab.invalid'
    assert normalize_target('http://192.0.2.10/') == '192.0.2.10'
    assert normalize_target('2001:0db8::1') == '2001:db8::1'
    assert target_scope_lines('apple.com') == ['apple.com', '*.apple.com']
    assert target_scope_lines('192.0.2.10') == ['192.0.2.10']
    assert target_scope_lines('2001:db8::1') == ['2001:db8::1']

    root = Path('/home/user/.local/share/warden/targets')
    assert target_folder_key('apple.com', root) == 'apple.com'
    assert target_folder_key('192.0.2.10', root) == '192.0.2.10'
    long_name = 'a' * 60 + '.example.com'
    long_key = target_folder_key(long_name, root)
    assert long_key != long_name and len(long_key) <= 59
    assert len(os.fsencode(root / long_key / 'run' / 'warden.sock')) <= 107
    ipv6_key = target_folder_key('2001:db8::1', root)
    assert ':' not in ipv6_key and ipv6_key != '2001:db8::1'
    assert len(os.fsencode(root / ipv6_key / 'run' / 'warden.sock')) <= 107

    for bad in ('', 'https://apple.com/path', 'https://apple.com/?q=1', 'apple.com:443',
                '*.apple.com', '../apple.com', 'http://user:pass@apple.com/',
                'apple..com', '-apple.com', 'apple com', 'http://apple.com:8443/'):
        with pytest.raises(Rejected):
            normalize_target(bad)

    spec = target_recon_pipeline('https://Apple.com/')
    tools = {node['tool'] for node in spec['nodes']}
    assert spec['target'] == 'apple.com' and spec['name'] == 'deep-recon-2026'
    assert 'subfinder' in tools and 'httpx' in tools
    assert not {'sqlmap', 'ghauri', 'dalfox', 'commix', 'nuclei'} & tools
    for node in spec['nodes']:
        options = node.get('options') or {}
        if node['tool'] == 'naabu':
            assert options.get('rate') == 100000
        elif type(options.get('rate')) is int:
            assert 1 <= options['rate'] <= 100000

    quick = target_pipeline('apple.com', 'quick-urls-inject', rotate_ip=True)
    assert quick['name'] == 'quick-urls-inject' and quick['rotate_ip'] is True
    assert {node['tool'] for node in quick['nodes']} != tools
    with pytest.raises(Rejected, match='parameterized URL'):
        target_pipeline('apple.com', 'exploitation-only')
    with pytest.raises(Rejected, match='unknown workflow'):
        target_pipeline('apple.com', 'no-such-workflow')


def test_moved_target_folder_rebases_metadata_paths(tmp_path):
    old_parent = tmp_path / 'old'
    old_root = old_parent / 'targets'
    manager = TargetManager(old_root)
    directory = manager._directory('apple.com')
    manager._private(manager.root)
    manager._private(directory)
    manager._private(directory / 'run')
    content = 'apple.com\n*.apple.com\n'
    scope = directory / 'scope.txt'
    scope.write_text(content)
    scope.chmod(0o600)
    record = manager._augment_record({
        'name': 'apple.com', 'directory': str(directory), 'scope': str(scope),
        'target_file': str(directory / 'target.json'),
        'socket': str(directory / 'run/warden.sock'), 'data': str(directory / 'data'),
        'log': str(directory / 'daemon.log'),
        'scope_sha256': hashlib.sha256(content.encode()).hexdigest(),
        'auto_setup': False, 'pid': None, 'state': 'stopped', 'error': '',
        'limits': workspace_limits(None), 'enforce_scope': True})
    manager._write_metadata(directory, record)
    new_parent = tmp_path / 'new'
    old_parent.rename(new_parent)
    moved = TargetManager(new_parent / 'targets')
    loaded = moved.records()['apple.com']
    expected = str(new_parent / 'targets' / directory.name)
    assert loaded['directory'] == expected
    assert loaded['scope'] == expected + '/scope.txt'
    assert loaded['target_file'] == expected + '/target.json'
    assert loaded['socket'] == expected + '/run/warden.sock'
    assert loaded['data'] == expected + '/data'
    assert loaded['log'] == expected + '/daemon.log'
    saved = json.loads((moved.root / directory.name / 'target.json').read_text())
    assert saved['directory'] == expected
    assert (moved.root / directory.name / 'target.json').stat().st_mode & 0o077 == 0


def test_target_names_cannot_escape_the_root_and_bad_folders_are_refused(tmp_path):
    manager = TargetManager(tmp_path / 'targets')
    with pytest.raises(Rejected):
        manager._directory('../escape')
    with pytest.raises(Rejected):
        manager._directory('apple.com/../../outside')
    assert manager.records() == {}

    manager._private(manager.root)
    outside = tmp_path / 'outside'
    manager._private(outside)
    (outside / 'target.json').write_text('{}')
    (manager.root / 'evil.com').symlink_to(outside, target_is_directory=True)
    with pytest.raises(Rejected, match='symlink'):
        manager.records()
    (manager.root / 'evil.com').unlink()

    directory = manager._directory('apple.com')
    manager._private(directory)
    manager._private(directory / 'run')
    (outside / 'target.json').write_text(json.dumps({'name': 'apple.com'}))
    (directory / 'target.json').symlink_to(outside / 'target.json')
    with pytest.raises(Rejected, match='metadata'):
        manager.records()


async def cleanup(manager):
    for record in manager.records().values():
        await manager._terminate(record)


def test_real_target_folder_persists_data_and_rediscovers_after_restart(tmp_path, monkeypatch):
    async def scenario():
        xdg = tmp_path / 'data'
        monkeypatch.setenv('XDG_DATA_HOME', str(xdg))
        fixture_dir = tmp_path / 'bin'
        fixture_dir.mkdir()
        binary = fixture_dir / 'warden-lab-fixture'
        binary.write_text('#!/bin/sh\necho lab.invalid\n')
        binary.chmod(0o700)
        plugin_root = tmp_path / 'plugins'
        plugin_root.mkdir(mode=0o700)
        (plugin_root / 'fixture.py').write_text(
            'from warden.adapters.spec import ToolSpec, plain_line\n'
            'SPECS=(ToolSpec("fixture-recon","warden-lab-fixture",'
            'lambda t,o,c: ["warden-lab-fixture"],plain_line),)\n')
        monkeypatch.setenv('PATH', str(fixture_dir) + os.pathsep + os.environ['PATH'])
        monkeypatch.setenv('WARDEN_PLUGINS', str(plugin_root))

        root = tmp_path / 'targets'
        manager = TargetManager(root)
        try:
            with pytest.raises(Rejected, match='authorized'):
                await manager.ensure('lab.invalid', authorized=False, auto_setup=False,
                                     startup_timeout=30)
            assert not root.exists()

            record = await manager.ensure('https://Lab.Invalid/', authorized=True,
                                          auto_setup=False, startup_timeout=30)
            directory = root / 'lab.invalid'
            assert record['name'] == 'lab.invalid'
            assert Path(record['directory']) == directory
            assert directory.stat().st_mode & 0o077 == 0
            assert (directory / 'scope.txt').read_text() == 'lab.invalid\n*.lab.invalid\n'
            assert '--persistent-session' in record['command']
            metadata = directory / 'target.json'
            assert metadata.stat().st_mode & 0o077 == 0
            stored = json.loads(metadata.read_text())
            assert stored['name'] == 'lab.invalid' and stored['kind'] == 'target'
            assert stored['persistent_session'] is True and stored['enforce_scope'] is True

            socket = Path(record['socket'])
            reply = await request(socket, {'cmd': 'run', 'tool': 'fixture-recon',
                                           'target': 'lab.invalid', 'options': {}})
            assert reply['ok'], reply
            for _ in range(300):
                jobs = (await request(socket, {'cmd': 'jobs'}))['result']
                if jobs and jobs[0]['state'] == 'succeeded':
                    break
                await asyncio.sleep(.025)
            assert jobs and jobs[0]['state'] == 'succeeded'
            status = (await manager.status('lab.invalid'))['status']
            assert status['candidates'] == 1 and status['persistent_session'] is True
            await manager.record_scan('lab.invalid', run='run-1')
            found = await manager.list_targets()
            assert len(found) == 1
            row = found[0]
            assert row['target'] == 'lab.invalid' and row['state'] == 'running'
            assert Path(row['candidates_db']) == directory / 'run' / 'candidates.sqlite'
            assert Path(row['results_db']) == directory / 'data' / 'warden' / 'results' / 'current.sqlite'
            assert Path(row['checkpoints_db']) == directory / 'data' / 'warden' / 'resume' / 'checkpoints.sqlite'
            assert row['last_scan']['run'] == 'run-1' and row['candidates'] >= 1

            await manager.stop('lab.invalid', discard=True)
            assert not manager._owned(manager.records()['lab.invalid'])
            current_results = directory / 'data' / 'warden' / 'results' / 'current.sqlite'
            assert (directory / 'run' / 'candidates.sqlite').is_file()
            assert current_results.is_file()

            # A fresh manager starts from disk, discovers the folder and sees
            # the stored data and previous scan record.
            rediscovered = TargetManager(root)
            assert list(rediscovered.records()) == ['lab.invalid']
            details = await rediscovered.status('lab.invalid')
            assert details['state'] == 'stopped'
            assert details['record']['last_scan']['run'] == 'run-1'

            restarted = await rediscovered.ensure('lab.invalid', authorized=True,
                                                  auto_setup=False, startup_timeout=30)
            assert Path(restarted['directory']) == directory
            assert '--persistent-session' in restarted['command']
            status = (await rediscovered.status('lab.invalid'))['status']
            assert status['candidates'] == 1
            archives = list((directory / 'data' / 'warden' / 'results' / 'archive').glob('*.sqlite'))
            assert archives, 'previous result database must be archived inside the target folder'
            assert Path(archives[0]).parent == directory / 'data' / 'warden' / 'results' / 'archive'
            await rediscovered.stop('lab.invalid', discard=True)
        finally:
            await cleanup(manager)
    asyncio.run(scenario())


def test_target_daemon_ignores_inherited_warden_home(tmp_path, monkeypatch):
    async def scenario():
        monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
        main_home = tmp_path / 'main-home'
        main_home.mkdir()
        monkeypatch.setenv('WARDEN_HOME', str(main_home))
        manager = TargetManager(tmp_path / 'targets')
        try:
            record = await manager.ensure('lab.invalid', authorized=True,
                                          auto_setup=False, startup_timeout=30)
            directory = Path(record['directory'])
            assert (directory / 'data' / 'warden' / 'resume' / 'checkpoints.sqlite').is_file()
            assert not (main_home / 'resume' / 'checkpoints.sqlite').exists()
            await manager.stop('lab.invalid', discard=True)
        finally:
            await cleanup(manager)
    asyncio.run(scenario())


def test_unified_manager_discovers_stopped_target_for_profiles_and_list(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    root = tmp_path / 'targets'
    target_root = TargetManager(root)
    target_root._private(root)
    directory = target_root._directory('lab.io')
    target_root._private(directory)
    target_root._private(directory / 'run')
    content = 'lab.io\n*.lab.io\n'
    (directory / 'scope.txt').write_text(content)
    record = {
        'kind': 'target', 'name': 'lab.io',
        'directory': str(directory), 'scope': str(directory / 'scope.txt'),
        'socket': str(directory / 'run' / 'warden.sock'),
        'data': str(directory / 'data'), 'log': str(directory / 'daemon.log'),
        'scope_sha256': hashlib.sha256(content.encode()).hexdigest(),
        'auto_setup': False, 'pid': None, 'state': 'stopped', 'error': '',
        'limits': workspace_limits(None), 'enforce_scope': True, 'persistent_session': True,
        'last_scan': None,
    }
    target_root._store(record)

    unified = UnifiedWorkspaceManager(tmp_path / 'workspaces', root)
    assert list(unified.records()) == ['lab.io']
    rows = asyncio.run(target_root.list_targets())
    assert len(rows) == 1 and rows[0]['state'] == 'stopped'
    assert rows[0]['target_file'] == str(directory / 'target.json')
    assert rows[0]['candidates'] == 0
    assert rows[0]['results_db'] == str(directory / 'data/warden/results/current.sqlite')

    config = tmp_path / 'profiles.json'
    config.write_text('{}')
    socket = tmp_path / 'run' / 'warden.sock'
    profiles = load_profiles(socket, config, manager=unified)
    assert profiles['lab.io'] == directory / 'run' / 'warden.sock'
    assert profiles['current'] == socket.resolve()

    revision = unified.revision(unified.records()['lab.io'])
    deleted = asyncio.run(unified.delete('lab.io', expected_revision=revision))
    assert deleted['deleted'] is True and deleted['files_retained'] is True
    assert Path(deleted['archive']).parent == root / '.deleted'
    assert Path(deleted['archive'], 'target.json').is_file()
    assert not directory.exists() and root.exists() and manager_records(root) == []


def manager_records(root):
    return list(TargetManager(root).records())


def test_cli_target_requires_authorization_and_wires_deep_recon(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setattr(sys, 'argv', ['warden', 'target', 'apple.com'])
    with pytest.raises(SystemExit) as error:
        main()
    assert 'authorized' in str(error.value).lower()
    assert not (tmp_path / 'data' / 'warden' / 'targets').exists()

    captured = {}
    record = {'name': 'apple.com',
              'directory': str(tmp_path / 'targets' / 'apple.com'),
              'scope': str(tmp_path / 'targets' / 'apple.com' / 'scope.txt'),
              'socket': str(tmp_path / 'targets' / 'apple.com' / 'run' / 'warden.sock'),
              'data': str(tmp_path / 'targets' / 'apple.com' / 'data'),
              'log': str(tmp_path / 'targets' / 'apple.com' / 'daemon.log'),
              'persistent_session': True, 'last_scan': None}

    class FakeManager:
        def __init__(self):
            pass

        async def ensure(self, name, **kwargs):
            captured['ensure'] = (name, kwargs)
            return record

        async def record_scan(self, name, **kwargs):
            captured['scan'] = (name, kwargs)
            return {**record, 'last_scan': {'run': kwargs.get('run'), 'submitted_at': 1.0}}

    async def fake_request(socket, data):
        captured['request'] = (socket, data)
        return {'ok': True, 'result': {'id': 'run-1', 'warnings': []}}

    monkeypatch.setattr('warden.targets.TargetManager', FakeManager)
    monkeypatch.setattr('warden.cli.request', fake_request)
    monkeypatch.setattr(sys, 'argv', ['warden', 'target', 'https://Apple.com/', '--authorized',
                                      '--no-auto-setup', '--startup-timeout', '30'])
    main()
    output = json.loads(capsys.readouterr().out)
    assert output['target'] == 'apple.com' and output['run']['id'] == 'run-1'
    name, kwargs = captured['ensure']
    assert name == 'apple.com' and kwargs['authorized'] is True
    assert kwargs['auto_setup'] is False and kwargs['startup_timeout'] == 30
    socket, data = captured['request']
    assert socket == Path(record['socket']) and data['cmd'] == 'run-pipeline'
    spec = data['spec']
    assert spec['target'] == 'apple.com' and spec['name'] == 'deep-recon-2026'
    tools = {node['tool'] for node in spec['nodes']}
    assert 'subfinder' in tools and 'httpx' in tools
    assert not {'sqlmap', 'ghauri', 'dalfox', 'commix', 'nuclei'} & tools
    assert captured['scan'] == ('apple.com', {'run': 'run-1', 'workflow': 'deep-recon-2026'})

    # --rotate-ip must start and wait for the target daemon's rotator before
    # submitting the strict-rotation pipeline.
    async def fake_ensure_rotator(socket):
        captured['rotator'] = socket
        return {'gateway_ready': True}

    monkeypatch.setattr('warden.targets.ensure_rotator_ready', fake_ensure_rotator)
    monkeypatch.setattr(sys, 'argv', ['warden', 'target', 'https://Apple.com/', '--authorized',
                                      '--no-auto-setup', '--startup-timeout', '30', '--rotate-ip'])
    main()
    capsys.readouterr()
    assert captured['rotator'] == Path(record['socket'])
    _, rotate_data = captured['request']
    assert rotate_data['spec']['rotate_ip'] is True

    class FakeListManager:
        def __init__(self):
            pass

        async def list_targets(self):
            return [{'target': 'apple.com', 'state': 'running',
                     'directory': record['directory']}]

        async def reconcile(self):
            return []

    monkeypatch.setattr('warden.targets.TargetManager', FakeListManager)
    monkeypatch.setattr(sys, 'argv', ['warden', 'targets'])
    main()
    listed = json.loads(capsys.readouterr().out)
    assert listed['targets'][0]['target'] == 'apple.com'

    args = parser().parse_args(['daemon', '--persistent-session'])
    assert args.persistent_session is True


def test_ensure_rotator_ready_starts_gateway_and_reports_failures(monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr('warden.targets.asyncio.sleep', no_sleep)

    async def ready_now():
        calls = []

        async def fake_request(socket, payload):
            calls.append(payload['cmd'])
            return {'ok': True, 'result': {'running': True, 'gateway_ready': True, 'proxy': 'http://127.0.0.1:1'}}

        monkeypatch.setattr('warden.daemon.request', fake_request)
        view = await ensure_rotator_ready(Path('/tmp/ready.sock'), timeout=1)
        assert view['gateway_ready'] is True and calls == ['iprotator']

    async def start_then_poll():
        calls = []
        views = iter([
            {'running': False, 'gateway_ready': False, 'state': 'stopped'},
            {'running': True, 'gateway_ready': False, 'state': 'starting'},
            {'running': True, 'gateway_ready': True, 'state': 'running', 'proxy': 'http://127.0.0.1:2'},
        ])

        async def fake_request(socket, payload):
            calls.append(payload['cmd'])
            if payload['cmd'] == 'iprotator-start':
                return {'ok': True, 'result': {'state': 'starting'}}
            return {'ok': True, 'result': next(views)}

        monkeypatch.setattr('warden.daemon.request', fake_request)
        view = await ensure_rotator_ready(Path('/tmp/start.sock'), timeout=1)
        assert view['proxy'] == 'http://127.0.0.1:2'
        assert calls == ['iprotator', 'iprotator-start', 'iprotator', 'iprotator']

    async def start_error():
        async def fake_request(socket, payload):
            if payload['cmd'] == 'iprotator':
                return {'ok': True, 'result': {'running': False, 'gateway_ready': False}}
            return {'ok': False, 'error': 'no proxy sources configured'}

        monkeypatch.setattr('warden.daemon.request', fake_request)
        with pytest.raises(Rejected, match='no proxy sources configured'):
            await ensure_rotator_ready(Path('/tmp/error.sock'), timeout=1)

    async def failed_view():
        views = iter([
            {'running': False, 'gateway_ready': False},
            {'running': False, 'gateway_ready': False, 'state': 'failed', 'last_error': 'mubeng exited'},
        ])

        async def fake_request(socket, payload):
            if payload['cmd'] == 'iprotator-start':
                return {'ok': True, 'result': {'state': 'starting'}}
            return {'ok': True, 'result': next(views)}

        monkeypatch.setattr('warden.daemon.request', fake_request)
        with pytest.raises(Rejected, match='mubeng exited'):
            await ensure_rotator_ready(Path('/tmp/failed.sock'), timeout=1)

    asyncio.run(ready_now())
    asyncio.run(start_then_poll())
    asyncio.run(start_error())
    asyncio.run(failed_view())
