"""End-to-end target flow: CLI target command, hard shutdown, TUI and web restore."""

import asyncio
import http.client
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from pathlib import Path

import psutil
import pytest

pytest.importorskip('textual')
from textual.widgets import DataTable

from warden.cli import main
from warden.daemon import request
from warden.targets import TargetManager, UnifiedWorkspaceManager, normalize_target
from warden.tui import WardenApp
from warden.tui_profiles import load_profiles
from warden.web import Dashboard


def setup_target_fixture(tmp_path, monkeypatch):
    # Keep the data root short so the target folder stays readable and the
    # daemon socket stays below the UNIX socket path limit.
    home = Path(tempfile.mkdtemp(prefix='wt-'))
    monkeypatch.setenv('XDG_DATA_HOME', str(home))
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    binary = bin_dir / 'warden-lab-target'
    binary.write_text('#!/bin/sh\necho lab.invalid\n')
    binary.chmod(0o700)
    plugin_root = tmp_path / 'plugins'
    plugin_root.mkdir(mode=0o700)
    (plugin_root / 'target_fixture.py').write_text(
        'from warden.adapters.spec import ToolSpec, plain_line\n'
        'SPECS=(ToolSpec("target-fixture","warden-lab-target",'
        'lambda t,o,c: ["warden-lab-target"],plain_line),)\n')
    monkeypatch.setenv('PATH', str(bin_dir) + os.pathsep + os.environ['PATH'])
    monkeypatch.setenv('WARDEN_PLUGINS', str(plugin_root))

    # The full deep-recon pipeline needs many installed tools. Use one local
    # fixture stage so the test exercises the real CLI, daemon and storage path.
    def pipeline(target):
        return {'version': 1, 'name': 'deep-recon-2026', 'target': normalize_target(target),
                'max_targets': 0, 'timeout': 60,
                'nodes': [{'id': 'seed', 'tool': 'target-fixture', 'input': 'target',
                           'output': 'asset', 'options': {}}]}

    monkeypatch.setattr('warden.targets.target_recon_pipeline', pipeline)
    monkeypatch.setattr('warden.targets.target_pipeline',
                        lambda target, workflow='deep-recon-2026', **kwargs: pipeline(target))
    return home, home / 'warden' / 'targets'


async def wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = await predicate()
        if last:
            return last
        await asyncio.sleep(.1)
    raise AssertionError(f'condition did not arrive; last={last!r}')


def kill_target_daemon(target_root):
    manifest = target_root / 'lab.invalid' / 'target.json'
    record = json.loads(manifest.read_text())
    pid = record['pid']
    assert type(pid) is int and pid > 0
    os.killpg(pid, signal.SIGKILL)
    for _ in range(250):
        # A real host shutdown removes the process completely. Reap our own
        # test child so a zombie PID cannot look alive to the checkpoint lease.
        try:
            reaped, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            reaped = pid
        if reaped == pid and not psutil.pid_exists(pid):
            break
        time.sleep(.02)
    else:
        raise AssertionError('killed target daemon did not exit')
    # The manifest is stale on purpose: a host shutdown does not run Warden.
    assert json.loads(manifest.read_text())['state'] == 'running'


async def tui_restore_scenario(socket, target_root):
    manager = UnifiedWorkspaceManager()
    profiles = load_profiles(socket, manager=manager)
    assert profiles['lab.invalid'] == socket
    app = WardenApp(socket, profiles, workspace_manager=manager)
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        reply = await request(socket, {'cmd': 'status'})
        assert reply['ok'] and reply['result']['candidates'] >= 1
        assert manager._owned(manager.records()['lab.invalid']) is not None
        await app.refresh_view()
        await app._refresh_workspaces()
        await pilot.pause()
        table = app.query_one('#workspaces', DataTable)
        rows = [' '.join(str(cell) for cell in table.get_row_at(index))
                for index in range(table.row_count)]
        assert any('lab.invalid' in row and 'running' in row for row in rows), rows
    archives = list((target_root / 'lab.invalid' / 'data' / 'warden' / 'results' / 'archive')
                    .glob('*.sqlite'))
    assert archives


async def web_restore_scenario(socket, target_root):
    manager = UnifiedWorkspaceManager()
    dashboard = Dashboard(socket, workspace_manager=manager,
                          profiles={'lab.invalid': socket}).start()
    try:
        assert not dashboard.target_restore_error
        assert any(row.get('name') == 'lab.invalid' and row.get('state') == 'running'
                   for row in dashboard.target_restore), dashboard.target_restore

        def fetch_workspaces():
            connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=10)
            connection.request('GET', '/api/workspaces',
                               headers={'X-Warden-Token': dashboard.token})
            response = connection.getresponse()
            body = json.loads(response.read())
            connection.close()
            return response.status, body

        status, body = await asyncio.to_thread(fetch_workspaces)
        assert status == 200, body
        row = next(row for row in body['profiles'] if row['name'] == 'lab.invalid')
        assert row['managed'] is True and row['state'] == 'running'
        assert row['candidates'] >= 1
        reply = await request(socket, {'cmd': 'status'})
        assert reply['ok'] and reply['result']['candidates'] >= 1
        archives = list((target_root / 'lab.invalid' / 'data' / 'warden' / 'results' / 'archive')
                        .glob('*.sqlite'))
        assert archives
    finally:
        try:
            record = manager.targets.records().get('lab.invalid')
            if record is not None and manager._owned(record) is not None:
                await asyncio.to_thread(dashboard.call, manager.stop('lab.invalid', discard=True), 120)
        except (OSError, ValueError):
            pass
        finally:
            dashboard.stop()


def test_web_target_new_creates_folder_blocks_duplicate_and_lists_database(tmp_path, monkeypatch):
    home, target_root = setup_target_fixture(tmp_path, monkeypatch)
    manager = UnifiedWorkspaceManager()
    try:
        async def make_console():
            return await manager.create('console', [], True, auto_setup=False, startup_timeout=30)

        console = asyncio.run(make_console())
        console_socket = Path(console['socket'])
        dashboard = Dashboard(console_socket, workspace_manager=manager,
                              profiles={'console': console_socket}).start()
        token = dashboard.token

        def post(payload, with_token):
            connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=60)
            connection.request('POST', '/api/action', json.dumps(payload),
                               headers={'Content-Type': 'application/json',
                                        'X-Warden-Token': with_token})
            response = connection.getresponse()
            body = json.loads(response.read())
            connection.close()
            return response.status, body

        def get(path, with_token):
            connection = http.client.HTTPConnection('127.0.0.1', dashboard.port, timeout=30)
            connection.request('GET', path, headers={'X-Warden-Token': with_token})
            response = connection.getresponse()
            body = json.loads(response.read())
            connection.close()
            return response.status, body

        try:
            payload = {'action': 'target-new', 'target': 'lab.invalid',
                       'workflow': 'deep-recon-2026', 'rotate_ip': False,
                       'auto_setup': False, 'switch': True, 'rescan': False,
                       'limits': {'parallel': 2, 'host_parallel': 2, 'rate_cap': 5,
                                  'host_rate_cap': 5, 'max_candidates': 1000,
                                  'max_output_lines': 1000}}
            status, body = post(payload, token)
            assert status == 200, body
            token = body.get('session_token') or token
            result = body['result']
            target_socket = Path(result['socket'])
            directory = target_root / 'lab.invalid'
            assert result['target'] == 'lab.invalid' and result['workflow'] == 'deep-recon-2026'
            assert Path(result['directory']) == directory
            assert (directory / 'target.json').is_file() and (directory / 'scope.txt').is_file()
            run_id = result['run']['id']
            stored = json.loads((directory / 'target.json').read_text())
            assert stored['workflow'] == 'deep-recon-2026'
            assert stored['last_scan']['run'] == run_id and stored['last_scan']['workflow'] == 'deep-recon-2026'

            async def finished():
                reply = await request(target_socket, {'cmd': 'run-get', 'run': run_id})
                info = await request(target_socket, {'cmd': 'status'})
                result = reply.get('result') or {}
                return (reply.get('ok') and result.get('state') == 'succeeded'
                        and (info.get('result') or {}).get('candidates', 0) >= 1)

            assert asyncio.run(wait_for(finished, 30)), 'web target pipeline did not finish'
            time.sleep(5.2)  # let the console watcher persist the terminal state
            stored = json.loads((directory / 'target.json').read_text())
            assert stored['last_scan']['state'] == 'succeeded'
            assert Path(result['storage']['results_db']).is_file()
            assert Path(result['storage']['candidates_db']).is_file()

            status, body = post(payload, token)
            assert status == 400 and 'already scanned' in body['error'], body

            status, body = get('/api/targets', token)
            assert status == 200, body
            row = next(item for item in body['targets'] if item['target'] == 'lab.invalid')
            assert row['workflow'] == 'deep-recon-2026' and row['candidates'] >= 1
            assert Path(row['candidates_db']).is_file() and Path(row['results_db']).is_file()

            status, body = get('/api/workspaces', token)
            assert status == 200, body
            profile = next(item for item in body['profiles'] if item['name'] == 'lab.invalid')
            assert profile['kind'] == 'target' and profile['workflow'] == 'deep-recon-2026'
            assert profile['storage']['results_db'] == row['results_db']
            assert profile['candidates'] >= 1
        finally:
            dashboard.stop()
    finally:
        async def cleanup():
            # A fresh manager has no subprocess objects tied to the console's
            # closed event loop; it stops each daemon by PID and socket.
            fresh = UnifiedWorkspaceManager()
            for name in list(fresh.records()):
                try:
                    record = fresh.records()[name]
                    if fresh._owned(record) is not None:
                        await fresh.stop(name, discard=True)
                except (OSError, ValueError):
                    pass

        try:
            asyncio.run(cleanup())
        except (OSError, ValueError):
            pass
        shutil.rmtree(home, ignore_errors=True)


def test_warden_target_then_tui_and_web_restore_after_hard_shutdown(tmp_path, monkeypatch, capsys):
    home, target_root = setup_target_fixture(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(sys, 'argv', ['warden', 'target', 'lab.invalid', '--authorized',
                                          '--no-auto-setup', '--startup-timeout', '30'])
        main()
        output = json.loads(capsys.readouterr().out)
        storage = output['storage']
        socket = Path(storage['socket'])
        directory = Path(output['directory'])
        assert directory == target_root / 'lab.invalid'
        assert socket == directory / 'run' / 'warden.sock'
        assert output['target'] == 'lab.invalid'
        run_id = output['run']['id']
        assert storage['last_scan']['run'] == run_id
        manifest = directory / 'target.json'
        stored = json.loads(manifest.read_text())
        assert stored['name'] == 'lab.invalid' and stored['kind'] == 'target'
        assert stored['persistent_session'] is True and stored['last_scan']['run'] == run_id
        assert (directory / 'scope.txt').read_text() == 'lab.invalid\n*.lab.invalid\n'

        async def target_ready():
            run = await request(socket, {'cmd': 'run-get', 'run': run_id})
            status = await request(socket, {'cmd': 'status'})
            info = status.get('result') or {}
            state = (run.get('result') or {}).get('state')
            return (run.get('ok') and state in {'succeeded', 'empty', 'failed'}
                    and info.get('candidates', 0) >= 1
                    and Path(storage['results_db']).is_file()
                    and (info.get('results_db') or {}).get('saves', 0) >= 1)

        assert asyncio.run(wait_for(target_ready, 15))
        run = asyncio.run(request(socket, {'cmd': 'run-get', 'run': run_id}))
        assert run['result']['state'] == 'succeeded', run
        assert (directory / 'run' / 'candidates.sqlite').is_file()
        assert Path(storage['results_db']).is_file()

        # Hard shutdown: the record still claims running until a client restores it.
        kill_target_daemon(target_root)
        asyncio.run(tui_restore_scenario(socket, target_root))
        status = asyncio.run(request(socket, {'cmd': 'status'}))
        assert status['ok'] and status['result']['candidates'] >= 1
        assert status['result']['persistent_session'] is True

        # Simulate another host shutdown, then start the web console on the folder.
        kill_target_daemon(target_root)
        asyncio.run(web_restore_scenario(socket, target_root))
    finally:
        manager = TargetManager()
        try:
            for name in list(manager.records()):
                record = manager.records()[name]
                if manager._owned(record) is not None:
                    asyncio.run(manager.stop(name, discard=True))
        except (OSError, ValueError):
            pass
        shutil.rmtree(home, ignore_errors=True)
