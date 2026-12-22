import asyncio
import hashlib
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from test_tui_selection import ConsoleDaemon, point_at
from textual.widgets import Button, Checkbox, Input, TextArea

from warden.capacity import workspace_limits
from warden.core import Rejected
from warden.daemon import request
from warden.tui import WardenApp
from warden.tui_dialogs import NewWorkspaceDialog, StopWorkspaceDialog
from warden.workspaces import WorkspaceManager


async def cleanup(manager):
    for record in manager.records().values():
        await manager._terminate(record)


def test_real_daemon_create_restart_persist_and_optional_scope():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='ww-') as directory:
            manager = WorkspaceManager(Path(directory))
            try:
                record = await manager.create('recon', [], False, False, 30)
                info = await manager.status('recon')
                assert info['state'] == 'running'
                assert info['status']['workspace_id'] == record['identity']
                assert info['status']['jobs'] == info['status']['candidates'] == 0
                assert info['status']['native_mode'] and not info['status']['scope_enforced']
                for filename in ('scope', 'log'):
                    assert Path(record[filename]).stat().st_mode & 0o077 == 0
                assert (Path(directory) / 'registry.json').stat().st_mode & 0o077 == 0
                second = WorkspaceManager(Path(directory))
                assert (await second.status('recon'))['state'] == 'running'
                with pytest.raises(Rejected, match='already'):
                    await second.start('recon', 30)
                with pytest.raises(Rejected, match='restarted'):
                    await second.stop('recon', expected_identity='stale')
                assert (await second.status('recon'))['state'] == 'running'
                await second.stop('recon', expected_identity=record['identity'])
                assert (await manager.status('recon'))['state'] == 'stopped'
                restarted = await manager.start('recon', 30)
                assert restarted['identity'] != record['identity']
                await manager.stop('recon')
                Path(record['scope']).write_text('different.invalid\n')
                changed = await manager.start('recon', 30)
                assert changed['scope_sha256'] != record['scope_sha256']
                assert manager._owned(manager.records()['recon'])
            finally:
                await cleanup(manager)
    asyncio.run(scenario())


def test_moved_root_rebases_workspace_registry_paths(tmp_path):
    old_root = tmp_path / 'old' / 'workspaces'
    old_root.mkdir(parents=True, mode=0o700)
    old_root.chmod(0o700)
    manager = WorkspaceManager(old_root)
    directory = manager._directory('recon')
    directory.mkdir(mode=0o700)
    content = 'lab.invalid\n'
    scope = directory / 'scope.txt'
    scope.write_text(content)
    scope.chmod(0o600)
    record = {'name': 'recon', 'directory': str(directory), 'scope': str(scope),
              'socket': str(directory / 'run/warden.sock'), 'data': str(directory / 'data'),
              'log': str(directory / 'daemon.log'),
              'scope_sha256': hashlib.sha256(content.encode()).hexdigest(),
              'auto_setup': False, 'pid': None, 'state': 'stopped', 'error': '',
              'limits': workspace_limits(None), 'enforce_scope': False}
    registry = old_root / 'registry.json'
    registry.write_text(json.dumps({'recon': record}))
    registry.chmod(0o600)
    new_parent = tmp_path / 'new'
    new_parent.mkdir(mode=0o700)
    os.rename(tmp_path / 'old', new_parent / 'moved')
    new_root = new_parent / 'moved' / 'workspaces'
    moved = WorkspaceManager(new_root)
    loaded = moved.records()['recon']
    expected = str(new_root / directory.name)
    assert loaded['directory'] == expected
    assert loaded['scope'] == expected + '/scope.txt'
    assert loaded['socket'] == expected + '/run/warden.sock'
    assert loaded['data'] == expected + '/data'
    assert loaded['log'] == expected + '/daemon.log'
    saved = json.loads((new_root / 'registry.json').read_text())
    assert saved['recon']['directory'] == expected
    assert (new_root / 'registry.json').stat().st_mode & 0o077 == 0


def test_real_workspace_unsaved_state_requires_choice_and_failed_save_retains_data():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='ww-') as directory:
            manager = WorkspaceManager(Path(directory) / 'workspaces')
            binary = Path(directory) / 'warden-lab-fixture'
            binary.write_text('#!/bin/sh\necho lab.invalid\n')
            binary.chmod(0o700)
            plugin_root = Path(directory) / 'plugins'
            plugin_root.mkdir(mode=0o700)
            (plugin_root / 'fixture.py').write_text(
                'from warden.adapters.spec import ToolSpec, plain_line\n'
                'SPECS=(ToolSpec("fixture-recon","warden-lab-fixture",'
                'lambda t,o,c: ["warden-lab-fixture"],plain_line),)\n')
            try:
                with patch.dict(os.environ, {'PATH': directory + os.pathsep + os.environ['PATH'], 'WARDEN_PLUGINS': str(plugin_root)}):
                    record = await manager.create('recon', ['lab.invalid'], True, False, 30)
                socket = Path(record['socket'])
                reply = await request(socket, {'cmd': 'run', 'tool': 'fixture-recon', 'target': 'lab.invalid', 'options': {}})
                assert reply['ok'], reply
                for _ in range(200):
                    jobs = (await request(socket, {'cmd': 'jobs'}))['result']
                    if jobs and jobs[0]['state'] == 'succeeded':
                        break
                    await asyncio.sleep(.025)
                assert jobs[0]['state'] == 'succeeded'
                assert (await manager.status('recon'))['status']['candidates'] == 1
                with pytest.raises(Rejected, match='unsaved'):
                    await manager.stop('recon')
                bad = await request(socket, {'cmd': 'workspace-prepare-stop', 'workspace': record['identity'], 'save_path': ''})
                assert not bad['ok']
                assert not (await manager.status('recon'))['status']['closing']
                snapshot = Path(directory) / 'session.sqlite'
                snapshot.write_text('do not overwrite')
                with pytest.raises(Rejected):
                    await manager.stop('recon', save_path=str(snapshot))
                status = await manager.status('recon')
                assert status['state'] == 'closed' and status['status']['candidates'] == 1
                assert snapshot.read_text() == 'do not overwrite'
                refused = await request(socket, {'cmd': 'run', 'tool': 'subfinder', 'target': 'lab.invalid', 'options': {}})
                assert not refused['ok']
                final = Path(directory) / 'final.sqlite'
                await manager.stop('recon', save_path=str(final))
                with sqlite3.connect(final) as db:
                    assert db.execute('SELECT count(*) FROM candidates').fetchone()[0] == 1
                    assert db.execute('SELECT count(*) FROM jobs').fetchone()[0] == 1
                assert not manager._owned(manager.records()['recon'])
            finally:
                await cleanup(manager)
    asyncio.run(scenario())


def test_managed_daemon_outlives_short_lived_manager_and_loop(tmp_path, monkeypatch):
    import gc
    import signal
    import time

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.delenv('WARDEN_HOME', raising=False)

    async def start_once():
        manager = WorkspaceManager(tmp_path / 'workspaces')
        await manager.create('brief', ['lab.invalid'], True, False, 30)
        return manager.records()['brief']

    manager = WorkspaceManager(tmp_path / 'workspaces')
    record = None
    failure = None
    try:
        record = asyncio.run(start_once())
        # The CLI closes its loop and drops the manager right after startup. An
        # asyncio subprocess transport used to kill the daemon during collection.
        gc.collect()
        time.sleep(.3)
        assert manager._owned(record) is not None
        status = asyncio.run(manager.status('brief'))
        assert status['state'] == 'running'
    except BaseException as exc:  # noqa: BLE001 - cleanup must still run
        failure = exc
    finally:
        async def cleanup_brief():
            current = manager.records().get('brief') or record
            assert current is not None
            try:
                await manager.stop('brief', discard=True)
            except Exception:
                # Interrupted or failed stop: kill the recorded process group
                # only after proving the PID still belongs to this workspace.
                owned = manager._owned(current)
                if owned is None:
                    raise
                try:
                    os.killpg(owned.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and manager._owned(current) is not None:
                    await asyncio.sleep(.05)
                if manager._owned(current) is not None:
                    try:
                        os.killpg(owned.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and manager._owned(current) is not None:
                        await asyncio.sleep(.05)
                if manager._owned(current) is not None:
                    raise RuntimeError('test cleanup could not stop the managed daemon')
                await asyncio.to_thread(
                    manager._store, {**current, 'pid': None, 'state': 'stopped', 'error': ''})

        try:
            asyncio.run(cleanup_brief())
        except Exception as exc:  # noqa: BLE001 - keep the original test failure
            if failure is None:
                failure = exc
    if failure is not None:
        raise failure


def test_workspace_invalid_inputs_and_startup_failure_are_clean():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='ww-') as directory:
            manager = WorkspaceManager(Path(directory) / ('long' * 35))
            with pytest.raises(Rejected, match='too long'):
                await manager.create('x', ['lab.invalid'], True, False)
            assert not manager._directory('x').exists()
            manager = WorkspaceManager(Path(directory) / 'workspaces')
            for timeout in (0, -1, float('nan'), float('inf'), True, 601):
                with pytest.raises(Rejected, match='timeout'):
                    await manager.create('invalid', ['lab.invalid'], True, False, timeout)
            assert manager.records() == {}
            with (patch('warden.workspaces.request', side_effect=ConnectionError('fixture not ready')),
                  pytest.raises(Rejected, match='timed out')):
                await manager.create('timeout', ['lab.invalid'], True, False, .1)
            assert manager.records()['timeout']['pid'] is None and not manager._children
            entered = asyncio.Event()

            async def stall(*args):
                entered.set()
                await asyncio.Event().wait()

            with patch('warden.workspaces.request', side_effect=stall):
                task = asyncio.create_task(manager.create('cancel', ['lab.invalid'], True, False, 30))
                await asyncio.wait_for(entered.wait(), 30)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            assert manager.records()['cancel']['pid'] is None and not manager._children
    asyncio.run(scenario())


def test_workspace_start_reports_early_exit_without_leaking_child(tmp_path):
    import subprocess

    async def scenario():
        manager = WorkspaceManager(tmp_path / 'workspaces')
        spawned = []
        real_popen = subprocess.Popen

        def quick_exit(*args, **kwargs):
            child = real_popen(['/bin/sh', '-c', 'exit 3'], cwd=kwargs['cwd'],
                               env=kwargs['env'], stdin=subprocess.DEVNULL,
                               stdout=kwargs['stdout'], stderr=kwargs['stderr'],
                               start_new_session=True, close_fds=True)
            spawned.append(child)
            return child

        with patch('warden.workspaces.subprocess.Popen', side_effect=quick_exit), \
             pytest.raises(Rejected, match='exited during startup'):
            await manager.create('brief', ['lab.invalid'], True, False, 30)
        assert len(spawned) == 1 and spawned[0].poll() == 3
        record = manager.records()['brief']
        assert record['state'] == 'failed' and record['pid'] is None
        assert not manager._children

    asyncio.run(scenario())


def test_ui_new_workspace_without_auth_gate_and_live_daemon_survives_detach():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='ww-') as directory:
            manager = WorkspaceManager(Path(directory))
            daemon = ConsoleDaemon()
            try:
                with patch('warden.tui.request', side_effect=daemon.request):
                    app = WardenApp(Path('/external.sock'), workspace_manager=manager)
                    async with app.run_test(size=(110, 36)) as pilot:
                        point_at(app, 'subfinder')
                        await pilot.press('n')
                        assert isinstance(app.screen, NewWorkspaceDialog)
                        app.screen.query_one('#workspace-name', Input).value = 'engagement'
                        app.screen.query_one('#workspace-scope', TextArea).load_text('lab.invalid\n*.lab.invalid\n')
                        app.screen.query_one('#workspace-setup', Checkbox).value = False
                        app.screen.query_one('#workspace-create', Button).press()
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        assert app.profile == 'engagement'
                        assert not app.target and not app.selected and not daemon.launches
                    assert (await manager.status('engagement'))['state'] == 'running'
                    restored = WardenApp(Path('/external.sock'), workspace_manager=WorkspaceManager(Path(directory)))
                    assert 'engagement' in restored.profiles
                await manager.stop('engagement')
            finally:
                await cleanup(manager)
    asyncio.run(scenario())


def test_stop_dialog_never_discards_by_default():
    async def scenario():
        with patch('warden.tui.request', side_effect=ConsoleDaemon().request):
            app = WardenApp(Path('/external.sock'))
            choices = []
            async with app.run_test(size=(110, 36)) as pilot:
                app.push_screen(StopWorkspaceDialog('example', {'jobs': 1}), choices.append)
                await pilot.pause()
                app.screen.query_one('#workspace-discard-stop', Button).press()
                await pilot.pause()
                assert not choices and isinstance(app.screen, StopWorkspaceDialog)
                await pilot.press('escape')
                assert choices == [None]
    asyncio.run(scenario())


def test_tui_managed_stop_start_and_external_stop_boundary():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='ww-') as directory:
            manager = WorkspaceManager(Path(directory))
            external = Path('/external.sock')
            fixture = ConsoleDaemon()

            async def router(socket, data):
                return await fixture.request(socket, data) if socket == external else await request(socket, data)

            try:
                record = await manager.create('managed', ['lab.invalid'], True, False, 30)
                with patch('warden.tui.request', side_effect=router):
                    app = WardenApp(external, workspace_manager=manager)
                    async with app.run_test(size=(150, 45)) as pilot:
                        await app._refresh_workspaces()
                        table = app.query_one('#workspaces')
                        table.move_cursor(row=0)
                        app.action_workspace_stop()
                        await pilot.pause()
                        assert not app._workspace_busy
                        assert (await manager.status('managed'))['state'] == 'running'
                        table.move_cursor(row=1)
                        app.action_workspace_switch()
                        await app.workers.wait_for_complete()
                        assert app.profile == 'managed'
                        app.action_workspace_stop()
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        assert (await manager.status('managed'))['state'] == 'stopped'
                        app.action_workspace_start()
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        assert (await manager.status('managed'))['state'] == 'running'
                        assert manager.records()['managed']['identity'] != record['identity']
                        assert not fixture.launches
            finally:
                await cleanup(manager)
    asyncio.run(scenario())
