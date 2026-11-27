import asyncio
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from test_tui_selection import ConsoleDaemon
from textual.widgets import Button, Checkbox, Input, Select, Static

from warden.cli import main
from warden.core import Job, Rejected
from warden.daemon import request
from warden.profile_dialogs import DeleteProfileDialog
from warden.tui import WardenApp
from warden.tui_dialogs import NewWorkspaceDialog
from warden.tui_profiles import hide_profile, load_profiles
from warden.workspaces import WorkspaceManager


def test_removed_profiles_stay_removed_and_can_be_explicitly_restored(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    config = tmp_path / 'profiles.json'
    original = json.dumps({'one': str(tmp_path / 'one.sock'), 'two': str(tmp_path / 'two.sock')})
    config.write_text(original)
    with patch.object(WorkspaceManager, 'records', return_value={}):
        for socket in (tmp_path / 'one.sock', tmp_path / 'two.sock'):
            hide_profile(socket)
        assert load_profiles(tmp_path / 'one.sock', config) == {}
        restored = load_profiles(tmp_path / 'one.sock', config, restore=True)
        assert list(restored) == ['one', 'two'] and config.read_text() == original
    assert (tmp_path / 'data/warden/tui-profile-hidden.json').stat().st_mode & 0o077 == 0


def test_cli_reopens_an_available_profile_after_default_shortcut_was_deleted(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    one, two = tmp_path / 'one.sock', tmp_path / 'two.sock'
    config = tmp_path / 'profiles.json'
    config.write_text(json.dumps({'one': str(one), 'two': str(two)}))
    with patch.object(WorkspaceManager, 'records', return_value={}):
        hide_profile(one)
        with patch.object(sys, 'argv', ['warden', '--socket', str(one), 'tui', '--profiles', str(config)]), \
                patch('warden.tui.WardenApp') as app:
            main()
            app.assert_called_once_with(two, {'two': two})
            app.return_value.run.assert_called_once_with()


def test_managed_delete_archives_files_and_rejects_a_stale_confirmation():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wpd-') as temporary:
            root = Path(temporary)
            manager = WorkspaceManager(root / 'workspaces')
            try:
                record = await manager.create('one', [], False, False, 30)
                await manager.stop('one')
                record = manager.records()['one']
                directory = Path(record['directory'])
                (directory / 'retain.bin').write_bytes(b'original\x00\xff')
                foreign = root / 'foreign.txt'
                foreign.write_text('unrelated')
                stale = manager.revision(record)
                record['error'] = 'changed after inspection'
                manager._store(record)
                with pytest.raises(Rejected, match='changed'):
                    await manager.delete('one', expected_revision=stale)
                result = await manager.delete('one', expected_revision=manager.revision(record))
                assert result['files_retained'] and not directory.exists()
                assert (Path(result['archive']) / 'retain.bin').read_bytes() == b'original\x00\xff'
                assert foreign.read_text() == 'unrelated' and 'one' not in manager.records()
                recreated = await manager.create('one', [], False, False, 30)
                with pytest.raises(Rejected, match='changed'):
                    await manager.delete('one', expected_revision=stale)
                assert (await manager.status('one'))['state'] == 'running'
                assert recreated['identity'] != record['identity']
            finally:
                for record in manager.records().values():
                    await manager._terminate(record)
    asyncio.run(scenario())


def test_delete_saves_only_selected_live_workspace_and_failed_save_retains_it():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wpd-') as temporary:
            root = Path(temporary)
            manager = WorkspaceManager(root / 'workspaces')
            plugin = root / 'plugins'
            plugin.mkdir(mode=0o700)
            binary = root / 'profile-fixture'
            binary.write_text('#!/bin/sh\necho lab.invalid\n')
            binary.chmod(0o700)
            (plugin / 'fixture.py').write_text('from warden.adapters.spec import ToolSpec, plain_line\n'
                'SPECS=(ToolSpec("profile-fixture","profile-fixture",lambda t,o,c:["profile-fixture"],plain_line),)\n')
            try:
                with patch.dict(os.environ, {'WARDEN_PLUGINS': str(plugin), 'PATH': str(root) + os.pathsep + os.environ['PATH']}):
                    one = await manager.create('one', [], False, False, 30)
                    two = await manager.create('two', [], False, False, 30)
                reply = await request(Path(one['socket']), {'cmd': 'run', 'tool': 'profile-fixture', 'target': 'lab.invalid', 'options': {}})
                assert reply['ok'], reply
                for _ in range(100):
                    jobs = (await request(Path(one['socket']), {'cmd': 'jobs'}))['result']
                    if jobs and jobs[0]['state'] == 'succeeded':
                        break
                    await asyncio.sleep(.02)
                revision = manager.revision(manager.records()['one'])
                with pytest.raises(Rejected, match='unsaved'):
                    await manager.delete('one', expected_revision=revision)
                existing = root / 'already.sqlite'
                existing.write_text('must stay unchanged')
                with pytest.raises(Rejected):
                    await manager.delete('one', expected_revision=revision, save_path=str(existing))
                assert existing.read_text() == 'must stay unchanged'
                assert (await request(Path(one['socket']), {'cmd': 'status'}))['result']['candidates'] == 1
                saved = root / 'saved.sqlite'
                result = await manager.delete('one', expected_revision=revision, save_path=str(saved))
                assert result['deleted']
                with sqlite3.connect(saved) as db:
                    assert db.execute('SELECT count(*) FROM candidates').fetchone()[0] == 1
                assert (await manager.status('two'))['status']['workspace_id'] == two['identity']
            finally:
                for record in manager.records().values():
                    await manager._terminate(record)
    asyncio.run(scenario())


def test_failed_archive_rename_rolls_back_registration_and_retains_files():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wpd-') as temporary:
            manager = WorkspaceManager(Path(temporary))
            try:
                record = await manager.create('one', [], False, False, 30)
                await manager.stop('one')
                record = manager.records()['one']
                directory = Path(record['directory'])
                original = os.replace

                def fail_directory(source, destination):
                    if Path(source) == directory:
                        raise OSError('simulated archive failure')
                    return original(source, destination)

                with patch('warden.workspaces.os.replace', side_effect=fail_directory), pytest.raises(OSError):
                    await manager.delete('one', expected_revision=manager.revision(record))
                assert manager.records()['one'] == record and directory.is_dir()
            finally:
                for record in manager.records().values():
                    await manager._terminate(record)
    asyncio.run(scenario())


def test_delete_does_not_adopt_a_recreated_record_after_stopping(tmp_path):
    async def scenario():
        manager = WorkspaceManager(tmp_path)
        confirmed = {'name': 'one', 'identity': 'confirmed', 'pid': 123, 'state': 'running', 'error': ''}
        replacement = {**confirmed, 'identity': 'replacement', 'pid': None, 'state': 'stopped'}
        with patch.object(manager, 'status', AsyncMock(return_value={'record': confirmed, 'status': {}})), \
                patch.object(manager, '_owned', return_value=object()), \
                patch.object(manager, 'stop', AsyncMock()) as stop, \
                patch.object(manager, 'records', return_value={'one': replacement}):
            with pytest.raises(Rejected, match='changed'):
                await manager.delete('one', expected_revision=manager.revision(confirmed), discard=True)
            stop.assert_awaited_once_with('one', discard=True, save_path=None, expected_identity='confirmed')
    asyncio.run(scenario())


def test_candidate_reply_after_tui_shutdown_does_not_touch_unmounted_widgets(tmp_path):
    async def scenario():
        daemon = ConsoleDaemon()
        entered, release = asyncio.Event(), asyncio.Event()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/test.sock'), workspace_manager=WorkspaceManager(tmp_path / 'managed'))
            async with app.run_test() as pilot:
                original = app._rpc

                async def delayed(socket, data):
                    value = await original(socket, data)
                    if data['cmd'] == 'candidates':
                        entered.set()
                        await release.wait()
                    return value

                with patch.object(app, '_rpc', side_effect=delayed):
                    late = asyncio.create_task(app._refresh_candidates(app._epoch, app.socket))
                    await asyncio.wait_for(entered.wait(), 2)
                    await pilot.pause()
            release.set()
            await asyncio.wait_for(late, 2)
            assert not app.is_running
    asyncio.run(scenario())


def test_dropdown_discovers_a_workspace_created_by_another_client(tmp_path):
    async def scenario():
        manager = WorkspaceManager(tmp_path / 'managed')
        daemon = ConsoleDaemon()
        with patch.object(manager, 'records', return_value={}) as records, \
                patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/external.sock'), workspace_manager=manager)
            async with app.run_test() as pilot:
                records.return_value = {'new': {'socket': '/new.sock', 'identity': 'fixture', 'state': 'stopped', 'pid': None}}
                await app._refresh_workspaces()
                app.query_one('#profile-select', Select).value = 'new'
                await pilot.pause()
                assert app.profile == 'new' and app.socket == Path('/new.sock')
    asyncio.run(scenario())


@pytest.mark.parametrize('size', [(150, 45), (80, 24)])
def test_managed_delete_dialog_requires_an_explicit_save_or_discard_choice(tmp_path, size):
    async def scenario():
        choices = []
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/test.sock'), workspace_manager=WorkspaceManager(tmp_path / 'managed'))
            async with app.run_test(size=size) as pilot:
                app.push_screen(DeleteProfileDialog('x' * 32, True, {'jobs': 5, 'candidates': 20}), choices.append)
                await pilot.pause()
                assert all(app.screen.region.contains_region(button.region) for button in app.screen.query('#delete-profile-buttons Button'))
                app.screen.query_one('#delete-profile-confirm', Button).press()
                await pilot.pause(.35)
                assert isinstance(app.screen, DeleteProfileDialog)
                app.screen.query_one('#delete-profile-discard', Checkbox).value = True
                app.screen.query_one('#delete-profile-confirm', Button).press()
                await pilot.pause()
                assert choices == [(None, True)]
    asyncio.run(scenario())


@pytest.mark.parametrize('size', [(150, 45), (80, 24)])
def test_dropdown_delete_cancel_external_isolation_and_delete_last_profile(tmp_path, monkeypatch, size):
    async def scenario():
        monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
        sockets = {'one': Path('/one.sock'), 'two': Path('/two.sock')}
        daemons = {socket: ConsoleDaemon() for socket in sockets.values()}
        for index, daemon in enumerate(daemons.values()):
            daemon.jobs = [Job(str(index), 'ffuf', 'lab.invalid', [])]

        async def router(socket, data):
            assert socket in daemons
            return await daemons[socket].request(socket, data)

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(sockets['one'], sockets, workspace_manager=WorkspaceManager(tmp_path / 'managed'))
            async with app.run_test(size=size) as pilot:
                picker = app.query_one('#profile-select', Select)
                assert app.screen.region.contains_region(picker.region)
                assert picker.region.contains_region(picker.query_one('SelectCurrent #label').region)
                await pilot.click('#profile-select')
                await pilot.press('end', 'enter')
                await pilot.pause()
                await app.workers.wait_for_complete()
                await app.refresh_view(force=True)
                assert app.profile == 'two' and app._latest_jobs[0]['id'] == '1'
                for cancel in (True, False):
                    await pilot.pause(.35)
                    app.query_one('#delete-profile', Button).press()
                    for _ in range(10):
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        if isinstance(app.screen, DeleteProfileDialog):
                            break
                    assert isinstance(app.screen, DeleteProfileDialog), (cancel, app._workspace_busy, app.query_one('#delete-profile', Button).disabled, [(w.name, str(w.state), str(w.error)) for w in app.workers])
                    app.screen.query_one('#delete-profile-cancel' if cancel else '#delete-profile-confirm', Button).press()
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    if cancel:
                        assert app.profile == 'two' and len(app.profiles) == 2
                assert app.profile == 'one' and list(app.profiles) == ['one']
                app.query_one('#delete-profile', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                app.screen.query_one('#delete-profile-confirm', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                await app.refresh_view(force=True)
                assert not app.profiles and app.socket is None and app.profile == ''
                assert 'No profiles' in str(app.query_one('#summary', Static).render())
                app.action_new_workspace()
                await pilot.pause()
                assert isinstance(app.screen, NewWorkspaceDialog)
                assert app.screen.query_one('#workspace-name', Input)
        assert all(all(call['cmd'] not in {'kill', 'workspace-prepare-stop'} for call in daemon.calls) for daemon in daemons.values())
        assert all(len(daemon.jobs) == 1 for daemon in daemons.values())
    asyncio.run(scenario())
