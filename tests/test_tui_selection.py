"""Drive roster selection, target dialogs and launch boundaries through Textual."""

import asyncio
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

pytest.importorskip("textual")

from textual.widgets import Button, DataTable, Input, Static

from warden.core import Job
from warden.daemon import request, serve
from warden.tui import HelpDialog, TargetDialog, WardenApp
from warden.tui_dialogs import CommandPreviewDialog, OptionsDialog


async def apply_defaults(app, pilot):
    if isinstance(app.screen, OptionsDialog):
        app.screen.query_one('#options-apply', Button).press()
        await pilot.pause()
        await app.workers.wait_for_complete()
        await pilot.pause()


class ConsoleDaemon:
    def __init__(self):
        self.calls = []
        self.jobs = []
        self.reject = set()
        self.connected = True
        self.run_gate = None
        self.safe_prepare = False

    async def request(self, socket, data):
        self.calls.append(data)
        if not self.connected:
            raise ConnectionError("test daemon disconnected")
        cmd = data['cmd']
        if cmd == 'status':
            result = {'authorized': True, 'jobs': len(self.jobs), 'paused': False, 'candidates': 0,
                      'dropped': 0, 'reserved_rate': 0, 'rate_cap': 5, 'host_rate_cap': 5,
                      'scope_warnings': [], 'runs': 0, 'monitors': 0, 'notifications': {'enabled': False}}
        elif cmd == 'jobs':
            result = [job.view() for job in self.jobs]
        elif cmd == 'coverage':
            result = {'categories': []}
        elif cmd == 'monitors':
            result = []
        elif cmd == 'candidates':
            result = {'rows': [], 'total': 0, 'next_offset': 0, 'has_more': False,
                      'filters': {'kind': data.get('kind'), 'params_only': data.get('params_only', False),
                                  'job': data.get('job'), 'scripts': data.get('scripts', False),
                                  **({'run': data['run']} if data.get('run') is not None else {})}}
        elif cmd == 'why':
            result = next(job.view() for job in self.jobs if job.id == data['job'])
            result['stderr'] = []
        elif cmd == 'events':
            result = []
        elif cmd == 'prepare-run':
            options = dict(data.get('options', {}))
            if self.safe_prepare and options.get('native_args'):
                options['native_args'] = options['native_args'].replace('secret', '[redacted]')
            result = {'valid': True, 'plan': 'a' * 64, 'options': options,
                      'argv': ['sqlmap', '-u', data['target'], '--batch']}
        elif cmd == 'run':
            if self.run_gate is not None:
                await self.run_gate.wait()
            if data['tool'] in self.reject:
                return {'ok': False, 'error': 'fixture scope/option rejection'}
            job = Job(str(len(self.jobs)), data['tool'], data['target'], [])
            self.jobs.append(job)
            result = job.view()
        else:
            raise AssertionError(f'unexpected command: {data}')
        return {'ok': True, 'result': result}

    @property
    def launches(self):
        return [call for call in self.calls if call['cmd'] == 'run']


def point_at(app, name):
    roster = app.query_one('#roster', DataTable)
    roster.focus()
    roster.move_cursor(row=list(app.roster).index(name))
    return roster


def cell(app, name, column):
    return app.query_one('#roster', DataTable).get_cell(name, column).plain


def test_select_target_launch_only_explicit_tools_and_keep_live_cursor():
    async def scenario():
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                assert app.focused is app.query_one('#command', Input)
                assert not app.selected and not daemon.launches
                assert app.query_one('#roster', DataTable).row_count == len(app.roster)
                assert cell(app, 'katana', 'state') == 'idle'
                assert cell(app, 'kiterunner', 'state') == 'blocked'
                for name in ('subfinder', 'amass', 'katana'):
                    point_at(app, name)
                    await pilot.press('space')
                    await apply_defaults(app, pilot)
                point_at(app, 'kiterunner')
                await pilot.press('space')
                assert app.selected == {'subfinder', 'amass', 'katana'}
                assert not daemon.launches
                point_at(app, 'subfinder')
                await pilot.press('t')
                assert isinstance(app.screen, TargetDialog)
                app.screen.query_one('#target-input', Input).value = 'lab.invalid'
                await pilot.press('enter')
                assert app.target == 'lab.invalid' and not daemon.launches
                await pilot.press('enter')
                await app.workers.wait_for_complete()
                assert [(c['tool'], c['target']) for c in daemon.launches] == [
                    ('amass', 'lab.invalid'), ('katana', 'https://lab.invalid'), ('subfinder', 'lab.invalid')]
                assert not app.selected
                assert cell(app, 'subfinder', 'state') == 'queued'
                assert cell(app, 'dnsx', 'state') == 'idle'
                daemon.jobs[-1].state = 'running'
                daemon.jobs[-1].candidates = 7
                roster = point_at(app, 'subfinder')
                cursor = roster.cursor_coordinate
                # Forced: a timer poll may already be in flight, and a plain
                # refresh would coalesce into it and paint its older snapshot.
                await app.refresh_view(force=True)
                assert roster.cursor_coordinate == cursor
                assert cell(app, 'subfinder', 'state') == 'running'
                assert cell(app, 'subfinder', 'count') == '7'
                assert roster.get_cell('subfinder', 'state').style == 'bold green'
                daemon.jobs[-1].state = 'succeeded'
                await app.refresh_view(force=True)
                assert cell(app, 'subfinder', 'state') == 'idle'
                assert cell(app, 'subfinder', 'count') == '7'
                app._history_truncated = True
                app._render_roster()
                assert cell(app, 'dnsx', 'state') == 'unknown'
    asyncio.run(scenario())


def test_f3_opens_the_editable_command_with_a_plan_receipt():
    async def scenario():
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                point_at(app, 'sqlmap')
                await pilot.press('t')
                app.screen.query_one('#target-input', Input).value = 'https://lab.invalid/?id=1'
                await pilot.press('enter')
                await pilot.press('f3')
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert isinstance(app.screen, CommandPreviewDialog)
                text = str(app.screen.query_one('#command-preview-text', Static).render())
                assert '$TARGET' in text and 'lab.invalid' not in text
                assert daemon.launches == []
    asyncio.run(scenario())


def test_preview_run_preserves_original_options_instead_of_redacted_copy():
    async def scenario():
        daemon = ConsoleDaemon()
        daemon.safe_prepare = True
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                app.selected_options['sqlmap'] = {'native_args': '--header X: secret'}
                point_at(app, 'sqlmap')
                await pilot.press('t')
                app.screen.query_one('#target-input', Input).value = 'https://lab.invalid/?id=1'
                await pilot.press('enter')
                await pilot.press('f3')
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert isinstance(app.screen, CommandPreviewDialog)
                app.screen.query_one('#command-preview-run', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                await pilot.pause()
                run = daemon.launches[-1]
                assert run['options']['native_args'] == '--header X: secret'
    asyncio.run(scenario())


def test_preview_run_allows_a_reprepared_secret_native_line():
    async def scenario():
        daemon = ConsoleDaemon()
        daemon.safe_prepare = True
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                app.selected_options['sqlmap'] = {'native_args': '--header X: secret'}
                point_at(app, 'sqlmap')
                await pilot.press('t')
                app.screen.query_one('#target-input', Input).value = 'https://lab.invalid/?id=1'
                await pilot.press('enter')
                await pilot.press('f3')
                await app.workers.wait_for_complete()
                await pilot.pause()
                from textual.widgets import TextArea
                app.screen.query_one('#command-preview-native', TextArea).text = '--header X: secret2'
                app.screen.query_one('#command-preview-refresh', Button).press()
                await app.workers.wait_for_complete()
                await pilot.pause()
                app.screen.query_one('#command-preview-run', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert daemon.launches[-1]['options']['native_args'] == '--header X: secret2'
    asyncio.run(scenario())


def test_command_typing_help_cancel_and_clear_do_not_launch():
    async def scenario():
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(110, 32)) as pilot:
                assert app.query_one('#roster').region.width >= 100
                command = app.query_one('#command', Input)
                await pilot.press('t', 'space', 'r', 'x', '?')
                assert command.value == 't rx?'
                assert not app.selected and not daemon.launches
                command.value = 'status'
                await pilot.press('enter')
                await app.workers.wait_for_complete()
                assert command.value == '' and not daemon.launches
                await pilot.press('f1')
                assert isinstance(app.screen, HelpDialog)
                await pilot.press('f1')
                assert not isinstance(app.screen, HelpDialog)
                point_at(app, 'subfinder')
                await pilot.press('question_mark')
                assert isinstance(app.screen, HelpDialog)
                await pilot.press('escape')
                await pilot.press('space')
                await apply_defaults(app, pilot)
                await pilot.press('t')
                assert isinstance(app.screen, TargetDialog)
                app.screen.query_one('#target-input', Input).value = ''
                await pilot.press('enter')
                assert isinstance(app.screen, TargetDialog)  # Invalid input stays open.
                await pilot.press('escape')
                assert app.target == ''
                await pilot.press('x')
                assert not app.selected and not daemon.launches
                await pilot.resize_terminal(80, 24)
                await pilot.pause()
                assert app.query_one('#roster').region.width >= 75
                assert not app.query_one('#coverage').display
                await pilot.resize_terminal(150, 45)
                await pilot.pause()
                assert app.query_one('#roster').region.width >= 100
                assert app.query_one('#jobs').max_scroll_x == 0
                await pilot.resize_terminal(220, 45)
                await pilot.pause()
                assert app.query_one('#roster').region.width < 150
                assert not app.query_one('#coverage').display
    asyncio.run(scenario())


def test_launch_rejection_disconnect_and_duplicate_keypress_are_bounded():
    async def scenario():
        daemon = ConsoleDaemon()
        daemon.reject.add('katana')
        daemon.run_gate = asyncio.Event()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(120, 35)) as pilot:
                for name in ('katana', 'subfinder'):
                    point_at(app, name)
                    await pilot.press('space')
                    await apply_defaults(app, pilot)
                app._target_set('https://lab.invalid/public?q=1')
                await pilot.press('r', 'r')
                assert app._launching and len(daemon.launches) == 1
                assert app.query_one('#launch-selected', Button).disabled
                daemon.run_gate.set()
                await app.workers.wait_for_complete()
                assert len(daemon.launches) == 2
                assert app.selected == {'katana'}
                assert daemon.launches[0]['target'] == 'https://lab.invalid/public?q=1'
                assert daemon.launches[1]['target'] == 'lab.invalid'
                daemon.connected = False
                await app.refresh_view()
                # A periodic poll may already be completing its older reply;
                # wait for the subsequent disconnected-state update.
                for _ in range(100):
                    if not app._connected:
                        break
                    await pilot.pause(.025)
                assert cell(app, 'subfinder', 'state') == 'unknown'
                assert cell(app, 'smuggler', 'state') == 'blocked'
                assert app.query_one('#launch-selected', Button).disabled
                await pilot.press('r')
                assert len(daemon.launches) == 2
    asyncio.run(scenario())


def test_selected_launch_crosses_real_ipc_without_launching_other_tools():
    async def scenario():
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope = root / 'scope.txt'
            scope.write_text('lab.invalid\n*.lab.invalid\n')
            for tool in ('subfinder', 'amass'):
                binary = root / tool
                binary.write_text(
                    '#!/bin/sh\n'
                    'if [ "$1" = -version ]; then echo "amass version v4.1.0"; exit 0; fi\n'
                    'if [ "$1" = db ]; then echo api.lab.invalid; exit 0; fi\n'
                    'echo api.lab.invalid\n')
                binary.chmod(0o700)
            socket = root / 'warden.sock'
            with patch.dict(os.environ, {'PATH': str(root) + os.pathsep + os.environ['PATH']}):
                service = asyncio.create_task(serve(socket, scope, True, 2, 5))
                try:
                    for _ in range(100):
                        if socket.exists():
                            break
                        await asyncio.sleep(0.02)
                    app = WardenApp(socket)
                    async with app.run_test(size=(130, 40)) as pilot:
                        for tool in ('subfinder', 'amass'):
                            point_at(app, tool)
                            await pilot.press('space')
                            await apply_defaults(app, pilot)
                        await pilot.click('#set-target')
                        app.screen.query_one('#target-input', Input).value = 'lab.invalid'
                        await pilot.click('#target-save')
                        await pilot.click('#launch-selected')
                        await app.workers.wait_for_complete()
                        for _ in range(100):
                            reply = await request(socket, {'cmd': 'jobs'})
                            if len(reply['result']) == 2 and all(j['state'] == 'succeeded' for j in reply['result']):
                                break
                            await asyncio.sleep(0.02)
                        assert {j['tool'] for j in reply['result']} == {'subfinder', 'amass'}
                        assert len(reply['result']) == 2
                        assert all(j['state'] == 'succeeded' for j in reply['result'])
                        # Forced: the timer poll may still be in flight, and a
                        # plain refresh would coalesce into its older snapshot.
                        await app.refresh_view(force=True)
                        assert cell(app, 'katana', 'state') == 'idle'
                finally:
                    service.cancel()
                    await asyncio.gather(service, return_exceptions=True)
    asyncio.run(scenario())


@pytest.mark.parametrize('tool,target,expected', [
    ('katana', 'lab.invalid', 'https://lab.invalid'),
    ('katana', 'https://lab.invalid:8443/p?q=1', 'https://lab.invalid:8443/p?q=1'),
    ('subfinder', 'https://lab.invalid/p', 'lab.invalid'),
    ('subzy', 'https://lab.invalid/', 'lab.invalid'),
    ('katana', '[::1]', 'https://[::1]'),
])
def test_tool_target_shape(tool, target, expected):
    assert WardenApp._target_for_tool(tool, target) == expected
