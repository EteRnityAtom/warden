import asyncio
from pathlib import Path
from unittest.mock import patch

from test_tui_selection import ConsoleDaemon, apply_defaults, cell, point_at
from textual.widgets import DataTable, Input, RichLog, Static, TabbedContent

from warden.core import Job, url_has_parameters
from warden.tui import WardenApp, WatchDialog


class PanelDaemon(ConsoleDaemon):
    def __init__(self):
        super().__init__()
        self.records = []
        self.events = []
        self.monitors = []

    async def request(self, socket, data):
        cmd = data['cmd']
        if cmd in {'candidates', 'events', 'coverage', 'monitors', 'monitor-start', 'monitor-stop', 'why'}:
            self.calls.append(data)
            if cmd == 'candidates':
                pool = [r for r in self.records if (not data.get('kind') or r['kind'] == data['kind'])
                        and (not data.get('job') or r['job'] == data['job'])
                        and (not data.get('params_only') or url_has_parameters(r['value']))]
                offset, limit = data.get('offset', 0), data.get('limit', 100)
                rows = pool[offset:offset + limit]
                result = {'rows': rows, 'total': len(pool), 'next_offset': offset + len(rows),
                          'has_more': offset + len(rows) < len(pool),
                          'filters': {'kind': data.get('kind'), 'params_only': data.get('params_only', False),
                                      'job': data.get('job'), 'scripts': data.get('scripts', False),
                                      **({'run': data['run']} if data.get('run') is not None else {})}}
            elif cmd == 'events':
                result = self.events
            elif cmd == 'coverage':
                result = {'categories': [{'number': n, 'label': str(n), 'severity': 'HIGH', 'title': 'title' * 40}
                                        for n in range(1, 80)]}
            elif cmd == 'monitors':
                result = self.monitors
            elif cmd == 'monitor-start':
                result = {'id': str(len(self.monitors)), 'tool': data['tool'], 'target': data['target'],
                          'state': 'running', 'last_diff': None}
                self.monitors.append(result)
            elif cmd == 'monitor-stop':
                result = next(m for m in self.monitors if m['id'] == data['monitor'])
                result['state'] = 'stopped'
            else:
                result = next(job.view() for job in self.jobs if job.id == data['job'])
                result['stderr'] = ['own job diagnostic']
            return {'ok': True, 'result': result}
        result = await super().request(socket, data)
        if cmd == 'status':
            result['result']['monitors'] = len(self.monitors)
        return result


def log_text(app, selector):
    return '\n'.join(line.text for line in app.query_one(selector, RichLog).lines)


def test_incremental_tables_preserve_scroll_and_coverage_is_opt_in():
    async def scenario():
        daemon = PanelDaemon()
        daemon.jobs = [Job(str(n), 'subfinder', 'lab.invalid', []) for n in range(40)]
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                assert not any(c['cmd'] == 'coverage' for c in daemon.calls)
                table = app.query_one('#jobs', DataTable)
                table.focus()
                table.move_cursor(row=15)
                await pilot.pause()
                offset, cursor = table.scroll_offset, table.cursor_coordinate
                daemon.jobs[0].candidates = 4
                await app.refresh_view()
                await pilot.pause()
                assert table.scroll_offset == offset and table.cursor_coordinate == cursor
                assert table.max_scroll_x == 0
                identity = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
                daemon.jobs = daemon.jobs[1:] + [Job('new', 'subfinder', 'lab.invalid', [])]
                await app.refresh_view()
                assert table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value == identity
                app.action_toggle_coverage()
                await app.workers.wait_for_complete()
                await pilot.pause()
                coverage = app.query_one('#coverage', DataTable)
                assert coverage.row_count == 79 and coverage.display
                coverage.move_cursor(row=30, column=4)
                await pilot.pause()
                offset, cursor = coverage.scroll_offset, coverage.cursor_coordinate
                await app.refresh_view()
                await pilot.pause()
                assert coverage.scroll_offset == offset and coverage.cursor_coordinate == cursor
                app.action_toggle_coverage()
                await app.workers.wait_for_complete()
                daemon.calls.clear()
                await app.refresh_view()
                assert not any(c['cmd'] == 'coverage' for c in daemon.calls)
    asyncio.run(scenario())


def test_candidate_filter_accepts_real_filter_echo_with_scripts_false():
    async def scenario():
        daemon = PanelDaemon()
        daemon.records = [
            {'index': 0, 'job': 'one', 'kind': 'endpoint', 'value': 'https://lab.invalid/api?q=1'},
            {'index': 1, 'job': 'one', 'kind': 'finding_candidate', 'value': 'inline finding'},
        ]
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(140, 40)) as pilot:
                point_at(app, 'subfinder')
                await pilot.press('c')
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.cand_filter == 'endpoint'
                title = str(app.query_one('#candidate-title', Static).render())
                assert title.startswith('Endpoints | 1 results'), title
                assert 'Results unavailable' not in title, title
                assert app.query_one('#candidates', DataTable).row_count == 1
                # The next forced poll repeats the same echo with scripts=False.
                await app.refresh_view(force=True)
                title = str(app.query_one('#candidate-title', Static).render())
                assert title.startswith('Endpoints | 1 results'), title
                assert 'Results unavailable' not in title, title
                call = next(c for c in reversed(daemon.calls) if c['cmd'] == 'candidates')
                assert call['kind'] == 'endpoint'
    asyncio.run(scenario())


def test_candidates_pages_job_output_and_global_new_asset_alerts():
    async def scenario():
        daemon = PanelDaemon()
        daemon.jobs = [Job('one', 'arjun', 'https://lab.invalid', []), Job('two', 'katana', 'https://lab.invalid', [])]
        daemon.records = [{'index': n, 'job': 'one' if n % 2 == 0 else 'two',
                           'kind': 'endpoint', 'value': f'https://lab.invalid/page?q={n}'} for n in range(205)]
        daemon.events = [{'seq': 1, 'kind': 'output', 'job': 'one', 'line': 'only arjun output'},
                         {'seq': 2, 'kind': 'output', 'job': 'two', 'line': 'other crawler output'},
                         {'seq': 3, 'kind': 'monitor_diff', 'added_count': 1, 'added': ['new.lab.invalid']}]
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(150, 45)) as pilot:
                assert app.query_one('#candidates', DataTable).row_count == 200
                app.action_candidate_next()
                await app.workers.wait_for_complete()
                assert app.query_one('#candidates', DataTable).get_row_at(0)[0].plain == '200'
                app.action_candidate_previous()
                await app.workers.wait_for_complete()
                assert app.cand_offset == 0
                jobs = app.query_one('#jobs', DataTable)
                jobs.focus()
                jobs.move_cursor(row=0)
                await pilot.press('enter')
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.focus_job == 'one'
                assert app.query_one('#candidates', DataTable).row_count == 103
                output = log_text(app, '#job-output')
                assert 'only arjun output' in output and 'own job diagnostic' in output
                assert 'other crawler output' not in output
                assert app._new_asset_count == 1
                app.query_one('#activity-tabs', TabbedContent).active = 'event-tab'
                await pilot.pause()
                assert 'NEW ASSETS (1): new.lab.invalid' in log_text(app, '#events')
                point_at(app, 'subfinder')
                await pilot.press('c', 'c')
                await app.workers.wait_for_complete()
                assert app.cand_filter == 'params'
                assert app.query_one('#activity-tabs', TabbedContent).active == 'candidate-tab'
                app.action_clear_job()
                await app.workers.wait_for_complete()
                assert app.query_one('#candidates', DataTable).row_count == 200
    asyncio.run(scenario())


def test_watch_requires_explicit_confirmation_and_can_be_stopped():
    async def scenario():
        daemon = PanelDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(130, 40)) as pilot:
                await pilot.press('c', 'v', 'w', 'p')
                assert app.query_one('#command', Input).value == 'cvwp'
                assert not daemon.monitors and not app.show_coverage
                app._target_set('lab.invalid')
                point_at(app, 'sqlmap')
                await pilot.press('w')
                assert not isinstance(app.screen, WatchDialog)
                point_at(app, 'subfinder')
                await pilot.press('w')
                assert isinstance(app.screen, WatchDialog) and not daemon.monitors
                app.screen.query_one('#watch-interval', Input).value = '5'
                await pilot.press('enter')
                await app.workers.wait_for_complete()
                assert len(daemon.monitors) == 1
                assert next(c for c in daemon.calls if c['cmd'] == 'monitor-start')['interval'] == 5
                await pilot.click('#stop-watch')
                await app.workers.wait_for_complete()
                assert daemon.monitors[0]['state'] == 'stopped'
    asyncio.run(scenario())


def test_profile_switch_rejects_old_poll_and_keeps_state_separate():
    async def scenario():
        sockets = {'recon': Path('/a.sock'), 'sqli': Path('/b.sock')}
        daemons = {path: PanelDaemon() for path in sockets.values()}
        daemons[sockets['recon']].jobs = [Job('a', 'subfinder', 'one.invalid', [])]
        daemons[sockets['sqli']].jobs = [Job('b', 'sqlmap', 'https://two.invalid', [])]
        old_poll_entered, release = asyncio.Event(), asyncio.Event()
        stall = False

        async def router(socket, data):
            if stall and socket == sockets['recon'] and data['cmd'] == 'jobs':
                old_poll_entered.set()
                await release.wait()
            return await daemons[socket].request(socket, data)

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(sockets['recon'], sockets)
            async with app.run_test(size=(150, 45)) as pilot:
                app._target_set('one.invalid')
                app.selected.add('subfinder')
                stall = True
                pending = asyncio.create_task(app.refresh_view())
                await asyncio.wait_for(old_poll_entered.wait(), 2)
                app.action_switch_profile()
                release.set()
                await pending
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.profile == 'sqli' and app.socket == sockets['sqli']
                assert not app.selected and not app.target and app.last_seq == 0
                assert app.query_one('#jobs', DataTable).get_row_at(0)[0].plain == 'sqlmap'
                assert cell(app, 'subfinder', 'state') == 'idle'
                assert not daemons[sockets['recon']].launches and not daemons[sockets['sqli']].launches
    asyncio.run(scenario())


def test_command_reply_and_submission_remain_bound_to_origin_profile():
    async def scenario():
        sockets = {'recon': Path('/a.sock'), 'sqli': Path('/b.sock')}
        daemons = {path: PanelDaemon() for path in sockets.values()}
        entered, release = asyncio.Event(), asyncio.Event()

        async def router(socket, data):
            if data['cmd'] == 'run':
                entered.set()
                await release.wait()
            return await daemons[socket].request(socket, data)

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(sockets['recon'], sockets)
            async with app.run_test(size=(150, 45)) as pilot:
                app.execute_command('run subfinder lab.invalid')
                await asyncio.wait_for(entered.wait(), 2)
                app.action_switch_profile()
                release.set()
                await app.workers.wait_for_complete()
                assert len(daemons[sockets['recon']].launches) == 1
                assert not daemons[sockets['sqli']].launches
                assert app.profile == 'sqli'
                await pilot.pause()
                assert 'lab.invalid' not in log_text(app, '#events')
    asyncio.run(scenario())


def test_profile_switch_waits_for_selected_submission_batch():
    async def scenario():
        sockets = {'recon': Path('/a.sock'), 'sqli': Path('/b.sock')}
        daemons = {path: PanelDaemon() for path in sockets.values()}
        entered, release = asyncio.Event(), asyncio.Event()

        async def router(socket, data):
            if data['cmd'] == 'run':
                entered.set()
                await release.wait()
            return await daemons[socket].request(socket, data)

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(sockets['recon'], sockets)
            async with app.run_test(size=(150, 45)) as pilot:
                app._target_set('lab.invalid')
                point_at(app, 'subfinder')
                await pilot.press('space')
                await apply_defaults(app, pilot)
                await pilot.press('r')
                await asyncio.wait_for(entered.wait(), 2)
                await pilot.press('p')
                assert app.profile == 'recon'
                release.set()
                await app.workers.wait_for_complete()
                await pilot.press('p')
                await app.workers.wait_for_complete()
                assert app.profile == 'sqli'
                assert len(daemons[sockets['recon']].launches) == 1
                assert not daemons[sockets['sqli']].launches
    asyncio.run(scenario())


def test_compact_candidates_and_controls_remain_visible():
    async def scenario():
        daemon = PanelDaemon()
        daemon.records = [{'index': n, 'job': 'one', 'kind': 'endpoint',
                           'value': f'https://lab.invalid/?q={n}'} for n in range(8)]
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(80, 24)) as pilot:
                app.action_cycle_candidates()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.query_one('#candidates').region.height >= 3
                panel = app.query_one('#activity-tabs').region
                assert app.query_one('#candidate-controls').region.bottom <= panel.bottom
                assert app.query_one('#candidate-controls').region.height == 1
    asyncio.run(scenario())
