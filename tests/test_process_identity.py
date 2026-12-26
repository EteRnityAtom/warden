import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from test_tui_panels import PanelDaemon
from textual.widgets import Button, DataTable, Input, TabbedContent

from warden.capacity import MAX_PARALLEL, workspace_limits
from warden.core import Controller, Job, Rejected, Scope
from warden.daemon import request, serve
from warden.tui import WardenApp
from warden.tui_profiles import load_profiles
from warden.workspaces import WorkspaceManager


def test_process_view_distinguishes_active_historical_and_unstarted_pids():
    job = Job('one', 'subfinder', 'lab.invalid', [])
    assert job.view()['pid'] is None and job.view()['last_pid'] is None
    job.process = SimpleNamespace(pid=12345, returncode=None)
    assert job.view()['pid'] == job.view()['last_pid'] == 12345
    job.process.returncode = -15
    job.state = 'killed'
    assert job.view()['pid'] is None and job.view()['last_pid'] == 12345
    assert job.view()['child_pids'] == []


def test_thirty_named_profiles_and_persisted_execution_limits(monkeypatch):
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wcap-') as directory:
            root = Path(directory)
            monkeypatch.setenv('XDG_DATA_HOME', str(root / 'data'))
            manager = WorkspaceManager(root / 'managed')
            limits = {'parallel': 128, 'host_parallel': 128, 'rate_cap': 128,
                      'max_candidates': 0, 'max_output_lines': 0}

            async def no_launch(name, _timeout):
                return manager.records()[name]

            with patch.object(manager, 'start', side_effect=no_launch):
                for number in range(30):
                    await manager.create(f'p{number}', [f'p{number}.invalid'], True, False, limits=limits)
            restored = WorkspaceManager(manager.root).records()
            assert len(restored) == len({row['socket'] for row in restored.values()}) == 30
            assert all(row['limits']['parallel'] == row['limits']['host_rate_cap'] == 128 for row in restored.values())
            assert all(row['limits']['max_candidates'] == row['limits']['max_output_lines'] == 0
                       for row in restored.values())
            config = root / 'profiles.json'
            config.write_text(json.dumps({name: row['socket'] for name, row in restored.items()}))
            profiles = load_profiles(Path(restored['p0']['socket']), config, manager=manager)
            assert len(profiles) == 30
            assert workspace_limits({'parallel': 1000000})['parallel'] == 1000000
            assert workspace_limits({'parallel': 0, 'rate_cap': 0})['rate_cap'] == 0
            with pytest.raises(Rejected):
                workspace_limits({'parallel': -1})
            assert workspace_limits()['parallel'] == 0
            assert workspace_limits()['rate_cap'] == 0
    asyncio.run(scenario())


def test_real_ipc_active_jobs_are_not_hidden_by_history_and_instance_is_checked(tmp_path):
    async def scenario():
        root = Path(tempfile.mkdtemp(prefix='wpid-'))
        root.chmod(0o700)
        scope, socket = root / 'scope', root / 'warden.sock'
        scope.write_text('lab.invalid\n')
        controller = Controller(Scope(['lab.invalid']), True, parallel=128, host_parallel=128)
        active = Job('old-running', 'subfinder', 'lab.invalid', [], state='running')
        controller.jobs[active.id] = active
        for number in range(510):
            controller.jobs[str(number)] = Job(str(number), 'subfinder', 'lab.invalid', [], state='succeeded')
        with patch('warden.daemon.Controller', return_value=controller):
            service = asyncio.create_task(serve(socket, scope, True, 128, 5))
            try:
                for _ in range(200):
                    if socket.exists():
                        break
                    await asyncio.sleep(.01)
                status = (await request(socket, {'cmd': 'status'}))['result']
                rows = (await request(socket, {'cmd': 'jobs', 'limit': 500, 'active_first': True}))['result']
                assert len(rows) == 500 and rows[0]['id'] == active.id
                filtered = (await request(socket, {'cmd': 'jobs', 'state': 'active'}))['result']
                assert [row['id'] for row in filtered] == [active.id]
                stale = await request(socket, {'cmd': 'kill', 'job': active.id, 'expected_instance': 'another-daemon'})
                assert not stale['ok'] and 'instance changed' in stale['error']
                assert active.state == 'running' and status['capacity']['parallel_per_workspace'] >= 128
            finally:
                service.cancel()
                await asyncio.gather(service, return_exceptions=True)
                import shutil

                shutil.rmtree(root)
    asyncio.run(scenario())


def test_tui_shows_all_five_pids_and_stops_only_the_selected_workspace():
    async def scenario():
        sockets = {'alpha': Path('/alpha.sock'), 'beta': Path('/beta.sock')}
        daemons = {name: PanelDaemon() for name in sockets}
        for name, daemon in daemons.items():
            daemon.jobs = [Job(f'job-{number}', tool, 'lab.invalid', [], state='running',
                process=SimpleNamespace(pid=10000 + number + (100 if name == 'beta' else 0), returncode=None))
                for number, tool in enumerate(('ffuf', 'katana', 'httpx', 'nmap', 'subfinder'))]
        entered, release = asyncio.Event(), asyncio.Event()
        kills = []

        async def router(socket, data):
            name = next(name for name, path in sockets.items() if path == socket)
            if data['cmd'] == 'kill':
                kills.append((name, data.copy()))
                entered.set()
                await release.wait()
                job = next(job for job in daemons[name].jobs if job.id == data['job'])
                job.state, job.process.returncode = 'killed', -15
                return {'ok': True, 'result': job.view()}
            response = await daemons[name].request(socket, data)
            if data['cmd'] == 'status':
                response['result']['instance_id'] = 'instance-' + name
            return response

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(sockets['alpha'], profiles=sockets)
            async with app.run_test(size=(150, 48)) as pilot:
                table = app.query_one('#jobs', DataTable)
                assert table.row_count == 5
                for number in range(5):
                    row = [cell.plain for cell in table.get_row_at(number)]
                    assert row[1:4] == [f'job-{number}', str(10000 + number), 'alpha']
                table.focus()
                table.move_cursor(row=0)
                await pilot.press('k')
                await asyncio.wait_for(entered.wait(), 2)
                app._switch_to_profile('beta')
                assert app.profile == 'alpha'  # No in-flight mutation can drift to another socket.
                release.set()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert kills == [('alpha', {'cmd': 'kill', 'job': 'job-0', 'expected_instance': 'instance-alpha'})]
                assert daemons['alpha'].jobs[0].state == 'killed'
                assert all(job.state == 'running' for job in daemons['alpha'].jobs[1:] + daemons['beta'].jobs)
                app._switch_to_profile('beta')
                await app.workers.wait_for_complete()
                await app.refresh_view(force=True)
                assert table.get_row_at(0)[2].plain == '10100'
                assert table.get_row_at(0)[3].plain == 'beta'
                command = app.query_one('#command', Input)
                command.focus()
                await pilot.press('k')
                assert command.value == 'k' and len(kills) == 1
                table.focus()
                app.query_one('#activity-tabs', TabbedContent).active = 'process-tab'
                app.query_one('#stop-job', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert daemons['beta'].jobs[0].state == 'killed'
    asyncio.run(scenario())


def test_metered_jobs_use_shared_bucket_instead_of_reserving_idle_rps():
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True, parallel=128, host_parallel=128,
                                rate_cap=5)
        assert controller._reservation('ffuf', {'rate': 5}) == 0
        assert controller._reservation('subfinder', {'rate': 1}) == 1
        entered = 0
        release = asyncio.Event()

        async def occupy():
            nonlocal entered
            async with controller.slot(0, 'lab.invalid'):
                entered += 1
                await release.wait()

        tasks = [asyncio.create_task(occupy()) for _ in range(105)]
        await asyncio.sleep(.02)
        assert entered == controller.running_jobs == 105 and controller.reserved_rate == 0
        assert controller.request_governor.global_bucket.rate == 5
        release.set()
        await asyncio.gather(*tasks)
        await controller.close()
    asyncio.run(scenario())
