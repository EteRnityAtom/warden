#!/usr/bin/env python3
"""Exercise independent real daemons/jobs using sleeping local fixture processes.

This measures orchestration/isolation, not the CPU/RAM cost of real scanners.
It never launches a security scan or contacts an external target.
"""

import argparse
import asyncio
import json
import os
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import psutil
from textual.widgets import DataTable

from warden.daemon import request
from warden.tui import WardenApp
from warden.workspaces import WorkspaceManager


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profiles', type=int, default=2)
    parser.add_argument('--jobs', type=int, default=5)
    parser.add_argument('--delete-profile', action='store_true', help='delete/archive one owned fixture workspace while the others keep running')
    parser.add_argument('--output', type=Path, default=Path('reports/workspace-stress.json'))
    args = parser.parse_args()
    if not 1 <= args.profiles <= 64 or not 1 <= args.jobs <= 256:
        parser.error('profiles must be 1..64; jobs must be 1..256')
    report = {'method': __doc__, 'requested_profiles': args.profiles, 'jobs_per_profile': args.jobs,
              'external_targets': 0, 'passed': False}
    started = time.monotonic()
    owned_processes = {}
    with tempfile.TemporaryDirectory(prefix='wscale-') as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        plugins = root / 'plugins'
        plugins.mkdir(mode=0o700)
        binary = root / 'warden-load-fixture'
        binary.write_text('#!/bin/sh\nprintf "%s\\n" "$1"\nexec /bin/sleep 600\n')
        binary.chmod(0o700)
        (plugins / 'fixture.py').write_text(
            'from warden.adapters.spec import ToolSpec, plain_line\n'
            'SPECS=(ToolSpec("load-fixture","warden-load-fixture",'
            'lambda t,o,c:["warden-load-fixture",t],plain_line),)\n')
        manager = WorkspaceManager(root / 'workspaces')
        records, jobs = {}, {}
        gate = asyncio.Semaphore(4)

        async def create(number):
            name = f'profile{number:02}'
            async with gate:
                records[name] = await manager.create(name, [name + '.lab.invalid'], True, False,
                    limits={'parallel': max(128, args.jobs), 'host_parallel': max(128, args.jobs),
                            'rate_cap': max(128, args.jobs), 'host_rate_cap': max(128, args.jobs)})
            print('ready ' + name, flush=True)

        async def inspect(name, data):
            response = await request(Path(records[name]['socket']), data)
            assert response.get('ok'), (name, response)
            return response['result']

        async def launch(name):
            for _ in range(args.jobs):
                await inspect(name, {'cmd': 'run', 'tool': 'load-fixture', 'target': name + '.lab.invalid',
                                     'options': {'timeout': 600, 'stall_timeout': 590}})
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                rows = await inspect(name, {'cmd': 'jobs', 'state': 'running', 'limit': 500})
                if len(rows) == args.jobs and all(row['pid'] for row in rows):
                    jobs[name] = rows
                    for row in rows:
                        process = psutil.Process(row['pid'])
                        owned_processes[process.pid] = process.create_time()
                    break
                await asyncio.sleep(.2)
            else:
                raise AssertionError((name, 'jobs did not reach concurrent running state'))
            assert all(row['target'] == name + '.lab.invalid' for row in rows)
            print(f'running {name}: {len(rows)}', flush=True)

        async def stop(name):
            async with gate:
                try:
                    await manager.stop(name, discard=True, expected_identity=records[name]['identity'])
                except (OSError, ValueError, RuntimeError):
                    await manager._terminate(manager.records().get(name, records[name]))

        try:
            environment = {'WARDEN_PLUGINS': str(plugins), 'PATH': str(root) + os.pathsep + os.environ['PATH']}
            with patch.dict(os.environ, environment):
                await asyncio.gather(*(create(number) for number in range(args.profiles)))
            assert len(manager.records()) == args.profiles
            assert len({row['data'] for row in records.values()}) == args.profiles
            assert len({row['socket'] for row in records.values()}) == args.profiles
            assert len({row['pid'] for row in records.values()}) == args.profiles
            await asyncio.gather(*(launch(name) for name in records))
            live = [row for rows in jobs.values() for row in rows]
            assert len({row['pid'] for row in live}) == len(live) == args.profiles * args.jobs
            assert all(psutil.pid_exists(row['pid']) for row in live)
            latencies, instances = [], {}
            for name in records:
                stamp = time.monotonic()
                info = await inspect(name, {'cmd': 'status'})
                latencies.append(time.monotonic() - stamp)
                assert info['running_jobs'] == info['jobs'] == args.jobs
                instances[name] = info['instance_id']
                candidates = await inspect(name, {'cmd': 'candidates'})
                assert candidates['total'] == 1
                assert candidates['rows'][0]['value'] == name + '.lab.invalid'
            # Read every profile through the actual TUI. No job/control results
            # from the previous socket may remain after a switch.
            profiles = {name: Path(row['socket']) for name, row in records.items()}
            first = next(iter(records))
            app = WardenApp(profiles[first], profiles=profiles, workspace_manager=manager)
            async with app.run_test(size=(160, 50)) as pilot:
                await app._refresh_workspaces()
                workspace_table = app.query_one('#workspaces', DataTable)
                assert workspace_table.row_count == args.profiles
                for index in range(workspace_table.row_count):
                    row = workspace_table.get_row_at(index)
                    name = row[0].plain.removesuffix(' *')
                    assert row[3].plain == str(records[name]['pid'])
                    assert row[4].plain == f'{args.jobs}/0'
                for name in profiles:
                    if app.profile != name:
                        app._switch_to_profile(name)
                    await app.workers.wait_for_complete()
                    await app.refresh_view(force=True)
                    await pilot.pause(.01)
                    table = app.query_one('#jobs', DataTable)
                    assert table.row_count == args.jobs
                    assert {cell[3].plain for cell in (table.get_row_at(index) for index in range(table.row_count))} == {name}
                    assert {cell[1].plain for cell in (table.get_row_at(index) for index in range(table.row_count))} == {row['id'] for row in jobs[name]}
                    assert {cell[2].plain for cell in (table.get_row_at(index) for index in range(table.row_count))} == {str(row['pid']) for row in jobs[name]}
            first_job = jobs[first][0]
            if len(records) > 1:
                second = list(records)[1]
                response = await request(profiles[second], {'cmd': 'kill', 'job': first_job['id'],
                    'expected_instance': instances[first]})
                assert not response['ok'] and 'instance changed' in response['error']
            killed = await inspect(first, {'cmd': 'kill', 'job': first_job['id'], 'expected_instance': instances[first]})
            assert killed['state'] == 'killed' and killed['pid'] is None and killed['last_pid'] == first_job['pid']
            assert len(await inspect(first, {'cmd': 'jobs', 'state': 'running', 'limit': 500})) == args.jobs - 1
            for name in records:
                if name != first:
                    assert (await inspect(name, {'cmd': 'status'}))['running_jobs'] == args.jobs
            if args.delete_profile:
                current = manager.records()[first]
                deleted = await manager.delete(first, expected_revision=manager.revision(current), discard=True)
                assert first not in manager.records() and Path(deleted['archive']).is_dir()
                report['profile_delete_isolated'] = True
                report['deleted_workspace_files_archived'] = deleted['files_retained']
            else:
                await stop(first)
            for name in records:
                if name != first:
                    assert (await inspect(name, {'cmd': 'status'}))['running_jobs'] == args.jobs
            report.update(passed=True, peak_running_jobs=len(live), unique_tool_pids=len(owned_processes),
                unique_daemon_pids=len(records), tui_profiles_checked=len(profiles),
                candidate_isolation=True, cross_instance_stop_rejected=True, single_job_stop_isolated=True,
                workspace_stop_isolated=True, max_status_latency_seconds=round(max(latencies), 3))
        except Exception as error:  # noqa: BLE001 - finish cleanup and retain a diagnostic report
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            await asyncio.gather(*(stop(name) for name in records), return_exceptions=True)
            leftovers = []
            for pid, created in owned_processes.items():
                try:
                    process = psutil.Process(pid)
                    if abs(process.create_time() - created) < .01 and process.status() != psutil.STATUS_ZOMBIE:
                        leftovers.append(pid)
                        process.kill()
                except psutil.Error:
                    pass
            report['leftover_live_tool_processes'] = leftovers
            report['passed'] = report['passed'] and not leftovers
    report['elapsed_seconds'] = round(time.monotonic() - started, 2)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report), flush=True)
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
