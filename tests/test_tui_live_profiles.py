import asyncio
import json
import os
import shlex
from unittest.mock import patch

from test_tui_panels import log_text
from test_tui_selection import point_at
from textual.widgets import DataTable, Input, TabbedContent

from warden.core import Controller, Job, Scope
from warden.daemon import request, serve
from warden.tui import WardenApp


async def ready(socket, service):
    for _ in range(200):
        if socket.exists():
            return
        if service.done():
            await service
        await asyncio.sleep(.01)
    raise AssertionError('daemon did not start')


async def until(predicate):
    for _ in range(400):
        if predicate():
            return
        await asyncio.sleep(.025)
    raise AssertionError('expected local state did not arrive')


def test_live_watch_emits_new_asset_alert_and_stops(tmp_path):
    async def scenario():
        scope = tmp_path / 'scope'
        scope.write_text('lab.invalid\n*.lab.invalid\n')
        feed = tmp_path / 'hosts'
        feed.write_text('old.lab.invalid\n')
        binary = tmp_path / 'subfinder'
        binary.write_text('#!/bin/sh\ncat ' + shlex.quote(str(feed)) + '\n')
        binary.chmod(0o700)
        controller = Controller(Scope(['lab.invalid', '*.lab.invalid']), True)
        socket = tmp_path / 'test.sock'
        with (patch('warden.daemon.Controller', return_value=controller),
              patch.dict(os.environ, {'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']})):
            service = asyncio.create_task(serve(socket, scope, True, 2, 5))
            try:
                await ready(socket, service)
                app = WardenApp(socket)
                async with app.run_test(size=(150, 45)) as pilot:
                    app._target_set('lab.invalid')
                    point_at(app, 'subfinder')
                    await pilot.press('w')
                    assert not controller.monitors
                    app.screen.query_one('#watch-interval', Input).value = '1'
                    await pilot.press('enter')
                    await app.workers.wait_for_complete()
                    await until(lambda: any(e['kind'] == 'monitor_baseline' for e in controller.events))
                    feed.write_text('old.lab.invalid\nnew.lab.invalid\n')
                    await until(lambda: any(e['kind'] == 'monitor_diff' and e.get('added_count') for e in controller.events))
                    diff_seq = next(e['seq'] for e in controller.events
                                    if e['kind'] == 'monitor_diff' and e.get('added_count'))
                    await app.refresh_view()
                    # A timer poll may already be in flight; refresh_view
                    # coalesces with it. Wait for the actual event cursor,
                    # rather than assuming one pilot pause flushes the RPC.
                    await until(lambda: app.last_seq >= diff_seq)
                    await pilot.pause()
                    assert app._new_asset_count >= 1
                    app.query_one('#activity-tabs', TabbedContent).active = 'event-tab'
                    await pilot.pause()
                    assert 'NEW ASSETS (1): new.lab.invalid' in log_text(app, '#events')
                    assert app.query_one('#monitors', DataTable).row_count == 1
                    app.query_one('#activity-tabs', TabbedContent).active = 'watch-tab'
                    await pilot.pause()
                    await pilot.click('#stop-watch')
                    await app.workers.wait_for_complete()
                    assert next(iter(controller.monitors.values()))['state'] == 'stopped'
                    assert not controller.notifications_status()['enabled']
                    assert all(j.tool == 'subfinder' for j in controller.jobs.values())
            finally:
                service.cancel()
                await asyncio.gather(service, return_exceptions=True)
    asyncio.run(scenario())


def test_two_real_daemons_isolate_candidates_and_breakers(tmp_path):
    async def scenario():
        controllers, sockets, scopes = [], [], []
        for name in ('recon', 'sqli'):
            root = tmp_path / name
            root.mkdir(mode=0o700)
            scope = root / 'scope'
            scope.write_text('lab.invalid\n')
            controller = Controller(Scope(['lab.invalid']), True)
            job = Job(name, 'katana', 'https://lab.invalid/' + name, [])
            job.state = 'succeeded'
            controller.jobs[name] = job
            controller._candidate(job, f'https://lab.invalid/{name}?q=one')
            controllers.append(controller)
            sockets.append(root / 'test.sock')
            scopes.append(scope)
        controllers[1].failures[('sqlmap', 'lab.invalid', 'network')] = 3
        services = []
        with patch('warden.daemon.Controller', side_effect=controllers):
            try:
                for socket, scope in zip(sockets, scopes, strict=True):
                    service = asyncio.create_task(serve(socket, scope, True, 2, 5))
                    services.append(service)
                    await ready(socket, service)
                app = WardenApp(sockets[0], dict(zip(('recon', 'sqli'), sockets, strict=True)))
                async with app.run_test(size=(150, 45)) as pilot:
                    assert '/recon?' in app.query_one('#candidates', DataTable).get_row_at(0)[2].plain
                    point_at(app, 'subfinder')
                    await pilot.press('p')
                    await app.workers.wait_for_complete()
                    assert app.profile == 'sqli'
                    assert '/sqli?' in app.query_one('#candidates', DataTable).get_row_at(0)[2].plain
                    assert not app.target and not app.selected
                    output = tmp_path / 'sqli-only.ndjson'
                    point_at(app, 'subfinder')
                    await pilot.press('c', 'c')
                    await app.workers.wait_for_complete()
                    await pilot.click('#export-candidates')
                    app.screen.query_one('#export-path', Input).value = str(output)
                    await pilot.press('enter')
                    await app.workers.wait_for_complete()
                    assert '/sqli?' in json.loads(output.read_text())['value']
                    rejected = await request(sockets[1], {'cmd': 'run', 'tool': 'sqlmap',
                                             'target': 'https://lab.invalid/x?id=1', 'options': {}})
                    assert not rejected['ok'] and 'circuit' in rejected['error']
                    assert not controllers[0].failures
                    controllers[0]._prepare('sqlmap', 'https://lab.invalid/x?id=1', {})
                    assert len(controllers[0].candidates) == len(controllers[1].candidates) == 1
            finally:
                for service in services:
                    service.cancel()
                await asyncio.gather(*services, return_exceptions=True)
    asyncio.run(scenario())
