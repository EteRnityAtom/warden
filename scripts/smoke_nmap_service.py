"""Exercise Nmap -sV through a real TUI/IPC session against a loopback SSH banner."""

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Button, DataTable, Input, TextArea

from warden.core import Controller, Scope
from warden.daemon import serve
from warden.environment import configure_path
from warden.tui import WardenApp
from warden.workspaces import WorkspaceManager


async def main():
    configure_path()
    hits = []
    async def banner(reader, writer):
        hits.append(True)
        try:
            writer.write(b'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n')
            await writer.drain()
            await asyncio.wait_for(reader.read(1024), 2)
        except (TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
    server = await asyncio.start_server(banner, '127.0.0.1', 0)
    port = server.sockets[0].getsockname()[1]
    controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=5)
    with tempfile.TemporaryDirectory(prefix='native-tui-') as temporary:
        root = Path(temporary)
        scope = root / 'scope'
        scope.write_text('127.0.0.1/32\n')
        socket = root / 'test.sock'
        with patch('warden.daemon.Controller', return_value=controller):
            service = asyncio.create_task(serve(socket, scope, True, 1, 5))
            try:
                for _ in range(200):
                    if socket.exists():
                        break
                    await asyncio.sleep(.01)
                app = WardenApp(socket, workspace_manager=WorkspaceManager(root / 'workspaces'))
                async with app.run_test(size=(150, 45)) as pilot:
                    table = app.query_one('#roster', DataTable)
                    table.focus()
                    table.move_cursor(row=list(app.roster).index('nmap'))
                    await pilot.press('space')
                    for name, value in {'native_args': f'-Pn -sV -p{port} --version-intensity 0 --host-timeout 30s --max-retries 0',
                                        'timeout': '60'}.items():
                        if name == 'native_args':
                            app.screen.query_one('#option-' + name, TextArea).load_text(value)
                        else:
                            app.screen.query_one('#option-' + name, Input).value = value
                    app.screen.query_one('#options-apply', Button).press()
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    assert app.selected == {'nmap'} and not controller.jobs
                    app._target_set('127.0.0.1')
                    table.focus()
                    await pilot.press('r')
                    await app.workers.wait_for_complete()
                    assert len(controller.jobs) == 1
                    job = next(iter(controller.jobs.values()))
                    await asyncio.wait_for(asyncio.shield(job.task), 60)
                    assert job.state == 'succeeded', job.view()
                    values = [row['value'] for row in controller.candidates]
                    assert f'127.0.0.1:{port}' in values, values
                    record = controller.candidates[0]['evidence']['record']
                    assert record['service'] == 'ssh' and record['version'], (record, list(job.stderr))
                    assert '-sV' in job.command and '-Pn' in job.command and hits
                    assert job.view()['traffic']['http_requests'] is None
                    result = {'passed': True, 'path': 'real TUI native flags -> real local IPC -> Nmap service detection -> SSH service candidate',
                              'job_state': job.state, 'command': job.command, 'candidate_urls': values,
                              'traffic': job.view()['traffic'], 'fixture_connections': len(hits), 'service_record': record,
                              'engagement_daemon_used': False}
                    (Path.cwd() / 'reports/warden-nmap-service-live.json').write_text(json.dumps(result, indent=2))
                    print(json.dumps(result), file=sys.__stdout__, flush=True)
            finally:
                service.cancel()
                await asyncio.gather(service, return_exceptions=True)
    server.close()
    await server.wait_closed()


if __name__ == '__main__':
    asyncio.run(main())

