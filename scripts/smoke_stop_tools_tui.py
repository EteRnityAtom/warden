#!/usr/bin/env python3
"""Show five real tool PIDs and stop only FFUF through the actual TUI/IPC."""

import asyncio
import contextlib
import http.server
import json
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from textual.widgets import DataTable

from warden.core import Controller, Scope
from warden.daemon import serve
from warden.environment import configure_path
from warden.tui import WardenApp
from warden.workspaces import WorkspaceManager


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(8)
        good = self.path == '/' or self.path.startswith('/word')
        body = (b'<html><a href="/word000">one</a></html>' if good else b'missing')
        self.send_response(200 if good else 404)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            self.wfile.write(body)

    def log_message(self, *_args):
        pass


async def main():
    configure_path()
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    controller = Controller(Scope(['127.0.0.1']), True, parallel=8, host_parallel=8,
                            rate_cap=10, host_rate_cap=10)
    report = {'external_targets': 0, 'passed': False}
    try:
        with tempfile.TemporaryDirectory(prefix='wstop-') as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            socket, scope, words = root / 'warden.sock', root / 'scope', root / 'words'
            scope.write_text('127.0.0.1\n')
            words.write_text(''.join(f'word{number:03}\n' for number in range(1000)))
            target = f'http://127.0.0.1:{server.server_port}/'
            for tool in ('ffuf', 'katana', 'feroxbuster', 'gobuster', 'httpx'):
                options = {'timeout': 60, 'native_timeout': 15, 'rate': 2, 'threads': 1}
                if tool in {'ffuf', 'feroxbuster', 'gobuster'}:
                    options['wordlist'] = str(words)
                if tool == 'katana':
                    options['depth'] = 1
                await controller.submit(tool, target, options)
            deadline = time.monotonic() + 30
            while not all(job.view()['pid'] for job in controller.jobs.values()):
                assert time.monotonic() < deadline, [job.view() for job in controller.jobs.values()]
                await asyncio.sleep(.01)
            with patch('warden.daemon.Controller', return_value=controller):
                service = asyncio.create_task(serve(socket, scope, True, 8, 10))
                try:
                    while not socket.exists():
                        if service.done():
                            await service
                        await asyncio.sleep(.01)
                    app = WardenApp(socket, workspace_manager=WorkspaceManager(root / 'workspaces'))
                    async with app.run_test(size=(160, 50)) as pilot:
                        table = app.query_one('#jobs', DataTable)
                        assert table.row_count == 5
                        rows = [[cell.plain for cell in table.get_row_at(index)] for index in range(5)]
                        assert all(row[2].isdigit() for row in rows), rows
                        ffuf = next(job for job in controller.jobs.values() if job.tool == 'ffuf')
                        table.move_cursor(row=table.get_row_index(ffuf.id))
                        table.focus()
                        await pilot.press('k')
                        await app.workers.wait_for_complete()
                        assert ffuf.state == 'killed' and ffuf.view()['pid'] is None
                        others = [job for job in controller.jobs.values() if job is not ffuf]
                        # The one-request tools (katana, httpx) can finish before the
                        # kill round-trip returns; what the check must prove is that
                        # the group cleanup stopped only ffuf.
                        assert all(job.state in {'running', 'succeeded'} for job in others), [
                            (job.tool, job.state) for job in others]
                        assert all(job.view()['pid'] for job in others if job.state == 'running')
                        report.update(passed=True, process_rows=rows, stopped_job=ffuf.id,
                            stopped_last_pid=ffuf.view()['last_pid'], other_tools_running=[job.tool for job in others],
                            method='real FFUF/Katana/Feroxbuster/Gobuster/HTTPx -> TUI K -> IPC -> group cleanup')
                finally:
                    service.cancel()
                    await asyncio.gather(service, return_exceptions=True)
    except Exception as error:  # noqa: BLE001 - retain diagnostics and clean every local tool
        report['error'] = f'{type(error).__name__}: {error}'
    finally:
        await controller.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    Path('reports/stop-tools-tui.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report), flush=True)
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
