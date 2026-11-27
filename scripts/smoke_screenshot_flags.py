#!/usr/bin/env python3
"""Exact FFUF screenshot -> real TUI -> IPC -> FFUF -> status-range results."""
import asyncio
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from textual.widgets import Button, DataTable, Input, TextArea

from warden.core import Controller, Scope
from warden.daemon import serve
from warden.tui import WardenApp
from warden.workspaces import WorkspaceManager


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        code = {'/ok': 200, '/created': 201, '/edge': 299, '/redirect': 301}.get(self.path, 404)
        self.server.hits.append((self.path, code))
        body = b'local status range fixture'
        self.send_response(code)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


async def main():
    from warden.environment import configure_path

    configure_path()
    server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.daemon_threads = True
    server.hits = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=5)
    try:
        with tempfile.TemporaryDirectory(prefix='warden-screenshot-') as temporary:
            root = Path(temporary)
            scope = root / 'scope.txt'
            scope.write_text('127.0.0.1/32\n')
            words = root / 'word list.txt'
            words.write_text('ok\ncreated\nedge\nredirect\nmissing\n')
            socket = root / 'daemon.sock'
            with patch('warden.daemon.Controller', return_value=controller):
                service = asyncio.create_task(serve(socket, scope, True, 1, 5))
                try:
                    for _ in range(200):
                        if socket.exists():
                            break
                        if service.done():
                            await service
                        await asyncio.sleep(.01)
                    app = WardenApp(socket, workspace_manager=WorkspaceManager(root / 'workspaces'))
                    async with app.run_test(size=(130, 45)) as pilot:
                        await app.refresh_view(force=True)
                        table = app.query_one('#roster', DataTable)
                        table.focus()
                        table.move_cursor(row=list(app.roster).index('ffuf'))
                        await pilot.press('space')
                        await pilot.pause()
                        raw = '-t 11, -mc 200-299,301'
                        app.screen.query_one('#option-native_args', TextArea).load_text(raw)
                        app.screen.query_one('#option-wordlist', Input).value = str(words)
                        app.screen.query_one('#options-apply', Button).press()
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        await pilot.pause()
                        assert app.selected_options['ffuf']['threads'] == 11
                        assert app.selected_options['ffuf']['match_codes'] == '200-299,301'
                        assert not controller.jobs  # Apply selects; launch remains explicit.
                        target = f'http://127.0.0.1:{server.server_port}'
                        app._target_set(target)
                        table.focus()
                        await pilot.press('r')
                        await pilot.pause()
                        await app.workers.wait_for_complete()
                        job = next(iter(controller.jobs.values()))
                        await asyncio.wait_for(asyncio.shield(job.task), 45)
                        values = {row['value'] for row in controller.candidates}
                        assert job.state == 'succeeded', job.view()
                        assert values == {target + path for path in ('/ok', '/created', '/edge', '/redirect')}, values
                        assert job.command[job.command.index('-t') + 1] == '11'
                        assert job.command[job.command.index('-mc') + 1] == '200-299,301'
                        assert job.requests_sent == len(server.hits) == 5
                        result = {'passed': True, 'native_input': raw, 'command': job.command,
                                  'state': job.state, 'candidates': sorted(values), 'origin_statuses': server.hits,
                                  'metered_requests': job.requests_sent, 'apply_did_not_launch': True,
                                  'range_200_299_and_301_matched': True, 'status_404_excluded': True}
                        Path('reports/screenshot-flags-live.json').write_text(json.dumps(result, indent=2) + '\n')
                        print(json.dumps(result), flush=True)
                finally:
                    service.cancel()
                    await asyncio.gather(service, return_exceptions=True)
    finally:
        await controller.close()
        await asyncio.to_thread(server.shutdown)
        server.server_close()
        thread.join(timeout=5)


if __name__ == '__main__':
    asyncio.run(main())
