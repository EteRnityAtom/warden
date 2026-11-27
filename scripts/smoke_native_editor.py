#!/usr/bin/env python3
"""Replay the reported FFUF editor input through real TUI, IPC, tool and meter."""
import asyncio
import json
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from smoke_native_flags import Fixture, Server
from textual.widgets import Button, DataTable, Static, TextArea

from warden.core import Controller, Scope
from warden.daemon import serve
from warden.environment import configure_path
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog
from warden.workspaces import WorkspaceManager


class EditorFixture(Fixture):
    def do_GET(self):
        if self.path == '/empty.php':
            self.hits.append({'path': self.path, 'status': 200})
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.end_headers()
        else:
            super().do_GET()


async def main():
    configure_path()
    Fixture.hits.clear()
    server = Server(('127.0.0.1', 0), EditorFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=5)
    with tempfile.TemporaryDirectory(prefix='warden-native-editor-') as temporary:
        root = Path(temporary)
        socket = root / 'test.sock'
        scope = root / 'scope'
        scope.write_text('127.0.0.1/32\n')
        words = root / 'word list.txt'
        words.write_text('file\nempty\n')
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
                    table = app.query_one('#roster', DataTable)
                    table.focus()
                    table.move_cursor(row=list(app.roster).index('ffuf'))
                    await pilot.press('space')
                    await pilot.pause()
                    editor = app.screen.query_one('#option-native_args', TextArea)
                    editor.load_text('-mc200,,201 -fs0')
                    app.screen.query_one('#options-apply', Button).press()
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    assert isinstance(app.screen, OptionsDialog) and not controller.jobs
                    error_text = str(app.screen.query_one('#options-error', Static).render())
                    assert '-mc' in error_text, error_text
                    raw = f'-mc 200,-fs 0\n-w "{words}"\n-e .php -t2 -timeout2 -fr "never match,-fs0"'
                    editor.load_text(raw)
                    editor.focus()
                    await pilot.press('ctrl+enter')
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    assert app.selected == {'ffuf'} and not controller.jobs
                    assert app.selected_options['ffuf']['filter_size'] == '0'
                    app._target_set(f'http://127.0.0.1:{server.server_port}')
                    table.focus()
                    await pilot.press('r')
                    await app.workers.wait_for_complete()
                    assert len(controller.jobs) == 1
                    job = next(iter(controller.jobs.values()))
                    await asyncio.wait_for(asyncio.shield(job.task), 60)
                    assert job.state == 'succeeded', job.view()
                    values = [row['value'] for row in controller.candidates]
                    assert any(value.endswith('/file.php') for value in values), values
                    assert not any(value.endswith('/empty.php') for value in values), values
                    assert any(hit['path'] == '/empty.php' for hit in Fixture.hits)
                    assert job.command[job.command.index('-fs') + 1] == '0'
                    assert 'never match,-fs0' in job.command
                    assert job.requests_sent == len(Fixture.hits) > 0
                    result = {'passed': True, 'path': 'multiline TUI native editor -> IPC -> FFUF -> request meter -> filtered candidates',
                              'reported_input': '-mc 200,-fs 0', 'native_input': raw, 'command': job.command,
                              'empty_response_was_probed': True, 'zero_size_response_filtered': True,
                              'candidate_urls': values, 'metered_requests': job.requests_sent,
                              'origin_requests': len(Fixture.hits), 'validation_error_recovered': True,
                              'production_daemon_used': False}
                    (Path.cwd() / 'reports/native-editor-live.json').write_text(json.dumps(result, indent=2))
                    print(json.dumps(result), flush=True)
            finally:
                service.cancel()
                await asyncio.gather(service, return_exceptions=True)
    await asyncio.to_thread(server.shutdown)
    server.server_close()
    thread.join(timeout=5)


if __name__ == '__main__':
    asyncio.run(main())
