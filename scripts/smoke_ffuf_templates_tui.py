#!/usr/bin/env python3
"""Real TUI/IPC/FFUF checks for mixed payloads and selected fuzz locations."""

import asyncio
import http.server
import json
import shlex
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from compare_ffuf_modes import Fixture
from textual.widgets import Button, DataTable, TextArea

from warden.core import Controller, Scope
from warden.daemon import serve
from warden.environment import configure_path
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog
from warden.workspaces import WorkspaceManager


async def main():
    configure_path()
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.records = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    controller = Controller(Scope(['127.0.0.1']), True, rate_cap=20, host_rate_cap=20)
    rows = []
    try:
        with tempfile.TemporaryDirectory(prefix='warden-fuzz-ui-', dir='/dev/shm') as temporary:
            root = Path(temporary)
            scope, socket, words = root / 'scope', root / 'warden.sock', root / 'words'
            scope.write_text('127.0.0.1\n')
            words.write_text('public\n../other\n%2fpublic\nadmin\n')
            original = words.read_bytes()
            base = f'http://127.0.0.1:{server.server_port}'
            with patch('warden.daemon.Controller', return_value=controller):
                service = asyncio.create_task(serve(socket, scope, True, 1, 20))
                try:
                    for _ in range(200):
                        if socket.exists():
                            break
                        if service.done():
                            await service
                        await asyncio.sleep(.02)
                    app = WardenApp(socket, workspace_manager=WorkspaceManager(root / 'workspaces'))
                    async with app.run_test(size=(150, 55)) as pilot:
                        app._target_set(base)
                        for name, flags in [('path', ['-u', base + '/FUZZ']),
                                            ('query', ['-u', base + '/search?q=FUZZ']),
                                            ('body', ['-u', base + '/submit', '-d', 'q=FUZZ',
                                                      '-H', 'Content-Type: application/x-www-form-urlencoded'])]:
                            before = len(server.records)
                            app.selected_options['ffuf'] = {'timeout': 30, 'rate': 20,
                                'sensitive_approved': True, 'unsafe_verb_approved': True}
                            app._configure_tool('ffuf')
                            await pilot.pause()
                            app.screen.query_one('#option-native_args', TextArea).load_text(
                                shlex.join(['-w', str(words), '-t', '2', '-mc', '200', *flags]))
                            app.screen.query_one('#options-apply', Button).press()
                            await pilot.pause()
                            await app.workers.wait_for_complete()
                            assert not isinstance(app.screen, OptionsDialog), 'template was rejected by the TUI'
                            app.query_one('#roster', DataTable).focus()
                            await pilot.press('r')
                            await app.workers.wait_for_complete()
                            job = list(controller.jobs.values())[-1]
                            await asyncio.wait_for(asyncio.shield(job.task), 45)
                            assert job.state == 'succeeded' and job.candidates == 4, job.view()
                            assert job.requests_sent == len(server.records) - before == 4
                            assert words.read_bytes() == original
                            assert all(item.tool == 'ffuf' for item in controller.jobs.values())
                            rows.append({'case': name, 'passed': True, 'candidates': job.candidates,
                                         'requests': job.requests_sent, 'wordlist_unchanged': True})
                finally:
                    service.cancel()
                    await asyncio.gather(service, return_exceptions=True)
    finally:
        await controller.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    report = {'passed': all(row['passed'] for row in rows), 'external_targets': 0,
              'method': 'actual TUI dialog -> IPC -> FFUF -> shared meter -> candidates', 'cases': rows}
    Path('reports/ffuf-templates-tui.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))


if __name__ == '__main__':
    asyncio.run(main())
