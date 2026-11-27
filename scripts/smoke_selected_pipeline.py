#!/usr/bin/env python3
"""Real selected-tool TUI pipeline, including same-body parameter URL retention."""

import asyncio
import http.server
import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from textual.widgets import DataTable

from warden.daemon import request, serve
from warden.tui import WardenApp


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        body = b'<html><a href="/plain">plain</a><a href="/search?q=1">search</a></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


async def main():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.hits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    result = {'kind': 'real HTTPx -> Katana through TUI, daemon, meter, run filters and export',
              'external_targets': 0}
    try:
        with tempfile.TemporaryDirectory(prefix='warden-live-pipeline-', dir='/dev/shm') as temporary:
            root = Path(temporary)
            scope = root / 'scope.txt'
            scope.write_text('127.0.0.1/32\n')
            socket = root / 'daemon.sock'
            daemon = asyncio.create_task(serve(socket, scope, True, 3, 5))
            try:
                for _ in range(200):
                    if socket.exists():
                        break
                    await asyncio.sleep(.02)
                app = WardenApp(socket)
                async with app.run_test(size=(150, 48)) as pilot:
                    await pilot.pause()
                    await app.refresh_view(force=True)
                    app.selected.update({'httpx', 'katana'})
                    app.selected_options.update({'httpx': {'timeout': 30}, 'katana': {'timeout': 30, 'depth': 2}})
                    app._target_set(f'http://127.0.0.1:{server.server_port}')
                    app.query_one('#roster', DataTable).focus()
                    await pilot.press('u')
                    await app.workers.wait_for_complete()
                    assert app._candidate_run
                    for _ in range(300):
                        view = await request(socket, {'cmd': 'run-get', 'run': app._candidate_run})
                        if view['result']['state'] != 'running':
                            break
                        await asyncio.sleep(.1)
                    assert view['result']['state'] == 'succeeded', view
                    result['jobs'] = (await request(socket, {'cmd': 'jobs'}))['result']
                    result['all_candidates'] = (await request(socket, {'cmd': 'candidates', 'run': app._candidate_run}))['result']
                    result['run'] = view['result']
                    rows = await request(socket, {'cmd': 'run-results', 'run': app._candidate_run})
                    assert rows['result']['total'] and all('?q=1' in row['value'] for row in rows['result']['rows']), rows
                    jobs = result['jobs']
                    assert {job['tool'] for job in jobs} == {'httpx', 'katana'}
                    exported = root / 'params.ndjson'
                    export = await request(socket, {'cmd': 'export', 'path': str(exported), 'format': 'ndjson',
                        'params_only': True, 'run': app._candidate_run})
                    assert export['ok'] and len(exported.read_text().splitlines()) == rows['result']['total']
                    await app.refresh_view(force=True)
                    assert app.cand_filter == 'params'
                    measured = sum(job['requests_sent'] for job in jobs)
                    assert measured == server.hits
                    result.update(passed=True, state=view['result']['state'], tools=sorted({job['tool'] for job in jobs}),
                                  parameter_urls=rows['result']['total'], requests_sent=measured,
                                  origin_hits=server.hits, export=export['ok'])
            finally:
                daemon.cancel()
                await asyncio.gather(daemon, return_exceptions=True)
    except Exception as error:  # noqa: BLE001 - report the failure instead of aborting
        result.update(passed=False, error=f'{type(error).__name__}: {error}')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    output = ROOT / 'reports' / 'selected_pipeline_live.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key not in {'jobs', 'all_candidates', 'run'}}))
    return 0 if result.get('passed') else 1


raise SystemExit(asyncio.run(main()))
