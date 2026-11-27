#!/usr/bin/env python3
"""Real WhatWeb concurrency and shared-meter settings against an owned origin."""
import asyncio
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from warden.core import Controller, Scope
from warden.environment import configure_path


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits += 1
        body = b'<html><title>Warden local proof</title></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


async def main():
    configure_path()
    server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.daemon_threads = True
    server.hits = 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    controller = Controller(Scope(['127.0.0.1/32']), True, rate_cap=5, parallel=1)
    try:
        with tempfile.TemporaryDirectory(prefix='warden-whatweb-'):
            raw = '--max-threads 11, --open-timeout 2, --read-timeout 2, --plugins Title,'
            target = f'http://127.0.0.1:{server.server_port}'
            submitted = await controller.submit('whatweb', target, {'native_args': raw, 'rate': 2, 'timeout': 20})
            job = controller.jobs[submitted['id']]
            await asyncio.wait_for(asyncio.shield(job.task), 25)
            assert job.state == 'succeeded', job.view()
            assert '--max-threads=11' in job.command
            assert job.requests_sent == server.hits > 0
            assert job.rate == 2
            assert any(row['value'] == target for row in controller.candidates)
            traffic = job.view()['traffic']
            assert traffic['limits']['threads'] == '11'
            result = {'passed': True, 'native_input': raw, 'command': job.command, 'state': job.state,
                      'shared_rate': job.rate, 'origin_requests': server.hits,
                      'measured_requests': job.requests_sent, 'candidates': job.candidates, 'traffic': traffic}
            Path('reports/whatweb-native-live.json').write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps(result), flush=True)
    finally:
        await controller.close()
        await asyncio.to_thread(server.shutdown)
        server.server_close()


if __name__ == '__main__':
    asyncio.run(main())
