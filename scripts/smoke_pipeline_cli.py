#!/usr/bin/env python3
"""Real HTTPx/Katana, CLI and IPC on an owned loopback HTTP fixture only."""

import asyncio
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

from warden.daemon import request, serve
from warden.environment import configure_path


async def main():
    configure_path()
    report = {'passed': False, 'method': __doc__, 'external_targets': 0}
    hits = []

    async def handler(reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
            hits.append(head.split(b'\r\n', 1)[0].decode('ascii', 'replace'))
            body = b'<html><title>Owned fixture</title><a href="/search?q=1">query</a></html>'
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
            await writer.drain()
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    with tempfile.TemporaryDirectory(prefix='wpipe-') as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        socket = root / 'warden.sock'
        origin = await asyncio.start_server(handler, '127.0.0.1', 0)
        url = f'http://127.0.0.1:{origin.sockets[0].getsockname()[1]}/'
        daemon = asyncio.create_task(serve(socket, None, True, 2, 5, native_mode=True, enforce_scope=False))
        try:
            assert shutil.which('httpx') and shutil.which('katana'), 'required native tools missing'
            for _ in range(200):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            pipeline = root / 'pipeline.yaml'
            pipeline.write_text(f'version: 1\nname: owned-web\ntarget: {url}\ntimeout: 60\nmax_targets: 3\nnodes:\n'
                '  - id: probe\n    tool: httpx\n    input: target\n    output: endpoint\n'
                '    options: {native_args: "-title -sc -timeout 3", timeout: 30}\n'
                '  - id: crawl\n    tool: katana\n    input: {from: [probe], kind: endpoint, transform: url}\n'
                '    on_upstream_failure: skip\n    output: endpoint\n'
                '    options: {native_args: "-d 2 -ct 10s -iqp", timeout: 30}\n')

            async def cli(*arguments):
                process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'warden.cli', '--socket', str(socket),
                    *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(process.communicate(), 60)
                assert process.returncode == 0, err.decode() + out.decode()
                reply = json.loads(out)
                assert reply['ok'], reply
                return reply['result']

            plan = await cli('pipeline-preview', str(pipeline))
            assert plan['valid'] and not hits and not plan['execution_performed'], plan
            state = (await request(socket, {'cmd': 'status'}))['result']
            assert state['jobs'] == state['runs'] == 0
            submitted = await cli('run-pipeline', str(pipeline))
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline:
                run = (await request(socket, {'cmd': 'run-get', 'run': submitted['id']}))['result']
                if run['state'] != 'running':
                    break
                await asyncio.sleep(.1)
            progress = await cli('run-progress', submitted['id'])
            assert progress['state'] == 'succeeded', progress
            assert progress['stages_completed'] == progress['stages_total'] == progress['jobs_total'] == 2
            assert progress['candidates'] >= 2 and hits, progress
            report.update(passed=True, tools=['httpx', 'katana'], preview_launched_jobs=0,
                preview_origin_requests=0, origin_requests=len(hits), progress=progress)
        except Exception as error:  # noqa: BLE001 - retain a diagnostic after cleanup
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)
            origin.close()
            await origin.wait_closed()
    destination = Path('reports/pipeline-cli-smoke.json')
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
