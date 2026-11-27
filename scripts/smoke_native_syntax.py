#!/usr/bin/env python3
"""Drive real CLI native tails and direct IPC through an isolated local daemon."""
import asyncio
import json
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from smoke_native_flags import Fixture, Server

from warden.core import Controller, Scope
from warden.daemon import request, serve
from warden.environment import configure_path


async def main():
    configure_path()
    server = Server(('127.0.0.1', 0), Fixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    async def ssh(reader, writer):
        try:
            writer.write(b'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n')
            await writer.drain()
            await asyncio.wait_for(reader.read(4096), 2)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
    ssh_server = await asyncio.start_server(ssh, '127.0.0.1', 0)
    port = ssh_server.sockets[0].getsockname()[1]
    controller = Controller(Scope(['127.0.0.1/32']), True, parallel=1, rate_cap=5)
    with tempfile.TemporaryDirectory(prefix='warden-native-syntax-') as temporary:
        root = Path(temporary)
        socket = root / 'test.sock'
        scope = root / 'scope'
        scope.write_text('127.0.0.1/32\n')
        words = root / 'words with spaces.txt'
        words.write_text('file\n')
        rows = []
        with patch('warden.daemon.Controller', return_value=controller):
            service = asyncio.create_task(serve(socket, scope, True, 1, 5))
            try:
                for _ in range(200):
                    if socket.exists():
                        break
                    if service.done():
                        await service
                    await asyncio.sleep(.01)
                cases = [
                    ('nmap', '127.0.0.1', ['-Pn', '-sV', '-p' + str(port), '--version-intensity', '0', '--host-timeout', '30s', '--max-retries', '0']),
                    ('ffuf', f'http://127.0.0.1:{server.server_port}', ['-w', str(words), '-e.php', '-mc', '200', '-timeout', '2', '-t1']),
                ]
                for tool, target, flags in cases:
                    process = await asyncio.create_subprocess_exec('bash', 'warden.sh', '--socket', str(socket), 'run', tool, target, '--', *flags,
                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                    output, error = await asyncio.wait_for(process.communicate(), 30)
                    assert process.returncode == 0, error.decode()
                    reply = json.loads(output)
                    assert reply['ok'], reply
                    job = controller.jobs[reply['result']['id']]
                    await asyncio.wait_for(asyncio.shield(job.task), 60)
                    assert job.state == 'succeeded', job.view()
                    candidates = [row for row in controller.candidates if row['job'] == job.id]
                    if tool == 'nmap':
                        assert any('OpenSSH' in json.dumps(row.get('evidence')) for row in candidates)
                    else:
                        assert any(row['value'].endswith('/file.php') for row in candidates), candidates
                        assert job.requests_sent == len(Fixture.hits) > 0
                    rows.append({'tool': tool, 'route': 'real CLI -- native tail -> IPC -> subprocess -> candidates',
                                 'passed': True, 'command': job.command, 'traffic': job.view()['traffic']})
                reply = await request(socket, {'cmd': 'run', 'tool': 'httpx',
                    'target': f'http://127.0.0.1:{server.server_port}',
                    'options': {'native_args': ['-title', '-sc', '-mc', '200', '-timeout', '2', '-t1']}})
                assert reply['ok'], reply
                job = controller.jobs[reply['result']['id']]
                await asyncio.wait_for(asyncio.shield(job.task), 60)
                assert job.state == 'succeeded', job.view()
                assert any(row['job'] == job.id for row in controller.candidates)
                assert job.requests_sent > 0 and job.options['title'] is True
                rows.append({'tool': 'httpx', 'route': 'direct IPC native argument array -> shared meter -> candidates',
                             'passed': True, 'command': job.command, 'traffic': job.view()['traffic']})
                before = len(controller.jobs)
                rejected = await request(socket, {'cmd': 'run', 'tool': 'httpx',
                    'target': f'http://127.0.0.1:{server.server_port}',
                    'options': {'native_args': ['-u', 'https://outside.invalid']}})
                assert not rejected['ok'] and len(controller.jobs) == before
                report = {'passed': True, 'external_engagement_targets': 0, 'production_daemon_used': False,
                          'target_override_rejected_before_job': True, 'cases': rows}
                (Path.cwd() / 'reports/native-syntax-live.json').write_text(json.dumps(report, indent=2))
                print(json.dumps({'passed': True, 'cases': len(rows), 'target_override_rejected': True}))
            finally:
                service.cancel()
                await asyncio.gather(service, return_exceptions=True)
    ssh_server.close()
    await ssh_server.wait_closed()
    await asyncio.to_thread(server.shutdown)
    server.server_close()
    thread.join(timeout=5)


if __name__ == '__main__':
    asyncio.run(main())
