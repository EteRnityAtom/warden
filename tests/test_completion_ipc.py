import asyncio
import os
import sys

import httpx

from warden.core import Scope
from warden.daemon import request, serve
from warden.meter import RequestMeter, SharedGovernor
from warden.tui import WardenApp


def test_auth_profile_is_injected_only_for_its_exact_origin():
    async def scenario():
        observed = []

        async def handler(reader, writer):
            raw = await reader.readuntil(b'\r\n\r\n')
            observed.append(raw)
            writer.write(b'HTTP/1.1 200 OK\r\nSet-Cookie: sid=server\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok')
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        first = await asyncio.start_server(handler, '127.0.0.1', 0)
        second = await asyncio.start_server(handler, '127.0.0.1', 0)
        origin = f'http://127.0.0.1:{first.sockets[0].getsockname()[1]}'
        other = f'http://127.0.0.1:{second.sockets[0].getsockname()[1]}'
        meter = RequestMeter(SharedGovernor(100, 100), Scope(['127.0.0.1']), 100,
            lambda *args, **kwargs: None, seed_url=origin,
            auth_headers=('Authorization: Bearer fixture', 'X-Role: reviewer'))
        try:
            proxy = await meter.start()
            async with httpx.AsyncClient(proxy=proxy, trust_env=False) as client:
                assert (await client.get(origin + '/public')).status_code == 200
                assert (await client.get(other + '/public', headers={'Authorization': 'Bearer fixture'})).status_code == 200
            async with httpx.AsyncClient(proxy=proxy, trust_env=False) as fresh_client:
                assert (await fresh_client.get(origin + '/public')).status_code == 200
            assert b'authorization: Bearer fixture' in observed[0]
            assert b'Authorization:' not in observed[1] and b'authorization:' not in observed[1]
            assert b'x-role:' not in observed[1]
            assert b'cookie:' not in observed[1].lower()
            assert b'cookie:' not in observed[2].lower()
            assert meter.requests == 3
        finally:
            await meter.close()
            first.close()
            second.close()
            await first.wait_closed()
            await second.wait_closed()

    asyncio.run(scenario())


def test_real_ipc_tui_selected_pipeline_and_run_filter(tmp_path, monkeypatch):
    async def scenario():
        tmp_path.chmod(0o700)
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n*.lab.invalid\n')
        subfinder = tmp_path / 'subfinder'
        subfinder.write_text('#!' + sys.executable + '\nprint("child.lab.invalid")\n')
        katana = tmp_path / 'katana'
        katana.write_text('#!' + sys.executable + '\nimport sys,json\n'
            'target=sys.argv[sys.argv.index("-u")+1]\n'
            'for path in ("/plain","/search?q=1"):\n'
            ' print(json.dumps({"request":{"endpoint":target+path}}))\n')
        subfinder.chmod(0o700)
        katana.chmod(0o700)
        monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
        socket = tmp_path / 'daemon.sock'
        daemon = asyncio.create_task(serve(socket, scope, True, 3, 5))
        try:
            for _ in range(100):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            readiness = await request(socket, {'cmd': 'readiness'})
            names = {row['tool'] for row in readiness['result']}
            assert {'gitleaks', 'trufflehog', 'bbot', 'trickest-cli'} <= names
            assert 'trickest' not in names
            integration = await request(socket, {'cmd': 'readiness', 'tool': 'trickest-cli'})
            assert integration['result'][0]['binary'] == 'trickest-cli'
            assert integration['result'][0]['requires_reviewed_binding']
            app = WardenApp(socket)
            async with app.run_test(size=(150, 48)) as pilot:
                await pilot.pause()
                await app.refresh_view(force=True)
                assert app._can_pipeline
                app.selected.update({'subfinder', 'katana'})
                app._target_set('lab.invalid')
                app.action_url_params()
                await app.workers.wait_for_complete()
                assert app._candidate_run
                for _ in range(200):
                    result = await request(socket, {'cmd': 'run-get', 'run': app._candidate_run})
                    if result['result']['state'] != 'running':
                        break
                    await asyncio.sleep(.03)
                assert result['result']['state'] == 'succeeded', result
                results = await request(socket, {'cmd': 'run-results', 'run': app._candidate_run})
                assert results['result']['total'] == 2
                assert all('?q=1' in row['value'] for row in results['result']['rows'])
                jobs = await request(socket, {'cmd': 'jobs'})
                assert {job['tool'] for job in jobs['result']} == {'subfinder', 'katana'}
                await app.refresh_view(force=True)
                assert app.cand_filter == 'params'
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)

    asyncio.run(scenario())
