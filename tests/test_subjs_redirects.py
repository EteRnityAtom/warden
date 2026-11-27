import asyncio

import pytest

from warden.core import Scope
from warden.local_fetch import subjs_document
from warden.meter import RequestMeter, SharedGovernor


@pytest.mark.parametrize('mode', ['in-scope', 'outside', 'loop'])
def test_subjs_redirects_use_meter_and_final_url_base(mode):
    async def scenario():
        hits = []
        async def handler(reader, writer):
            try:
                header = await reader.readuntil(b'\r\n\r\n')
                path = header.split(b' ')[1].decode()
                hits.append(path)
                if path == '/old':
                    destination = ('http://outside.invalid/probe' if mode == 'outside' else
                                   '/old' if mode == 'loop' else '/new/index')
                    writer.write(f'HTTP/1.1 302 Found\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'.encode())
                else:
                    body = b'<script src="app.js"></script>'
                    writer.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
                await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        meter = RequestMeter(SharedGovernor(100, 100), Scope(['127.0.0.1/32']), 100, lambda *args, **kwargs: None)
        proxy = await meter.start()
        try:
            if mode == 'in-scope':
                document = await subjs_document(meter, proxy, f'http://127.0.0.1:{port}/old')
                assert f'http://127.0.0.1:{port}/new/app.js'.encode() in document.document
                assert meter.requests == 2 and hits == ['/old', '/new/index']
                await document.close()
            else:
                with pytest.raises(ValueError, match='HTTP|redirect limit'):
                    await subjs_document(meter, proxy, f'http://127.0.0.1:{port}/old')
                assert hits == (['/old'] if mode == 'outside' else ['/old'] * 6)
        finally:
            await meter.close()
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())
