"""HTTP transport preserving native fuzz request targets after scope admission."""

import ssl
from contextlib import contextmanager

import certifi
import httpcore
import httpx


@contextmanager
def mapped_errors():
    try:
        yield
    except Exception as error:
        for name in ('ConnectTimeout', 'ReadTimeout', 'WriteTimeout', 'PoolTimeout', 'ConnectError',
                     'ReadError', 'WriteError', 'LocalProtocolError', 'RemoteProtocolError',
                     'ProxyError', 'UnsupportedProtocol', 'TimeoutException', 'NetworkError', 'ProtocolError'):
            if isinstance(error, getattr(httpcore, name)):
                raise getattr(httpx, name)(str(error)) from error
        raise


class ResponseStream(httpx.AsyncByteStream):
    def __init__(self, response):
        self.response = response

    async def __aiter__(self):
        with mapped_errors():
            async for chunk in self.response.stream:
                yield chunk

    async def aclose(self):
        with mapped_errors():
            await self.response.aclose()


class PayloadTransport(httpx.AsyncBaseTransport):
    def __init__(self, verify=True, proxy=None):
        if isinstance(verify, ssl.SSLContext):
            context = verify
        elif verify:
            context = ssl.create_default_context(cafile=certifi.where())
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        # No small client pool: ffuf can hold one connection per thread (100
        # by default). A 16-connection cap made requests queue inside httpcore
        # and fail as PoolTimeout even though the meter still controls rate and
        # scope. None leaves httpcore's pool effectively unbounded.
        options = {'ssl_context': context, 'max_connections': None}
        if proxy and proxy.startswith('socks5://'):
            self.pool = httpcore.AsyncSOCKSProxy(proxy_url=proxy, **options)
        elif proxy:
            self.pool = httpcore.AsyncHTTPProxy(proxy_url=proxy,
                proxy_ssl_context=context if proxy.startswith('https://') else None, **options)
        else:
            self.pool = httpcore.AsyncConnectionPool(**options)

    async def handle_async_request(self, request):
        # The standard URL model normalizes dot segments and quotes payload
        # characters. Connection authority stays validated; only target bytes
        # are taken from the admitted original request.
        target = request.extensions.get('warden_raw_target', request.url.raw_path)
        core_request = httpcore.Request(method=request.method,
            url=httpcore.URL(scheme=request.url.raw_scheme, host=request.url.raw_host,
                             port=request.url.port, target=target),
            headers=request.headers.raw, content=request.stream, extensions=request.extensions)
        with mapped_errors():
            response = await self.pool.handle_async_request(core_request)
        return httpx.Response(response.status, headers=response.headers,
                              stream=ResponseStream(response), extensions=response.extensions)

    async def aclose(self):
        await self.pool.aclose()
