import asyncio
import socket
import ssl
import struct
import time
import unittest

import httpx

from warden.core import Scope
from warden.meter import Authority, RequestMeter, SharedGovernor


class MeterTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits = []
        self.events = []
        self.meters = []
        self.servers = []
        self.authorities = []

    async def asyncTearDown(self):
        for meter in self.meters:
            await meter.close()
        for server in self.servers:
            server.close()
            await server.wait_closed()
        for authority in self.authorities:
            authority.temporary.cleanup()

    async def origin(self, tls=None, status=200):
        async def handle(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                length = next((int(line.split(b":", 1)[1]) for line in header.split(b"\r\n")
                               if line.lower().startswith(b"content-length:")), 0)
                body = await reader.readexactly(length)
                self.hits.append((time.monotonic(), header, body))
                payload = b"metered-fixture"
                writer.write(f"HTTP/1.1 {status} Result\r\n".encode() + b"Content-Length: " + str(len(payload)).encode() +
                             b"\r\nConnection: close\r\n\r\n" + payload)
                await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=tls)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def truncated_origin(self):
        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 Result\r\nContent-Length: 5000\r\n"
                         b"Connection: close\r\n\r\n" + b"x" * 10)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def test_malformed_client_request_is_not_marked_rejected(self):
        port = await self.origin()
        meter, url = await self.meter(SharedGovernor(10, 10))
        host, _, meter_port = url.partition("://")[2].partition(":")
        target = f"http://127.0.0.1:{port}/"
        reader, writer = await asyncio.open_connection(host, int(meter_port))
        self.addCleanup(writer.close)
        writer.write(f"GET {target} HTTP/1.1\r\nHost: wrong.invalid\r\n\r\n".encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), 5)
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
        self.assertIn(b"400 Rejected", response)
        self.assertEqual(self.hits, [])
        self.assertEqual(meter.requests, 0)
        errors = [data for kind, data in self.events
                  if kind == "request_meter_client_error"]
        self.assertTrue(errors)
        self.assertEqual(errors[-1]["category"], "client_request")
        self.assertEqual(errors[-1]["requests"], 0)
        self.assertIn("Host differs", errors[-1]["detail"])
        self.assertFalse([data for kind, data in self.events
                          if kind in {"request_rejected", "request_blocked"}])
        self.assertFalse([data for kind, data in self.events
                          if kind == "request_meter_error"])

    async def test_internal_meter_value_error_is_not_a_client_reject(self):
        port = await self.origin()
        meter, url = await self.meter(SharedGovernor(10, 10))
        host, _, meter_port = url.partition("://")[2].partition(":")

        async def broken_acquire(*_args, **_kwargs):
            raise ValueError("request meter failed for token=topsecret")

        meter.governor.acquire = broken_acquire
        reader, writer = await asyncio.open_connection(host, int(meter_port))
        writer.write(f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\n"
                     f"Host: 127.0.0.1:{port}\r\n\r\n".encode())
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), 5)
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 2)
        self.assertIn(b"500 Rejected", response)
        self.assertEqual(self.hits, [])
        self.assertEqual(meter.requests, 0)
        errors = [data for kind, data in self.events if kind == "request_meter_error"]
        self.assertTrue(errors)
        self.assertEqual(errors[-1]["category"], "internal_error")
        self.assertEqual(errors[-1]["stage"], "client-request")
        self.assertEqual(errors[-1]["requests"], 0)
        self.assertIn("[redacted]", errors[-1]["detail"])
        self.assertNotIn("topsecret", errors[-1]["detail"])
        self.assertFalse([data for kind, data in self.events
                          if kind in {"request_rejected", "request_blocked"}])

    async def test_a_short_upstream_body_records_the_stage_it_failed_in(self):
        port = await self.truncated_origin()
        _meter, url = await self.meter(SharedGovernor(10, 10))
        async with httpx.AsyncClient(proxy=url, trust_env=False) as client:
            with self.assertRaises(httpx.HTTPError):
                await client.get(f"http://127.0.0.1:{port}/short")
        errors = [data for kind, data in self.events if kind == "request_meter_error"]
        self.assertTrue(errors)
        self.assertEqual(errors[-1]["stage"], "upstream-body")
        self.assertEqual(errors[-1]["category"], "upstream_error")
        self.assertFalse([data for kind, data in self.events
                          if kind in {"request_rejected", "request_blocked"}])

    async def large_origin(self):
        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 Result\r\nContent-Length: 4194304\r\n"
                         b"Connection: close\r\n\r\n")
            chunk = b"x" * 65536
            for _ in range(64):
                writer.write(chunk)
                await writer.drain()
                # Slow enough that the client can close while the meter is
                # still relaying the body.
                await asyncio.sleep(0.05)
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    async def test_a_client_that_closes_early_records_the_client_write_stage(self):
        port = await self.large_origin()
        _meter, url = await self.meter(SharedGovernor(10, 10))
        host, _, meter_port = url.partition("://")[2].partition(":")
        _reader, writer = await asyncio.open_connection(host, int(meter_port))
        self.addCleanup(writer.close)
        writer.write(f"GET http://127.0.0.1:{port}/big HTTP/1.1\r\n"
                     f"Host: 127.0.0.1:{port}\r\n\r\n".encode())
        await writer.drain()
        # Wait until the meter is relaying the response body, then close with an
        # RST so its next write fails at once instead of the write sitting in a
        # buffer of a socket that closed with FIN.
        await asyncio.wait_for(_reader.read(1024), 5)
        await asyncio.sleep(0.1)
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.close()
        errors = []
        for _ in range(100):
            await asyncio.sleep(0.05)
            errors = [data for kind, data in self.events if kind == "request_meter_error"]
            if errors:
                break
        self.assertTrue(errors, "the meter never recorded the closed client socket")
        self.assertEqual(errors[-1]["stage"], "client-write")
        self.assertEqual(errors[-1]["category"], "client_disconnect")
        self.assertFalse([data for kind, data in self.events
                          if kind in {"request_rejected", "request_blocked"}])

    async def meter(self, governor, **kwargs):
        meter = RequestMeter(governor, Scope(["127.0.0.1/32"]), 20,
                             lambda kind, **data: self.events.append((kind, {**data, "at": time.monotonic()})),
                             **kwargs)
        self.meters.append(meter)
        return meter, await meter.start()

    async def test_actual_http_requests_share_one_bucket_across_jobs(self):
        port = await self.origin()
        governor = SharedGovernor(10, 10)
        _first, first_url = await self.meter(governor)
        _second, second_url = await self.meter(governor)
        async with (httpx.AsyncClient(proxy=first_url, trust_env=False) as first,
                    httpx.AsyncClient(proxy=second_url, trust_env=False) as second):
            responses = await asyncio.gather(*(client.get(f"http://127.0.0.1:{port}/public")
                                              for client in (first, second, first, second, first)))
        self.assertTrue(all(response.text == "metered-fixture" for response in responses))
        # Admission times are the scheduling guarantee. Socket setup can delay
        # the first origin arrival and compress the observed arrival interval.
        timestamps = sorted(data["at"] for kind, data in self.events if kind == "request_admitted")
        self.assertEqual(governor.admitted, 5)
        self.assertEqual(len(self.hits), 5)
        self.assertGreaterEqual(timestamps[-1] - timestamps[0], 0.36)

    async def test_host_bucket_is_shared_across_separate_jobs(self):
        port = await self.origin()
        governor = SharedGovernor(100, 5)
        _one, first = await self.meter(governor)
        _two, second = await self.meter(governor)
        async with (httpx.AsyncClient(proxy=first, trust_env=False) as left,
                    httpx.AsyncClient(proxy=second, trust_env=False) as right):
            await asyncio.gather(left.get(f"http://127.0.0.1:{port}/public"),
                                 right.get(f"http://127.0.0.1:{port}/public"),
                                 left.get(f"http://127.0.0.1:{port}/other"))
        timestamps = sorted(data["at"] for kind, data in self.events if kind == "request_admitted")
        self.assertEqual(len(self.hits), 3)
        self.assertGreaterEqual(timestamps[-1] - timestamps[0], 0.38)

    async def test_untrusted_upstream_tls_is_not_silently_disabled(self):
        authority = await asyncio.to_thread(Authority)
        self.authorities.append(authority)
        port = await self.origin(authority.context("127.0.0.1"))
        meter, url = await self.meter(SharedGovernor(10, 10), seed_url=f"https://127.0.0.1:{port}")
        trust = ssl.create_default_context(cafile=str(meter.authority.bundle))
        async with httpx.AsyncClient(proxy=url, verify=trust, trust_env=False) as client:
            response = await client.get(f"https://127.0.0.1:{port}/public")
        self.assertEqual(response.status_code, 502)
        self.assertEqual(self.hits, [])

    async def test_real_429_stops_more_requests_even_when_tool_hides_the_status(self):
        port = await self.origin(status=429)
        governor = SharedGovernor(20, 20)
        meter, url = await self.meter(governor)
        async with httpx.AsyncClient(proxy=url, trust_env=False) as client:
            first = await client.get(f"http://127.0.0.1:{port}/public")
            second = await client.get(f"http://127.0.0.1:{port}/public")
        self.assertEqual((first.status_code, second.status_code), (429, 429))
        self.assertEqual(len(self.hits), 1)
        self.assertEqual(meter.requests, 1)
        self.assertEqual(governor.admitted, 1)
        self.assertTrue(any(kind == "response_rate_limited" for kind, _data in self.events))

    async def test_https_is_decrypted_metered_and_upstream_tls_is_verified(self):
        authority = await asyncio.to_thread(Authority)
        self.authorities.append(authority)
        port = await self.origin(authority.context("127.0.0.1"))
        upstream = ssl.create_default_context(cafile=str(authority.bundle))
        meter, url = await self.meter(SharedGovernor(10, 10), upstream_tls=upstream,
                                     seed_url=f"https://127.0.0.1:{port}")
        client_trust = ssl.create_default_context(cafile=str(meter.authority.bundle))
        async with httpx.AsyncClient(proxy=url, verify=client_trust, trust_env=False) as client:
            response = await client.get(f"https://127.0.0.1:{port}/public")
        self.assertEqual(response.text, "metered-fixture")
        self.assertEqual(meter.requests, 1)
        self.assertEqual(len(self.hits), 1)

    async def test_proxychains_plain_http_connect_is_metered_without_tls(self):
        port = await self.origin()
        meter, _url = await self.meter(SharedGovernor(10, 10), seed_url=f"http://127.0.0.1:{port}")
        proxy_port = meter.server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        await writer.drain()
        self.assertIn(b"200 Connection Established", await reader.readuntil(b"\r\n\r\n"))
        writer.write(f"GET /public HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        await writer.drain()
        self.assertIn(b"metered-fixture", await reader.read())
        writer.close()
        await writer.wait_closed()
        self.assertEqual(meter.requests, 1)

    async def test_out_of_scope_destination_is_blocked_before_origin_request(self):
        port = await self.origin()
        meter, url = await self.meter(SharedGovernor(10, 10))
        async with httpx.AsyncClient(proxy=url, trust_env=False) as client:
            response = await client.get(f"http://localhost:{port}/public")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.hits, [])
        self.assertEqual(meter.requests, 0)

    async def test_ambiguous_framing_is_rejected_without_forwarding(self):
        port = await self.origin()
        meter, _url = await self.meter(SharedGovernor(10, 10))
        proxy_port = meter.server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(f"POST http://127.0.0.1:{port}/public HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                     "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode())
        await writer.drain()
        response = await reader.read()
        writer.close()
        await writer.wait_closed()
        self.assertTrue(response.startswith(b"HTTP/1.1 400"))
        self.assertEqual(self.hits, [])

    async def test_chunked_request_is_bounded_and_forwarded_with_correct_length(self):
        port = await self.origin()
        meter, _url = await self.meter(SharedGovernor(10, 10))
        proxy_port = meter.server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write((f"POST http://127.0.0.1:{port}/public HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n").encode())
        await writer.drain()
        self.assertIn(b"metered-fixture", await reader.read())
        writer.close()
        await writer.wait_closed()
        self.assertEqual(self.hits[0][2], b"test")

    async def test_meter_builds_a_separate_tls_safe_upstream_client(self):
        meter, _url = await self.meter(
            SharedGovernor(10, 10),
            upstream_proxy="http://127.0.0.1:9",
            secure_upstream_proxy="http://127.0.0.1:10")
        self.assertIsNotNone(meter.secure_client)
        self.assertIsNot(meter.secure_client, meter.client)

    async def test_upstream_pool_holds_a_parallel_rotated_job(self):
        meter, _url = await self.meter(
            SharedGovernor(10, 10),
            upstream_proxy="http://127.0.0.1:9",
            secure_upstream_proxy="http://127.0.0.1:10")
        for client in (meter.client, meter.secure_client):
            pool = client._transport._pool
            self.assertGreaterEqual(pool._max_connections, 256)

    async def test_https_requests_use_the_tls_safe_upstream_client(self):
        meter = RequestMeter(SharedGovernor(10, 10), Scope(["127.0.0.1/32"]), 5,
                             lambda *args, **kwargs: None,
                             upstream_proxy="http://127.0.0.1:9",
                             secure_upstream_proxy="http://127.0.0.1:10")

        class Cookies:
            def clear(self):
                pass

        class Response:
            async def aclose(self):
                pass

        class Client:
            def __init__(self):
                self.urls = []
                self.cookies = Cookies()

            async def send(self, request, stream=True):
                self.urls.append(str(request.url))
                return Response()

            async def aclose(self):
                pass

        meter.client, meter.secure_client = Client(), Client()
        plain, secure = meter.client, meter.secure_client
        async with meter.stream("GET", "http://example.test/a", {}, b""):
            pass
        async with meter.stream("GET", "https://example.test/b", {}, b""):
            pass
        self.assertEqual(plain.urls, ["http://example.test/a"])
        self.assertEqual(secure.urls, ["https://example.test/b"])
        await meter.close()

    async def test_a_redirect_into_a_state_changing_workflow_is_held(self):
        """subzy followed a /reset redirect ten times; the meter must hold it.

        The guard existed only as an unused allow_sensitive flag, so every
        state-changing redirect went through and the job recorded no
        request_blocked event.
        """
        hits = []

        async def handle(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                path = header.split(b" ")[1].decode()
                hits.append(path)
                if path == "/":
                    writer.write(b"HTTP/1.1 302 Found\r\nLocation: /reset\r\n"
                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                else:
                    writer.write(b"HTTP/1.1 200 Result\r\nContent-Length: 2\r\n"
                                 b"Connection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(server)
        port = server.sockets[0].getsockname()[1]
        _meter, proxy = await self.meter(SharedGovernor(10, 10))
        async with httpx.AsyncClient(proxy=proxy, trust_env=False,
                                     follow_redirects=True) as client:
            response = await client.get(f"http://127.0.0.1:{port}/")
        self.assertEqual(hits, ["/"])
        self.assertEqual(response.status_code, 403)
        blocked = [data for kind, data in self.events if kind == "request_blocked"]
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0]["host"], "127.0.0.1")

    async def test_rate_limit_flag_expires_with_the_retry_after_cooldown(self):
        hits = []

        async def handle(reader, writer):
            try:
                hits.append(await reader.readuntil(b"\r\n\r\n"))
                if len(hits) == 1:
                    writer.write(b"HTTP/1.1 429 Result\r\nRetry-After: 1\r\n"
                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                else:
                    writer.write(b"HTTP/1.1 200 Result\r\nContent-Length: 2\r\n"
                                 b"Connection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.servers.append(server)
        port = server.sockets[0].getsockname()[1]
        meter, url = await self.meter(SharedGovernor(20, 20))
        async with httpx.AsyncClient(proxy=url, trust_env=False) as client:
            first = await client.get(f"http://127.0.0.1:{port}/public")
            self.assertEqual(first.status_code, 429)
            self.assertTrue(meter.rate_limited)
            await asyncio.sleep(1.15)
            self.assertFalse(meter.rate_limited)
            second = await client.get(f"http://127.0.0.1:{port}/public")
        self.assertEqual(second.status_code, 200)
        self.assertEqual(len(hits), 2)

    async def test_rate_limited_setter_clears_the_cooldown(self):
        meter = RequestMeter(SharedGovernor(10, 10), Scope(["127.0.0.1/32"]), 10,
                             lambda *args, **kwargs: None)
        self.assertFalse(meter.rate_limited)
        meter.rate_limited = True
        self.assertTrue(meter.rate_limited)
        meter.rate_limited = False
        self.assertFalse(meter.rate_limited)

    async def test_only_the_supplied_target_and_explicit_approval_skip_the_hold(self):
        seed, _seed_proxy = await self.meter(SharedGovernor(10, 10),
                                             seed_url="http://127.0.0.1:1/reset")
        self.assertTrue(seed.allowed("http://127.0.0.1:1/reset"))
        self.assertFalse(seed.allowed("http://127.0.0.1:1/logout"))
        fuzzing, _fuzz_proxy = await self.meter(SharedGovernor(10, 10), fuzzing=True)
        self.assertTrue(fuzzing.allowed("http://127.0.0.1:1/admin"))
        approved, _approved_proxy = await self.meter(SharedGovernor(10, 10),
                                                     allow_sensitive=True)
        self.assertTrue(approved.allowed("http://127.0.0.1:1/admin"))
        plain, _plain_proxy = await self.meter(SharedGovernor(10, 10))
        self.assertFalse(plain.allowed("http://127.0.0.1:1/admin"))
        self.assertFalse(plain.allowed("http://127.0.0.1:1/%61dmin"))
        self.assertTrue(plain.allowed("http://127.0.0.1:1/public"))

class CustomPortMeterTests(unittest.IsolatedAsyncioTestCase):
    async def test_connect_to_a_custom_tls_port_is_metered(self):
        """httpx tunnels https on 8443/4443/8888 as well as 443.

        Refusing a CONNECT outside 80/443 wrote a plaintext rejection into the
        client's TLS handshake, which the probe reported as a closed SSL
        connection and never counted as a request.
        """
        authority = await asyncio.to_thread(Authority)
        hits = []

        async def handle(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                hits.append(header)
                payload = b"metered-fixture"
                writer.write(b"HTTP/1.1 200 Result\r\nContent-Length: "
                             + str(len(payload)).encode()
                             + b"\r\nConnection: close\r\n\r\n" + payload)
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0,
                                            ssl=authority.context("127.0.0.1"))
        port = server.sockets[0].getsockname()[1]
        upstream = ssl.create_default_context(cafile=str(authority.bundle))
        meter = RequestMeter(SharedGovernor(10, 10), Scope(["127.0.0.1/32"]), 10,
                             lambda *args, **kwargs: None, upstream_tls=upstream)
        try:
            url = await meter.start()
            client_trust = ssl.create_default_context(cafile=str(meter.authority.bundle))
            async with httpx.AsyncClient(proxy=url, verify=client_trust,
                                         trust_env=False) as client:
                response = await client.get(f"https://127.0.0.1:{port}/public")
            self.assertEqual(response.text, "metered-fixture")
            self.assertEqual(meter.requests, 1)
            self.assertEqual(len(hits), 1)
        finally:
            await meter.close()
            server.close()
            await server.wait_closed()
            authority.temporary.cleanup()

    def test_upstream_context_accepts_a_gateway_ca_without_key_usage(self):
        import tempfile
        from datetime import UTC, datetime, timedelta
        from pathlib import Path

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        from warden.meter import upstream_context

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gateway CA")])
        now = datetime.now(UTC)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as directory:
            ca = Path(directory) / "gateway-ca.pem"
            ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            context = upstream_context(None, str(ca))
        strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
        if strict:
            self.assertFalse(context.verify_flags & strict)
            self.assertTrue(upstream_context(None).verify_flags & strict)
