"""Shared request admission and a scoped HTTP/HTTPS proxy for subprocess tools.

HTTPS is terminated with a per-job CA kept in tmpfs, allowing admission once
per decrypted request rather than once per CONNECT tunnel. Upstream TLS remains
verified. Every downstream connection carries one request and then closes.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import re
import ssl
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from .redaction import redact

import certifi
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class ClientRequestError(ValueError):
    """The tool sent a malformed or inconsistent request (HTTP 400)."""

# One upstream request's allowance. A caller that fetches on a tool's behalf and
# hands the page to a parser must not cap that fetch below this: the parser's own
# start-up timeout says how long the parser may run, not how long the origin may
# take to answer, and a shorter ceiling fails pages the meter would have fetched.
REQUEST_TIMEOUT = 30
# Per-job upstream pool. A rotated request can wait for a slow public proxy for
# up to REQUEST_TIMEOUT; with a small pool the meter admitted requests at the
# configured rate and then failed every one with PoolTimeout before the gateway
# could answer. Unlimited connections lets every job's parallel threads reach
# the origin without a hidden pool ceiling.
UPSTREAM_POOL_CONNECTIONS = None
HOP_HEADERS = {b"connection", b"proxy-connection", b"proxy-authorization", b"keep-alive",
               b"transfer-encoding", b"te", b"trailer", b"upgrade", b"content-length"}


def request_identity(url):
    try:
        parsed = httpx.URL(url)
        material = repr((parsed.scheme, parsed.host, parsed.port, parsed.raw_path))
    except (ValueError, httpx.InvalidURL):
        material = url
    return hashlib.sha256(material.encode('utf-8', 'replace')).hexdigest()


def upstream_context(ca_file: str | None, extra_ca: str | None = None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    custom_ca = False
    for path in (ca_file, extra_ca):
        if not path:
            continue
        with Path(path).open("rb") as stream:
            certificate = stream.read(1_000_001)
        if len(certificate) > 1_000_000:
            raise ValueError("upstream CA bundle exceeds 1 MB")
        context.load_verify_locations(cadata=certificate.decode("ascii"))
        custom_ca = True
    if custom_ca:
        # mubeng's GoProxy CA has no keyUsage extension. OpenSSL 3.6 strict
        # mode rejects it even though the chain signature and hostname match.
        strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
        if strict:
            context.verify_flags &= ~strict
    return context


class Bucket:
    def __init__(self, rate: int):
        if type(rate) is not int or rate < 0:
            raise ValueError("request rate must be a non-negative integer")
        self.rate = rate
        self.tokens = 1.0
        self.updated = time.monotonic()
        self.cooldown_until = 0.0

    def refill(self, now: float):
        if self.rate == 0:
            self.updated = now
            return
        self.tokens = min(1.0, self.tokens + (now - self.updated) * self.rate)
        self.updated = now


class SharedGovernor:
    def __init__(self, rate: int, host_rate: int):
        self.global_bucket = Bucket(rate)
        Bucket(host_rate)
        self.host_rate = host_rate
        self.hosts: dict[str, Bucket] = {}
        self.lock = asyncio.Lock()
        self.admitted = 0

    async def acquire(self, host: str, job: Bucket, ready=None):
        while True:
            async with self.lock:
                if ready is not None and not ready():
                    return False
                if host not in self.hosts:
                    self.hosts[host] = Bucket(self.host_rate)
                all_buckets = (self.global_bucket, self.hosts[host], job)
                buckets = tuple(bucket for bucket in all_buckets if bucket.rate > 0)
                now = time.monotonic()
                for bucket in buckets:
                    bucket.refill(now)
                if not buckets:
                    self.admitted += 1
                    return True
                delay = max((1.0 - bucket.tokens) / bucket.rate for bucket in buckets)
                delay = max(delay, *(bucket.cooldown_until - now for bucket in buckets))
                if delay <= 0:
                    for bucket in buckets:
                        bucket.tokens -= 1.0
                    self.admitted += 1
                    return True
            await asyncio.sleep(delay)

    def defer(self, host: str, seconds: float):
        if host in self.hosts:
            self.hosts[host].cooldown_until = max(self.hosts[host].cooldown_until,
                                                time.monotonic() + seconds)


class Authority:
    def __init__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="warden-meter-", dir="/dev/shm")
        self.root = Path(self.temporary.name)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Warden ephemeral request meter")])
        now = datetime.now(UTC)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                     .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                     .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                                   key_encipherment=False, data_encipherment=False,
                                                   key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                   encipher_only=None, decipher_only=None), critical=True)
                     .sign(self.key, hashes.SHA256()))
        self.bundle = self.root / "trust.pem"
        self.bundle.write_bytes(Path(certifi.where()).read_bytes() + b"\n" +
                                self.cert.public_bytes(serialization.Encoding.PEM))
        self.bundle.chmod(0o600)
        self.contexts: dict[str, ssl.SSLContext] = {}
        self.lock = threading.Lock()

    def context(self, host: str) -> ssl.SSLContext:
        with self.lock:
            if host in self.contexts:
                return self.contexts[host]
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            try:
                alternative = x509.IPAddress(ipaddress.ip_address(host))
            except ValueError:
                alternative = x509.DNSName(host.encode("idna").decode("ascii"))
            now = datetime.now(UTC)
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
                    .issuer_name(self.cert.subject).public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=12))
                    .add_extension(x509.SubjectAlternativeName([alternative]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                    .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                                  key_encipherment=True, data_encipherment=False,
                                                  key_agreement=False, key_cert_sign=False, crl_sign=False,
                                                  encipher_only=None, decipher_only=None), critical=True)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                    .sign(self.key, hashes.SHA256()))
            stem = hashlib.sha256(host.encode()).hexdigest()
            cert_path, key_path = self.root / (stem + ".pem"), self.root / (stem + ".key")
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                   serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            cert_path.chmod(0o600)
            key_path.chmod(0o600)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(cert_path, key_path)
            self.contexts[host] = context
            return context


class RequestMeter:
    def __init__(self, governor: SharedGovernor, scope, rate: int, event,
                 *, allow_sensitive: bool = False, upstream_proxy: str | None = None,
                 secure_upstream_proxy: str | None = None,
                 upstream_tls: ssl.SSLContext | bool = True, seed_url: str | None = None, rotation=None, capture=None,
                 auth_headers=(), fuzzing=False, virtual_hosts=False):
        self.governor, self.scope, self.event = governor, scope, event
        self.job_bucket = Bucket(rate)
        self.allow_sensitive = allow_sensitive
        self.fuzzing, self.virtual_hosts = fuzzing, virtual_hosts
        self.upstream_proxy = upstream_proxy
        self.secure_upstream_proxy = secure_upstream_proxy
        self.upstream_tls = upstream_tls
        self.seed = urlsplit(seed_url) if seed_url else None
        self.rotation = rotation
        self.rotation_index = 0
        self.capture = capture
        self.auth_headers = tuple((name.strip().lower().encode('ascii'), value.strip().encode('utf-8'))
                                  for header in auth_headers for name, separator, value in [header.partition(':')]
                                  if separator)
        if rotation is not None and upstream_proxy is not None:
            raise ValueError("select an upstream proxy or a cloud rotation binding")
        self.authority: Authority | None = None
        self.client: httpx.AsyncClient | None = None
        self.secure_client: httpx.AsyncClient | None = None
        self.server = None
        self.tasks: set[asyncio.Task] = set()
        self.requests = 0
        self.rate_limited_until = 0.0

    @property
    def rate_limited(self) -> bool:
        """True while the cooldown from an upstream 429 is still active."""
        return time.monotonic() < self.rate_limited_until

    @rate_limited.setter
    def rate_limited(self, value: bool) -> None:
        if value:
            self.rate_limited_until = max(self.rate_limited_until, time.monotonic() + 1.0)
        else:
            self.rate_limited_until = 0.0

    async def start(self):
        creation = asyncio.create_task(asyncio.to_thread(Authority))
        try:
            self.authority = await asyncio.shield(creation)
        except asyncio.CancelledError:
            self.authority = await creation
            await self.close()
            raise
        try:
            from .payload_transport import PayloadTransport

            def client(proxy, transport=None):
                return httpx.AsyncClient(proxy=proxy, transport=transport,
                                         verify=self.upstream_tls, trust_env=False,
                                         follow_redirects=False, timeout=REQUEST_TIMEOUT,
                                         limits=httpx.Limits(
                                             max_connections=UPSTREAM_POOL_CONNECTIONS,
                                             max_keepalive_connections=UPSTREAM_POOL_CONNECTIONS))

            if self.fuzzing:
                # Raw-payload fuzzing has one transport. Pick the TLS-safe route
                # whenever the seed is HTTPS; mubeng intercepts TLS upstream.
                fuzz_proxy = self.upstream_proxy
                if self.seed is not None and self.seed.scheme == "https":
                    fuzz_proxy = self.secure_upstream_proxy or self.upstream_proxy
                transport = PayloadTransport(self.upstream_tls, fuzz_proxy)
                self.client = client(None, transport)
            else:
                self.client = client(self.upstream_proxy)
                if (self.secure_upstream_proxy
                        and self.secure_upstream_proxy != self.upstream_proxy):
                    self.secure_client = client(self.secure_upstream_proxy)
            self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0, limit=65536)
        except BaseException:
            await self.close()
            raise
        port = self.server.sockets[0].getsockname()[1]
        return f"http://127.0.0.1:{port}"

    @asynccontextmanager
    async def stream(self, method, url, headers, body):
        # A proxy must not invent cookies from a different downstream request.
        # Tools own their cookie jars; using client.stream() would merge HTTPX's
        # own cookies into subsequent requests, changing the operator's scan.
        extensions = {}
        if self.fuzzing:
            parts = urlsplit(url)
            raw = url[len(parts.scheme) + 3 + len(parts.netloc):]
            raw = raw if raw.startswith('/') else '/' + raw
            extensions['warden_raw_target'] = raw.encode('ascii')
        client = self.client
        if urlsplit(url).scheme == "https" and self.secure_client is not None:
            client = self.secure_client
        response = await client.send(httpx.Request(method, url, headers=headers, content=body,
                                                   extensions=extensions), stream=True)
        client.cookies.clear()
        try:
            yield response
        finally:
            await response.aclose()

    def environment(self) -> dict[str, str]:
        bundle = str(self.authority.bundle)
        return dict.fromkeys(("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
                              "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"), bundle)

    def allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        if not (parts.scheme in {'http', 'https'} and parts.hostname and not parts.username
                and not parts.password and not parts.fragment and self.scope.allows(url)):
            return False
        if self.allow_sensitive or self.fuzzing:
            return True
        if self._is_seed(parts):
            return True
        from .core import sensitive_url

        # A redirect or a link into a state-changing workflow is held for
        # review; only the URL the operator supplied is exempt.
        return not sensitive_url(url)

    def _is_seed(self, parts) -> bool:
        seed = self.seed
        if seed is None or parts.scheme != seed.scheme or parts.hostname != seed.hostname:
            return False
        port, seed_port = parts.port, seed.port
        return ((port or (443 if parts.scheme == 'https' else 80))
                == (seed_port or (443 if seed.scheme == 'https' else 80))
                and (parts.path or '/') == (seed.path or '/')
                and parts.query == seed.query)

    def held(self, url, **data):
        self.event('request_blocked', host=urlsplit(url).hostname or '',
                   uri_id=request_identity(url), **data)

    def rejected(self, url, reason="request meter error response"):
        """Mark a locally generated error page so it cannot be target evidence."""
        if not url:
            return
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        self.event('request_rejected', host=host,
                   uri_id=request_identity(url), reason=reason)

    @staticmethod
    async def headers(reader):
        data = await reader.readuntil(b"\r\n\r\n")
        lines = data[:-4].split(b"\r\n")
        try:
            first = lines.pop(0).decode("ascii").split(" ")
        except (UnicodeError, IndexError) as exc:
            raise ClientRequestError("invalid HTTP request line") from exc
        if len(first) != 3 or first[2] not in {"HTTP/1.0", "HTTP/1.1"}:
            raise ClientRequestError("HTTP/1.x request required")
        headers = []
        for line in lines:
            name, separator, value = line.partition(b":")
            if (not separator or not HEADER_NAME.fullmatch(name) or
                    any(char < 32 and char != 9 for char in value)):
                raise ClientRequestError("invalid HTTP header")
            headers.append((name.lower(), value.strip()))
        return first, headers

    @staticmethod
    async def body(reader, headers):
        lengths = [value for key, value in headers if key == b"content-length"]
        encodings = [value.lower() for key, value in headers if key == b"transfer-encoding"]
        if len(lengths) > 1 or len(encodings) > 1 or (lengths and encodings):
            raise ClientRequestError("ambiguous request framing")
        if lengths:
            if not lengths[0].isdigit() or int(lengths[0]) > 1_048_576:
                raise ClientRequestError("request body exceeds 1 MB or has invalid length")
            return await reader.readexactly(int(lengths[0]))
        if not encodings:
            return b""
        if encodings != [b"chunked"]:
            raise ClientRequestError("unsupported transfer encoding")
        body = bytearray()
        while True:
            line = await reader.readuntil(b"\r\n")
            if len(line) > 128:
                raise ClientRequestError("invalid chunk header")
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError as exc:
                raise ClientRequestError("invalid chunk size") from exc
            if size < 0 or len(body) + size > 1_048_576:
                raise ClientRequestError("request body exceeds 1 MB")
            if size == 0:
                trailers = 0
                while True:
                    trailer = await reader.readuntil(b"\r\n")
                    trailers += len(trailer)
                    if trailers > 8192:
                        raise ClientRequestError("request trailers exceed 8 KB")
                    if trailer == b"\r\n":
                        return bytes(body)
            body.extend(await reader.readexactly(size))
            if await reader.readexactly(2) != b"\r\n":
                raise ClientRequestError("invalid chunk terminator")

    @staticmethod
    async def error(writer, status: int):
        body = f"Warden request meter rejected this request ({status})\n".encode()
        writer.write(f"HTTP/1.1 {status} Rejected\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        await writer.drain()

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        sent_headers = False
        # Which side the request was working on when it failed. A reset from
        # the tool and a reset from the origin look the same in the error type
        # alone, so the event names the stage.
        stage = "client-request"
        error_url = None
        try:
            async with asyncio.timeout(None):
                first, headers = await self.headers(reader)
                method, target, _version = first
                origin = None
                if method == "CONNECT":
                    try:
                        origin = urlsplit("https://" + target)
                    except ValueError as exc:
                        raise ClientRequestError("CONNECT requires a valid host and port authority") from exc
                    if origin.path or origin.query or origin.fragment or origin.port is None:
                        raise ClientRequestError("CONNECT requires a host and port authority")
                    seed_port = (self.seed.port or (443 if self.seed.scheme == "https" else 80)) if self.seed else None
                    if (self.seed and origin.port == seed_port
                            and self.seed.scheme in {"http", "https"}
                            and (origin.hostname == self.seed.hostname or self.fuzzing)):
                        scheme = self.seed.scheme
                    elif origin.port == 80:
                        scheme = "http"
                    else:
                        # A CONNECT tunnel carries TLS: HTTP probes tunnel https
                        # on 443 as well as on the alternate web ports (8443,
                        # 4443, 8888). Refusing those turned an ordinary
                        # wide-port probe into a plaintext 400 written into the
                        # client's handshake, which it reports as a closed SSL
                        # connection.
                        scheme = "https"
                    origin = origin._replace(scheme=scheme)
                    error_url = origin._replace(scheme="https").geturl() + "/"
                    if not self.allowed(origin.geturl() + "/"):
                        self.held(origin.geturl() + '/', reason='scope or request policy')
                        await self.error(writer, 403)
                        return
                    context = (await asyncio.to_thread(self.authority.context, origin.hostname)
                               if scheme == "https" else None)
                    writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await writer.drain()
                    if context is not None:
                        await writer.start_tls(context, ssl_handshake_timeout=10)
                    first, headers = await self.headers(reader)
                    method, target, _version = first
                if origin is not None:
                    if not target.startswith("/"):
                        raise ClientRequestError("HTTPS origin-form request required")
                    url = origin.geturl() + target
                else:
                    url = target
                error_url = url
                try:
                    permitted = self.allowed(url)
                except ValueError as exc:
                    raise ClientRequestError("malformed request URL") from exc
                if not permitted:
                    self.held(url, reason='outside configured scope filter')
                    await self.error(writer, 403)
                    return
                try:
                    parts = urlsplit(url)
                except ValueError as exc:
                    raise ClientRequestError("malformed request URL") from exc
                hosts = [value.decode("ascii") for key, value in headers if key == b"host"]
                if len(hosts) != 1:
                    raise ClientRequestError("one Host header required")
                supplied = urlsplit(parts.scheme + "://" + hosts[0])
                expected_port = parts.port or (443 if parts.scheme == "https" else 80)
                supplied_port_explicit = supplied.port is not None
                supplied_port = supplied.port or (443 if parts.scheme == "https" else 80)
                expected_host = (parts.hostname or "").rstrip(".").lower()
                supplied_host = (supplied.hostname or "").rstrip(".").lower()
                virtual = supplied_host != expected_host or supplied_port != expected_port
                if self.virtual_hosts and virtual:
                    from .ffuf import valid_virtual_host

                    if not valid_virtual_host(hosts[0], parts.scheme, self.scope):
                        self.held(url, reason='virtual Host is outside scope or malformed')
                        await self.error(writer, 403)
                        return
                elif (supplied_host != expected_host
                        or (supplied_port_explicit and supplied_port != expected_port)
                        or supplied.username or supplied.password or supplied.path or supplied.query or supplied.fragment
                        or any(character.isspace() for character in hosts[0])):
                    raise ClientRequestError("Host differs from scoped request destination")
                if any(key == b"expect" for key, _value in headers):
                    raise ClientRequestError("Expect request handshake is unsupported")
                body = await self.body(reader, headers)
                connection_tokens = {item.strip().lower() for key, value in headers if key == b"connection"
                                     for item in value.split(b",")}
                forwarded = [(key, value) for key, value in headers
                             if key not in HOP_HEADERS | connection_tokens | {b"host"}]
                if self.virtual_hosts and virtual:
                    if self.rotation is not None:
                        self.held(url, reason='custom virtual Host is unsupported by the rotation provider')
                        await self.error(writer, 403)
                        return
                    forwarded.append((b'host', hosts[0].encode('ascii')))
                if self.auth_headers:
                    auth_names = {name for name, _value in self.auth_headers}
                    seed = self.seed
                    same_origin = not virtual and seed is not None and (parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == 'https' else 80)) == (
                            seed.scheme, seed.hostname, seed.port or (443 if seed.scheme == 'https' else 80))
                    removed = auth_names if same_origin else auth_names | {b'authorization', b'cookie', b'x-api-key', b'api-key'}
                    forwarded = [(key, value) for key, value in forwarded if key.lower() not in removed]
                    if same_origin:
                        forwarded.extend(self.auth_headers)
                routed_url = url
                if self.rotation is not None:
                    try:
                        routed_url, route_headers = self.rotation.request(url, self.rotation_index)
                    except ValueError as exc:
                        # The tool asked for an origin the reviewed rotation
                        # binding does not cover. That is a client request
                        # refusal (400), not an internal meter fault.
                        raise ClientRequestError(str(exc)) from exc
                    self.rotation_index += 1
                    forwarded = [(key, value) for key, value in forwarded if key != b"x-target-url"]
                    forwarded.extend(route_headers)
                from .core import host_of

                host_key = host_of(url)
                if not await self.governor.acquire(host_key, self.job_bucket,
                                                    lambda: not self.rate_limited):
                    self.rejected(url, "request meter rate limit")
                    await self.error(writer, 429)
                    return
                self.requests += 1
                self.event("request_admitted", host=parts.hostname, requests=self.requests, uri_id=request_identity(url))
                stage = "upstream-request"
                async with self.stream(method, routed_url, forwarded, body) as response:
                    stage = "upstream-response"
                    if response.status_code == 429:
                        try:
                            cooldown = min(300, max(1, int(response.headers.get("retry-after", "1"))))
                        except ValueError:
                            cooldown = 1
                        self.rate_limited_until = max(self.rate_limited_until,
                                                      time.monotonic() + cooldown)
                        self.governor.defer(host_key, cooldown)
                        self.event("response_rate_limited", host=parts.hostname, cooldown=cooldown)
                    stage = "client-write"
                    writer.write(f"HTTP/1.1 {response.status_code} Response\r\n".encode())
                    response_tokens = {item.strip().lower() for key, value in response.headers.raw
                                       if key.lower() == b"connection" for item in value.split(b",")}
                    for key, value in response.headers.raw:
                        if key.lower() not in (HOP_HEADERS - {b"content-length"}) | response_tokens:
                            writer.write(key + b": " + value + b"\r\n")
                    writer.write(b"Connection: close\r\n\r\n")
                    sent_headers = True
                    size = 0
                    captured = bytearray()
                    digest = hashlib.sha256()
                    stage = "upstream-body"
                    async for chunk in response.aiter_raw():
                        size += len(chunk)
                        if self.capture is not None:
                            digest.update(chunk)
                            # Keep enough lookahead to redact a protected key that
                            # crosses the final 16-KiB evidence boundary.
                            captured.extend(chunk[:max(0, 65536 - len(captured))])
                        stage = "client-write"
                        writer.write(chunk)
                        await writer.drain()
                        stage = "upstream-body"
                    if self.capture is not None:
                        capture_headers = [(key, value) for key, value in response.request.headers.raw
                                           if key.lower() not in {b"host", b"x-target-url"}]
                        capture_headers.append((b"host", (hosts[0] if self.virtual_hosts and virtual else parts.netloc).encode("ascii")))
                        self.capture(method=method, url=url, request_headers=capture_headers,
                                     request_body=body, status=response.status_code,
                                     response_headers=response.headers.raw, response_body=bytes(captured),
                                     response_size=size, response_sha256=digest.hexdigest())
        except asyncio.CancelledError:
            raise
        except (ValueError, OSError, UnicodeError, TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, httpx.HTTPError, httpx.StreamError) as exc:
            # Keep failure telemetry actionable without dumping request data:
            # the error type, bounded redacted detail, stage, host and admitted
            # count distinguish an internal meter fault from a dead upstream,
            # a client disconnect and a malformed client request. Only the
            # deliberate scope/rate-limit refusals above emit request_blocked/
            # request_rejected; transport and internal failures never mark the
            # URL as refused evidence.
            detail = redact(" ".join(str(exc).split()))[:200] or type(exc).__name__
            event_host = ""
            if error_url:
                try:
                    event_host = urlsplit(error_url).hostname or ""
                except ValueError:
                    event_host = ""
            status = 500
            if isinstance(exc, ClientRequestError):
                kind, category, status = ("request_meter_client_error",
                                          "client_request", 400)
            elif isinstance(exc, ValueError):
                # A bare ValueError is an internal meter/accounting fault (the
                # old host-limit bug was one), not a client mistake.
                kind, category, status = "request_meter_error", "internal_error", 500
            elif stage == "client-write" or (
                    stage == "client-request"
                    and isinstance(exc, (ConnectionError, OSError, TimeoutError,
                                         asyncio.IncompleteReadError))):
                kind, category, status = ("request_meter_error",
                                          "client_disconnect", 400)
            elif stage == "client-request":
                client_fault = isinstance(exc, (UnicodeError, asyncio.LimitOverrunError))
                kind = ("request_meter_client_error" if client_fault
                        else "request_meter_error")
                category = "client_request" if client_fault else "client_error"
                status = 400
            elif stage.startswith("upstream"):
                unavailable = (stage == "upstream-request"
                               or isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout,
                                                   httpx.ProxyError, httpx.UnsupportedProtocol)))
                kind = "request_meter_error"
                category = "upstream_unavailable" if unavailable else "upstream_error"
                status = 502
            else:
                kind, category, status = "request_meter_error", "internal_error", 500
            self.event(kind, error=type(exc).__name__, stage=stage,
                       category=category, host=event_host,
                       requests=self.requests, detail=detail)
            if not sent_headers and category != "client_disconnect":
                try:
                    await self.error(writer, status)
                except (OSError, RuntimeError):
                    pass
        finally:
            self.tasks.discard(task)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 2)
            except (OSError, TimeoutError):
                pass

    async def close(self):
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        try:
            if self.secure_client is not None and self.secure_client is not self.client:
                await self.secure_client.aclose()
        finally:
            try:
                if self.client is not None:
                    await self.client.aclose()
            finally:
                if self.authority is not None:
                    def cleanup():
                        with self.authority.lock:
                            self.authority.temporary.cleanup()
                    await asyncio.to_thread(cleanup)
