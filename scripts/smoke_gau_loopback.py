#!/usr/bin/env python3
"""Record gau's smoke card against a loopback archive fixture.

gau only lists URLs that a web archive already holds, so a plain loopback
server cannot make it produce output.  This script starts a local archive that
answers gau's Wayback request, so the real gau binary runs offline.  The proxy
terminates TLS with a throwaway CA, which gau trusts through ``SSL_CERT_FILE``.
gau's JSON writer drops URLs without a file extension, so the fixture returns
``.html`` URLs.

The target host only scopes the results; the fixture answers every request.

    python3 scripts/smoke_gau_loopback.py coderabbit.ai
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from warden.core import Controller, Scope
from warden.environment import configure_path

ARCHIVE_HOST = "web.archive.org"


def _certificate(root: Path) -> Path:
    """Write a CA and a leaf for the archive host; return the CA path."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "warden gau lab CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=1))
          .not_valid_after(now + datetime.timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
          .sign(ca_key, hashes.SHA256()))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ARCHIVE_HOST)]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(ARCHIVE_HOST)]), False)
            .sign(ca_key, hashes.SHA256()))
    pem = root / "fixture.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()) +
                    leaf.public_bytes(serialization.Encoding.PEM))
    ca_path = root / "ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return ca_path


class ArchiveFixture:
    """A proxy that answers gau's archive request with fixed rows."""

    def __init__(self, host: str, directory: Path):
        self.rows = json.dumps([
            ["original"],
            [f"https://{host}/lab-one.html"],
            [f"https://www.{host}/lab-two.html"],
        ]).encode()
        ca_path = _certificate(directory)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(directory / "fixture.pem")
        self.ca_path = ca_path
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(16)
        self.port = self.server.getsockname()[1]
        self.requests: list[str] = []
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _accept(self) -> None:
        while True:
            try:
                connection, _address = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = connection.recv(4096)
                if not chunk:
                    return
                head += chunk
            if not head.startswith(b"CONNECT"):
                self._reply(connection, head)
                return
            connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            connection = self.context.wrap_socket(connection, server_side=True)
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = connection.recv(4096)
                if not chunk:
                    return
                request += chunk
            self._reply(connection, request)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                if isinstance(connection, ssl.SSLSocket):
                    connection = connection.unwrap()
            except (OSError, ssl.SSLError):
                pass
            connection.close()

    def _reply(self, connection: socket.socket, request: bytes) -> None:
        line = request.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        self.requests.append(line)
        path = line.split(" ")[1] if " " in line else ""
        page = re.search(r"[?&]page=(\d+)", path)
        if page is not None and page.group(1) != "0":
            # gau stops paging when the archive answers 400.
            connection.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            return
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                           b"Content-Length: " + str(len(self.rows)).encode() +
                           b"\r\n\r\n" + self.rows)

    def close(self) -> None:
        self.server.close()


async def main(host: str, timeout: int) -> int:
    configure_path()
    with tempfile.TemporaryDirectory(prefix="warden-gau-lab-") as directory:
        fixture = ArchiveFixture(host, Path(directory))
        controller = Controller(Scope([host]), True, parallel=1, rate_cap=5, host_parallel=1)
        try:
            with patch.dict(os.environ, {"SSL_CERT_FILE": str(fixture.ca_path)}):
                result = await controller.smoke(
                    "gau", host,
                    {"providers": "wayback", "threads": 1, "rate": 1, "timeout": timeout,
                     "proxy": fixture.url}, "endpoint")
        finally:
            await controller.close()
            fixture.close()
        print(json.dumps({"tool": result.get("tool"), "state": result.get("state"),
                          "compatible": result.get("compatible"),
                          "produced": result.get("produced_expected_output"),
                          "reason": result.get("reason"),
                          "output_tail": result.get("output_tail"),
                          "fixture_requests": len(fixture.requests)}, indent=2))
        return 0 if result.get("compatible") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Record gau's card from a loopback archive.")
    parser.add_argument("host", help="authorised host used to scope the fixture results")
    parser.add_argument("--timeout", type=int, default=180, help="job budget in seconds")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 86_400:
        raise SystemExit("--timeout must be from 1 to 86400")
    raise SystemExit(asyncio.run(main(args.host, args.timeout)))
