#!/usr/bin/env python3
"""A loopback archive proxy for the archive smoke recorders.

The archive tools only list URLs an archive already holds, so a plain loopback
web server cannot make them produce output.  This fixture answers their
upstream requests itself: plain HTTP goes through the proxy, and HTTPS is
tunnelled with ``CONNECT`` and re-signed with a throwaway certificate whose SAN
names cover the archive hosts.  Tools trust it through ``SSL_CERT_FILE`` and
``REQUESTS_CA_BUNDLE``; nothing leaves the host.

    python3 scripts/lab_archive.py coderabbit.ai
"""

from __future__ import annotations

import json
import socket
import ssl
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlsplit

from lab_vuln import make_cert

HOSTS = ("web.archive.org", "index.commoncrawl.org", "otx.alienvault.com",
         "urlscan.io", "ghostarchive.org", "www.virustotal.com")
TIMEOUT = 15


class ArchiveFixture:
    """Answer archive requests with two fixed URLs for one domain."""

    def __init__(self, domain: str, hosts: tuple[str, ...] = HOSTS):
        self.domain = domain
        self.urls = [f"https://{domain}/archive-one", f"https://{domain}/archive-two?x=1"]
        self.requests: list[str] = []
        self.directory = tempfile.TemporaryDirectory(prefix="warden-archive-lab-")
        self.certs = make_cert(Path(self.directory.name), hosts)
        if self.certs is None:
            self.directory.cleanup()
            raise SystemExit("the archive fixture needs openssl to make its certificate")
        # make_cert writes the certificate and the key as separate files; the
        # certificate alone is the trust anchor the tools receive.
        self.pem = self.certs / "cert.pem"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.pem), str(self.certs / "key.pem"))
        self.context = context
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(32)
        self.port = self.server.getsockname()[1]
        self.server.settimeout(0.5)
        self._closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _accept(self) -> None:
        while not self._closed:
            try:
                connection, _address = self.server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    @staticmethod
    def _head(connection: socket.socket, buffer: bytes = b"") -> tuple[bytes, bytes]:
        while b"\r\n\r\n" not in buffer:
            chunk = connection.recv(4096)
            if not chunk:
                return b"", b""
            buffer += chunk
        head, rest = buffer.split(b"\r\n\r\n", 1)
        return head + b"\r\n\r\n", rest

    def _handle(self, connection: socket.socket) -> None:
        try:
            connection.settimeout(TIMEOUT)
            head, rest = self._head(connection)
            if not head:
                return
            if head.startswith(b"CONNECT "):
                connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                connection = self.context.wrap_socket(connection, server_side=True)
                self._serve(connection)
            else:
                self._serve(connection, head, rest)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def _serve(self, connection: socket.socket, head: bytes = b"",
               rest: bytes = b"") -> None:
        """Answer every request on one connection, keep-alive style."""
        if not head:
            head, rest = self._head(connection)
        while head:
            self.requests.append(head.split(b"\r\n", 1)[0].decode("latin-1", "replace"))
            target = head.split(b"\r\n", 1)[0].split(b" ")[1].decode("latin-1", "replace")
            parts = urlsplit(target)
            headers = {}
            for line in head.split(b"\r\n")[1:]:
                if b":" in line:
                    key, value = line.split(b":", 1)
                    headers[key.strip().lower()] = value.strip()
            # Inside a CONNECT tunnel the request target is a path; the host is
            # only in the Host header then.
            host = parts.hostname or headers.get(b"host", b"").decode("latin-1", "replace")
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            path = parts.path + (("?" + parts.query) if parts.query else "")
            if not parts.scheme and not parts.path.startswith("/"):
                path = "/" + parts.path
            status, content_type, body = self._answer(host, path)
            payload = body.encode("utf-8")
            reason = "OK" if status == 200 else "Not Found"
            response = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n"
                        f"Content-Length: {len(payload)}\r\nConnection: keep-alive\r\n\r\n")
            connection.sendall(response.encode("latin-1") + payload)
            head, rest = self._head(connection, rest)

    def _answer(self, host: str, path: str) -> tuple[int, str, str]:
        host = host.lower()
        if host.endswith("web.archive.org"):
            if "/cdx/search/cdx" in path:
                if "output=json" in path:
                    rows = [["original", "timestamp", "original"]]
                    rows += [[f"key-{index}", f"2020010100000{index}", url]
                             for index, url in enumerate(self.urls)]
                    return 200, "application/json", json.dumps(rows)
                if "fl=timestamp" in path:
                    # waymore asks for five columns and reads the second one.
                    lines = [f"2020010100000{index} {url} text/html 200 {'d' * 32}"
                             for index, url in enumerate(self.urls)]
                    return 200, "text/plain", "\n".join(lines) + "\n"
                # urlfinder asks for the original column alone.
                return 200, "text/plain", "\n".join(self.urls) + "\n"
            return 200, "text/html", "<html><body>archive lab</body></html>"
        if host == "index.commoncrawl.org":
            if path.startswith("/collinfo.json"):
                collections = [{"id": "CC-MAIN-2020-05", "name": "CC-MAIN-2020-05",
                                "cdx-api": "http://index.commoncrawl.org/CC-MAIN-2020-05-index"}]
                return 200, "application/json", json.dumps(collections)
            lines = [json.dumps({"url": url, "timestamp": "20200101000000",
                                 "status": "200", "mime": "text/html"})
                     for url in self.urls]
            return 200, "application/json", "\n".join(lines) + "\n"
        if host == "otx.alienvault.com":
            return 200, "application/json", json.dumps({
                "url_list": self.urls, "has_next": False, "page": 0,
                "actual_size": len(self.urls)})
        if host == "urlscan.io":
            return 200, "application/json", json.dumps({
                "results": [{"_id": f"lab-{index}", "page": {"url": url}}
                            for index, url in enumerate(self.urls)],
                "total": len(self.urls)})
        return 404, "text/plain", "not found"

    def close(self) -> None:
        self._closed = True
        try:
            self.server.close()
        except OSError:
            pass
        self.directory.cleanup()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    fixture = ArchiveFixture(args[0] if args else "coderabbit.ai")
    print(f"archive-lab: {fixture.url}  trust: {fixture.pem}", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        fixture.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
