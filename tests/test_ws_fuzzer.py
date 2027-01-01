"""Scope-pinned, bounded WebSocket probe checks."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import socket
import struct
import threading
from contextlib import redirect_stderr, redirect_stdout
from urllib.parse import urlsplit

from warden import ws_fuzzer
from warden.adapters import registry
from warden.core import Controller, Scope


def _recv_exact(conn, count):
    data = bytearray()
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            raise ConnectionError("closed")
        data.extend(part)
    return bytes(data)


class MockWebSocketServer(threading.Thread):
    def __init__(self, *, secret="TOPSECRET_VALUE"):
        super().__init__(daemon=True)
        self.secret = secret
        self.accepted = 0
        self.messages = []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(4)
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self.stop_flag = threading.Event()

    def run(self):
        while not self.stop_flag.is_set():
            try:
                conn, _addr = self.socket.accept()
            except OSError:
                continue
            self.accepted += 1
            with conn:
                conn.settimeout(3)
                try:
                    self._serve(conn)
                except (OSError, ValueError, ConnectionError):
                    pass

    def _serve(self, conn):
        header = bytearray()
        while b"\r\n\r\n" not in header:
            part = conn.recv(4096)
            if not part:
                return
            header.extend(part)
        key = ""
        for line in bytes(header).split(b"\r\n"):
            if line.lower().startswith(b"sec-websocket-key:"):
                key = line.split(b":", 1)[1].strip().decode()
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                      "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept
                      + "\r\n\r\n").encode())
        while True:
            first, second = _recv_exact(conn, 2)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                length = struct.unpack(">H", _recv_exact(conn, 2))[0]
            elif length == 127:
                length = struct.unpack(">Q", _recv_exact(conn, 8))[0]
            mask = _recv_exact(conn, 4) if masked else b""
            payload = _recv_exact(conn, length) if length else b""
            if masked:
                payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
            if opcode == 0x8:
                return
            if opcode != 0x1:
                continue
            text = payload.decode("utf-8", "replace")
            self.messages.append(text)
            try:
                decoded = json.loads(text)
            except ValueError:
                decoded = {}
            if isinstance(decoded, dict) and decoded.get("type") == "connection_init":
                reply = {"type": "connection_ack"}
            elif isinstance(decoded, dict) and decoded.get("type") == "subscribe":
                reply = {"id": decoded.get("id", "1"), "type": "next",
                         "payload": {"data": {"__typename": "Subscription",
                                              "secret": self.secret}}}
            elif isinstance(decoded, dict) and "query" in decoded:
                reply = {"data": {"__typename": "Query", "secret": self.secret}}
            else:
                reply = {"type": "pong"}
            data = json.dumps(reply).encode()
            header = bytearray([0x81])
            if len(data) < 126:
                header.append(len(data))
            elif len(data) < 65536:
                header.append(126)
                header.extend(struct.pack(">H", len(data)))
            else:
                header.append(127)
                header.extend(struct.pack(">Q", len(data)))
            conn.sendall(bytes(header) + data)

    def stop(self):
        self.stop_flag.set()
        try:
            self.socket.close()
        except OSError:
            pass
        self.join(timeout=3)


def test_builtin_ws_probes_emit_digest_only_records(tmp_path):
    server = MockWebSocketServer()
    server.start()
    stdout, stderr = io.StringIO(), io.StringIO()
    output_dir = tmp_path / "ws"
    try:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = ws_fuzzer.main([
                "--target", f"ws://127.0.0.1:{server.port}/graphql",
                "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--output-dir", str(output_dir), "--max-messages", "4",
                "--wait-seconds", "0.2", "--timeout", "3",
            ])
        assert code == 0, stderr.getvalue()
    finally:
        server.stop()
    assert len(server.messages) == 4
    assert "connection_init" in server.messages[0]
    assert "subscribe" in server.messages[1]
    records = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert any(row["type"] == "ENDPOINT" and row["url"].endswith("/graphql") for row in records)
    names = {row["name"] for row in records if row["type"] == "FINDING"}
    assert "WebSocket endpoint accepted connection" in names
    assert "GraphQL WebSocket response received" in names
    report_path = next(output_dir.rglob("report.json"))
    report = json.loads(report_path.read_text())
    assert report["connected"] is True
    assert len(report["probes"]) == 4
    assert report["probes"][0]["sent"] is True
    assert report["probes"][0]["responses"][0]["kind"] == "graphql"
    combined = stdout.getvalue() + report_path.read_text() + stderr.getvalue()
    assert "TOPSECRET_VALUE" not in combined
    for probe in report["probes"]:
        assert "payload" not in probe and "payload_sha256" in probe
        for response in probe["responses"]:
            assert "content" not in response and "sha256" in response


def test_ws_scope_rejection_and_custom_message_approval(tmp_path):
    server = MockWebSocketServer()
    server.start()
    try:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            refused = ws_fuzzer.main([
                "--target", f"ws://127.0.0.1:{server.port}/graphql",
                "--allow-domain", "lab.test", "--output-dir", str(tmp_path / "a"),
            ])
            unapproved = ws_fuzzer.main([
                "--target", f"ws://127.0.0.1:{server.port}/graphql",
                "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--message", '{"type":"ping"}', "--output-dir", str(tmp_path / "b"),
            ])
            assert refused == 2 and unapproved == 2
            assert server.accepted == 0
            approved = ws_fuzzer.main([
                "--target", f"ws://127.0.0.1:{server.port}/graphql",
                "--allow-domain", "127.0.0.1", "--no-subdomains",
                "--message", '{"type":"ping"}', "--messages-approved",
                "--wait-seconds", "0.2", "--timeout", "3",
                "--output-dir", str(tmp_path / "c"),
            ])
            assert approved == 0, err.getvalue()
        assert server.accepted == 1
        assert server.messages == ['{"type":"ping"}']
    finally:
        server.stop()


def test_ws_ipv6_host_header_and_unsafe_target_output_path(tmp_path):
    assert ws_fuzzer._host_header(urlsplit("ws://[::1]:8080/graphql")) == "[::1]:8080"
    assert ws_fuzzer._host_header(urlsplit("wss://lab.test/graphql")) == "lab.test"
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        refused = ws_fuzzer.main(["--target", "ws://../graphql",
                                  "--output-dir", str(tmp_path / "out")])
    assert refused == 2 and not (tmp_path / "out").exists()


def test_ws_non_upgrade_http_response_is_a_clean_negative(tmp_path):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def answer_plain_http():
        conn, _addr = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
                         b"Connection: close\r\n\r\n")

    thread = threading.Thread(target=answer_plain_http, daemon=True)
    thread.start()
    out, err = io.StringIO(), io.StringIO()
    output_dir = tmp_path / "plain"
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = ws_fuzzer.main([
                "--target", f"ws://127.0.0.1:{port}/graphql",
                "--output-dir", str(output_dir), "--timeout", "3",
            ])
    finally:
        server.close()
        thread.join(timeout=3)
    assert code == 0, err.getvalue()
    assert "no WebSocket upgrade" in err.getvalue()
    assert out.getvalue().strip() == ""
    report = json.loads(next(output_dir.rglob("report.json")).read_text())
    assert report["connected"] is False
    assert report["upgrade_rejected"] is True
    assert "404" in report["error"]


def test_ws_connection_failure_still_exits_nonzero(tmp_path):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ws_fuzzer.main([
            "--target", f"ws://127.0.0.1:{port}/graphql",
            "--output-dir", str(tmp_path / "dead"), "--timeout", "1",
        ])
    assert code == 1
    assert "connection failed" in err.getvalue()


def test_ws_fuzzer_adapter_is_scope_pinned_and_not_http_metered():
    adapter = registry.get("ws-fuzz")
    assert adapter is not None
    assert adapter.spec.http is False and adapter.spec.proxy_env is False
    assert Controller._uses_meter("ws-fuzz") is False
    controller = Controller(Scope(["lab.test"]), True)
    try:
        options, command = controller._prepare(
            "ws-fuzz", "https://lab.test/graphql", {"max_messages": 2})
    finally:
        asyncio.run(controller.close())
    assert options["no_subdomains"] is True and options["allow_domains"] == "lab.test"
    assert command[command.index("--target") + 1] == "wss://lab.test/graphql"
    assert command.count("--allow-domain") == 1
    assert "--no-subdomains" in command
    argv = adapter.build_cmd("http://lab.test/graphql", {"allow_domains": "lab.test"}, 1)
    assert argv[argv.index("--target") + 1] == "ws://lab.test/graphql"
    parsed = urlsplit(argv[argv.index("--target") + 1])
    assert parsed.scheme == "ws" and parsed.hostname == "lab.test"
