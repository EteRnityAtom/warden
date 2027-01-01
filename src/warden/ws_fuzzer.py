"""Scope-pinned, bounded WebSocket message probe for GraphQL subscriptions.

The client uses only the Python standard library (RFC 6455 handshake and
masked text frames).  It sends reviewed read-only probes by default; custom
messages require an explicit approval flag.  Raw payloads and responses are
never written to stdout or the report: only lengths, classifications and
SHA-256 digests are kept.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME = 262_144
MAX_RESPONSE = 524_288
DEFAULT_MESSAGES = (
    json.dumps({"type": "connection_init", "payload": {}}, separators=(",", ":")),
    json.dumps({"id": "warden-1", "type": "subscribe",
                "payload": {"query": "subscription { __typename }"}}, separators=(",", ":")),
    json.dumps({"type": "ping"}, separators=(",", ":")),
    json.dumps({"query": "{__typename}"}, separators=(",", ":")),
)
DOMAIN_RE = re.compile(r"[a-z0-9_.:-]+")


class UpgradeRejected(ConnectionError):
    """The server answered the WebSocket handshake without HTTP 101."""


def _host_header(parts) -> str:
    host = parts.hostname or ""
    display = f"[{host}]" if ":" in host else host
    return display if parts.port is None else f"{display}:{parts.port}"


def _allowed(host: str, domains: list[str], exact_only: bool) -> bool:
    host = host.lower().rstrip(".")
    for domain in domains:
        if host == domain:
            return True
        if not exact_only and host.endswith("." + domain):
            return True
    return False


def _recv_exact(sock, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise ConnectionError("connection closed")
        chunks.extend(part)
    return bytes(chunks)


def _read_headers(sock) -> bytes:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        part = sock.recv(4096)
        if not part:
            raise ConnectionError("connection closed during handshake")
        data.extend(part)
        if len(data) > 65_536:
            raise ConnectionError("handshake headers too large")
    return bytes(data)


def _send_frame(sock, opcode: int, payload: bytes) -> None:
    if len(payload) > MAX_FRAME:
        raise ValueError("WebSocket frame exceeds 256 KB")
    first = 0x80 | opcode
    length = len(payload)
    header = bytearray([first])
    if length < 126:
        header.append(0x80 | length)
    elif length < 65_536:
        header.append(0x80 | 126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack(">Q", length))
    mask = os.urandom(4)
    header.extend(mask)
    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def _recv_frame(sock):
    first, second = _recv_exact(sock, 2)
    fin = bool(first & 0x80)
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    if length > MAX_FRAME:
        raise ValueError("WebSocket frame exceeds 256 KB")
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length) if length else b""
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return fin, opcode, payload


def _connect(target: str, timeout: float):
    parts = urlsplit(target)
    host = (parts.hostname or "").lower()
    if parts.scheme not in {"ws", "wss"} or not host:
        raise ValueError("target must be a ws:// or wss:// URL")
    port = parts.port or (443 if parts.scheme == "wss" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    raw = socket.create_connection((host, port), timeout=timeout)
    sock = raw
    try:
        if parts.scheme == "wss":
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw, server_hostname=host)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = _host_header(parts)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Origin: {'https' if parts.scheme == 'wss' else 'http'}://{host_header}\r\n"
            "User-Agent: Warden ws-fuzz\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        raw_headers = _read_headers(sock)
        lines = raw_headers.split(b"\r\n")
        status_parts = lines[0].split(b" ")
        status = status_parts[1].decode("ascii", "replace") if len(status_parts) > 1 else "unknown"
        if status != "101":
            raise UpgradeRejected(f"server did not upgrade to WebSocket (HTTP {status})")
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                name, value = line.split(b":", 1)
                headers[name.strip().lower().decode("latin1")] = value.strip().decode("latin1")
        expected = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        if headers.get("sec-websocket-accept") != expected:
            raise ConnectionError("invalid Sec-WebSocket-Accept header")
        protocol = headers.get("sec-websocket-protocol", "")
        return sock, protocol
    except BaseException:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _read_responses(sock, wait_seconds: float) -> list[dict]:
    responses = []
    deadline = time.monotonic() + max(0.05, wait_seconds)
    total = 0
    while time.monotonic() < deadline and total < MAX_RESPONSE:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            _fin, opcode, payload = _recv_frame(sock)
        except (TimeoutError, socket.timeout):
            break
        except (ConnectionError, OSError, ValueError):
            break
        if opcode == 0x9:
            try:
                _send_frame(sock, 0xA, payload)
            except OSError:
                break
            continue
        if opcode == 0x8:
            responses.append({"kind": "close", "bytes": len(payload),
                              "sha256": hashlib.sha256(payload).hexdigest()})
            break
        if opcode not in {0x1, 0x2}:
            continue
        total += len(payload)
        if total > MAX_RESPONSE:
            break
        kind = "binary" if opcode == 0x2 else "text"
        if opcode == 0x1:
            try:
                decoded = json.loads(payload.decode("utf-8", "strict"))
            except (ValueError, UnicodeError):
                decoded = None
            if isinstance(decoded, dict):
                if "errors" in decoded:
                    kind = "graphql-error"
                elif "data" in decoded or decoded.get("type") in {
                        "connection_ack", "next", "error", "complete", "pong"}:
                    kind = "graphql"
        responses.append({"kind": kind, "bytes": len(payload),
                          "sha256": hashlib.sha256(payload).hexdigest()})
    return responses


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden bounded WebSocket message probe")
    parser.add_argument("--target", required=True)
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--no-subdomains", action="store_true")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--message", action="append", default=[])
    parser.add_argument("--messages-approved", action="store_true")
    parser.add_argument("--max-messages", type=int, default=10)
    parser.add_argument("--wait-seconds", type=float, default=1.0)
    parser.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args(argv)
    if args.max_messages < 1 or args.wait_seconds < 0 or args.timeout < 1:
        print("ws-fuzz: invalid numeric option", file=sys.stderr)
        return 2
    raw_target = str(args.target or "").strip()
    try:
        parts = urlsplit(raw_target)
        if (parts.scheme not in {"ws", "wss"} or not parts.hostname
                or parts.hostname.lower() in {".", ".."}):
            raise ValueError("target must be a ws:// or wss:// URL")
        if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_target):
            raise ValueError("target must not contain control or space characters")
        _ = parts.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError as exc:
        print(f"ws-fuzz: invalid target: {exc}", file=sys.stderr)
        return 2
    host = parts.hostname.lower()
    domains = []
    for domain in args.allow_domain:
        domain = str(domain).strip().lower()
        if domain and not DOMAIN_RE.fullmatch(domain):
            print("ws-fuzz: invalid allow-domain", file=sys.stderr)
            return 2
        if domain:
            domains.append(domain)
    if not domains:
        domains = [host]
    if not _allowed(host, domains, args.no_subdomains):
        print("ws-fuzz: target is outside allowed domains", file=sys.stderr)
        return 2
    messages = list(args.message) if args.message else list(DEFAULT_MESSAGES)
    if args.message and not args.messages_approved:
        print("ws-fuzz: custom messages require --messages-approved", file=sys.stderr)
        return 2
    if any(not message or len(message.encode()) > MAX_FRAME or "\x00" in message
           for message in messages):
        print("ws-fuzz: message is empty or exceeds limits", file=sys.stderr)
        return 2
    messages = messages[:args.max_messages]
    target = parts._replace(fragment="").geturl()
    safe_host = re.sub(r"[^a-z0-9_.-]+", "-", host).strip(".-") or "target"
    root = Path(args.output_dir) / safe_host / hashlib.sha256(target.encode()).hexdigest()[:12]
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    probes = []
    records = []
    started = time.monotonic()
    protocol = ""
    connected = False
    upgrade_rejected = False
    session_error = ""
    try:
        sock, protocol = _connect(target, float(args.timeout))
    except (OSError, ValueError, ConnectionError, ssl.SSLError) as exc:
        upgrade_rejected = isinstance(exc, UpgradeRejected)
        session_error = f"{type(exc).__name__}: {exc}"[:300]
        sock = None
    try:
        if sock is not None:
            connected = True
            records.append({"type": "ENDPOINT", "url": target, "source": "ws-fuzz"})
            records.append({
                "type": "FINDING", "url": target,
                "name": "WebSocket endpoint accepted connection",
                "severity": "info", "source": "ws-fuzz",
                "rule": f"ws-fuzz:handshake:{hashlib.sha256((target + protocol).encode()).hexdigest()[:16]}",
                "proof": f"HTTP 101 upgrade accepted; subprotocol={protocol or 'none'}",
            })
            for index, message in enumerate(messages, 1):
                payload = message.encode("utf-8")
                probe = {"index": index, "payload_bytes": len(payload),
                         "payload_sha256": hashlib.sha256(payload).hexdigest(),
                         "sent": False, "responses": []}
                try:
                    _send_frame(sock, 0x1, payload)
                    probe["sent"] = True
                    probe["responses"] = _read_responses(sock, args.wait_seconds)
                except (OSError, ValueError, ConnectionError) as exc:
                    probe["error"] = f"{type(exc).__name__}: {exc}"[:200]
                probes.append(probe)
                for response in probe["responses"]:
                    if response["kind"] in {"close"}:
                        continue
                    records.append({
                        "type": "FINDING", "url": target,
                        "name": ("GraphQL WebSocket response received"
                                 if response["kind"].startswith("graphql")
                                 else "WebSocket server response received"),
                        "severity": "medium" if response["kind"] == "graphql-error" else "info",
                        "source": "ws-fuzz",
                        "rule": f"ws-fuzz:response:{response['kind']}:{response['sha256'][:16]}",
                        "proof": f"{response['bytes']} bytes; kind={response['kind']}; sha256={response['sha256'][:16]}",
                    })
                if any(item["kind"] == "close" for item in probe["responses"]):
                    break
            try:
                _send_frame(sock, 0x8, b"")
            except OSError:
                pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    report = {
        "schema": 1, "tool": "ws-fuzz",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target": target, "connected": connected, "subprotocol": protocol,
        "scope": {"allow_domains": domains, "exact_only": args.no_subdomains},
        "probes": probes, "error": session_error,
        "upgrade_rejected": upgrade_rejected,
        "ms": int((time.monotonic() - started) * 1000),
    }
    path = root / "report.json"
    temporary = path.with_name(".report.json.tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    os.replace(temporary, path)
    print(f"ws-fuzz: stored report {path}", file=sys.stderr, flush=True)
    if not connected:
        if upgrade_rejected:
            # A plain HTTP answer is a clean negative: the target has no
            # WebSocket endpoint at this URL. Real connection failures still
            # exit 1 so a dead host is not mistaken for a negative result.
            print(f"ws-fuzz: no WebSocket upgrade: {session_error}", file=sys.stderr)
            return 0
        print(f"ws-fuzz: connection failed: {session_error}", file=sys.stderr)
        return 1
    for record in records:
        print(json.dumps(record, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
