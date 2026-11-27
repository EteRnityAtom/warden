"""Bounded opt-in HTTP evidence. URL correlation never proves a vulnerability."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from collections import OrderedDict
from urllib.parse import urlsplit

BODY_LIMIT = 16384
PRIVATE_HEADERS = {b"authorization", b"cookie", b"set-cookie", b"proxy-authorization",
                   b"x-api-key", b"api-key"}


class EvidenceStore:
    def __init__(self, redact, max_bytes=16_000_000, max_records=256, max_pinned=None):
        self.redact = redact
        self.max_bytes, self.max_records = max_bytes, max_records
        # Selection is the operator's manual-verification path. Cap how much of
        # the store it can reserve so a long engagement still captures new
        # traffic; the oldest selection is released first and the record stays
        # readable until normal eviction.
        limit = max(1, min(64, max_records // 4)) if max_pinned is None else max_pinned
        if type(limit) is not int or not 1 <= limit <= max_records:
            raise ValueError("max_pinned must be an integer between 1 and max_records")
        self.max_pinned = limit
        self.records = OrderedDict()
        self.sizes = {}
        self.pinned = set()
        self._pin_order = OrderedDict()
        self.bytes = self.dropped = 0

    def safe(self, raw: bytes) -> bytes:
        return self.redact(raw.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")

    def body(self, raw: bytes, headers) -> tuple[bytes, bool]:
        # Raw gzip/brotli/binary bytes cannot be reliably redacted as text.
        # Keep their metadata/hash, without persisting recoverable credentials.
        if any(key.lower() == b"content-encoding" and value.strip().lower() not in {b"", b"identity"}
               for key, value in headers):
            return b"", True
        try:
            raw.decode("utf-8")
        except UnicodeError:
            return b"", True
        if b"\x00" in raw:
            return b"", True
        return self.safe(raw), False

    def headers(self, values, request=False):
        output = []
        size = 0
        for key, value in values:
            if request and key.lower() in {b"content-length", b"transfer-encoding", b"connection", b"proxy-connection"}:
                continue
            size += len(key) + len(value)
            if size > 16384:
                break
            value = b"[redacted]" if key.lower() in PRIVATE_HEADERS else self.safe(value)
            output.append(key + b": " + value + b"\r\n")
        return b"".join(output), size > 16384

    def add(self, job: str, *, method: str, url: str, request_headers, request_body: bytes,
            status: int, response_headers, response_body: bytes, response_size: int,
            response_sha256: str):
        parts = urlsplit(url)
        safe_url = self.redact(url)
        request_headers, response_headers = tuple(request_headers), tuple(response_headers)
        request_head, request_headers_cut = self.headers(request_headers, request=True)
        response_head, response_headers_cut = self.headers(response_headers)
        safe_request_body, request_withheld = self.body(request_body, request_headers)
        safe_response_body, response_withheld = self.body(response_body, response_headers)
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        request = (method + " " + self.redact(path) + " HTTP/1.1\r\n").encode() + request_head
        if request_body or method in {"POST", "PUT", "PATCH"}:
            request += f"Content-Length: {len(safe_request_body[:BODY_LIMIT])}\r\n".encode()
        request += b"\r\n" + safe_request_body[:BODY_LIMIT]
        response = f"HTTP/1.1 {status} Response\r\n".encode() + response_head
        response += b"\r\n" + safe_response_body[:BODY_LIMIT]
        record = {"id": uuid.uuid4().hex[:16], "job": job, "time": time.time(), "url": safe_url,
                  "method": method, "status": status,
                  "request_base64": base64.b64encode(request).decode(),
                  "response_base64": base64.b64encode(response).decode(),
                  "request_sha256": hashlib.sha256(request).hexdigest(), "response_body_sha256": response_sha256,
                  "request_truncated": request_headers_cut or request_withheld or len(safe_request_body) > BODY_LIMIT,
                  "response_truncated": response_headers_cut or response_withheld or len(safe_response_body) > BODY_LIMIT
                                        or response_size > len(response_body),
                  "request_body_withheld": request_withheld, "response_body_withheld": response_withheld,
                  "response_body_bytes": response_size, "sensitive_headers_redacted": True,
                  "representation": "HTTP/1.1 reconstruction after mediation; not raw TCP/TLS bytes"}
        size = len(json.dumps(record))
        while self.bytes + size > self.max_bytes or len(self.records) >= self.max_records:
            victim = next((key for key in self.records if key not in self.pinned), None)
            if victim is None:
                self.dropped += 1
                return None
            self.records.pop(victim)
            self.bytes -= self.sizes.pop(victim)
        self.records[record["id"]] = record
        self.sizes[record["id"]] = size
        self.bytes += size
        return record

    def get(self, identity):
        from .core import Rejected

        if not isinstance(identity, str) or identity not in self.records:
            raise Rejected("unknown or evicted HTTP evidence record")
        return self.records[identity]

    def select(self, identity, job):
        from .core import Rejected

        record = self.get(identity)
        if record["job"] != job:
            raise Rejected("HTTP evidence must belong to the candidate's job")
        self.pinned.add(identity)
        self._pin_order[identity] = None
        self._pin_order.move_to_end(identity)
        while len(self._pin_order) > self.max_pinned:
            oldest, _ = self._pin_order.popitem(last=False)
            self.pinned.discard(oldest)
        return record

    def unpin(self, identity):
        self.pinned.discard(identity)
        self._pin_order.pop(identity, None)

    def summaries(self, job=None):
        return [{key: record[key] for key in ("id", "job", "time", "url", "method", "status",
                                               "request_truncated", "response_truncated",
                                               "request_body_withheld", "response_body_withheld")}
                for record in self.records.values() if job is None or record["job"] == job]
