"""Bounded in-memory tool reports; disk export happens only on request."""

import base64
import hashlib
import os
import stat
from collections import OrderedDict

from .errors import Rejected

PER_REPORT = 8_000_000


class Reports:
    def __init__(self):
        self.records = OrderedDict()
        self.bytes = 0
        self.evicted = 0

    def put(self, job, data, total, source):
        data = bytes(data[:PER_REPORT])
        previous = self.records.pop(job, None)
        if previous:
            self.bytes -= len(previous['data'])
        while self.records and (self.bytes + len(data) > 32_000_000 or len(self.records) >= 128):
            _, old = self.records.popitem(last=False)
            self.bytes -= len(old['data'])
            self.evicted += 1
        metadata = {'job': job, 'source': source, 'bytes': len(data), 'total_bytes': total,
                    'truncated': total > len(data), 'captured_sha256': hashlib.sha256(data).hexdigest()}
        self.records[job] = {'data': data, 'metadata': metadata}
        self.bytes += len(data)
        return metadata

    def get(self, job, offset=0, limit=240_000):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 240_000:
            raise Rejected('report offset/limit must be positive byte bounds (limit <= 240000)')
        if job not in self.records:
            raise Rejected('tool report unavailable or evicted from the memory buffer')
        row = self.records[job]
        part = row['data'][offset:offset + limit]
        following = min(offset + len(part), len(row['data']))
        return {**row['metadata'], 'offset': offset, 'next_offset': following,
                'has_more': following < len(row['data']), 'base64': base64.b64encode(part).decode()}

    def saved(self, job):
        if job not in self.records:
            return None
        row = self.records[job]
        return {**row['metadata'], 'base64': base64.b64encode(row['data']).decode()}


def read_report(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Rejected('tool report must be a regular file')
        return stream.read(PER_REPORT), info.st_size


class Tee:
    def __init__(self, stream):
        self.stream, self.data, self.total = stream, bytearray(), 0

    async def read(self, size):
        chunk = await self.stream.read(size)
        self.total += len(chunk)
        self.data.extend(chunk[:max(0, PER_REPORT - len(self.data))])
        return chunk
