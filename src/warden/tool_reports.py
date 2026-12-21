"""Disk-backed full tool reports; no per-report byte cap or eviction."""

import base64
import hashlib
import os
import re
import shutil
import stat
import tempfile
import uuid
from collections import OrderedDict
from pathlib import Path

from .errors import Rejected


class Reports:
    def __init__(self, directory=None):
        if directory is None:
            from .environment import data_root

            parent = data_root() / "reports"
            parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.directory = Path(tempfile.mkdtemp(prefix="run-", dir=parent))
        else:
            self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self.records = OrderedDict()
        self.bytes = 0
        self.evicted = 0

    def new_path(self, job):
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(job))[:120] or "job"
        return str(self.directory / f"{safe}-{uuid.uuid4().hex[:12]}.bin")

    def _store(self, job, path, size, total, source, digest=None):
        path = Path(path)
        if digest is None:
            hasher = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(chunk)
            digest = hasher.hexdigest()
        previous = self.records.pop(job, None)
        if previous:
            self.bytes -= previous["metadata"]["bytes"]
            try:
                Path(previous["path"]).unlink(missing_ok=True)
            except OSError:
                pass
        metadata = {"job": job, "source": source, "bytes": size, "total_bytes": total,
                    "truncated": total > size, "captured_sha256": digest}
        self.records[job] = {"path": str(path), "metadata": metadata}
        self.bytes += size
        return metadata

    def put(self, job, data, total, source):
        data = bytes(data)
        path = self.new_path(job)
        with open(path, "xb") as stream:
            stream.write(data)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return self._store(job, path, len(data), total, source,
                           hashlib.sha256(data).hexdigest())

    def add_file(self, job, path, total, source):
        path = Path(path)
        size = path.stat().st_size
        return self._store(job, path, size, max(total, size), source)

    def get(self, job, offset=0, limit=240_000):
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 240_000:
            raise Rejected("report offset/limit must be positive byte bounds (limit <= 240000)")
        row = self.records.get(job)
        if row is None:
            raise Rejected("tool report unavailable")
        try:
            with open(row["path"], "rb") as stream:
                stream.seek(offset)
                part = stream.read(limit)
        except OSError as exc:
            raise Rejected("tool report unavailable") from exc
        size = row["metadata"]["bytes"]
        following = min(offset + len(part), size)
        return {**row["metadata"], "offset": offset, "next_offset": following,
                "has_more": following < size, "base64": base64.b64encode(part).decode()}

    def saved(self, job):
        row = self.records.get(job)
        if row is None:
            return None
        try:
            data = Path(row["path"]).read_bytes()
        except OSError as exc:
            raise Rejected("tool report unavailable") from exc
        return {**row["metadata"], "base64": base64.b64encode(data).decode()}

    def cleanup(self):
        for row in list(self.records.values()):
            try:
                Path(row["path"]).unlink(missing_ok=True)
            except OSError:
                pass
        self.records.clear()
        self.bytes = 0
        try:
            self.directory.rmdir()
        except OSError:
            shutil.rmtree(self.directory, ignore_errors=True)



def read_report(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Rejected("tool report must be a regular file")
        return stream.read(), info.st_size


class Tee:
    """Pass stdout through unchanged while spooling every byte to a report file.

    A temporary file keeps a long scan report off the event loop and out of
    memory, so no byte cap or eviction is needed to protect the daemon.
    """

    def __init__(self, stream, path=None):
        self.stream = stream
        self.total = 0
        self.data = bytearray()
        self.path = None
        self._file = None
        if path is not None:
            try:
                self._file = open(path, "wb", buffering=262144)
                os.chmod(path, 0o600)
                self.path = str(path)
            except OSError:
                self._file = None
                self.path = None
                try:
                    Path(path).unlink(missing_ok=True)
                except OSError:
                    pass

    async def read(self, size):
        chunk = await self.stream.read(size)
        if not chunk:
            return chunk
        self.total += len(chunk)
        if self._file is not None:
            try:
                self._file.write(chunk)
            except OSError:
                self._file.close()
                self._file = None
                self.path = None
                self.data.extend(chunk)
        else:
            self.data.extend(chunk)
        return chunk

    def close(self):
        if self._file is not None:
            try:
                self._file.close()
            finally:
                self._file = None
