"""Explicit, bounded event journaling outside the asyncio thread."""

from __future__ import annotations

import json
import os
import queue
import stat
import threading
from pathlib import Path


class Journal:
    def __init__(self, path: Path, capacity: int = 1024):
        self.path = path
        self.queue = queue.Queue(maxsize=capacity)
        self.written = self.dropped = 0
        self.error = ""
        self.closed = False
        self.thread = threading.Thread(target=self._write, name="warden-journal", daemon=True)
        self.thread.start()

    def enqueue(self, record):
        if self.closed:
            self.dropped += 1
            return
        try:
            self.queue.put_nowait(dict(record))
        except queue.Full:
            self.dropped += 1

    def _write(self):
        while True:
            record = self.queue.get()
            try:
                if record is None:
                    return
                descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                        raise OSError('journal must be an owned private regular file')
                    stream.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                self.written += 1
            except (OSError, ValueError, TypeError) as exc:
                self.error = f"{type(exc).__name__}: {exc}"
                self.dropped += 1
            finally:
                self.queue.task_done()

    def status(self):
        return {"enabled": True, "queued": self.queue.qsize(), "written": self.written,
                "dropped": self.dropped, "error": self.error, "closed": self.closed}

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.queue.put(None, timeout=5)
            except queue.Full:
                self.error = "journal queue did not drain during shutdown"
                return
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                self.error = "journal writer did not finish during shutdown"
