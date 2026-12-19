"""Bounded Linux process-tree sampling, batched off the daemon event loop."""

import os
import signal
import sys
import time
from pathlib import Path

import psutil


_MEMORY_CACHE = {"checked": 0.0, "value": None}


def lower_priority(process, adjustment: int = 10) -> bool:
    """Run a tool below the daemon so heavy scans cannot starve IPC.

    Children inherit niceness. This gives the daemon and Web UI CPU time while
    keeping every host, time and URL budget unchanged.
    """
    if not hasattr(os, "setpriority") or not hasattr(os, "PRIO_PROCESS"):
        return False
    try:
        pid = int(process.pid)
    except (AttributeError, TypeError, ValueError):
        return False
    if pid <= 1:
        return False
    try:
        os.setpriority(os.PRIO_PROCESS, pid, adjustment)
    except (OSError, ValueError):
        return False
    return True


def memory_snapshot() -> tuple[int, int] | None:
    """Return (total, available) memory bytes, cached briefly; None if unknown."""
    if not sys.platform.startswith("linux"):
        return None
    now = time.monotonic()
    if now - _MEMORY_CACHE["checked"] < 0.25:
        return _MEMORY_CACHE["value"]
    values = None
    try:
        rows = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts and key in {"MemTotal", "MemAvailable", "MemFree", "Buffers", "Cached"}:
                rows[key] = int(parts[0]) * 1024
        total = rows.get("MemTotal", 0)
        available = rows.get("MemAvailable")
        if available is None:
            available = sum(rows.get(key, 0) for key in ("MemFree", "Buffers", "Cached"))
        if total and available:
            values = (total, available)
    except (OSError, ValueError):
        values = None
    _MEMORY_CACHE["checked"] = now
    _MEMORY_CACHE["value"] = values
    return values


def memory_headroom(fraction: float = 0.10, minimum: int = 512 * 1024 * 1024,
                    reserved: int = 0) -> bool:
    """True while free RAM can absorb a job and its committed reserve."""
    snapshot = memory_snapshot()
    if snapshot is None:
        return True
    total, available = snapshot
    return available - max(0, int(reserved)) >= max(minimum, int(total * fraction))


def process_identity(pid: int) -> int | None:
    """Return the Linux start-time tick for ``pid``, or ``None`` if it is gone."""
    try:
        text = Path(f"/proc/{int(pid)}/stat").read_text()
        _, _, tail = text.rpartition(")")
        fields = tail.split()
        # /proc/<pid>/stat field 22 (starttime) follows the command field.
        return int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def find_resume_processes(token: str, limit: int = 256) -> list[int]:
    """Find processes carrying a checkpoint launch token in their environment."""
    if not token:
        return []
    needle = b"WARDEN_RESUME_JOB=" + token.encode("utf-8", "replace")
    found = []
    try:
        entries = list(Path("/proc").iterdir())[:4096]
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        if len(found) >= limit:
            break
        try:
            environ = (entry / "environ").read_bytes()
        except OSError:
            continue
        if needle in environ:
            found.append(int(entry.name))
    return sorted(found)


def terminate_group(pgid: int) -> bool:
    """Terminate a known stale process group, never PID 1 or an invalid group."""
    pgid = int(pgid)
    if pgid <= 1:
        raise OSError("refusing to signal an invalid process group")
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return False
    return True


def sample_tree(process):
    pending, seen, children = [process.pid], set(), []
    rss, seconds, sampled = 0, 0.0, False
    while pending and len(seen) < 1024:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        try:
            member = process if pid == process.pid else psutil.Process(pid)
            info, cpu = member.memory_info(), member.cpu_times()
            rss += info.rss
            seconds += cpu.user + cpu.system
            sampled = True
            if pid != process.pid:
                children.append(pid)
            # psutil.children() scans every system process on Linux. Doing that
            # once per tool scales quadratically. Read this tree's direct edges.
            child_file = Path(f'/proc/{pid}/task/{pid}/children')
            pending.extend(int(value) for value in child_file.read_text().split()[:1024])
        except (psutil.Error, OSError, ValueError):
            continue
    return (rss, seconds, tuple(sorted(children))) if sampled else None


def sample_many(snapshot):
    result = {}
    for job_id, process in snapshot:
        try:
            result[job_id] = (process, sample_tree(psutil.Process(process.pid)))
        except (psutil.Error, OSError):
            continue
    return result
