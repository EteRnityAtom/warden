"""Explicit local sync of Trickest public data repositories."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .core import Rejected
from .environment import data_root

SOURCES = {
    "workflows": "https://github.com/trickest/workflows.git",
    "resolvers": "https://github.com/trickest/resolvers.git",
    "wordlists": "https://github.com/trickest/wordlists.git",
    "cve": "https://github.com/trickest/cve.git",
    "inventory": "https://github.com/trickest/inventory.git",
}


def _git(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args],
                          capture_output=True, text=True, timeout=timeout,
                          check=False, env=env)


def _sync_one(root: Path, name: str, url: str) -> dict:
    destination = root / name
    if destination.is_symlink():
        return {"source": name, "status": "blocked", "detail": "destination is a symlink"}
    try:
        if destination.exists():
            if not (destination / ".git").is_dir():
                return {"source": name, "status": "blocked", "detail": "destination is not a Git checkout"}
            remote = _git("-C", str(destination), "remote", "get-url", "origin")
            if remote.returncode != 0 or remote.stdout.strip() != url:
                return {"source": name, "status": "blocked", "detail": "origin URL does not match"}
            result = _git("-C", str(destination), "pull", "--ff-only", "--no-rebase")
            action = "updated"
        else:
            with tempfile.TemporaryDirectory(prefix=f"warden-{name}-", dir=root) as temporary:
                staged = Path(temporary) / name
                result = _git("clone", "--depth", "1", "--", url, str(staged))
                if result.returncode == 0:
                    staged.rename(destination)
            action = "cloned"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"source": name, "status": "unavailable", "detail": str(exc)[:500]}
    if result.returncode != 0:
        return {"source": name, "status": "unavailable",
                "detail": result.stderr.strip()[-500:]}
    return {"source": name, "status": action, "path": str(destination)}


async def sync_sources(root: Path | None = None) -> list[dict]:
    if shutil.which("git") is None:
        raise Rejected("git executable is unavailable")
    destination = (root or data_root() / "trickest").expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    return await asyncio.to_thread(
        lambda: [_sync_one(destination, name, url) for name, url in SOURCES.items()])
