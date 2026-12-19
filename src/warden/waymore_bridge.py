"""Run each waymore provider in its own bounded lane and merge URL output.

waymore runs every selected provider together and waits for the slowest one
before it writes any URLs.  A provider stuck on a rate-limit wait or a long
pagination loop therefore holds the whole job open, and a workflow with no
job timeout can hang forever.  This bridge keeps every provider but gives
each one its own process group and a hard completion timeout.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _non_negative(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def _useful_output(line: str) -> bool:
    """Count only URL lines, not banners or provider status messages."""
    value = line.strip()
    return "://" in value and value.startswith(("http://", "https://")) and not any(
        ch.isspace() for ch in value
    )


def _base_arguments(raw: str) -> list[str]:
    try:
        values = json.loads(raw)
    except (TypeError, ValueError) as error:
        raise SystemExit("--command-json must be a JSON array of strings") from error
    if not isinstance(values, list) or not values or any(
        not isinstance(item, str) or "\x00" in item for item in values
    ):
        raise SystemExit("--command-json must be a non-empty JSON array of strings")
    return values


def _kill_group(process: subprocess.Popen) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            return
        except (OSError, ProcessLookupError):
            pass
    try:
        process.kill()
    except OSError:
        pass
    try:
        process.wait()
    except OSError:
        pass


def _run_provider(provider: str, target: str, base: list[str], timeout: int,
                  output_lock: threading.Lock,
                  note_lock: threading.Lock) -> tuple[bool, bool]:
    command = [*base, "--providers", provider]
    started_at = time.monotonic()
    popen_kwargs = {"start_new_session": True} if os.name == "posix" else {}
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            **popen_kwargs,
        )
        try:
            pid = getattr(process, "pid", None)
            if pid and hasattr(os, "setpriority"):
                os.setpriority(os.PRIO_PROCESS, pid, 10)
        except (OSError, ValueError):
            pass
    except OSError as error:
        detail = "executable not found" if isinstance(error, FileNotFoundError) else str(error)
        with note_lock:
            print(f"waymore provider {provider}: failed to start ({detail})",
                  file=sys.stderr, flush=True)
        return False, False

    stderr_lines: list[str] = []
    useful_lines = 0

    try:
        if process.stdin is not None:
            process.stdin.write(target + "\n")
            process.stdin.close()
    except (BrokenPipeError, OSError):
        pass

    def emit_stdout() -> None:
        nonlocal useful_lines
        assert process.stdout is not None
        for line in iter(process.stdout.readline, ""):
            if _useful_output(line):
                useful_lines += 1
            with output_lock:
                sys.stdout.write(line)
                sys.stdout.flush()
        process.stdout.close()

    def read_stderr() -> None:
        assert process.stderr is not None
        for line in iter(process.stderr.readline, ""):
            stderr_lines.append(line.rstrip("\n"))
        process.stderr.close()

    stdout_thread = threading.Thread(target=emit_stdout, daemon=True)
    stderr_thread = threading.Thread(target=read_stderr, daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    timed_out = False
    try:
        if timeout > 0:
            process.wait(timeout=timeout)
        else:
            process.wait()
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(process)
    else:
        # Wayback uses multiprocessing workers; make sure none outlive the lane.
        _kill_group(process)
    stdout_thread.join(timeout=5)
    stderr_thread.join(timeout=5)
    elapsed = time.monotonic() - started_at
    succeeded = ((not timed_out and process.returncode == 0)
                 or (timed_out and useful_lines > 0))

    with note_lock:
        for line in stderr_lines:
            if line:
                sys.stderr.write(line + "\n")
        if timed_out:
            note = f"waymore provider {provider}: timed out after {timeout}s; {useful_lines} useful output lines kept"
            if useful_lines:
                note += " (partial success)"
        else:
            note = f"waymore provider {provider}: exit {process.returncode} in {elapsed:.1f}s"
        print(note, file=sys.stderr, flush=True)
    return True, succeeded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="bounded per-provider waymore fanout")
    parser.add_argument("--target", required=True)
    parser.add_argument("--providers", required=True)
    parser.add_argument("--concurrency", type=_positive, default=7)
    parser.add_argument("--provider-timeout", type=_non_negative, default=30,
                        help="seconds per provider; 0 = no time limit")
    parser.add_argument("--command-json", required=True)
    args = parser.parse_args(argv)

    providers = list(dict.fromkeys(
        item.strip() for item in args.providers.split(",") if item.strip()
    ))
    if not providers:
        print("waymore bridge: no providers selected", file=sys.stderr)
        return 2
    base = _base_arguments(args.command_json)
    if "--providers" in base:
        print("waymore bridge: base command must not include --providers",
              file=sys.stderr)
        return 2

    output_lock = threading.Lock()
    note_lock = threading.Lock()
    workers = max(1, min(args.concurrency, len(providers)))
    started = 0
    succeeded = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="waymore-provider") as pool:
        futures = [
            pool.submit(_run_provider, provider, args.target, base,
                        args.provider_timeout, output_lock, note_lock)
            for provider in providers
        ]
        for future in futures:
            provider_started, provider_succeeded = future.result()
            started += int(provider_started)
            succeeded += int(provider_succeeded)
    if not started:
        print("waymore bridge: no provider started", file=sys.stderr)
        return 127
    if not succeeded:
        print("waymore bridge: no provider succeeded", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
