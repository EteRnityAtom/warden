"""Run each gau provider in its own bounded lane and merge the JSON streams.

gau's built-in provider fanout waits for every provider before exiting.  A
single unavailable archive source can therefore hold the whole job open long
after the useful providers have finished.  This bridge keeps the all-provider
coverage while applying an independent process cap to each provider.

A provider that returns no rows is still a successful lane.  Archive coverage
is target-specific, so empty results must not be treated as a reason to drop a
provider from the default set.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit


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
    """Count only JSON records with a URL that has a scheme and host."""
    try:
        row = json.loads(line)
        if not isinstance(row, dict) or not isinstance(row.get("url"), str):
            return False
        parsed = urlsplit(row["url"].strip())
        host = parsed.hostname
        if not parsed.scheme or not host:
            return False
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in host):
            return False
        _ = parsed.port  # Force validation of a malformed port.
        return True
    except (TypeError, ValueError):
        return False


def _base_arguments(raw: str) -> list[str]:
    try:
        values = json.loads(raw)
    except (TypeError, ValueError) as error:
        raise SystemExit("--base-json must be a JSON array of strings") from error
    if not isinstance(values, list) or any(not isinstance(item, str) or "\x00" in item for item in values):
        raise SystemExit("--base-json must be a JSON array of strings")
    return values


def _run_provider(provider: str, target: str, base: list[str], timeout: int,
                  output_lock: threading.Lock,
                  note_lock: threading.Lock) -> tuple[bool, bool]:
    command = ["gau", *base, "--providers", provider, target]
    started_at = time.monotonic()
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            pid = getattr(process, "pid", None)
            if pid and hasattr(os, "setpriority"):
                os.setpriority(os.PRIO_PROCESS, pid, 10)
        except (OSError, ValueError):
            pass
    except OSError as error:
        detail = "executable not found" if isinstance(error, FileNotFoundError) else str(error)
        note = f"gau provider {provider}: failed to start ({detail})"
        with note_lock:
            print(note, file=sys.stderr, flush=True)
        return False, False

    stderr_lines: list[str] = []
    useful_lines = 0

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
        process.kill()
        process.wait()
    stdout_thread.join()
    stderr_thread.join()
    elapsed = time.monotonic() - started_at
    # A timed-out process can still have emitted useful rows before the cap.
    # Treat that as partial success; a silent timeout remains a failure.
    succeeded = ((not timed_out and process.returncode == 0)
                 or (timed_out and useful_lines > 0))

    if timed_out:
        note = f"gau provider {provider}: timed out after {timeout}s; {useful_lines} useful output lines kept"
        if useful_lines:
            note += " (partial success)"
    else:
        note = f"gau provider {provider}: exit {process.returncode} in {elapsed:.1f}s"
    if stderr_lines and not timed_out:
        note += f" ({stderr_lines[-1][:160]})"
    with note_lock:
        print(note, file=sys.stderr, flush=True)
    return True, succeeded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="bounded per-provider gau fanout")
    parser.add_argument("--target", required=True)
    parser.add_argument("--providers", required=True)
    parser.add_argument("--concurrency", type=_positive, default=4)
    parser.add_argument("--provider-timeout", type=_non_negative, default=30,
                        help="seconds per provider; 0 = no time limit")
    parser.add_argument("--base-json", default="[]")
    args = parser.parse_args(argv)

    providers = list(dict.fromkeys(
        item.strip() for item in args.providers.split(",") if item.strip()
    ))
    if not providers:
        print("gau bridge: no providers selected", file=sys.stderr)
        return 2

    base = _base_arguments(args.base_json)
    if "--providers" in base:
        # The caller's base command must not select providers a second time.
        print("gau bridge: base arguments must not include --providers", file=sys.stderr)
        return 2
    if "--json" not in base:
        base.append("--json")

    output_lock = threading.Lock()
    note_lock = threading.Lock()
    workers = max(1, min(args.concurrency, len(providers)))
    started = 0
    succeeded = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="gau-provider") as pool:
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
        print("gau bridge: no provider started", file=sys.stderr)
        return 127
    if not succeeded:
        print("gau bridge: no provider succeeded", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
