"""Run each waymore provider in its own lane and merge URL output.

waymore runs every selected provider together and waits for the slowest one
before it writes any URLs.  This bridge keeps every provider Warden supports
while giving each provider its own process and optional timeout.  Old waymore
builds (3.x) do not accept ``--providers`` or ``--stream``; the bridge detects
the installed CLI from its help text and uses exclusion flags (``-xwm``,
``-xcc``, ...) for those builds instead of rejecting them with a usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ALL_WAYMORE_PROVIDERS = (
    "wayback", "commoncrawl", "otx", "urlscan", "virustotal", "intelx",
    "ghostarchive",
)
_PROVIDER_EXCLUDE_FLAGS = {
    "wayback": "-xwm",
    "commoncrawl": "-xcc",
    "otx": "-xav",
    "urlscan": "-xus",
    "virustotal": "-xvt",
    "intelx": "-xix",
    "ghostarchive": "-xga",
}
_CAPABILITY_CACHE: dict[tuple, dict] = {}
_CAPABILITY_LOCK = threading.Lock()


def _modern_capabilities(*, probe_failed: bool = False) -> dict:
    capabilities = {
        "stream": True,
        "providers": True,
        "rate_retry": True,
        "urlscan_retry": True,
        "excludes": dict(_PROVIDER_EXCLUDE_FLAGS),
        "supported": set(ALL_WAYMORE_PROVIDERS),
    }
    if probe_failed:
        capabilities["probe_failed"] = True
    return capabilities


def _legacy_capabilities(excludes: dict | None = None, text: str = "") -> dict:
    """Capabilities for a detected pre-stream/pre-providers CLI."""
    excludes = dict(excludes or {})
    return {
        "stream": False,
        "providers": False,
        "rate_retry": "-wrlr" in text or "--wayback-rate-limit-retry" in text,
        "urlscan_retry": "-urlr" in text or "--urlscan-rate-limit-retry" in text,
        "excludes": excludes,
        "supported": set(excludes),
    }


_VERSION_CACHE: dict[tuple, bool] = {}
_VERSION_LOCK = threading.Lock()


def _package_version(executable: str) -> str:
    """Read waymore's installed distribution version through its script interpreter."""
    try:
        with open(executable, "rb") as stream:
            first = stream.readline(512)
        if not first.startswith(b"#!"):
            return ""
        parts = first[2:].decode("utf-8", "replace").strip().split()
        if not parts:
            return ""
        command = parts[:2] if os.path.basename(parts[0]) == "env" and len(parts) > 1 else parts[:1]
        done = subprocess.run(
            [*command, "-c", "import importlib.metadata as m; print(m.version('waymore'))"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=8, check=False,
        )
        return (done.stdout + done.stderr).strip() if done.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def waymore_version_ready(binary: str = "waymore") -> bool:
    """True only for the reviewed waymore 8.9 CLI.

    Older 3.x builds do not accept --providers/--stream and must not be marked
    ready or launched with the reviewed argv. The check is cached on the
    executable's path, size and mtime so preflight probes do not repeat it.
    """
    executable = shutil.which(binary) or binary
    key = None
    try:
        info = os.stat(executable)
        key = (os.path.abspath(executable), info.st_mtime_ns, info.st_size)
        with _VERSION_LOCK:
            cached = _VERSION_CACHE.get(key)
        if cached is not None:
            return cached
    except OSError:
        return False

    def matches(text: str) -> bool:
        return bool(re.search(r"(?<![\d.])8\.9(?![\d.])", text))

    # waymore 8.9's --version helper can exit 0 with no output when its online
    # update check fails. Its package metadata is reliable and offline.
    good = matches(_package_version(executable))
    if not good:
        try:
            done = subprocess.run(
                [executable, "--version"], stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=8, check=False,
            )
            good = bool(done.returncode == 0 and matches((done.stdout or "") + "\n" + (done.stderr or "")))
        except (OSError, subprocess.SubprocessError):
            good = False
    if key is not None:
        with _VERSION_LOCK:
            _VERSION_CACHE[key] = good
    return good


def _probe_target(binary: str | list[str] | tuple[str, ...]) -> tuple[list[str], str]:
    """Return the launcher prefix to probe and the tool path used as its cache key.

    ``build_cmd`` wraps Python console scripts as ``[python, -u, -E, script]``.
    Probing only ``python`` would read the interpreter's help instead of
    waymore's, so walk past interpreter flags to the script path.
    """
    if isinstance(binary, (list, tuple)):
        parts = [str(part) for part in binary]
        if not parts:
            return [], ""
        if os.path.basename(parts[0]).startswith("python"):
            for index in range(1, len(parts)):
                token = parts[index]
                if token.startswith("-"):
                    continue
                if os.path.isfile(token):
                    return parts[:index + 1], token
        return [parts[0]], parts[0]
    executable = shutil.which(binary) or binary
    return [executable], executable


def _help_text(binary: str | list[str] | tuple[str, ...]) -> str:
    prefix, executable = _probe_target(binary)
    if not prefix:
        return ""
    cached_key = None
    try:
        info = os.stat(executable)
        cached_key = ("found", tuple(prefix), os.path.abspath(executable),
                      info.st_mtime_ns, info.st_size)
        with _CAPABILITY_LOCK:
            cached = _CAPABILITY_CACHE.get(cached_key)
        if cached is not None:
            return cached
    except OSError:
        pass
    try:
        done = subprocess.run(
            [*prefix, "--help"], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10, check=False,
        )
        text = (done.stdout or "") + "\n" + (done.stderr or "")
    except (OSError, subprocess.SubprocessError):
        text = ""
    if cached_key is not None and text.strip():
        with _CAPABILITY_LOCK:
            _CAPABILITY_CACHE[cached_key] = text
    return text


def waymore_capabilities(binary: str | list[str] | tuple[str, ...] = "waymore") -> dict:
    """Detect the installed waymore CLI from its own help text."""
    text = _help_text(binary)
    lowered = text.lower()
    if not text.strip() or ("usage:" not in lowered and "options:" not in lowered):
        # A failed or empty help probe says nothing about which providers the
        # build supports. Fall back to the modern argv instead of skipping every
        # provider, and mark the failure so the bridge reports it distinctly.
        return _modern_capabilities(probe_failed=True)
    has_providers = "--providers" in text
    excludes = {name: flag for name, flag in _PROVIDER_EXCLUDE_FLAGS.items()
                if flag in text}
    if not has_providers and "--stream" not in text:
        # The command may be an interpreter wrapper (python script.py) whose
        # own help has no waymore flags; keep the modern argv for it. Otherwise
        # use the conservative legacy form so no unsupported --providers is emitted.
        if not excludes and "waymore" not in lowered:
            return _modern_capabilities()
        return _legacy_capabilities(excludes, text)
    supported: set[str] = set()
    if has_providers:
        match = re.search(r"--providers\s*\{([^}]+)\}", text, re.DOTALL)
        if match:
            supported = {item.strip() for item in match.group(1).split(",")
                         if item.strip()}
        if not supported:
            supported = set(ALL_WAYMORE_PROVIDERS)
    else:
        for provider, flag in _PROVIDER_EXCLUDE_FLAGS.items():
            if flag in excludes.values():
                supported.add(provider)
    return {
        "stream": "--stream" in text,
        "providers": has_providers,
        "rate_retry": "-wrlr" in text or "--wayback-rate-limit-retry" in text,
        "urlscan_retry": "-urlr" in text or "--urlscan-rate-limit-retry" in text,
        "excludes": excludes,
        "supported": supported,
    }


def provider_arguments(provider: str, capabilities: dict) -> list[str] | None:
    """Return the CLI arguments selecting one provider, or None if unsupported."""
    if capabilities.get("providers"):
        if provider in capabilities.get("supported", set()):
            return ["--providers", provider]
        return None
    supported = capabilities.get("supported", set())
    if provider not in supported:
        return None
    excludes = capabilities.get("excludes", {})
    arguments: list[str] = []
    for other in ALL_WAYMORE_PROVIDERS:
        if other == provider or other not in supported:
            continue
        flag = excludes.get(other)
        if flag:
            arguments.append(flag)
    return arguments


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


def _adapt_base(base: list[str], capabilities: dict) -> list[str]:
    """Remove flags this waymore build does not understand from the base."""
    result: list[str] = []
    skip_next = False
    for token in base:
        if skip_next:
            skip_next = False
            continue
        if token in {"--providers"}:
            skip_next = True
            continue
        if token.startswith("--providers="):
            continue
        if token == "--stream" and not capabilities.get("stream"):
            continue
        if token in {"-wrlr", "--wayback-rate-limit-retry"} and not capabilities.get("rate_retry"):
            skip_next = True
            continue
        if token in {"-urlr", "--urlscan-rate-limit-retry"} and not capabilities.get("urlscan_retry"):
            skip_next = True
            continue
        result.append(token)
    return result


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


_RATE_LIMIT_STATUS = re.compile(
    r"\[\s*(?:429|418)\s*\]|\b(?:429|418)\b|rate limit|too many requests", re.IGNORECASE)
_TRANSIENT_STATUS = re.compile(
    r"\[\s*(?:5\d\d|err)\s*\]|connection error|timed out|timeout|ssl error|"
    r"service unavailable|bad gateway|gateway timeout|connection reset", re.IGNORECASE)
# Wayback and URLScan enforce longer cooldowns than the smaller providers; a
# retry waits longer there instead of hammering an explicit 429 response.
_RETRY_FACTORS = {"wayback": 2.0, "urlscan": 1.5, "commoncrawl": 1.0}


def _retryable_status(lines: list[str]) -> str:
    text = "\n".join(str(line) for line in lines)
    if _RATE_LIMIT_STATUS.search(text):
        return "rate_limit"
    if _TRANSIENT_STATUS.search(text):
        return "transient"
    return ""


def _run_provider(provider: str, target: str, base: list[str], timeout: int,
                  output_lock: threading.Lock, note_lock: threading.Lock,
                  capabilities: dict, retries: int = 2,
                  retry_backoff: float = 1.0) -> tuple[bool, bool]:
    """Run one provider with bounded retries for rate limits/transient errors.

    A provider that already produced useful URLs is never re-run: partial output
    is preserved and other provider lanes are isolated from its failure. Retry
    waits grow exponentially and never bypass a provider's rate limit.
    """
    total_attempts = 1 + max(0, int(retries))
    last = (False, False, 0, [], False, None)
    for attempt in range(1, total_attempts + 1):
        last = _run_provider_attempt(provider, target, base, timeout, output_lock,
                                     note_lock, capabilities)
        started, succeeded, useful_lines, stderr_lines, timed_out, returncode = last
        if not started:
            return False, False
        if succeeded or useful_lines > 0 or timed_out:
            return started, succeeded
        status_error = _retryable_status(stderr_lines)
        if not status_error or attempt >= total_attempts:
            if status_error:
                with note_lock:
                    print(f"waymore provider {provider}: {status_error} after attempt "
                          f"{attempt}/{total_attempts}; no useful output",
                          file=sys.stderr, flush=True)
            return started, succeeded
        delay = (max(0.0, float(retry_backoff))
                 * _RETRY_FACTORS.get(provider, 1.0) * (2 ** (attempt - 1)))
        with note_lock:
            print(f"waymore provider {provider}: {status_error} (exit {returncode}); "
                  f"retry {attempt}/{total_attempts - 1} in {delay:.1f}s",
                  file=sys.stderr, flush=True)
        if delay > 0:
            time.sleep(delay)
    return last[0], last[1]


def _run_provider_attempt(provider: str, target: str, base: list[str], timeout: int,
                          output_lock: threading.Lock,
                          note_lock: threading.Lock,
                          capabilities: dict) -> tuple[bool, bool, int, list[str], bool, int | None]:
    provider_args = provider_arguments(provider, capabilities)
    if provider_args is None:
        with note_lock:
            print(f"waymore provider {provider}: not supported by this build; skipped",
                  file=sys.stderr, flush=True)
        return False, False, 0, [], False, None
    temporary = None
    output_path = None
    command = [*base, *provider_args]
    if not capabilities.get("stream") and not any(
            token in {"-oU", "--output-urls"} or token.startswith("--output-urls=")
            for token in base):
        temporary = tempfile.mkdtemp(prefix="warden-waymore-")
        output_path = os.path.join(temporary, "urls.txt")
        command.extend(["-oU", output_path])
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
        if temporary:
            shutil.rmtree(temporary, ignore_errors=True)
        return False, False, 0, [detail], False, None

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
    # Older builds may only persist URLs through -oU instead of streaming.
    if useful_lines == 0 and output_path and os.path.isfile(output_path):
        try:
            with open(output_path, encoding="utf-8", errors="replace") as stream:
                file_lines = [line.rstrip("\n") for line in stream]
        except OSError:
            file_lines = []
        with output_lock:
            for line in file_lines:
                if _useful_output(line):
                    useful_lines += 1
                    sys.stdout.write(line + "\n")
            if useful_lines:
                sys.stdout.flush()
    elapsed = time.monotonic() - started_at
    status_error = _retryable_status(stderr_lines)
    # A provider that exits 0 while reporting HTTP 429 / an ERR row and emits
    # no URLs has failed; previously the bridge counted that as success.
    succeeded = (useful_lines > 0 or
                 (not timed_out and process.returncode == 0 and not status_error))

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
    if temporary:
        shutil.rmtree(temporary, ignore_errors=True)
    return True, succeeded, useful_lines, stderr_lines, timed_out, process.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="per-provider waymore fanout")
    parser.add_argument("--target", required=True)
    parser.add_argument("--providers", required=True)
    parser.add_argument("--concurrency", type=_positive, default=7)
    parser.add_argument("--provider-timeout", type=_non_negative, default=0,
                        help="seconds per provider; 0 = no time limit")
    parser.add_argument("--provider-retries", type=_non_negative, default=2,
                        help="bounded retries for a provider that reported 429/5xx/ERR with no URLs")
    parser.add_argument("--retry-backoff", type=float, default=1.0,
                        help="base seconds for exponential provider retry backoff")
    parser.add_argument("--command-json", required=True)
    args = parser.parse_args(argv)

    providers = list(dict.fromkeys(
        item.strip() for item in args.providers.split(",") if item.strip()
    ))
    if not providers:
        print("waymore bridge: no providers selected", file=sys.stderr)
        return 2
    base = _base_arguments(args.command_json)
    if "--providers" in base or any(item.startswith("--providers=") for item in base):
        print("waymore bridge: base command must not include --providers",
              file=sys.stderr)
        return 2
    if shutil.which(base[0]) is None and not os.path.isfile(base[0]):
        print(f"waymore bridge: no provider started: executable not found: {base[0]}",
              file=sys.stderr)
        return 127
    capabilities = waymore_capabilities(base)
    probe_failed = bool(capabilities.get("probe_failed"))
    if probe_failed:
        print("waymore bridge: capability probe failed; using modern provider arguments",
              file=sys.stderr, flush=True)
    base = _adapt_base(base, capabilities)

    output_lock = threading.Lock()
    note_lock = threading.Lock()
    workers = max(1, min(args.concurrency, len(providers)))
    started = 0
    succeeded = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="waymore-provider") as pool:
        futures = [
            pool.submit(_run_provider, provider, args.target, base,
                        args.provider_timeout, output_lock, note_lock,
                        capabilities, args.provider_retries, args.retry_backoff)
            for provider in providers
        ]
        for future in futures:
            provider_started, provider_succeeded = future.result()
            started += int(provider_started)
            succeeded += int(provider_succeeded)
    if not started:
        if probe_failed:
            print("waymore bridge: capability probe failed; no provider started",
                  file=sys.stderr)
        else:
            print("waymore bridge: no provider started: selected providers are unsupported "
                  "by this build", file=sys.stderr)
        return 125
    if not succeeded:
        print("waymore bridge: no provider succeeded", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
