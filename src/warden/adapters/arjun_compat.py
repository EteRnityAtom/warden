"""Run arjun 2.2.7 past two crashes in its own pre-scan probe.

arjun 2.2.7 has two bugs in ``initialize``:

* When the first probe raises an exception, ``requester`` returns an error
  string.  Arjun calls ``response_1.status_code`` before checking for that
  string, raising AttributeError.  Upstream master now returns ``skipped`` for
  this case, so the target is reported as skipped instead of looking like a
  clean scan that found nothing.
* When the base URL answers HTTP 400, 413, 418, 429 or 503, the warning prints
  ``request.status_code`` on a plain dict, raising AttributeError:

    File ".../arjun/__main__.py", line 135, in initialize
        print('%s Target returned HTTP %i, this may cause problems.' % (bad, request.status_code))
    AttributeError: 'dict' object has no attribute 'status_code'

  Upstream master prints ``response_1.status_code`` and continues scanning.
  The wrapper gives the request mapping a real ``status_code`` taken from the
  response, so the warning matches upstream and parameter discovery still runs.

The wrapper also retries a target with a smaller chunk size when arjun 2.2.7
aborts after twenty HTTP 400/413 responses.  Arjun treats those answers as a
bad request and asks the operator to pass ``-c``; the wrapper halves
``mem.var['chunks']`` and probes the same target again instead of returning a
silent empty result.

The wrapper keeps arjun's own output, argument handling and exit code.  It
runs under the interpreter named in arjun's shebang, because that is where the
arjun package is installed; the daemon's virtualenv cannot import it.

The wrapper also asks arjun for its JSON result file (``-oJ``) when the caller
did not choose one, and prints one compact record per URL after the scan.  The
plain "Parameters found" line is easy to lose beside the carriage-return chunk
progress; the JSON record carries the URL and every discovered name.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile


def _emit_json(path: str) -> None:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            result = json.load(handle)
    except (OSError, ValueError):
        return
    if not isinstance(result, dict):
        return
    for url, item in result.items():
        if not isinstance(url, str) or not isinstance(item, dict):
            continue
        params = item.get("params")
        if isinstance(params, list):
            print(json.dumps({"url": url, "params": params,
                              "method": item.get("method", "GET")}), flush=True)


class _ProbeRequest(dict):
    """Arjun request mapping that also carries the last response status."""


def _patch_narrower(arjun_main) -> None:
    """Close arjun's worker pool when a bad-request kill returns early.

    Arjun 2.2.7 creates a ThreadPoolExecutor inside ``narrower`` and returns on
    ``kill`` without shutting it down.  Those workers keep sending the old
    oversized chunks and mutate ``bad_req_count`` while the retry starts, so
    the retry can be killed by the previous attempt's threads.  Waiting for the
    in-flight workers and cancelling queued ones keeps each retry isolated.
    """
    narrower = getattr(arjun_main, "narrower", None)
    bruter = getattr(arjun_main, "bruter", None)
    slicer = getattr(arjun_main, "slicer", None)
    pool = getattr(arjun_main, "ThreadPoolExecutor", None)
    completed = getattr(arjun_main, "as_completed", None)
    mem = getattr(arjun_main, "mem", None)
    if not (callable(narrower) and callable(bruter) and callable(slicer)
            and pool is not None and callable(completed) and mem is not None
            and isinstance(getattr(mem, "var", None), dict)):
        return
    info = getattr(arjun_main, "info", "")

    def narrow(request, factors, param_groups):
        anomalous = []
        executor = pool(max_workers=mem.var["threads"])
        try:
            futures = [executor.submit(bruter, request, factors, params)
                       for params in param_groups]
            for index, future in enumerate(completed(futures)):
                result = future.result()
                if result:
                    anomalous.extend(slicer(result))
                if mem.var["kill"]:
                    break
                print("%s Processing chunks: %i/%-6i" %
                      (info, index + 1, len(param_groups)), end="\r", flush=True)
        finally:
            try:
                executor.shutdown(wait=True, cancel_futures=True)
            except TypeError:
                executor.shutdown(wait=True)
        return anomalous

    arjun_main.narrower = narrow


def _patch_probe(arjun_main) -> None:
    """Apply the upstream compatibility fixes to the imported arjun module."""
    probe = arjun_main.initialize
    requester = getattr(arjun_main, "requester", None)
    if requester is not None:
        def tracked_requester(request, payload=None):
            response = requester(request, {} if payload is None else payload)
            status = getattr(response, "status_code", None)
            if status is not None:
                try:
                    request.status_code = status
                except (AttributeError, TypeError):
                    pass
            return response

        arjun_main.requester = tracked_requester
    _patch_narrower(arjun_main)

    def initialize(request, wordlist, single_url=False):
        wrapped = request if isinstance(request, _ProbeRequest) else _ProbeRequest(request)
        retries = 0
        while True:
            try:
                result = probe(wrapped, wordlist, single_url=single_url)
            except AttributeError as error:
                # Arjun 2.2.7 calls response_1.status_code before its string check.
                # A transport error string means the target was skipped, like
                # upstream master.  Other AttributeError bugs must stay visible.
                if getattr(error, "name", None) == "status_code" or "status_code" in str(error):
                    return "skipped"
                raise
            mem = getattr(arjun_main, "mem", None)
            var = getattr(mem, "var", None)
            chunks = var.get("chunks") if isinstance(var, dict) else None
            empty = result == "skipped" or (isinstance(result, list) and not result)
            if (not empty or not isinstance(var, dict) or not var.get("kill")
                    or int(var.get("bad_req_count") or 0) <= 20
                    or not isinstance(chunks, int) or chunks <= 1 or retries >= 4):
                return result
            chunks = max(1, chunks // 2)
            var["chunks"] = chunks
            var["kill"] = False
            var["bad_req_count"] = 0
            retries += 1
            print(f"[!] Retrying with chunk size {chunks} after a bad HTTP response", flush=True)

    arjun_main.initialize = initialize


def main() -> int:
    # arjun parses sys.argv while its module is imported, so the JSON output
    # argument must be added before the import below.
    original_argv = list(sys.argv)
    json_path = None
    if not any(argument in {"-o", "-oJ", "--output"}
               or argument.startswith(("-o=", "-oJ=", "--output="))
               for argument in sys.argv[1:]):
        descriptor, json_path = tempfile.mkstemp(prefix="arjun-", suffix=".json")
        os.close(descriptor)
        try:
            os.unlink(json_path)
        except OSError:
            pass
        sys.argv += ["-oJ", json_path]
    try:
        from arjun import __main__ as arjun_main
    except Exception:  # noqa: BLE001 - no fix available, run the real binary
        sys.argv = original_argv
        if json_path:
            try:
                os.unlink(json_path)
            except OSError:
                pass
        binary = shutil.which("arjun")
        if binary is None:
            print("arjun: executable not found", file=sys.stderr)
            return 127
        os.execv(binary, [binary, *sys.argv[1:]])

    _patch_probe(arjun_main)
    code = 0
    try:
        result = arjun_main.main()
        code = int(result or 0)
    except SystemExit as exit_signal:
        code = int(exit_signal.code or 0)
    finally:
        if json_path:
            _emit_json(json_path)
            try:
                os.unlink(json_path)
            except OSError:
                pass
    return code


if __name__ == "__main__":
    raise SystemExit(main())
