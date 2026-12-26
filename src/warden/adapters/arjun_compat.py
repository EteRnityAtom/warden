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


def _patch_probe(arjun_main) -> None:
    """Apply the two upstream probe fixes to the imported arjun module."""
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

    def initialize(request, wordlist, single_url=False):
        wrapped = request if isinstance(request, _ProbeRequest) else _ProbeRequest(request)
        try:
            return probe(wrapped, wordlist, single_url=single_url)
        except AttributeError as error:
            # Arjun 2.2.7 calls response_1.status_code before its string check.
            # A transport error string means the target was skipped, like
            # upstream master.  Other AttributeError bugs must stay visible.
            if getattr(error, "name", None) == "status_code" or "status_code" in str(error):
                return "skipped"
            raise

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
