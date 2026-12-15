"""Run arjun past the crash its own stability probe raises on an error page.

arjun 2.2.7 probes a target before it scans and, when the base URL answers an
error, dies inside the print that reports it:

    File ".../arjun/__main__.py", line 135, in initialize
        print('%s Target returned HTTP %i, this may cause problems.' % (bad, request.status_code))
    AttributeError: 'dict' object has no attribute 'status_code'

No parameter can be found on a target arjun cannot read a status from, but the
traceback means the caller records a crashed job and no result at all.  This
wrapper keeps arjun's own output, argument handling and exit code and turns
that one probe failure into the empty parameter list arjun would have produced.

It runs under the interpreter named in arjun's shebang, because that is where
the arjun package is installed; the daemon's virtualenv cannot import it.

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

    probe = arjun_main.initialize

    def initialize(request, wordlist, single_url=False):
        try:
            return probe(request, wordlist, single_url=single_url)
        except AttributeError:
            # The probe could not read a status off arjun's own error record.
            # That is a target answering an error, and nothing to discover.
            return []

    arjun_main.initialize = initialize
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
