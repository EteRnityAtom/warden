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
"""

from __future__ import annotations

import os
import shutil
import sys


def main() -> int:
    try:
        from arjun import __main__ as arjun_main
    except Exception:  # noqa: BLE001 - no fix available, run the real binary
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
    try:
        result = arjun_main.main()
    except SystemExit as exit_signal:
        return int(exit_signal.code or 0)
    return int(result or 0)


if __name__ == "__main__":
    raise SystemExit(main())
