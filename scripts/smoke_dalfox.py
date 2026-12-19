#!/usr/bin/env python3
"""Record dalfox's smoke card against the vulnerable loopback lab.

The lab (``scripts/lab_vuln.py``) serves ``/echo``, which writes the query
value back with no encoding.  A card is only written when dalfox prints a
``[POC]`` line for this run, so the recorder never guesses.

    python3 scripts/smoke_dalfox.py
    python3 scripts/smoke_dalfox.py --page /render?q=hi
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main

if __name__ == "__main__":
    main("dalfox", "/echo?q=hi", "finding_candidate", {"timeout": 600})
