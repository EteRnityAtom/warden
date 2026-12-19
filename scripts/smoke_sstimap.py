#!/usr/bin/env python3
"""Record sstimap's smoke card against the vulnerable loopback lab.

The lab (``scripts/lab_vuln.py``) serves ``/render``, a page that evaluates a
``{{...}}`` tag in the query value.  A card is only written when SSTImap
identifies the injection point, so the recorder never guesses from a plain
reflection.

    python3 scripts/smoke_sstimap.py
    python3 scripts/smoke_sstimap.py --page /search?q=1
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main

if __name__ == "__main__":
    main("sstimap", "/render?q=1", "finding_candidate", {"timeout": 600})
