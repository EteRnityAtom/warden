#!/usr/bin/env python3
"""Record xss-chrome's smoke card against the vulnerable loopback lab.

The lab (``labs/xss_lab.py``) prints one page per injection context on
127.0.0.1.  A card is only written when a dialog carried the run token, so the
recorder never guesses from a bare reflection.

    python3 scripts/smoke_xss_chrome.py
    python3 scripts/smoke_xss_chrome.py --page /attr-dq?q=1
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main

if __name__ == "__main__":
    main("xss-chrome", "/js-sq?q=1", "finding_candidate",
         {"max_params": 2, "max_payloads": 40, "request_timeout": 30}, lab="xss")
