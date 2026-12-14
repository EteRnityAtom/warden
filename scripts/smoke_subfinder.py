#!/usr/bin/env python3
"""Record subfinder's smoke card against the loopback passive-source proxy.

subfinder takes a proxy as ``-proxy``; Warden passes it through the ``proxy``
option, and the fixture answers the sources that honour it. A card is only
written when subfinder prints an in-scope name, so the recorder never guesses.
The printed output shows whether any source bypassed the proxy.

    python3 scripts/smoke_subfinder.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_sources

if __name__ == "__main__":
    main_sources("subfinder", require_unique_name=True)
