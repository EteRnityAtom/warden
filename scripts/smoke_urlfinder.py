#!/usr/bin/env python3
"""Record urlfinder's smoke card against the loopback archive proxy.

The proxy answers the Wayback request with two fixed URLs for
``coderabbit.ai``, and urlfinder reads the proxy from a private config file.
A card is only written when urlfinder prints an in-scope URL.

    python3 scripts/smoke_urlfinder.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_archive

if __name__ == "__main__":
    main_archive("urlfinder", {"rate": 5})
