#!/usr/bin/env python3
"""Record waymore's smoke card against the loopback archive proxy.

The proxy answers the Wayback request with two fixed URLs for
``coderabbit.ai``; the other providers get a quick answer or a 404. A card is
only written when waymore prints an in-scope URL.

    python3 scripts/smoke_waymore.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_archive

if __name__ == "__main__":
    main_archive("waymore")
