#!/usr/bin/env python3
"""Record waybackurls's smoke card against the loopback archive proxy.

The proxy answers the Wayback and Common Crawl requests with two fixed URLs for
``coderabbit.ai``. A card is only written when waybackurls prints an in-scope
URL, so the recorder never guesses.

    python3 scripts/smoke_waybackurls.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_archive

if __name__ == "__main__":
    main_archive("waybackurls")
