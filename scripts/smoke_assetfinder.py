#!/usr/bin/env python3
"""Record assetfinder's smoke card against the loopback passive-source proxy.

assetfinder reads its proxy from the environment, so the fixture answers its
crt.sh, HackerTarget and ThreatCrowd queries with two names under
``coderabbit.ai``. A card is only written when assetfinder prints an in-scope
name, so the recorder never guesses.

    python3 scripts/smoke_assetfinder.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_sources

if __name__ == "__main__":
    # assetfinder refuses any rate or thread count other than 1.
    main_sources("assetfinder", {"rate": 1, "threads": 1},
                 require_unique_name=True)
