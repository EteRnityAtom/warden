#!/usr/bin/env python3
"""Record shuffledns's smoke card against the loopback DNS fixture.

The fixture answers A queries for two names in ``dns-lab.test`` and returns
NXDOMAIN for the rest. A card is only written when shuffledns reports an
in-scope name that really answered.

    python3 scripts/smoke_shuffledns.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_dns

if __name__ == "__main__":
    main_dns("shuffledns")
