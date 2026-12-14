#!/usr/bin/env python3
"""Record amass's smoke card against the loopback passive-source proxy.

amass resolves the names it collects through the host's DNS servers, and its
reviewed argv reads that pool from a file, so only its passive sources are
fixtured here: the proxy answers them. The recorder refuses the card unless
both names the fixture publishes became candidates, so the card proves the stub
answered amass rather than a public source.

    python3 scripts/smoke_amass.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_sources

if __name__ == "__main__":
    main_sources("amass", require_fixture_names=True)
