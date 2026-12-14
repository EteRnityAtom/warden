#!/usr/bin/env python3
"""Record asnmap's smoke card from a stub ASNmap provider.

asnmap resolves the domain through the host's DNS servers and then asks the
ProjectDiscovery API for the address's network range. The stub answers that API
with the documentation range ``203.0.113.0/24``, which the recorder puts in
scope, so the card proves a discovered network becomes an asset candidate. The
dummy PDCP key only satisfies Warden's launch gate; the provider is the stub.

    python3 scripts/smoke_asnmap.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_asnmap

if __name__ == "__main__":
    main_asnmap()
