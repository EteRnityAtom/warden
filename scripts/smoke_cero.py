#!/usr/bin/env python3
"""Record cero's smoke card against a loopback TLS fixture.

The fixture listens on 127.0.0.1:443 with a self-signed certificate. Its SAN
names are the candidates cero should report. A card is only written when the
run produces an in-scope asset for this build.

    python3 scripts/smoke_cero.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import CERO_SANS, main

if __name__ == "__main__":
    main("cero", "", "asset", {"timeout": 120}, lab="cero",
         scope=["127.0.0.1", *CERO_SANS])
