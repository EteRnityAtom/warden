#!/usr/bin/env python3
"""Record ctfr's smoke card against the loopback passive-source proxy.

ctfr asks crt.sh for the domain's Certificate Transparency rows; the proxy
answers with two fixture names under ``coderabbit.ai``. A card is only written
when ctfr prints an in-scope name, so the recorder never guesses.

    python3 scripts/smoke_ctfr.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_sources

if __name__ == "__main__":
    main_sources("ctfr", require_unique_name=True)
