#!/usr/bin/env python3
"""Record dmarc-recon's smoke card from a fixture reverse-lookup database.

The database holds one fixture sibling under ``coderabbit.ai`` that reports to
the same address the target's own live ``_dmarc`` TXT record publishes. The
only network action is that one DNS query for the authorised domain.

    python3 scripts/smoke_dmarc_recon.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_local_db

if __name__ == "__main__":
    main_local_db("dmarc-recon")
