#!/usr/bin/env python3
"""Record openintel-subs's smoke card from a fixture subs.db snapshot.

The snapshot holds two names under ``coderabbit.ai``; the tool makes one
read-only local lookup and opens no socket, so nothing leaves the host.

    python3 scripts/smoke_openintel_subs.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_local_db

if __name__ == "__main__":
    main_local_db("openintel-subs")
