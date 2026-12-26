#!/usr/bin/env python3
"""Record trufflehog's smoke card against the local source fixture.

The fixture (``labs/secret_fixture``) holds fake credentials.  A card is only
written when the scan reports a candidate, so the recorder never guesses.

    python3 scripts/smoke_trufflehog.py
    python3 scripts/smoke_trufflehog.py --fixture labs/secret_fixture
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main_source

if __name__ == "__main__":
    main_source("trufflehog", "labs/secret_fixture")
