#!/usr/bin/env python3
"""Record amass's smoke card against the loopback passive-source proxy.

amass resolves the names it collects and prints only the ones that resolve, so
it cannot echo a name that has no DNS record: ``stub-one.coderabbit.ai`` is
answered by the stub but never appears in amass's output. The card therefore
requires the two fixture names amass does print, plus at least one request
served by the stub, so it cannot be recorded without the fixture.

    python3 scripts/smoke_amass.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import SOURCE_DOMAIN, main_sources

if __name__ == "__main__":
    main_sources("amass", require_names=(f"www.{SOURCE_DOMAIN}", f"api.{SOURCE_DOMAIN}"))
