#!/usr/bin/env python3
"""Record graphw00f's smoke card against the vulnerable loopback lab.

The lab (``scripts/lab_vuln.py``) serves ``/graphql``, which answers a broken
query with a Graphene-flavoured error.  That is the reply graphw00f's detect
mode needs for its ``Found GraphQL`` line.

    python3 scripts/smoke_graphw00f.py
    python3 scripts/smoke_graphw00f.py --page /graphql?query=1
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from smoke_lab_recorder import main

if __name__ == "__main__":
    main("graphw00f", "/graphql", "endpoint", {"timeout": 300})
