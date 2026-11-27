#!/usr/bin/env python3
"""Exercise installed local permutation generators on a reserved fixture name."""

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from warden.core import Controller, Scope
from warden.environment import configure_path


async def main():
    configure_path()
    rows = []
    for tool in ('dnsgen', 'alterx'):
        controller = Controller(Scope(['lab.invalid', '*.lab.invalid']), True, max_candidates=1000)
        try:
            result = await controller.smoke(tool, 'lab.invalid', {'timeout': 30}, 'asset')
            rows.append({'tool': tool, 'passed': result['compatible'], 'state': result['state'],
                         'produced': result['produced_expected_output'], 'reason': result.get('reason', '')})
        finally:
            await controller.close()
    report = {'passed': all(row['passed'] for row in rows),
              'method': 'real local permutation generators on lab.invalid; no resolution requested', 'tools': rows}
    (ROOT / 'reports').mkdir(exist_ok=True)
    (ROOT / 'reports' / 'permutations_live.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
