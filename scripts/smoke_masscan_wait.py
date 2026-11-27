#!/usr/bin/env python3
"""Explicitly authorized two-port Masscan wait regression on hackerone.com."""
import argparse
import asyncio
import json
from pathlib import Path

from warden.adapters.registry import _fingerprint
from warden.core import Controller, Scope
from warden.environment import configure_path


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--authorized', action='store_true', required=True)
    parser.parse_args()
    configure_path()
    rows = []
    for suffix, wait in (('', '10'), (', --wait 2,', '2'), (', --wait=2,', '2')):
        controller = Controller(Scope(['hackerone.com', '*.hackerone.com']), True, parallel=1, rate_cap=5)
        try:
            raw = '-p 80,443, --rate 5' + suffix
            result = await controller.smoke('masscan', 'hackerone.com',
                                            {'native_args': raw, 'timeout': 30, 'stall_timeout': 30}, 'service')
            job = controller.jobs[result['job']]
            completion = job.state == 'succeeded' and job.returncode == 0
            passed = result['compatible'] and job.command[job.command.index('--wait') + 1] == wait
            row = {'passed': bool(passed), 'native_input': raw, 'state': job.state, 'command': job.command,
                   'exit_code': job.returncode, 'candidates': job.candidates, 'reason': job.reason,
                   'process_completed': completion, 'positive_parser_observed': job.candidates > 0,
                   'execution_fingerprint': _fingerprint('masscan')}
            rows.append(row)
            print(json.dumps(row), flush=True)
        finally:
            await controller.close()
    report = {'passed': all(row['passed'] for row in rows), 'target': 'hackerone.com',
              'shutdown_passed': all(row['process_completed'] for row in rows),
              'positive_parser_observed': any(row['positive_parser_observed'] for row in rows),
              'ports': [80, 443], 'authorized_by_user': True, 'cases': rows}
    Path('reports/masscan-wait-live.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
