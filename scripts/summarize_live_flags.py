#!/usr/bin/env python3
"""Merge chronological flag-audit reports without promoting no-hit runs to proof."""
import argparse
import json
from collections import Counter
from pathlib import Path

from warden.adapters.registry import ADAPTERS, _package_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', nargs='+', type=Path, help='Report directories, oldest first')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    rows = {}
    for directory in args.reports:
        report = json.loads((directory / 'summary.json').read_text())
        for original in report['tools']:
            row = dict(original)
            name = row['tool']
            if name not in ADAPTERS:
                raise ValueError(f'Unknown adapter in report: {name}')
            row['source_report'] = str(directory / (name + '.json'))
            if row['verdict'] == 'error' and 'requires PDCP_API_KEY' in row.get('reason', ''):
                row['verdict'] = 'needs-credentials'
            elif row['verdict'] == 'runtime-failure' and row.get('reason') == 'wall clock timeout':
                row['verdict'] = 'deadline-reached'
            elif row['verdict'] == 'error' and row.get('reason', '').startswith('TimeoutError:'):
                row['verdict'] = 'deadline-reached'
                row['state_snapshot_before_cleanup'] = True
            elif row['verdict'] == 'runtime-failure' and row.get('reason') == 'Certificate Transparency provider did not return usable data':
                row['verdict'] = 'provider-unavailable'
            row['candidate_limit_reached'] = row.get('candidates', 0) >= 200
            rows[name] = row
    missing = sorted(set(ADAPTERS) - set(rows))
    if missing:
        raise ValueError(f'Unreviewed adapters: {missing}')
    counts = dict(sorted(Counter(row['verdict'] for row in rows.values()).items()))
    result = {'scope': ['hackerone.com', '*.hackerone.com'], 'tools_reviewed': len(rows),
              'current_code_sha256': _package_digest(), 'counts': counts,
              'verification_badges_awarded': 0,
              'limitations': ['Each row retains its execution code hash; some predate subsequent targeted fixes.',
                              'A successful exit without candidates does not verify a positive parser.',
                              'Native/protocol/provider traffic has no measured HTTP request count.',
                              'The target is not expected to contain every vulnerability or protocol.',
                              'Hosted Trickest, cloud rotation and real Burp MCP tests remain deferred.'],
              'tools': [rows[name] for name in sorted(rows)]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    dates = sorted({row.get('started_utc', '').split('T')[0] for row in rows.values()} - {''})
    date = dates[-1] if dates else 'undated'
    lines = [f'# Native flag live audit — {date}', '',
             'Scope: `hackerone.com` and its subdomains, explicitly authorized in this session.', '',
             'Latest bounded result per adapter; the source JSON retains argv, flags, traffic, diagnostics and code hash.',
             'No automatic verification badges are awarded by this external audit. Local positive fixture proof is separate.', '',
             '| Tool | Outcome | Candidates | Seconds | Traffic |', '|---|---|---:|---:|---|']
    for name, row in sorted(rows.items()):
        lines.append(f"| {name} | {row['verdict']} | {row.get('candidates', 0)} | {row.get('elapsed_seconds', '—')} | {row.get('traffic', {}).get('mode', 'not launched')} |")
    lines.extend(['', '## Limits', '', *['- ' + value for value in result['limitations']], '',
                  'Candidate limits were reached by: ' + ', '.join(name for name, row in sorted(rows.items()) if row['candidate_limit_reached']) + '.',
                  '', 'Runtime deadlines are incomplete checks, not clean assessments. A running state at an audit deadline is a pre-cleanup snapshot; the audit closes its private controller afterwards.'])
    args.output.with_suffix('.md').write_text('\n'.join(lines) + '\n')
    print(json.dumps({'tools_reviewed': len(rows), 'counts': counts, 'report': str(args.output)}))


if __name__ == '__main__':
    main()
