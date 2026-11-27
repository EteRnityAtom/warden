#!/usr/bin/env python3
"""Run installed binaries directly, with no targets, and retain their native help.

Help-only evidence is a flag/interface audit, never a scan-verification verdict.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from warden.adapters.registry import ADAPTERS
from warden.catalog import GROUPS
from warden.environment import configure_path
from warden.install import shipped_tools

EXTRA_HELP = {
    'aws': [['help']], 'masscan': [['--nmap'], ['--echo'], ['--wait', '2', '--echo-all']],
    'amass': [['enum', '-h']], 'puredns': [['bruteforce', '--help']],
    'gobuster': [['dir', '--help']], 'sqlmap': [['-hh']],
    'dalfox': [['url', '--help']], 'subzy': [['run', '--help']],
    'kiterunner': [['scan', '--help']], 'trufflehog': [['filesystem', '--help']],
    'gitleaks': [['dir', '--help']], 'trickest-cli': [['execute', '--help']],
}
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
FLAG = re.compile(r'(?<![\w-])(--?[A-Za-z][A-Za-z0-9_-]*)(?![\w-])')


def capture(binary, arguments, root, timeout):
    with tempfile.TemporaryDirectory(prefix='probe-', dir=root) as directory:
        env = {**os.environ, 'HOME': directory, 'XDG_CONFIG_HOME': directory,
               'XDG_CACHE_HOME': directory, 'XDG_DATA_HOME': directory,
               'NO_COLOR': '1', 'PAGER': 'cat', 'AWS_PAGER': '', 'TERM': 'dumb'}
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen([binary, *arguments], cwd=directory, env=env,
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            timed_out = False
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            output.seek(0)
            text = ANSI.sub('', output.read(2_000_001).decode('utf-8', errors='replace'))
        return {'argv': [binary, *arguments], 'returncode': process.returncode,
                'timed_out': timed_out, 'output': text[:2_000_000], 'truncated': len(text) > 2_000_000}


def inspect(name, directory, root, timeout):
    adapter = ADAPTERS.get(name)
    binary_name = (adapter.spec.binary if hasattr(adapter, 'spec') else
                   shipped_tools().get('trickest' if name == 'trickest-cli' else name, name))
    binary = shutil.which(binary_name)
    if binary is None:
        return {'name': name, 'binary_name': binary_name, 'state': 'missing', 'flags': [], 'runs': []}
    runs = []
    for arguments in [['--help'], ['-h'], *EXTRA_HELP.get(name, [])]:
        try:
            runs.append(capture(binary, arguments, root, timeout))
        except OSError as exc:
            runs.append({'argv': [binary, *arguments], 'error': str(exc), 'output': ''})
    text = '\n'.join(run['output'] for run in runs)
    flags = sorted(set(FLAG.findall(text)))
    path = directory / (name + '.txt')
    path.write_text('\n\n'.join('$ ' + json.dumps(run['argv']) + '\n' + run['output'] for run in runs))
    return {'name': name, 'binary_name': binary_name, 'binary_path': binary,
            'state': 'help-captured' if flags else 'no-flag-help', 'flags': flags,
            'help_file': str(path), 'help_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'runs': [{k: v for k, v in run.items() if k != 'output'} for run in runs]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=12)
    args = parser.parse_args()
    configure_path()
    args.output.mkdir(parents=True, exist_ok=True)
    names = sorted(set(ADAPTERS) | {name for group in GROUPS.values() for name in group})
    with (tempfile.TemporaryDirectory(prefix='warden-native-help-') as root,
          concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool):
        futures = {pool.submit(inspect, name, args.output, root, args.timeout): name for name in names}
        rows = []
        for future in concurrent.futures.as_completed(futures):
            row = future.result()
            rows.append(row)
            print(f"{row['name']}: {row['state']} ({len(row['flags'])} flags)", flush=True)
    report = {'checked_utc': datetime.now(UTC).isoformat(), 'targets_submitted': 0,
              'method': 'standalone native subprocess help, not Warden jobs; isolated HOME and stdin closed',
              'tools': sorted(rows, key=lambda row: row['name'])}
    (args.output / 'inventory.json').write_text(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
