#!/usr/bin/env python3
"""Standalone option parsing; TestSSL requires an owned loopback TLS scan."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from lab_vuln import make_cert, serve
from native_help_audit import capture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from warden.adapters.native_options import NATIVE_OPTIONS, apply
from warden.adapters.registry import ADAPTERS
from warden.environment import configure_path

SUBCOMMAND = {'amass': 'enum', 'puredns': 'bruteforce', 'gobuster': 'dir', 'dalfox': 'url', 'subzy': 'run', 'kiterunner': 'scan'}
ERROR = re.compile(r'(?im)^(?:error:|fatal(?: error)?:|traceback|unknown flag:|flag provided but not defined:|invalid value .+ for flag)')


def sample(rule, root):
    meta = rule.meta
    if meta.kind == 'int':
        return max(meta.minimum, min(2, meta.maximum))
    if meta.kind == 'bool':
        return True
    if meta.kind == 'choice':
        return meta.choices[0]
    if meta.kind == 'path':
        return str(root / 'words.txt')
    return {'ports': '443', 'status': '200', 'status_all': '200', 'counts': '1', 'time_compare': '>100', 'delay_range': '0.01-0.02',
            'extensions': 'php', 'month': '202601', 'gau_providers': 'wayback',
            'bypass_techniques': 'path-case',
            'severity': 'info', 'dns_records': 'a', 'parameters': 'q'}.get(rule.grammar, 'fixture')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    configure_path()
    rows = []
    with tempfile.TemporaryDirectory(prefix='native-parse-probe-') as temporary:
        root = Path(temporary)
        (root / 'words.txt').write_text('public\n')
        for tool, rules in NATIVE_OPTIONS.items():
            adapter = ADAPTERS[tool]
            binary = shutil.which(adapter.spec.binary if hasattr(adapter, 'spec') else tool)
            if binary is None:
                rows.append({'tool': tool, 'passed': False, 'reason': 'missing executable'})
                continue
            values = {key: sample(rule, root) for key, rule in rules.items()}
            alternative = None
            if tool in {'feroxbuster', 'gobuster'}:
                alternative = {'filter_codes': values.pop('filter_codes')}
            if tool == 'arjun':
                alternative = {'stable_mode': values.pop('stable_mode')}
            command = [binary, *([SUBCOMMAND[tool]] if tool in SUBCOMMAND else [])]
            server = None
            try:
                if tool == 'testssl':
                    cert = make_cert(root)
                    if not cert:
                        raise RuntimeError('A local TLS certificate is required')
                    server, port = serve(tls_dir=cert)
                    wrapper = shutil.which('warden-testssl-openssl')
                    if wrapper is None:
                        raise RuntimeError('Reviewed TestSSL OpenSSL capability wrapper is required')
                    command += ['--openssl', wrapper, '--quiet', '--color', '0', '--warnings', 'batch', '-p', f'127.0.0.1:{port}']
                    argv = apply(tool, command, values)
                else:
                    argv = apply(tool, command, values) + ['--help']
                result = capture(argv[0], argv[1:], root, 150 if server else 20)
            finally:
                if server is not None:
                    server.shutdown()
                    server.server_close()
            passed = not result['timed_out'] and not ERROR.search(result['output'])
            if result['returncode'] not in (0, 1, 2):
                passed = False
            if tool == 'testssl':
                passed = passed and result['returncode'] == 0 and f'127.0.0.1:{port}' in result['output'] and 'TLS 1.2' in result['output']
            extra = []
            if alternative:
                alternate_argv = apply(tool, [binary, *([SUBCOMMAND[tool]] if tool in SUBCOMMAND else [])], alternative) + ['--help']
                checked = capture(alternate_argv[0], alternate_argv[1:], root, 20)
                extra.append(checked)
                passed = passed and not checked['timed_out'] and not ERROR.search(checked['output']) and checked['returncode'] in (0, 1, 2)
            rows.append({'tool': tool, 'controls': list(rules), 'passed': bool(passed), 'alternative_runs': extra, **result})
            print(f"{tool}: {'PASS' if passed else 'FAIL'} ({len(values)} native controls)", flush=True)
    report = {'method': 'direct native parsing with --help; TestSSL uses a local TLS fixture because help must stand alone',
              'external_targets_submitted': 0, 'warden_jobs_submitted': 0,
              'passed': all(row['passed'] for row in rows), 'tools': rows}
    args.output.write_text(json.dumps(report, indent=2))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
