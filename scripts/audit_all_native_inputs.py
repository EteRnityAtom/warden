#!/usr/bin/env python3
"""Audit shared controls and every reviewed alias through native input and forms.

This is a contract audit, not a live-scan verdict. Real native parsers and real
jobs are exercised by probe_native_options.py and audit_live_flags.py.
"""
import json
import shlex
import tempfile
from collections import Counter
from pathlib import Path

from probe_native_options import sample

from warden.adapters.native_args import (
    _ABSENT,
    NUMERIC_LISTS,
    SEPARATOR_GRAMMARS,
    bindings,
    expand,
)
from warden.adapters.registry import ADAPTERS
from warden.core import HTTP_TOOLS
from warden.environment import configure_path
from warden.tool_options import parse_form, tool_schema


def case(tool, flag, binding, root):
    key, rule, constant = binding
    if constant is not _ABSENT:
        return [flag], constant
    if rule.meta.kind == 'bool':
        return [flag], rule.style != 'inverse_switch'
    value = sample(rule, root)
    if key in {'threads', 'rate'}:
        value = 1
    elif key == 'proxy':
        value = 'http://127.0.0.1:8080'
    elif key == 'templates':
        value = str(root / 'template.yaml')
    elif key in {'resolvers', 'trusted_resolvers'}:
        value = str(root / 'resolvers.txt')
    elif key == 'wordlist':
        value = str(root / ('words.kite' if tool == 'kiterunner' else 'words.txt'))
    elif key == 'severity':
        value = 'info'
    elif key == 'fuzz_url':
        value = 'https://example.com/FUZZ'
    elif key == 'request_body':
        value = 'q=FUZZ'
    elif key == 'headers':
        value = 'X-Warden-Test: fixture'
        return [flag, value], json.dumps([value], separators=(',', ':'))
    suffix = 's' if rule.style == 'seconds' else 'ms' if rule.style == 'milliseconds' else ''
    return [flag, str(value) + suffix], value


def variants(raw, binding):
    _key, rule, constant = binding
    yield 'spaces', shlex.join(raw)
    yield 'newlines', '\n'.join(shlex.quote(value) for value in raw)
    if len(raw) == 1:
        yield 'trailing-comma', raw[0] + ','
        return
    flag, value = raw
    yield 'equals', shlex.join([flag + '=' + value])
    structured = rule.meta.kind in {'int', 'choice'} or rule.grammar in SEPARATOR_GRAMMARS
    if structured:
        yield 'value-comma', shlex.join([flag, value + ','])
        yield 'separator-comma', shlex.join([flag, value, ','])
        yield 'value-comma-next-option', shlex.join([flag, value + ',', *raw])
        yield 'joined-next-option', shlex.join([flag, value + ',' + flag, value])
    if constant is _ABSENT and (len(flag) == 2 or rule.meta.kind == 'int' or rule.grammar in NUMERIC_LISTS):
        yield 'compact', shlex.join([flag + value])


def audit(root):
    rows = []
    controls = set()
    for tool in sorted(ADAPTERS):
        schema = tool_schema(tool)
        base = {key: str(root / 'words.txt') for key in ('wordlist',) if key in schema}
        base.update({key: str(root / 'resolvers.txt') for key in ('resolvers', 'trusted_resolvers') if key in schema})
        if tool == 'kiterunner':
            base['wordlist'] = str(root / 'words.kite')
        if tool == 'nuclei':
            base.update(templates=str(root / 'template.yaml'), templates_approved=True)
        target = 'https://example.com' if tool in HTTP_TOOLS and tool != 'subzy' else 'example.com'
        for flag, binding in bindings(tool).items():
            key, _rule, _constant = binding
            controls.add((tool, key))
            raw, expected = case(tool, flag, binding, root)
            for syntax, text in variants(raw, binding):
                row = {'tool': tool, 'field': key, 'flag': flag, 'syntax': syntax, 'input': text}
                try:
                    canonical = expand(tool, {'native_args': text})
                    assert canonical[key] == expected, (canonical, expected)
                    extra = dict(base)
                    if key == 'request_body':
                        extra['unsafe_verb_approved'] = True
                    if key in {'recursion_depth', 'recursion_strategy'}:
                        extra['recursion'] = True
                    if tool == 'nmap' and key == 'version_intensity':
                        extra['service_detection'] = True
                    if tool == 'sslyze' and key == 'resumption_attempts':
                        extra['session_resumption'] = True
                    values = parse_form(tool, schema, {**extra, 'native_args': text})
                    command = ADAPTERS[tool].build_cmd(target, values, 5)
                    assert command
                    row['state'] = 'passed'
                except Exception as exc:  # noqa: BLE001 - collect every independent failure
                    row.update(state='failed', reason=f'{type(exc).__name__}: {exc}')
                rows.append(row)
    return {'tools': len(ADAPTERS), 'controls': len(controls), 'cases': len(rows),
            'syntax_counts': dict(Counter(row['syntax'] for row in rows)),
            'passed': all(row['state'] == 'passed' for row in rows), 'rows': rows}


def main():
    configure_path()
    with tempfile.TemporaryDirectory(prefix='warden-all-native-inputs-') as temporary:
        root = Path(temporary)
        (root / 'words.txt').write_text('public\n')
        (root / 'words.kite').write_bytes(b'fixture')
        (root / 'resolvers.txt').write_text('127.0.0.1\n')
        (root / 'template.yaml').write_text('id: native-input\ninfo:\n  name: Native input\n  author: warden\n  severity: info\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers:\n      - type: status\n        status: [200]\n')
        report = audit(root)
    Path('reports/all-native-inputs.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'rows'}))
    failures = [row for row in report['rows'] if row['state'] == 'failed']
    print(json.dumps({'failed_cases': len(failures), 'sample': failures[:12]}, indent=2))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
