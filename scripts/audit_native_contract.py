#!/usr/bin/env python3
"""Offline roundtrip of every reviewed native control through parser and builder."""
import json
import tempfile
from pathlib import Path

from probe_native_options import sample

from warden.adapters.native_args import expand
from warden.adapters.native_options import NATIVE_OPTIONS
from warden.adapters.registry import ADAPTERS
from warden.core import HTTP_TOOLS
from warden.environment import configure_path
from warden.tool_options import parse_form, tool_schema


def main():
    configure_path()
    rows = []
    with tempfile.TemporaryDirectory(prefix='warden-native-contract-') as temporary:
        root = Path(temporary)
        (root / 'words.txt').write_text('public\n')
        (root / 'words.kite').write_bytes(b'fixture')
        template = root / 'template.yaml'
        template.write_text('id: native-contract\ninfo:\n  name: native contract\n  author: warden\n  severity: info\nhttp:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers:\n      - type: status\n        status: [200]\n')
        for tool, rules in NATIVE_OPTIONS.items():
            for key, rule in rules.items():
                if rule.style == 'naabu_service' and key == 'version_intensity':
                    rows.append({'tool': tool, 'field': key, 'state': 'framework-only', 'reason': 'Bounded child-profile setting; arbitrary native child commands stay blocked'})
                    continue
                value = sample(rule, root)
                if rule.meta.kind == 'path':
                    value = str(root / 'words.txt')
                if rule.grammar == 'month':
                    value = '202601'
                if rule.style == 'naabu_service':
                    raw = ['-sV' if key == 'service_versions' else '-sD']
                elif rule.style == 'choice_switch':
                    raw = [rule.flag.format(value=value)]
                elif rule.style == 'dns_records':
                    raw = ['-' + item for item in value.split(',')]
                elif rule.style == 'inverse_switch':
                    raw = [rule.flag + '=false']
                elif rule.meta.kind == 'bool':
                    raw = [rule.flag]
                else:
                    suffix = 's' if rule.style == 'seconds' else 'ms' if rule.style == 'milliseconds' else ''
                    raw = [rule.flag + '=' + str(value) + suffix] if rule.style == 'equals' else [rule.flag, str(value) + suffix]
                try:
                    schema = tool_schema(tool)
                    values = {name: str(root / 'words.txt') for name in ('wordlist', 'resolvers', 'trusted_resolvers') if name in schema}
                    if tool == 'kiterunner':
                        values['wordlist'] = str(root / 'words.kite')
                    if tool == 'nuclei':
                        values.update(templates=str(template), templates_approved=True)
                    if tool in {'nmap', 'naabu'} and key == 'version_intensity':
                        values['service_detection'] = True
                    if tool == 'sslyze' and key == 'resumption_attempts':
                        values['session_resumption'] = True
                    expanded = expand(tool, {'native_args': raw})
                    assert expanded[key] == value, (expanded, value)
                    values = parse_form(tool, schema, {**values, 'native_args': raw})
                    target = 'https://example.com' if tool in HTTP_TOOLS and tool != 'subzy' else 'example.com'
                    command = ADAPTERS[tool].build_cmd(target, values, 5)
                    assert command
                    rows.append({'tool': tool, 'field': key, 'native': raw, 'state': 'passed'})
                except Exception as exc:  # noqa: BLE001 - continue the independent control audit
                    rows.append({'tool': tool, 'field': key, 'native': raw, 'state': 'failed', 'reason': f'{type(exc).__name__}: {exc}'})
        report = {'passed': not any(row['state'] == 'failed' for row in rows), 'controls': len(rows), 'rows': rows}
        Path('reports/native-contract-audit.json').write_text(json.dumps(report, indent=2))
        failures = [row for row in rows if row['state'] == 'failed']
        print(json.dumps({'passed': report['passed'], 'controls': len(rows), 'failures': failures}, indent=2))
        raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
