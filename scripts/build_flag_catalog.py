#!/usr/bin/env python3
"""Compile captured help into an offline catalog; never executes a tool."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from warden.adapters.native_args import BASE as NATIVE_BASE
from warden.adapters.native_options import NATIVE_OPTIONS
from warden.adapters.registry import ADAPTERS
from warden.tool_options import tool_schema

# Controls already implemented by the original argument builders.
BASE = {
    'subfinder': {'rate': '-rl', 'proxy': '-proxy'},
    'httpx': {'rate': '-rl', 'threads': '-t', 'proxy': '-proxy'},
    'ffuf': {'rate': '-rate', 'threads': '-t', 'wordlist': '-w', 'verb': '-X', 'proxy': '-x',
             'recursion': '-recursion', 'recursion_depth': '-recursion-depth', 'recursion_strategy': '-recursion-strategy'},
    'nuclei': {'rate': '-rl', 'threads': '-c', 'templates': '-t', 'severity': '-severity', 'tags': '-tags', 'proxy': '-p'},
    'katana': {'rate': '-rl', 'threads': '-c', 'depth': '-d', 'js_crawl': '-jc', 'proxy': '-proxy'},
    'dnsx': {'rate': '-rl', 'threads': '-t'}, 'naabu': {'rate': '-rate', 'threads': '-c', 'ports': '-p'},
    'gau': {'threads': '--threads'}, 'whatweb': {'threads': '--max-threads', 'proxy': '--proxy'},
    'puredns': {'wordlist': 'positional wordlist', 'resolvers': '--resolvers', 'trusted_resolvers': '--resolvers-trusted',
                'trusted_only': '--trusted-only', 'threads': '--threads', 'rate': '--rate-limit'},
    'shuffledns': {'wordlist': '-w', 'resolvers': '-r', 'trusted_resolvers': '-tr', 'threads': '-t'},
    'gospider': {'threads': '-c'}, 'masscan': {'ports': '-p', 'rate': '--rate'},
    'nmap': {'ports': '-p', 'scan_type': '-sT / -sS', 'timing': '-T'},
    'rustscan': {'ports': '-p', 'threads': '-b'},
    'feroxbuster': {'wordlist': '-w', 'threads': '-t', 'rate': '--rate-limit'},
    'dirsearch': {'wordlist': '-w', 'threads': '-t', 'rate': '--max-rate'},
    'gobuster': {'wordlist': '-w', 'threads': '-t'}, 'wfuzz': {'wordlist': '-w', 'threads': '-t', 'proxy': '-p'},
    'arjun': {'wordlist': '-w', 'threads': '-t', 'rate': '--rate-limit'},
    'x8': {'wordlist': '-w', 'threads': '-c'}, 'kiterunner': {'wordlist': '-w'},
    'nomore403': {'rate': '--delay / shared meter', 'proxy': '--proxy'},
    'subzy': {'scheme': '--https', 'fingerprints': 'reviewed local fingerprint binding'},
}


def flag_groups(text):
    groups = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if not re.match(r'-{1,2}[A-Za-z0-9]', stripped):
            continue
        head = re.split(r'\s{2,}|\t', stripped, maxsplit=1)[0]
        flags = set(re.findall(r'(?<![A-Za-z0-9_-])(-{1,2}[A-Za-z0-9][A-Za-z0-9_-]*)', head))
        # Nmap documents families as -sS/sT/sA and --min-x/max-x.
        for family in re.findall(r'--?[A-Za-z][A-Za-z0-9_-]*(?:/[A-Za-z][A-Za-z0-9_-]*)+', head):
            prefix = '--' if family.startswith('--') else '-'
            flags.update(prefix + part.lstrip('-') for part in family.split('/'))
        if flags:
            groups.append((flags, stripped))
    return groups


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = json.loads((args.input / 'inventory.json').read_text())
    output = {'checked_utc': source['checked_utc'], 'method': source['method'], 'targets_submitted': 0, 'tools': {}}
    for row in source['tools']:
        tool = row['name']
        text = (args.input / (tool + '.txt')).read_text() if (args.input / (tool + '.txt')).exists() else ''
        controls = dict(BASE.get(tool, {}))
        for flag, key in NATIVE_BASE.get(tool, {}).items():
            controls.setdefault(key, flag)
        proxy_flag = getattr(getattr(ADAPTERS.get(tool), 'spec', None), 'proxy_flag', None)
        if proxy_flag:
            controls.setdefault('proxy', proxy_flag)
        controls.update({key: ' / '.join(rule.flags())
                         for key, rule in NATIVE_OPTIONS.get(tool, {}).items()})
        if tool in ADAPTERS:
            for key in tool_schema(tool):
                controls.setdefault(key, 'Warden runtime/approval setting; not a raw native switch')
        rows = {}
        for aliases, description in flag_groups(text):
            matches = [key for key, flag in controls.items() if any(token in aliases for token in flag.split(' / '))]
            for flag in aliases:
                if tool == 'shuffledns' and flag in {'-mcmd', '-massdns-cmd'}:
                    state, reason = 'MANAGED', 'Warden supplies only the fixed Massdns root-workspace compatibility option; arbitrary child commands are not accepted'
                elif tool == 'naabu' and flag in {'-sD', '-sV', '-service-discovery', '-service-version'}:
                    state, reason = 'MANAGED', 'This installed build rejects native service flags; use Warden service_detection with its bounded Nmap backend'
                elif matches:
                    state, reason = 'CONTROL', ', '.join(matches)
                elif flag in {'--help', '-version', '--version'} or any(word in description.lower() for word in ('show help', 'print help', 'verbose', 'version')):
                    state, reason = 'MANAGED', 'Help/version/verbosity belongs in this inspector; output format stays fixed'
                elif any(word in description.lower() for word in ('target', 'input', 'proxy', 'output', 'silent', 'color', 'colour', 'scope', 'config', 'update', 'redirect')):
                    state, reason = 'MANAGED', 'Target, routing, scope, configuration or parser/output contract is owned by Warden'
                else:
                    state, reason = 'NOT EXPOSED', 'Needs a dedicated reviewed adapter mapping; never forwarded as arbitrary argv'
                rows[flag] = {'flag': flag, 'state': state, 'reason': reason, 'native_description': description}
        reason = ('Missing executable: no flags were verified' if row['state'] == 'missing' else
                  'Native KXSS reads URL stdin without configurable flags' if tool == 'kxss' else
                  'No native flag help was obtained; inspect the captured invocation errors')
        blocked = getattr(getattr(ADAPTERS.get(tool), 'spec', None), 'blocked_reason', '')
        output['tools'][tool] = {**{key: value for key, value in row.items() if key not in {'flags', 'help_file'}},
                                 'controls': controls, 'flags': [rows[key] for key in sorted(rows)],
                                 'blocked_reason': blocked, 'reason': reason, 'help': text}
    args.output.write_text(json.dumps(output, indent=2))
    print(json.dumps({'tools': len(output['tools']), 'selectable_native_options': sum(map(len, NATIVE_OPTIONS.values())),
                      'flag_entries': sum(len(row['flags']) for row in output['tools'].values())}))


if __name__ == '__main__':
    main()
