#!/usr/bin/env python3
"""Bounded, explicit-authorized native-flag audit for the supplied authorized scope.

No automatic verification badges: clean/no-result output does not prove a hit
parser. Each tool's argv, state, output shape and traffic contract are recorded.
"""
import argparse
import asyncio
import json
import shlex
import shutil
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from warden.adapters.registry import ADAPTERS, _package_digest
from warden.core import HTTP_TOOLS, Controller, Scope
from warden.environment import configure_path

FLAGS = {
    'subfinder': '-s crtsh -timeout 5 -max-time 1 -mr 10',
    'assetfinder': '-subs-only', 'amass': '-timeout 1',
    'gau': '--subs , -mc 200 --providers wayback --timeout 5 --retries 0 --from 202611 --to 202611',
    'waybackurls': '-no-subs', 'waymore': '-t 5 -r 0 -l 5 -n -mc 200',
    'urlfinder': '-timeout 5 -max-time 1 -rl 2',
    'dnsx': '-a,-aaaa,-cname -retry 1 -timeout 2s -t 1 -rl 2',
    'puredns': '--wildcard-tests 2 --threads 1 --rate-limit 2',
    'shuffledns': '-retries 1 -wt 1 -batch-size 10 -t 1',
    'dnsgen': '-f -l 3', 'alterx': '-limit 5 -en', 'asnmap': '-t 1',
    'httpx': '-title,-sc -mc 200,301,302,403 -timeout 5 -retries 0 -t 1 -rl 2',
    'httpx-waf': '-title,-sc -mc 200,301,302,403 -timeout 5 -retries 0 -t 1 -rl 2',
    'ffuf': '-mc 200,301,302,403,-fs 0 -timeout 5 -t 1 -maxtime 25 -fr "WARDEN_SMOKE_NEVER_MATCH"',
    'nuclei': '-timeout 5 -retries 0 -mhe 2',
    'katana': '-d 1 -timeout 5 -retry 0 -ct 20s -iqp',
    'whatweb': '--max-threads 11 --open-timeout 5 --read-timeout 5 --plugins Title',
    'naabu': '-p80,443 -rate 5 -c 1 -sV -timeout 2s -retries 1',
    'nmap': '-Pn,-sV -p80,443 --version-intensity 0 --max-rate 5 --max-retries 1 --host-timeout 30s',
    'masscan': '-p80,443 --rate 5 --wait 2',
    'rustscan': '-p80,443 -b 1 --timeout 1500 --tries 1 --scan-order serial',
    'tlsx': '-c 1 -timeout 5 -retry 0 -cert -ve',
    'cero': '-c 1 -p443 -t 5', 'ctfr': '',
    'feroxbuster': '--depth 1 --timeout 5 --filter-size 0 --status-codes 200,301,302,403 -t 1',
    'dirsearch': '--timeout 5 --retries 0 --include-status 200,301,302,403 --exclude-status 404 -t 1',
    'gobuster': '--timeout 5s --exclude-length 0 -t 1',
    'wfuzz': '--req-delay 5 --conn-delay 5 --sc 200,301,302,403 --hh 0 -t 1',
    'gospider': '-d 1 -m 5 -k 1 -c 1',
    'hakrawler': '-d 1 -t 1 -timeout 5 -size 1000 -u',
    'subjs': '-c 1 -t 5', 'linkfinder': '-t 5',
    'secretfinder': '-g WARDEN_SMOKE_NO_MATCH -n example.com',
    'arjun': '-T 5 -c 1 -d 1 -t 1 --casing likethis',
    'x8': '--timeout 5 -c 1 --strict --reflected-only',
    'dalfox': '--worker 1 --timeout 5 --delay 500 -p warden_probe --skip-mining-all',
    'sqlmap': '--threads 1 --timeout 5 --retries 0 --delay 1 -p warden_probe',
    'ghauri': '--threads 1 --timeout 5 --retries 0 --delay 1 -p warden_probe',
    'commix': '--timeout 5 --retries 0 --delay 1 -p warden_probe',
    'crlfuzz': '-c 1', 'kxss': '',
    'graphw00f': '-T 5 -f', 'wafw00f': '-T 5 -a',
    'nomore403': '--timeout 5000',
    'subzy': '--concurrency 1 --timeout 5',
    'testssl': '--socket-timeout 3 --openssl-timeout 3 -S',
    'sslyze': '--slow_connection,--tlsv1_2,--certinfo',
    'sslscan': '--tls12 --timeout=3 --connect-timeout=3 --show-certificate --no-ciphersuites',
    'interactsh-client': '-pi 2', 'cloud_enum': '-t 1 -qs',
    'kiterunner': '--timeout 5s --max-connection-per-host 1', 'smuggler': '-t 5 -x',
    # Structured options only: these adapters reject any native flag text, so an
    # empty plan is the reviewed answer rather than a missing entry.
    'deep-crawler': '', 'dmarc-recon': '', 'openintel-subs': '', 'sstimap': '',
    'tracking-relations': '', 'xss-chrome': '',
    # Built-in bridges and token-driven tools: bounds are Warden options (or the
    # daemon environment for github-subdomains), with no native flag text.
    'framework-playbooks': '', 'git-dumper': '', 'githack': '',
    'github-subdomains': '', 'js-analyze': '', 'ws-fuzz': '',
}
WEB = 'https://www.example.com'
PARAM_TOOLS = {'sqlmap', 'ghauri', 'commix', 'dalfox', 'arjun', 'x8', 'kxss', 'crlfuzz',
               'xss-chrome'}
WORDLIST_TOOLS = {'ffuf', 'feroxbuster', 'dirsearch', 'gobuster', 'wfuzz'}
DNS_TOOLS = {'puredns', 'shuffledns'}
TEMPLATE = '''id: warden-authorized-robots-check
info:
  name: Authorized robots status observation
  author: warden
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/robots.txt"
    matchers:
      - type: status
        status: [200]
'''


def assets(root):
    for name, value in {'web words.txt': 'robots.txt\nfavicon.ico\n', 'dns words.txt': 'www\n',
                        'params.txt': 'warden_probe\n', 'template.yaml': TEMPLATE}.items():
        (root / name).write_text(value)
    # dmarc-recon requires the operator's own reverse-lookup database and never
    # supplies one, so the audit provides a fixture with the queried columns.
    import sqlite3

    with sqlite3.connect(root / 'dmarc.sqlite') as connection:
        connection.execute('CREATE TABLE domains (domain TEXT, rua TEXT)')
    import ipaddress
    resolvers = []
    for line in Path('/etc/resolv.conf').read_text().splitlines():
        if line.startswith('nameserver '):
            address = ipaddress.ip_address(line.split()[1])
            resolvers.append(f'[{address}]' if address.version == 6 else str(address))
    if not resolvers:
        raise RuntimeError('No system resolver was available; refusing to invent a resolver')
    (root / 'resolvers.txt').write_text('\n'.join(resolvers) + '\n')


def plan(name, root, seconds):
    target = WEB if name in HTTP_TOOLS and name != 'subzy' else 'example.com'
    if name in PARAM_TOOLS:
        target = WEB + '/?warden_probe=1'
    from warden.adapters.native_args import expand

    options = {'native_args': FLAGS[name], 'timeout': seconds, 'stall_timeout': seconds}
    if name == 'dmarc-recon':
        options['dmarc_db'] = str(root / 'dmarc.sqlite')
    if 'rate' not in expand(name, {'native_args': FLAGS[name]}):
        options['rate'] = 2 if Controller._uses_meter(name) else 1
    if name in WORDLIST_TOOLS:
        options['wordlist'] = str(root / 'web words.txt')
    if name in DNS_TOOLS:
        options.update(wordlist=str(root / 'dns words.txt'), resolvers=str(root / 'resolvers.txt'),
                       trusted_resolvers=str(root / 'resolvers.txt'))
    if name == 'puredns':
        options['trusted_only'] = True
    if name == 'dnsgen':
        options['native_args'] += ' -w ' + shlex.quote(str(root / 'dns words.txt'))
    if name in {'arjun', 'x8'}:
        options['wordlist'] = str(root / 'params.txt')
    if name == 'nuclei':
        options.update(templates=str(root / 'template.yaml'), templates_approved=True)
    if name == 'subzy':
        options['scheme'] = 'https'
    return target, options


def comma_values(name, text):
    """Exercise the reported scalar separator syntax, preserving literal text."""
    from warden.adapters.native_args import (
        _ABSENT,
        SEPARATOR_GRAMMARS,
        _resolve_flag,
        bindings,
    )

    rules = bindings(name)
    words = shlex.split(text)
    for index, token in enumerate(list(words)):
        flag, equals, _inline = _resolve_flag(token, rules)
        binding = rules.get(flag)
        if binding is None:
            continue
        _key, rule, constant = binding
        structured = rule.meta.kind in {'int', 'choice'} or rule.grammar in SEPARATOR_GRAMMARS
        position = index if equals or constant is not _ABSENT or rule.meta.kind == 'bool' else index + 1
        if position >= len(words) or not (structured or rule.meta.kind == 'bool' or constant is not _ABSENT):
            continue
        value = words[position]
        if not value.endswith(',') and ',-' not in value:
            words[position] += ','
    return shlex.join(words)


async def run_one(name, root, seconds):
    target, options = plan(name, root, seconds)
    row = {'tool': name, 'target': target, 'native_flags': FLAGS[name], 'options': options,
           'started_utc': datetime.now(UTC).isoformat(), 'code_sha256': _package_digest()}
    reason = getattr(getattr(ADAPTERS[name], 'spec', None), 'blocked_reason', '')
    if reason:
        return {**row, 'verdict': 'blocked', 'reason': reason, 'executed': False}
    if name == 'interactsh-client':
        return {**row, 'verdict': 'not-a-host-scanner', 'reason': 'Registers/polls an OOB provider; it does not scan the supplied domain', 'executed': False}
    binary = getattr(getattr(ADAPTERS[name], 'spec', None), 'binary', name)
    if shutil.which(binary) is None:
        return {**row, 'verdict': 'missing-binary', 'reason': binary, 'executed': False}
    controller = Controller(Scope(['example.com', '*.example.com']), True,
                            parallel=1, rate_cap=2, host_parallel=1, max_candidates=200)
    started = time.monotonic()
    try:
        submitted = await controller.submit(name, target, options)
        job = controller.jobs[submitted['id']]
        await asyncio.wait_for(asyncio.shield(job.task), seconds + 15)
        outputs = [event.get('line', '') for event in controller.events if event['kind'] == 'output']
        candidates = [candidate for candidate in controller.candidates if candidate['job'] == job.id]
        placeholders = [candidate['value'] for candidate in candidates if 'FUZZ' in candidate['value']]
        row.update(executed=True, command=job.command, state=job.state, reason=job.reason,
                   exit_code=job.returncode, elapsed_seconds=round(time.monotonic() - started, 2),
                   candidates=len(candidates), dropped=job.dropped, output_lines=job.lines,
                   candidate_sample=[{'kind': candidate['kind'], 'value': candidate['value']} for candidate in candidates[:5]],
                   placeholder_candidates=placeholders, traffic=job.view()['traffic'],
                   stderr_tail=list(job.stderr)[-8:], output_tail=outputs[-8:])
        row['verdict'] = ('parser-error' if placeholders else 'completed-with-candidates' if job.state == 'succeeded' and candidates else
                          'completed-no-candidates' if job.state == 'succeeded' else 'runtime-failure')
        row['positive_parser_observed'] = bool(candidates) and not placeholders
        row['verification_badge_awarded'] = False
    except Exception as exc:  # noqa: BLE001 - the report must keep the rest of the roster reviewable
        row.update(executed=bool(controller.jobs), verdict='error', reason=f'{type(exc).__name__}: {exc}')
        if controller.jobs:
            current = next(iter(controller.jobs.values()))
            row.update(command=current.command, state=current.state, traffic=current.view()['traffic'], stderr_tail=list(current.stderr)[-8:])
    finally:
        await controller.close()
    return row


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--authorized', action='store_true')
    parser.add_argument('--comma-values', action='store_true', help='Use trailing comma separators on reviewed scalar/list values')
    parser.add_argument('--tools', nargs='*', choices=sorted(ADAPTERS))
    parser.add_argument('--seconds', type=int, default=45)
    parser.add_argument('--report-dir', type=Path, required=True)
    args = parser.parse_args()
    if args.execute and not args.authorized:
        parser.error('Explicit --authorized is required for the requested scope')
    if not 5 <= args.seconds <= 120:
        parser.error('Per-tool deadline must be 5–120 seconds')
    assert set(FLAGS) == set(ADAPTERS), 'Every target adapter needs an explicit plan'
    configure_path()
    if args.comma_values:
        for name, text in FLAGS.items():
            FLAGS[name] = comma_values(name, text)
    args.report_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory(prefix='warden-authorized-flag-audit-') as temporary:
        root = Path(temporary)
        assets(root)
        names = args.tools or ['httpx', *sorted(set(ADAPTERS) - {'httpx'})]
        for name in names:
            target, options = plan(name, root, args.seconds)
            if not args.execute:
                row = {'tool': name, 'target': target, 'options': options, 'executed': False, 'verdict': 'planned'}
            else:
                print(f'{name}: starting bounded authorized check', flush=True)
                row = await run_one(name, root, args.seconds)
            rows.append(row)
            (args.report_dir / f'{name}.json').write_text(json.dumps(row, indent=2))
            (args.report_dir / 'summary.json').write_text(json.dumps({'scope': ['example.com', '*.example.com'],
                'authorized_by_user': args.authorized, 'verified_badges_awarded': 0, 'tools': rows}, indent=2))
            print(f"{name}: {row['verdict']} {row.get('state', '')} candidates={row.get('candidates', 0)}", flush=True)
    print(json.dumps({'report': str(args.report_dir), 'tools_reviewed': len(rows)}))


if __name__ == '__main__':
    asyncio.run(main())
