#!/usr/bin/env python3
"""Run installed tools as subprocesses, then through Warden, on owned fixtures.

Native argv comes from each reviewed adapter contract, without Controller launch,
scope, meter or ingest. Report help-only/blocked/provider cases separately from
positive paired executions. No public target is contacted by this script.
"""

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import signal
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from lab_matrix import PASSIVE
from lab_vuln import serve
from smoke_native_flags import tls_context
from smoke_native_protocols import DNSFixture
from verify_adapters import _TEMPLATE, PLAN, _Fixture, _self_signed, _start

from warden.adapters.registry import ADAPTERS, SOURCE_TOOLS, _fingerprint, record_smoke
from warden.core import Controller, Rejected, Scope
from warden.environment import configure_path, data_root
from warden.source_jobs import command as source_command
from warden.source_jobs import snapshot_source
from warden.tool_options import tool_schema


class Web(_Fixture):
    def do_GET(self):
        if self.path.lower().startswith('/blocked'):
            body = b'blocked' if self.path == '/blocked' else b'bypassed'
            self.send_response(403 if self.path == '/blocked' else 200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            super().do_GET()


async def execute(command, timeout, environment, stdin=None):
    process = await asyncio.create_subprocess_exec(*command, env=environment,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
    try:
        output, error = await asyncio.wait_for(process.communicate(stdin.encode() if stdin is not None else None), timeout)
        return {'exit': process.returncode, 'stdout': output.decode('utf-8', 'replace'),
                'stderr': error.decode('utf-8', 'replace')[-1500:], 'timeout': False}
    except TimeoutError:
        return {'exit': None, 'stdout': '', 'stderr': 'native deadline exceeded', 'timeout': True}
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await process.wait()


def parsed_count(adapter, output, target):
    count = 0
    for line in output.splitlines():
        try:
            many = getattr(adapter, 'parse_many_for_target', lambda *_: None)(line, target)
            if many is not None:
                count += len(many)
            else:
                count += bool(getattr(adapter, 'parse_for_target', lambda text, _target: adapter.parse_line(text))(line, target))
        except (ValueError, KeyError, TypeError):
            continue
    return count


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--only', nargs='+')
    args = parser.parse_args()
    configure_path()
    report = {'method': __doc__, 'external_scan_targets': 0, 'tools': {}}
    with tempfile.TemporaryDirectory(prefix='warden-paired-tools-', dir='/dev/shm') as temporary:
        root = Path(temporary)
        (root / 'words.txt').write_text('public\nsearch\n')
        params = root / 'params.txt'
        params.write_text('q\nid\nurl\nnext\n')
        dns_words = root / 'dns-words'
        dns_words.write_text('www\n')
        (root / 'templates').mkdir()
        (root / 'templates/lab.yaml').write_text(_TEMPLATE)
        pem = _self_signed(root)
        web, port = _start(Web, None)
        tls, tlsport = _start(Web, pem)
        vulnerable, vport = serve()
        waf, wafport = serve(waf=True)
        tls_context(root)
        certificates = root
        # This certificate includes a DNS SAN for Cero's -d output mode.
        vtls, vtlsport = serve(tls_dir=certificates)
        base, secure, lab, wafbase = f'http://127.0.0.1:{port}', f'https://127.0.0.1:{tlsport}', f'http://127.0.0.1:{vport}', f'http://127.0.0.1:{wafport}'
        loop = asyncio.get_running_loop()
        transport, _dns = await loop.create_datagram_endpoint(DNSFixture, local_addr=('127.0.0.1', 0))
        trusted_transport, _trusted = await loop.create_datagram_endpoint(DNSFixture, local_addr=('127.0.0.2', 53))
        resolvers = root / 'resolvers'
        resolvers.write_text(f"127.0.0.1:{transport.get_extra_info('sockname')[1]}\n")
        trusted = root / 'trusted'
        trusted.write_text('127.0.0.2\n')
        scope = Scope(['127.0.0.1/32', 'lab.invalid', '*.lab.invalid'])
        semaphore = asyncio.Semaphore(3)

        async def check(name):
            async with semaphore:
                adapter = ADAPTERS.get(name)
                spec = getattr(adapter, 'spec', None)
                binary = getattr(spec, 'binary', name)
                located = shutil.which(binary)
                row = {'binary': located, 'native_live': False, 'warden_live': False}
                report['tools'][name] = row
                if located is None:
                    row.update(verdict='missing', reason='executable unavailable')
                    return
                fingerprint = await asyncio.to_thread(_fingerprint, name)
                row['execution_fingerprint'] = fingerprint
                env = {**os.environ, 'HOME': str(root), 'XDG_CONFIG_HOME': str(root), 'NO_COLOR': '1', 'BROWSER': '/bin/false'}
                help_args = ['enum', '-h'] if name == 'amass' else ['--help']
                help_result = await execute([located, *help_args], 15, env)
                row['native_help'] = {key: help_result[key] for key in ('exit', 'timeout')}
                row['native_help']['output_sha256'] = hashlib.sha256((help_result['stdout'] + help_result['stderr']).encode()).hexdigest()
                if spec is not None and spec.blocked_reason:
                    controller = Controller(scope, True)
                    try:
                        await controller.submit(name, '127.0.0.1', {})
                        row.update(verdict='unexpected-launch', reason='blocked adapter accepted a job')
                    except Rejected as error:
                        row.update(verdict='intentional-gate', reason=str(error), jobs_created=len(controller.jobs))
                    finally:
                        await controller.close()
                    return
                if name in SOURCE_TOOLS:
                    source = root / ('source-' + name)
                    source.mkdir()
                    (source / 'credentials.env').write_text('GITHUB_TOKEN="ghp_' + 'EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEX' + '"\n')
                    snapshot = snapshot_source(str(source), str(source))
                    try:
                        command = source_command(name, snapshot, root / (name + '-report.json'), 45)
                        outside = await execute(command, 50, env)
                    finally:
                        snapshot.temporary.cleanup()
                    controller = Controller(scope, True)
                    try:
                        submitted = await controller.submit_source(name, str(source), str(source), 45)
                        job = controller.jobs[submitted['id']]
                        await job.task
                        row.update(native_live=True, warden_live=True, native_exit=outside['exit'],
                                   warden_state=job.state, candidates=job.candidates,
                                   verdict='paired-pass' if outside['exit'] == 0 and job.state == 'succeeded' and job.candidates else 'paired-failure')
                    finally:
                        await controller.close()
                    return
                target, expected, options = None, 'endpoint', {'timeout': 100, 'stall_timeout': 90}
                if name in PLAN:
                    where, extra, expected = PLAN[name]
                    target = {'http': base, 'https': secure, 'js': base + '/app.js', 'port': '127.0.0.1'}[where]
                    if extra.get('wordlist'):
                        options['wordlist'] = str(root / 'words.txt')
                    if extra.get('ports'):
                        options['ports'] = str(port)
                    if name == 'nuclei':
                        options.update(templates=str(root / 'templates'), templates_approved=True)
                elif name in PASSIVE:
                    target, expected = PASSIVE[name]
                    target = target.format(base=lab, wafbase=wafbase, tlsport=tlsport)
                    options['timeout'] = 180
                    if name in {'arjun', 'x8'}:
                        options['wordlist'] = str(params)
                elif name in {'dnsgen', 'alterx'}:
                    target, expected = 'lab.invalid', 'asset'
                elif name == 'cero':
                    target, expected = '127.0.0.1', 'asset'
                    options.update(ports=str(vtlsport), native_timeout=3)
                elif name == 'dnsx':
                    target, expected = 'lab.invalid', 'asset'
                    options.update(resolvers=str(resolvers), record_types='a', retries=1)
                elif name in {'puredns', 'shuffledns'}:
                    target, expected = 'lab.invalid', 'asset'
                    options.update(wordlist=str(dns_words), resolvers=str(resolvers),
                        trusted_resolvers=str(resolvers) if name == 'puredns' else str(trusted))
                    options.update({'trusted_only': True, 'wildcard_tests': 2} if name == 'puredns' else {'retries': 1})
                elif name == 'kxss':
                    target = lab + '/echo?q=hello'
                elif name == 'nomore403':
                    target, expected = base + '/blocked', 'finding_candidate'
                    options.update(native_args='--technique path-case --timeout 3000')
                elif name == 'masscan':
                    target, expected = '127.0.0.1', 'service'
                    options.update(ports=str(port), receive_wait=1)
                if target is None:
                    row.update(verdict='needs-environment', reason='provider/API/OOB or dedicated takeover fixture; help checked, no live pass claimed')
                    return
                schema = tool_schema(name)
                if 'threads' in schema:
                    options['threads'] = 1
                if Controller._uses_meter(name):
                    options.update(rate=20, sensitive_approved=True)
                elif 'rate' in schema:
                    options['rate'] = 5
                native_options = dict(options)
                if name in {'whatweb', 'assetfinder', 'gau', 'waybackurls'}:
                    native_options['rate'] = 1
                if name == 'commix':
                    native_options['native_timeout'] = 5
                if spec is not None and 'rate' not in spec.options:
                    native_options['rate'] = 1
                try:
                    command = adapter.build_cmd(target, native_options, 20)
                    if name == 'testssl':
                        command[1:1] = ['--openssl', shutil.which('warden-testssl-openssl')]
                    stdin = (getattr(adapter, 'prompt_reply', None) or
                             (target + '\n' if getattr(adapter, 'stdin', False) else None))
                    if name == 'kxss':
                        # The managed native backend requires a proxy; use the
                        # isolated meter only for the dedicated KXSS proof below.
                        row.update(verdict='needs-environment', reason='proxy-required managed backend; dedicated URL-list smoke covers inside execution')
                        return
                    outside = await execute(command, options['timeout'], env, stdin)
                    count = parsed_count(adapter, outside['stdout'], target)
                    row.update(native_live=True, native_command=command, native_exit=outside['exit'],
                        native_timeout=outside['timeout'], native_parsed=count,
                        native_stdout_sha256=hashlib.sha256(outside['stdout'].encode()).hexdigest(),
                        native_stderr=outside['stderr'] if name != 'secretfinder' else '[withheld]')
                    controller = Controller(scope, True, rate_cap=20, host_rate_cap=20)
                    try:
                        submitted = await controller.submit(name, target, options)
                        job = controller.jobs[submitted['id']]
                        await job.task
                        count_inside = sum(candidate['kind'] == expected for candidate in controller.candidates)
                        row.update(warden_live=True, warden_state=job.state, warden_candidates=count_inside,
                            requests_sent=job.requests_sent, requests_held=job.requests_held, warden_reason=job.reason)
                        row['verdict'] = ('paired-pass' if outside['exit'] in (0, 1) and count > 0
                                          and job.state == 'succeeded' and count_inside else 'no-positive-parity')
                        if job.state == 'succeeded' and count_inside:
                            await asyncio.to_thread(record_smoke, data_root() / 'smoke.json', [{
                                'tool': name, 'execution_fingerprint': fingerprint, 'compatible': True,
                                'state': job.state, 'expected_kind': expected, 'produced_expected_output': True,
                                'meter_required': controller._uses_meter(name), 'requests_sent': job.requests_sent,
                                'progress_observed': job.progress_total > 0}])
                    finally:
                        await controller.close()
                except Exception as error:  # noqa: BLE001 - report each tool independently
                    row.update(verdict='error', reason=f'{type(error).__name__}: {error}')
                print(name + ': ' + row.get('verdict', 'unknown'), flush=True)
        try:
            selected = set(args.only) if args.only else set(ADAPTERS) | SOURCE_TOOLS
            await asyncio.gather(*(check(name) for name in sorted(selected)))
        finally:
            transport.close()
            trusted_transport.close()
            for server in (web, tls, vulnerable, waf, vtls):
                server.shutdown()
                server.server_close()
    report['summary'] = {verdict: sum(row.get('verdict') == verdict for row in report['tools'].values())
                         for verdict in sorted({row.get('verdict') for row in report['tools'].values()})}
    output_name = 'native-vs-warden-retest.json' if args.only else 'native-vs-warden.json'
    (ROOT / 'reports' / output_name).write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report['summary']))


if __name__ == '__main__':
    asyncio.run(main())
