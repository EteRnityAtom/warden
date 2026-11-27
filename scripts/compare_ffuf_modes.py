#!/usr/bin/env python3
"""Compare real standalone FFUF and Warden on owned HTTP/proxy fixtures."""

import asyncio
import base64
import http.server
import json
import os
import signal
import ssl
import sys
import tempfile
import threading
from pathlib import Path

from verify_adapters import _self_signed

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from warden.core import Controller, Scope
from warden.environment import configure_path
from warden.planning import prepare


class Fixture(http.server.BaseHTTPRequestHandler):
    def handle_request(self):
        length = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(length).decode('utf-8', 'replace')
        record = {'method': self.command, 'target': self.path, 'host': self.headers.get('Host'),
                  'body': body, 'test_header': self.headers.get('X-Test')}
        self.server.records.append(record)
        content = json.dumps(record).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    do_GET = handle_request
    do_POST = handle_request

    def log_message(self, *args):
        pass


async def native(command):
    process = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
    try:
        output, errors = await asyncio.wait_for(process.communicate(), 35)
        return process.returncode, output.decode(errors='replace'), errors.decode(errors='replace')[-1500:]
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await process.wait()


def semantics(records):
    return sorted((row['method'], row['target'], row['host'], row['body'], row['test_header'] or '') for row in records)


async def main():
    configure_path()
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.records = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f'http://127.0.0.1:{server.server_port}'
    scope = Scope(['127.0.0.1/32', '*.warden.invalid'])
    report = {'external_scan_targets': 0, 'cases': []}
    tls_server = None
    try:
        with tempfile.TemporaryDirectory(prefix='warden-ffuf-modes-', dir='/dev/shm') as temporary:
            root = Path(temporary)
            words = root / 'words'
            pem = _self_signed(root)
            tls_server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
            tls_server.records = []
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(pem))
            tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
            threading.Thread(target=tls_server.serve_forever, daemon=True).start()
            tls_base = f'https://127.0.0.1:{tls_server.server_port}'
            payloads = ['public', '../public', 'item?q=<svg>%26', 'admin']
            cases = [('path', base + '/FUZZ', None, [], payloads),
                     ('query', base + '/search?q=FUZZ', None, [], payloads),
                     ('body', base + '/search', 'q=FUZZ', ['Content-Type: application/x-www-form-urlencoded'], payloads),
                     ('hostname', f'http://FUZZ.warden.invalid:{server.server_port}/', None, [], ['one', 'two']),
                     ('virtual_host', base + '/', None, ['Host: FUZZ.warden.invalid'], ['one', 'two']),
                     ('header', base + '/', None, ['X-Test: FUZZ'], ['one', 'two']),
                     ('tls_path', tls_base + '/FUZZ', None, [], payloads),
                     ('tls_query', tls_base + '/search?q=FUZZ', None, [], payloads)]
            for name, url, body, headers, values in cases:
                sink = tls_server if name.startswith('tls_') else server
                selected_base = tls_base if name.startswith('tls_') else base
                words.write_text('\n'.join(values) + '\n')
                command = ['ffuf', '-u', url, '-w', str(words), '-mc', 'all', '-t', '1', '-rate', '20',
                           '-timeout', '3', '-noninteractive', '-json']
                if sink is server:
                    command += ['-x', base]
                if body is not None:
                    command += ['-d', body, '-X', 'POST']
                for header in headers:
                    command += ['-H', header]
                sink.records.clear()
                code, output, error = await native(command)
                outside = list(sink.records)
                sink.records.clear()
                controller = Controller(scope, True, rate_cap=20, host_rate_cap=20)
                options = {'wordlist': str(words), 'fuzz_url': url, 'threads': 1,
                    'rate': 20, 'timeout': 35, 'sensitive_approved': True, 'match_codes': 'all', 'capture_evidence': True}
                options.update({'proxy': base} if sink is server else {'upstream_ca': str(pem)})
                if body is not None:
                    options.update(request_body=body, unsafe_verb_approved=True)
                if headers:
                    options['headers'] = json.dumps(headers)
                try:
                    submitted = await controller.submit('ffuf', selected_base + '/', options)
                    job = controller.jobs[submitted['id']]
                    await job.task
                    inside = list(sink.records)
                    passed = (code == 0 and job.state == 'succeeded' and len(outside) == len(values)
                              and semantics(outside) == semantics(inside)
                              and len(controller.candidates) == len(values) and job.requests_sent == len(inside))
                    if name == 'virtual_host':
                        captured = [base64.b64decode(record['request_base64']).lower()
                                    for record in controller.evidence.records.values()]
                        passed = passed and all(any(('host: ' + word + '.warden.invalid').encode() in raw
                                                    for raw in captured) for word in values)
                    row = {'case': name, 'passed': passed, 'native_exit': code, 'warden_state': job.state,
                           'native_hits': len(outside), 'warden_hits': len(inside), 'candidates': len(controller.candidates),
                           'metered_requests': job.requests_sent, 'native_command': command,
                           'native_records': outside, 'warden_records': inside,
                           'native_error': error if code else '', 'warden_reason': job.reason,
                           'native_output_sample': output.splitlines()[:1]}
                    report['cases'].append(row)
                    print(json.dumps({key: row[key] for key in ('case', 'passed', 'native_hits', 'warden_hits', 'candidates')}), flush=True)
                finally:
                    await controller.close()
            # Scope and sensitive-path holds must not become proxy-403 candidates.
            words.write_text('public\nadmin\n')
            controller = Controller(scope, True, rate_cap=20, host_rate_cap=20)
            try:
                submitted = await controller.submit('ffuf', base, {'wordlist': str(words), 'proxy': base,
                    'rate': 20, 'timeout': 30, 'match_codes': 'all'})
                job = controller.jobs[submitted['id']]
                await job.task
                held_pass = job.state == 'succeeded' and job.requests_held == 1 and len(controller.candidates) == 1
                report['cases'].append({'case': 'sensitive_hold_is_not_target_evidence', 'passed': held_pass,
                                        'held': job.requests_held, 'candidates': len(controller.candidates)})
            finally:
                await controller.close()
            original = Path('/home/user/wordlist/aspxorwa')
            if original.is_file():
                controller = Controller(Scope(['hackerone.com', '*.hackerone.com']), True)
                try:
                    preview = await prepare(controller, 'ffuf', 'https://hackerone.com/', {'wordlist': str(original)})
                    report['user_wordlist_preflight'] = {'valid': preview['valid'], 'errors': preview.get('errors'),
                                                         'jobs_created': len(controller.jobs)}
                    assert preview['valid'] and not controller.jobs
                finally:
                    await controller.close()
    finally:
        if tls_server is not None:
            tls_server.shutdown()
            tls_server.server_close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    report['passed'] = all(row['passed'] for row in report['cases'])
    (ROOT / 'reports').mkdir(exist_ok=True)
    (ROOT / 'reports/ffuf-native-comparison.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
