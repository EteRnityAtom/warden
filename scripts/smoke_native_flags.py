#!/usr/bin/env python3
"""Positive standalone executions of representative flag families on loopback.

Commands are written directly from native help, not generated/run by Warden.
No candidate verification badges are recorded by this script.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from warden.environment import configure_path


class Fixture(BaseHTTPRequestHandler):
    hits: ClassVar[list[dict]] = []
    def handle(self):
        try:
            super().handle()
        except (OSError, ssl.SSLError):
            pass

    def do_GET(self):
        parts = urlsplit(self.path)
        status = 200
        if parts.path == '/nest':
            status = 301
        elif parts.path in {'/', '/nest/', '/nest/child', '/file.php'} or parts.path == '/params' or parts.path == '/app.js':
            pass
        else:
            status = 404
        body = b'<html><title>WardenLocal</title>native flag lab<a href="/nest/">nest</a><a href="/file.php">file</a><script src="/app.js"></script></html>'
        if parts.path == '/params':
            body = b'<html>parameter lab ' + parse_qs(parts.query).get('q', [''])[0].encode() + b'</html>'
        if parts.path == '/app.js':
            body = b'const path = "/file.php";'
        if parts.path == '/file.php':
            body = b'<html><title>WardenLocal</title>A distinct PHP fixture resource</html>'
        if status == 404:
            body = b'fixture-missing'
        self.send_response(status)
        self.hits.append({'path': self.path, 'status': status})
        if status == 301:
            self.send_header('Location', '/nest/')
        self.send_header('Content-Type', 'application/javascript' if parts.path == '/app.js' else 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *args):
        pass  # Port/TLS probes legitimately reset a connection without HTTP.


def tls_context(root):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'lab.invalid')])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('lab.invalid'),
                           x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False).sign(key, hashes.SHA256()))
    (root / 'key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    (root / 'cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / 'cert.pem', root / 'key.pem')
    return context


def execute(case, root):
    name, argv, stdin, expected = case
    with tempfile.TemporaryDirectory(prefix=name + '-', dir=root) as temporary:
        env = {**os.environ, 'HOME': temporary, 'XDG_DATA_HOME': temporary, 'XDG_CONFIG_HOME': temporary,
               'XDG_CACHE_HOME': temporary, 'NO_COLOR': '1', 'TERM': 'dumb'}
        with tempfile.TemporaryFile() as output:
            process = subprocess.Popen(argv, cwd=temporary, env=env, stdin=subprocess.PIPE,
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            timeout = False
            try:
                process.communicate(input=stdin.encode() if stdin else None, timeout=120)
            except subprocess.TimeoutExpired:
                timeout = True
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
            output.seek(0)
            text = output.read(2_000_000).decode('utf-8', errors='replace')
        passed = not timeout and process.returncode == 0 and all(token in text for token in expected)
        result = {'tool': name, 'argv': argv, 'returncode': process.returncode, 'timed_out': timeout,
                  'expected_markers': expected, 'passed': passed, 'output': text}
        print(f"{name}: {'PASS' if passed else 'FAIL'} rc={process.returncode}", flush=True)
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--tools', nargs='+')
    args = parser.parse_args()
    configure_path()
    with tempfile.TemporaryDirectory(prefix='native-flags-live-') as directory:
        root = Path(directory)
        words = root / 'words'
        words.write_text('nest\nchild\nfile\n')
        params = root / 'params'
        params.write_text('q\nmissing\n')
        template = root / 'template.yaml'
        template.write_text('''id: native-flag-proof
info:
  name: Native flag fixture
  author: local
  severity: info
  tags: local-proof
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - WardenLocal
''')
        plain = Server(('127.0.0.1', 0), Fixture)
        tls = Server(('127.0.0.1', 0), Fixture)
        tls.socket = tls_context(root).wrap_socket(tls.socket, server_side=True)
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (plain, tls)]
        for thread in threads:
            thread.start()
        port, tls_port = plain.server_port, tls.server_port
        base, secure = f'http://127.0.0.1:{port}', f'https://127.0.0.1:{tls_port}'
        cases = [
            ('httpx', ['httpx', '-u', base, '-json', '-silent', '-duc', '-title', '-sc', '-cl', '-timeout', '2', '-retries', '0', '-mc', '200'], '', ['WardenLocal']),
            ('ffuf', ['ffuf', '-u', base + '/FUZZ', '-w', str(words), '-rate', '10', '-t', '1', '-json', '-noninteractive', '-recursion', '-recursion-depth', '1', '-e', '.php', '-mc', '200,301', '-timeout', '2'], '', ['/nest/child', '/file.php']),
            ('gobuster', ['gobuster', 'dir', '-u', base, '-w', str(words), '-t', '1', '--extensions', 'php', '--status-codes', '200', '--status-codes-blacklist', '', '--timeout', '2s', '--no-error', '-q'], '', ['file.php']),
            ('feroxbuster', ['feroxbuster', '-u', base, '-w', str(words), '--json', '--silent', '-t', '1', '--rate-limit', '10', '--depth', '2', '--extensions', 'php', '--status-codes', '200', '--timeout', '2'], '', ['/file.php']),
            ('dirsearch', ['dirsearch', '-u', base, '-w', str(words), '--full-url', '--no-color', '-t', '1', '--max-rate', '10', '-e', 'php', '-f', '--include-status', '200', '--exclude-status', '404', '--timeout', '2', '--retries', '0'], '', ['/file.php']),
            ('gospider', ['gospider', '-s', base, '-q', '-t', '1', '-c', '2', '-d', '2', '-k', '0', '-m', '2', '--no-redirect', '--whitelist-domain', '127.0.0.1'], '', ['/file.php']),
            ('hakrawler', ['hakrawler', '-d', '2', '-t', '2', '-timeout', '5', '-dr', '-i', '-u'], base + '\n', ['/file.php']),
            ('subjs', ['subjs', '-c', '2', '-t', '2'], base + '\n', ['/app.js']),
            ('whatweb', ['whatweb', '--color=never', '--no-errors', '--aggression=1', '--max-threads=1', '--follow-redirect=never', '--open-timeout', '2', '--read-timeout', '2', '--plugins', 'Title', base], '', ['WardenLocal']),
            ('nmap', ['nmap', '-sT', '-Pn', '-n', '-p', str(port), '--max-retries', '1', '--host-timeout', '20s', '--scan-delay', '1ms', '--max-rate', '1000', '-oG', '-', '127.0.0.1'], '', [str(port) + '/open/tcp']),
            ('rustscan', ['rustscan', '-a', '127.0.0.1', '-p', str(port), '-b', '1', '--timeout', '3000', '--tries', '2', '--scan-order', 'serial', '--greppable'], '', [str(port)]),
            ('cero', ['cero', '-c', '1', '-p', str(tls_port), '-t', '2', '-d', '127.0.0.1'], '', ['lab.invalid']),
            ('tlsx', ['tlsx', '-u', secure, '-silent', '-json', '-duc', '-c', '1', '-timeout', '2', '-retry', '0', '-min-version', 'tls12', '-max-version', 'tls13'], '', ['127.0.0.1']),
            ('sslscan', ['sslscan', '--no-colour', '--timeout=2', '--connect-timeout=2', '--sleep=1', f'127.0.0.1:{tls_port}'], '', [str(tls_port), 'TLSv1.2']),
            ('nuclei', ['nuclei', '-u', base, '-t', str(template), '-jsonl', '-silent', '-ni', '-duc', '-rl', '10', '-c', '1', '-timeout', '2', '-retries', '0', '-etags', 'unused', '-es', 'critical', '-mhe', '2'], '', ['native-flag-proof']),
        ]
        if args.tools:
            cases = [case for case in cases if case[0] in args.tools]
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                rows = list(pool.map(lambda case: execute(case, root), cases))
        finally:
            for server in (plain, tls):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join()
    report = {'method': 'manual native argv, standalone processes against owned loopback fixtures only',
              'warden_jobs_submitted': 0, 'external_targets_submitted': 0,
              'passed': all(row['passed'] for row in rows), 'tools': rows, 'origin_hits': Fixture.hits}
    args.output.write_text(json.dumps(report, indent=2))
    raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    main()
