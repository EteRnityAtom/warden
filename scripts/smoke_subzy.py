#!/usr/bin/env python3
"""Real proxy-required Subzy against positive HTTP/TLS and blocked-redirect labs."""

import asyncio
import datetime
import http.server
import ipaddress
import json
import os
import ssl
import sys
import tempfile
import threading
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from warden.adapters.registry import record_smoke
from warden.core import Controller, Scope
from warden.environment import configure_path, data_root


class Fixture(http.server.BaseHTTPRequestHandler):
    mode = 'positive'
    hits: ClassVar[list[str]] = []
    outside = ''
    host = ''

    def do_GET(self):
        type(self).hits.append(self.path)
        if self.mode != 'positive':
            self.send_response(302)
            self.send_header('Location', self.outside if self.mode == 'outside' else f'http://{self.host}/reset')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        body = b'warden-dangling-fixture'
        self.send_response(404)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Outside(Fixture):
    hits: ClassVar[list[str]] = []


def certificate(root, host):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(host))]), False)
            .sign(key, hashes.SHA256()))
    pem = root / 'server.pem'
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    ca = root / 'ca.pem'
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return pem, ca


async def main():
    configure_path()
    servers, results, positives = [], {}, []
    with tempfile.TemporaryDirectory(prefix='warden-subzy-lab-', dir='/dev/shm') as directory:
        root = Path(directory)
        for host in ('127.0.0.1', '127.0.0.71'):
            try:
                http_server = http.server.ThreadingHTTPServer((host, 80), Fixture)
                try:
                    tls = http.server.ThreadingHTTPServer((host, 443), Fixture)
                except OSError:
                    http_server.server_close()
                    raise
                break
            except OSError:
                continue
        else:
            raise RuntimeError('need free loopback HTTP/TLS fixture ports')
        pem, ca = certificate(root, host)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem)
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        outside = http.server.ThreadingHTTPServer(('127.0.0.2', 0), Outside)
        Fixture.host, Fixture.outside = host, f'http://127.0.0.2:{outside.server_port}/'
        servers = [http_server, tls, outside]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        fingerprints = root / 'fingerprints.json'
        fingerprints.write_text('[{"service":"Warden lab","fingerprint":"warden-dangling-fixture",'
                                '"nxdomain":false,"vulnerable":true}]')
        try:
            for mode in ('http', 'https', 'outside', 'sensitive'):
                Fixture.mode = 'positive' if mode in {'http', 'https'} else mode
                Fixture.hits.clear()
                Outside.hits.clear()
                controller = Controller(Scope([host]), True, rate_cap=5)
                options = {'fingerprints': str(fingerprints), 'timeout': 30, 'rate': 1}
                if mode == 'https':
                    options.update(scheme='https', upstream_ca=str(ca))
                try:
                    with patch.dict(os.environ, {'NO_PROXY': '*', 'HTTP_PROXY': 'http://127.0.0.1:1'}):
                        if mode in {'http', 'https'}:
                            result = await controller.smoke('subzy', host, options, 'finding_candidate')
                            positives.append(result)
                            job = controller.jobs[result['job']]
                            passed = result['compatible'] and result['requests_sent'] == len(Fixture.hits) == 1
                        else:
                            submitted = await controller.submit('subzy', host, options)
                            job = controller.jobs[submitted['id']]
                            await job.task
                            passed = (not Outside.hits and len(Fixture.hits) == 1 and not controller.candidates
                                      and any(event['kind'] == 'request_blocked' for event in controller.events))
                    passed = passed and not Outside.hits and job.tool_workspace is None
                    results[mode] = {'passed': bool(passed), 'state': job.state, 'metered_requests': job.requests_sent,
                                     'origin_hits': len(Fixture.hits), 'outside_hits': len(Outside.hits),
                                     'job_candidates': job.candidates}
                finally:
                    await controller.close()
                print(json.dumps({'check': mode, **results[mode]}), flush=True)
            Fixture.hits.clear()
            environment = {key: value for key, value in os.environ.items()
                           if key.lower() not in {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}}
            environment['HOME'] = str(root)
            process = await asyncio.create_subprocess_exec('warden-subzy', 'run', '--target', host,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=environment)
            stdout, stderr = await asyncio.wait_for(process.communicate(), 15)
            results['no_direct_fallback'] = {'passed': process.returncode != 0 and not Fixture.hits and
                                             b'proxy is required' in stdout + stderr, 'exit_code': process.returncode}
            print(json.dumps({'check': 'no_direct_fallback', **results['no_direct_fallback']}), flush=True)
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
        passed = all(row['passed'] for row in results.values())
        # The positive runs are the evidence that the adapter executes and
        # parses. A failed redirect-safety check still fails this script (and
        # stays in the report) but must not discard those real smoke results.
        compatible = [result for result in positives if result.get('compatible')]
        if compatible:
            record_smoke(data_root() / 'smoke.json', compatible)
            print(f"recorded {len(compatible)} positive smoke result(s)", flush=True)
        (ROOT / 'reports').mkdir(exist_ok=True)
        (ROOT / 'reports/subzy_route_matrix.json').write_text(json.dumps(results, indent=2))
        print(json.dumps({'passed': passed, 'checks': results}), flush=True)
        return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
