#!/usr/bin/env python3
"""Positive native-protocol checks on owned TCP/TLS/DNS loopback fixtures only."""
import argparse
import asyncio
import json
import socket
import struct
import tempfile
import threading
from pathlib import Path

from smoke_native_flags import Fixture, Server, tls_context

from warden.adapters.registry import _fingerprint, record_smoke
from warden.core import Controller, Scope
from warden.environment import configure_path, data_root


class DNSFixture(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.queries = 0

    def datagram_received(self, data, peer):
        if len(data) < 17 or data[2] & 0x80:
            return
        cursor, labels = 12, []
        try:
            while data[cursor]:
                size = data[cursor]
                if size > 63:
                    return
                labels.append(data[cursor + 1:cursor + size + 1].decode('ascii'))
                cursor += size + 1
            end = cursor + 5
            qtype, qclass = struct.unpack('!HH', data[cursor + 1:end])
        except (IndexError, ValueError, struct.error, UnicodeError):
            return
        self.queries += 1
        exists = '.'.join(labels).lower() in {'lab.invalid', 'www.lab.invalid'}
        answer = (b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton('127.0.0.1')) if exists and qtype == qclass == 1 else b''
        flags = 0x8180 if exists else 0x8183
        response = data[:2] + struct.pack('!HHHHH', flags, 1, bool(answer), 0, 0) + data[12:end] + answer
        self.transport.sendto(response, peer)


class TLSServer(Server):
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(3)
        return self.context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), address


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--only', nargs='+')
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--record', action='store_true', help='record fingerprinted positive proof')
    args = parser.parse_args()
    if args.debug and args.record:
        parser.error('debug command modifications cannot be recorded as standard adapter proof')
    configure_path()
    with tempfile.TemporaryDirectory(prefix='warden-native-protocols-') as temporary:
        root = Path(temporary)
        server = TLSServer(('127.0.0.1', 0), Fixture)
        server.context = tls_context(root)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        tls_url = f'https://127.0.0.1:{server.server_port}'
        loop = asyncio.get_running_loop()
        transport, dns = await loop.create_datagram_endpoint(DNSFixture, local_addr=('127.0.0.1', 0))
        # Shuffledns' trusted-resolver loader appends :53 itself.
        trusted_transport, trusted_dns = await loop.create_datagram_endpoint(DNSFixture, local_addr=('127.0.0.2', 53))
        resolvers = root / 'resolvers'
        resolvers.write_text(f"127.0.0.1:{transport.get_extra_info('sockname')[1]}\n")
        trusted_resolvers = root / 'trusted-resolvers'
        trusted_resolvers.write_text('127.0.0.2\n')
        words = root / 'words'
        words.write_text('www\n')

        async def ssh(reader, writer):
            try:
                writer.write(b'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n')
                await writer.drain()
                await asyncio.wait_for(reader.read(4096), 3)
            except (OSError, TimeoutError):
                pass
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        ssh_server = await asyncio.start_server(ssh, '127.0.0.1', 0)
        ssh_port = ssh_server.sockets[0].getsockname()[1]
        dns_options = {'wordlist': str(words), 'resolvers': str(resolvers), 'trusted_resolvers': str(resolvers), 'threads': 1}
        cases = [
            ('naabu', '127.0.0.1', {'ports': str(ssh_port), 'packet_rate': 50, 'service_detection': True,
                'service_versions': True, 'retries': 1, 'native_timeout_ms': 1000}, 'service'),
            ('rustscan', '127.0.0.1', {'ports': str(ssh_port), 'threads': 1, 'native_timeout_ms': 1000}, 'service'),
            ('cero', '127.0.0.1', {'ports': str(server.server_port), 'threads': 1, 'native_timeout': 3}, 'asset'),
            ('tlsx', tls_url, {'tls_versions': True, 'include_certificate': True, 'threads': 1,
                'native_timeout': 3, 'retries': 1}, 'asset'),
            ('sslscan', tls_url, {'tls_version': 'tls12', 'show_certificate': True,
                'native_timeout': 3, 'connect_timeout': 3, 'delay_ms': 10}, 'service'),
            ('sslyze', tls_url, {'slow_connection': True, 'tls12': True, 'certificate_info': True}, 'service'),
            ('dnsx', 'lab.invalid', {'resolvers': str(resolvers), 'record_types': 'a', 'native_timeout': 2, 'retries': 1}, 'asset'),
            ('puredns', 'lab.invalid', {**dns_options, 'trusted_only': True, 'wildcard_tests': 2}, 'asset'),
            ('shuffledns', 'lab.invalid', {**dns_options, 'trusted_resolvers': str(trusted_resolvers), 'retries': 1, 'wildcard_threads': 1}, 'asset'),
        ]
        rows = []
        class LabController(Controller):
            def _prepare(self, tool, *values, **kwargs):
                options, command = super()._prepare(tool, *values, **kwargs)
                if tool == 'shuffledns' and args.debug:
                    command = [token for token in command if token != '-silent'] + ['-v', '-retain-stderr']
                return options, command
        try:
            for tool, target, options, expected in cases:
                if args.only and tool not in args.only:
                    continue
                controller = LabController(Scope(['127.0.0.1/32', 'lab.invalid', '*.lab.invalid']), True, rate_cap=5, parallel=1)
                try:
                    fingerprint = await asyncio.to_thread(_fingerprint, tool) if args.record else None
                    view = await controller.submit(tool, target, {**options, 'timeout': 90, 'stall_timeout': 60})
                    job = controller.jobs[view['id']]
                    await asyncio.wait_for(asyncio.shield(job.task), 100)
                    candidates = [row for row in controller.candidates if row['kind'] == expected]
                    passed = job.state == 'succeeded' and bool(candidates)
                    records = [row.get('evidence', {}).get('record') for row in candidates]
                    if tool == 'naabu':
                        # Port detection alone must not count as a service-version pass.
                        passed = passed and any('OpenSSH' in json.dumps(record) for record in records)
                    if args.record:
                        await asyncio.to_thread(record_smoke, data_root() / 'smoke.json', [{
                            'tool': tool, 'execution_fingerprint': fingerprint, 'state': job.state,
                            'compatible': passed, 'produced_expected_output': bool(candidates),
                            'expected_kind': expected, 'meter_required': False,
                            'progress_observed': job.progress_total > 0}])
                    rows.append({'tool': tool, 'passed': passed, 'state': job.state, 'reason': job.reason,
                                 'command': job.command, 'traffic': job.view()['traffic'],
                                 'candidates': [{'kind': row['kind'], 'value': row['value']} for row in candidates],
                                 'records': records, 'output_tail': list(job.stderr)[-8:],
                                 'stdout_tail': [event.get('line') for event in controller.events if event['kind'] == 'output'][-20:]})
                except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                    rows.append({'tool': tool, 'passed': False, 'reason': str(exc)})
                finally:
                    await controller.close()
                print(f"{tool}: {'PASS' if rows[-1]['passed'] else 'FAIL'}", flush=True)
        finally:
            ssh_server.close()
            await ssh_server.wait_closed()
            transport.close()
            trusted_transport.close()
            await asyncio.to_thread(server.shutdown)
            server.server_close()
            thread.join(timeout=5)
        report = {'passed': all(row['passed'] for row in rows), 'method': 'real Controller jobs with owned loopback TCP/TLS/DNS fixtures',
                  'external_engagement_targets': 0, 'dns_fixture_queries': dns.queries + trusted_dns.queries, 'tools': rows}
        name = 'native-protocols-live.json' if not args.only else 'native-protocols-selected.json'
        (Path.cwd() / 'reports' / name).write_text(json.dumps(report, indent=2))
        raise SystemExit(0 if report['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
