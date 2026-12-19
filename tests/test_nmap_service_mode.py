import asyncio
from unittest.mock import patch

import pytest

from warden.adapters.recon import nmap_records
from warden.adapters.registry import get
from warden.cli import parser
from warden.core import Controller, Job, Rejected, Scope
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp


def test_service_flags_go_through_form_cli_and_tui_commands():
    form = parse_form('nmap', tool_schema('nmap'), {'service_detection': True, 'version_intensity': '0', 'ports': '22,443'})
    command = get('nmap').build_cmd('127.0.0.1', form, 5)
    assert '-sV' in command and '-Pn' in command
    assert command[command.index('--version-intensity') + 1] == '0'
    # No hidden throttle or timeout is injected; explicit native controls still apply.
    assert '--host-timeout' not in command and '--max-rate' not in command
    tuned = get('nmap').build_cmd('127.0.0.1', {'service_detection': True, 'packet_rate': 500,
                                                'native_host_timeout': 120, 'max_retries': 1}, 5)
    assert tuned[tuned.index('--max-rate') + 1] == '500'
    assert tuned[tuned.index('--host-timeout') + 1] == '120s'
    assert tuned[tuned.index('--max-retries') + 1] == '1'
    assert parser().parse_args(['run', 'nmap', '127.0.0.1', '--service-detection']).service_detection
    assert WardenApp._parse_command('run nmap 127.0.0.1 service_detection=true')['options']['service_detection']
    for invalid in ({'version_intensity': 2}, {'service_detection': True, 'version_intensity': 10},
                    {'ports': '22', 'top_ports': 100}):
        with pytest.raises(Rejected):
            get('nmap').build_cmd('127.0.0.1', invalid, 5)


def test_service_metadata_with_commas_ipv6_and_multiple_ports_survives():
    line = 'Host: ::1 ()\tPorts: 22/open/tcp//ssh//OpenSSH 9.7 (Acme, Inc.)/, 443/open/tcp//ssl|http//Example 1.2/\tIgnored State: closed (98)'
    records = nmap_records(line)
    assert [record.value for record in records] == ['[::1]:22', '[::1]:443']
    assert records[0].record['version'] == 'OpenSSH 9.7 (Acme, Inc.)'
    assert records[1].record['service'] == 'ssl|http'
    controller = Controller(Scope(['::1/128']), True)
    job = Job('nmap-proof', 'nmap', '::1', [])
    controller._candidate(job, line)
    assert len(controller.candidates) == 2
    assert controller.candidates[0]['evidence']['record']['version'].startswith('OpenSSH')
    assert not controller.candidates[0]['verified']


def test_native_traffic_is_not_reported_as_measured_http():
    command = get('nmap').build_cmd('127.0.0.1', {'service_detection': True}, 5)
    view = Job('native', 'nmap', '127.0.0.1', command).view()
    assert view['traffic']['mode'] == 'native-protocol'
    assert view['traffic']['http_requests'] is None and not view['traffic']['http_requests_measured']
    assert 'port_scan_packets_per_second' not in view['traffic']['limits']


def test_nmap_hostname_is_pinned_and_ipv6_gets_required_flag():
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True)
        with patch('warden.core.socket.getaddrinfo', return_value=[(None, None, None, None, ('::1', 0, 0, 0))]):
            _options, command, addresses = await controller._prepare_target('nmap', 'lab.invalid', {'service_detection': True})
        assert '-6' in command and '::1' in command and 'lab.invalid' not in command
        assert addresses == frozenset({'::1'})
    asyncio.run(scenario())
