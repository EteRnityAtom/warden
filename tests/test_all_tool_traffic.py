import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from textual.widgets import Static

from warden.adapters.native_options import NATIVE_OPTIONS, apply
from warden.adapters.registry import ADAPTERS, get
from warden.cli import parser
from warden.core import Controller, Job, Rejected, Scope, command_for
from warden.tool_options import parse_form, tool_schema
from warden.traffic import (
    NO_NATIVE_CONTROLS,
    contract,
    describe,
    native_limits,
    progress_text,
)
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog


@pytest.mark.parametrize('tool', sorted(ADAPTERS))
def test_entire_roster_has_explicit_contract_and_forms(tool):
    policy = contract(tool)
    assert policy['mode'] != 'unclassified'
    assert policy['note']
    assert tool in NATIVE_OPTIONS or tool in NO_NATIVE_CONTROLS
    schema = tool_schema(tool)
    assert schema and all(meta.label for meta in schema.values())
    job = Job('traffic-proof', tool, 'lab.invalid', [tool], options={'timeout': 42})
    report = describe(job)
    if report['mode'] != 'shared-http-meter':
        assert report['http_requests'] is None and not report['http_requests_measured']
    else:
        job.meter = SimpleNamespace(requests=7)
        assert describe(job)['http_requests'] == 7
    if tool != 'interactsh-client':
        assert report['process_limits']['timeout'] == 42


def test_native_units_defaults_and_sensitive_values():
    command = command_for('naabu', '127.0.0.1', {'packet_rate': 50, 'service_detection': True,
                          'service_versions': True, 'native_timeout_ms': 1500, 'ports': '443'}, 5)
    limits = native_limits('naabu', command)
    assert limits['port_scan_packets_per_second'] == '50'
    assert limits['native_timeout_ms'] == '1500ms'
    assert '-sD' not in command and '-sV' not in command and '-nmap-cli' in command
    assert '-sV' in command[command.index('-nmap-cli') + 1]
    assert 'service-probe' in contract('naabu')['note']
    # No hidden timeout, retry or one-worker cap is injected into these tools;
    # explicit controls still reach the command when selected.
    for tool in ('cero', 'tlsx'):
        target = 'https://127.0.0.1' if tool == 'tlsx' else '127.0.0.1'
        limits = native_limits(tool, get(tool).build_cmd(target, {}, 5))
        assert not limits
        limits = native_limits(tool, get(tool).build_cmd(
            target, {'threads': 2, 'native_timeout': 7}, 5))
        assert limits['threads'] == '2' and limits['native_timeout'] == '7'
    rust = get('rustscan').build_cmd('127.0.0.1', {}, 5)
    assert rust[rust.index('-p') + 1] == '80,443'
    assert 'secret' not in str(native_limits('httpx', ['httpx', '-proxy', 'http://user:secret@127.0.0.1:8080']))
    assert native_limits('nmap', ['nmap', '--max-rate']) == {}


def test_dependencies_and_native_parser_bounds():
    for tool, options in [('naabu', {'service_versions': True}), ('sslyze', {'resumption_attempts': 2}),
                          ('dnsx', {'retries': 0}), ('masscan', {'interface': 'eth0 --spoof'}),
                          ('sslscan', {'tls_version': 'tls99'})]:
        with pytest.raises(Rejected):
            apply(tool, [tool], options)
    assert apply('sslscan', ['sslscan', '127.0.0.1:443'], {'tls_version': 'tls12'}) == ['sslscan', '--tls12', '127.0.0.1:443']
    assert apply('assetfinder', ['assetfinder', '-subs-only', 'lab.invalid'], {'include_related_assets': True}) == ['assetfinder', 'lab.invalid']
    assert apply('waybackurls', ['waybackurls', '-no-subs'], {'include_subdomains': True}) == ['waybackurls']
    with pytest.raises(Rejected):
        command_for('dnsx', 'lab.invalid', {'resolvers': '/missing/warden-resolvers'}, 5)


def test_ssl_and_naabu_options_cross_cli_form_and_tui():
    args = parser().parse_args(['run', 'sslscan', 'https://127.0.0.1', '--tls-version', 'tls12', '--show-certificate'])
    assert args.tls_version == 'tls12' and args.show_certificate
    form = parse_form('naabu', tool_schema('naabu'), {'service_detection': True, 'service_versions': True, 'packet_rate': '50'})
    command = WardenApp._parse_command('run naabu 127.0.0.1 service_detection=true service_versions=true packet_rate=50')
    assert form == command['options']


def test_progress_does_not_invent_request_counts_or_hide_native_percent():
    assert progress_text({'progress_percent': 25, 'traffic': {'mode': 'native-protocol'}}) == '25%'
    assert progress_text({'lines': 3, 'traffic': {'mode': 'passive-provider'}}) == 'passive-provider/3 ln'
    assert progress_text({'lines': 3, 'traffic': {'mode': 'shared-http-meter', 'http_requests_measured': True, 'http_requests': 8}}) == '8 req/3 ln'


def test_option_dialog_explains_native_traffic_without_submitting():
    async def scenario():
        app = WardenApp('/unused.sock')
        async with app.run_test(size=(100, 40)) as pilot:
            app.push_screen(OptionsDialog('sslyze', tool_schema('sslyze'), {}))
            await pilot.pause()
            assert 'native-protocol' in str(app.screen.query_one('#options-traffic', Static).render())
            assert not app.selected
            await pilot.press('escape')
    asyncio.run(scenario())


def test_setting_controls_does_not_bypass_existing_launch_gates():
    async def scenario():
        controller = Controller(Scope(['127.0.0.1/32']), True)
        for tool in ('cloud_enum', 'kiterunner', 'smuggler'):
            assert contract(tool)['mode'] == 'blocked'
            with pytest.raises(Rejected):
                await controller.submit(tool, 'http://127.0.0.1' if tool != 'cloud_enum' else '127.0.0.1', {'native_timeout': 3} if tool != 'cloud_enum' else {'quick_scan': True})
        assert not controller.jobs
        await controller.close()
    asyncio.run(scenario())


def test_naabu_hostname_pin_and_ipv6_service_backend():
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True)
        with patch('warden.core.socket.getaddrinfo', return_value=[(None, None, None, None, ('::1', 0, 0, 0))]):
            _options, command, addresses = await controller._prepare_target('naabu', 'lab.invalid', {'service_detection': True, 'version_intensity': 0})
        assert command[command.index('-host') + 1] == '::1'
        assert '-6' in command[command.index('-nmap-cli') + 1]
        job = Job('pin', 'naabu', 'lab.invalid', command, resolved_ips=addresses)
        controller._candidate(job, '{"host":"::1","ip":"::1","port":22,"service":{"product":"OpenSSH"}}')
        assert controller.candidates[0]['value'] == 'lab.invalid:22'
        assert describe(job)['service_probe_limits']['service_probe_intensity'] == '0'
        controller._candidate(job, '{"host":"::2","ip":"::2","port":22}')
        assert len(controller.candidates) == 1 and job.dropped == 1
        await controller.close()
    asyncio.run(scenario())


def test_naabu_resolution_retries_a_timeout_and_names_the_host():
    # A burst of lookups can time out for hosts that resolve instantly on their
    # own, and a bare TimeoutError made the ports stage fail with "cannot
    # resolve naabu target: " -- an empty error that reads like no target.
    calls = []

    def flaky(host, port, *, type=None):
        calls.append(host)
        if len(calls) == 1:
            raise TimeoutError()
        return [(None, None, None, None, ('127.0.0.1', 0))]

    async def scenario(resolver):
        controller = Controller(Scope(['lab.invalid']), True)
        try:
            with patch('warden.core.socket.getaddrinfo', resolver):
                _options, command, addresses = await controller._prepare_target(
                    'naabu', 'lab.invalid', {'scan_type': 'connect'})
            return command, addresses
        finally:
            await controller.close()

    command, addresses = asyncio.run(scenario(flaky))
    assert addresses == frozenset({'127.0.0.1'})
    assert command[command.index('-host') + 1] == '127.0.0.1'
    assert calls == ['lab.invalid', 'lab.invalid']

    def dead(host, port, *, type=None):
        raise TimeoutError()

    with pytest.raises(Rejected) as failure:
        asyncio.run(scenario(dead))
    assert 'cannot resolve naabu target lab.invalid' in str(failure.value)
    assert str(failure.value).endswith('no answer within 10 s')


def test_shuffledns_rejects_native_trusted_resolver_port_bug_before_launch(tmp_path):
    resolvers = tmp_path / 'resolvers'
    resolvers.write_text('127.0.0.1:5353\n')
    async def scenario():
        with pytest.raises(Rejected, match='without ports'):
            await Controller._check_wordlist('shuffledns', {'trusted_resolvers': str(resolvers)})
        resolvers.write_text('127.0.0.1\n[::1]\n')
        await Controller._check_wordlist('shuffledns', {'trusted_resolvers': str(resolvers)})
    asyncio.run(scenario())


def test_naabu_swallowed_child_error_is_not_a_success(tmp_path):
    binary = tmp_path / 'naabu'
    binary.write_text('#!/bin/sh\necho "[ERR] Could not run nmap scan: fixture" >&2\nexit 0\n')
    binary.chmod(0o700)
    async def scenario():
        controller = Controller(Scope(['127.0.0.1/32']), True)
        job = Job('child-failure', 'naabu', '127.0.0.1', [str(binary)], options={'service_detection': True})
        with patch('warden.core.shutil.which', side_effect=lambda name: str(binary)):
            await controller._run_once(job, 5)
        assert job.returncode == 1 and 'child scan failed' in job.stderr[-1]
        await controller._cleanup_job(job)
        await controller.close()
    asyncio.run(scenario())


def test_waymore_streams_urls_with_a_usable_archive_timeout():
    # waymore silently exits 0 without output when stdin is not a TTY and -i is
    # ignored, so the adapter must feed the target on stdin. Stream mode prints
    # URLs while pages parse, so a lane timeout keeps partial results. The CDX
    # API can take 10-30 s and return transient 503s, so the request timeout
    # stays at 30 s with one retry.
    from warden import waymore_bridge

    with patch.object(waymore_bridge, "waymore_capabilities",
                      waymore_bridge._modern_capabilities):
        adapter = get("waymore")
        command = adapter.build_cmd("lab.invalid", {}, 5)
    assert adapter.spec.stdin is True
    assert "--stream" in command and "-v" in command
    assert "-oU" not in command and "-ow" not in command
    assert command[command.index("-mode") + 1] == "U"
    assert command[command.index("-t") + 1] == "30"
    assert command[command.index("-r") + 1] == "1"
    assert command[command.index("-wrlr") + 1] == "0"
    assert command[command.index("-urlr") + 1] == "0"
    assert command[command.index("-lr") + 1] == "2"


def test_waymore_keeps_urls_and_drops_provider_status_lines():
    from warden.adapters.recon import waymore_line

    parsed = waymore_line("https://lab.test/pricing?x=1")
    assert parsed is not None and parsed.value == "https://lab.test/pricing?x=1"
    assert waymore_line("Wayback - [ ERR ] Connection error for page") is None
    assert waymore_line("") is None
