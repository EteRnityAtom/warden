import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Button, TextArea

from warden.adapters.native_args import expand, tokens
from warden.adapters.registry import ADAPTERS, get
from warden.cli import expand_native_options, parser
from warden.core import Controller, Rejected, Scope
from warden.execution import expand_native
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog


@pytest.mark.parametrize('tool,flags,expected', [
    ('nmap', '-Pn -sV -sT -p22,443 -T4 --max-rate=50 --host-timeout 2m',
     {'service_detection': True, 'scan_type': 'connect', 'ports': '22,443', 'timing': 4, 'packet_rate': 50, 'native_host_timeout': 120}),
    ('naabu', '-sV -p22 -rate 50 -timeout 2s', {'service_detection': True, 'service_versions': True, 'ports': '22', 'packet_rate': 50, 'native_timeout_ms': 2000}),
    ('httpx', '-title -sc -timeout 7 -mc 200,301', {'title': True, 'status_code': True, 'native_timeout': 7, 'match_codes': '200,301'}),
    ('ffuf', '-recursion -recursion-depth 2 -e .php,.js -mmode and', {'recursion': True, 'recursion_depth': 2, 'extensions': '.php,.js', 'matcher_mode': 'and'}),
    ('subfinder', '-s crtsh -recursive -timeout 7', {'sources': 'crtsh', 'recursive_sources': True, 'native_timeout': 7}),
    ('assetfinder', '-subs-only', {'include_related_assets': False}),
    ('waybackurls', '-no-subs=false', {'include_subdomains': True}),
    ('dnsx', '-a -aaaa -mx -retry 2', {'record_types': 'a,aaaa,mx', 'retries': 2}),
    ('feroxbuster', '--extensions php js --status-codes 200 202', {'extensions': 'php,js', 'match_codes': '200,202'}),
    ('sslscan', '--tls12 --timeout=3 --show-certificate', {'tls_version': 'tls12', 'native_timeout': 3, 'show_certificate': True}),
    ('sslyze', '--tlsv1_2 --slow_connection --certinfo', {'tls12': True, 'slow_connection': True, 'certificate_info': True}),
    ('tlsx', '-tls-chain -version-enum -c 2 -delay 1s', {'include_chain': True, 'tls_versions': True, 'threads': 2, 'delay_ms': 1000}),
    ('masscan', '-p80 --max-rate 100 -e eth0', {'ports': '80', 'rate': 100, 'interface': 'eth0'}),
    ('katana', '-d3 -s breadth-first -timeout 7', {'depth': 3, 'crawl_strategy': 'breadth-first', 'native_timeout': 7}),
    ('dalfox', 'dalfox url --worker 2 --timeout 7', {'threads': 2, 'native_timeout': 7}),
])
def test_real_native_spellings_aliases_and_units(tool, flags, expected):
    assert expand(tool, {'native_args': flags}) == expected


@pytest.mark.parametrize('tool', sorted(ADAPTERS))
def test_native_entry_is_supported_in_all_target_adapters(tool):
    assert 'native_args' in tool_schema(tool)
    assert expand(tool, {'native_args': []}) == {}


def test_cli_tui_and_form_accept_native_flags_without_renaming():
    parsed = parser().parse_args(['run', 'nmap', '127.0.0.1', '--', '-Pn', '-sV', '-p22'])
    assert parsed.native_args == ['-Pn', '-sV', '-p22']
    assert parser().parse_args(['--socket', '/tmp/private/test.sock', 'run', 'nmap', '127.0.0.1', '--', '-sV']).native_args == ['-sV']
    assert parser().parse_args(['run-source', 'gitleaks', '--source-root', '/tmp', '--', '-snapshot']).path == '-snapshot'
    assert parser().parse_args(['smoke', 'nmap', '127.0.0.1', '--expected', 'service', '--', '-sV']).native_args == ['-sV']
    expected = {'service_detection': True, 'ports': '22'}
    assert WardenApp._parse_command('run nmap 127.0.0.1 -- -Pn -sV -p22')['options'] == expected
    assert WardenApp._parse_command('run nmap 127.0.0.1 -Pn -sV -p22')['options'] == expected
    assert parse_form('nmap', tool_schema('nmap'), {'native_args': '-Pn -sV -p22', 'service_detection': False}) == expected
    assert WardenApp._parse_command('smoke nmap 127.0.0.1 expected=service -- -sV')['expected'] == 'service'
    assert WardenApp._parse_command('monitor-start subfinder lab.invalid interval=60 -- -timeout 7')['options']['native_timeout'] == 7


def test_prefix_flags_alias_expands_and_rejects_dual_input(tmp_path):
    assert expand('ffuf', {'prefix_flags': '-mc 200 -t 2'}) == {'match_codes': '200', 'threads': 2}
    assert expand('ffuf', {'native_args': '', 'prefix_flags': '-mc 200'}) == {'match_codes': '200'}
    assert expand('ffuf', {'native_args': '-t 2', 'prefix_flags': ''}) == {'threads': 2}
    with pytest.raises(Rejected, match='Use Prefix flags or Native flags'):
        expand('ffuf', {'native_args': '-t 2', 'prefix_flags': '-t 3'})
    with pytest.raises(Rejected, match='Use Prefix flags or Native flags'):
        expand_native('ffuf', {'native_args': '-t 2', 'prefix_flags': '-t 3'})
    words = tmp_path / 'words.txt'
    words.write_text('public\n')
    assert parse_form('ffuf', tool_schema('ffuf'),
                      {'wordlist': str(words), 'prefix_flags': '-mc 200 -t 2'}) == {
        'wordlist': str(words), 'match_codes': '200', 'threads': 2}


def test_native_wordlist_satisfies_form_required_input_with_quoted_path(tmp_path):
    words = tmp_path / 'words with spaces.txt'
    words.write_text('public\n')
    values = parse_form('ffuf', tool_schema('ffuf'), {'native_args': f'-w "{words}" -t 2 -timeout 7'})
    assert values == {'wordlist': str(words), 'threads': 2, 'native_timeout': 7}
    assert get('ffuf').build_cmd('http://127.0.0.1', values, 5)


@pytest.mark.parametrize('tool,options', [
    ('nmap', {'native_args': '-sV -oG /tmp/output'}),
    ('nmap', {'native_args': '-sV --script arbitrary'}),
    ('nmap', {'native_args': '-p22 -p443'}),
    ('httpx', {'native_args': '-l /tmp/targets'}),
    ('httpx', {'native_args': '-u https://other.invalid'}),
    ('nmap', {'native_args': ['-sV', 'other.invalid']}),
    ('naabu', {'native_args': '-nmap-cli "nmap --script arbitrary"'}),
    ('ffuf', {'native_args': '-input-cmd "echo arbitrary"'}),
    ('nmap', {'native_args': '-sV', 'service_detection': False}),
    ('nmap', {'native_args': '--host-timeout 1.5s'}),
    ('nmap', {'native_args': '-sV; echo injected'}),
    ('sslscan', {'native_args': '--tls12 --tls13'}),
    ('dnsx', {'native_args': '-retry 0'}),
    ('nmap', {'native_args': ['-sV\n']}),
])
def test_native_input_cannot_override_guards_or_silently_conflict(tool, options):
    with pytest.raises(Rejected):
        expanded = expand(tool, options)
        get(tool).build_cmd('http://127.0.0.1' if tool in {'httpx', 'ffuf', 'sslscan'} else '127.0.0.1', expanded, 5)


def test_native_flags_reach_daemon_validation_and_cannot_bypass_rate_caps():
    async def scenario():
        controller = Controller(Scope(['127.0.0.1/32']), True, rate_cap=5)
        with pytest.raises(Rejected, match='rate'):
            controller._prepare('httpx', 'http://127.0.0.1', {'native_args': '-rl 500'})
        with pytest.raises(Rejected):
            await controller.submit('nmap', '198.51.100.1', {'native_args': '-sV'})
        with pytest.raises(Rejected, match='conflicts'):
            controller._prepare('nmap', '127.0.0.1', {'native_args': '-sV',
                                                      'service_detection': False})
        with pytest.raises(Rejected, match='conflicts'):
            await controller.submit('nmap', '127.0.0.1', {'native_args': '-p22', 'ports': '80'})
        options, command = controller._prepare('nmap', '127.0.0.1', {'native_args': '-Pn -sV -p22'})
        assert options['service_detection'] and 'native_args' not in options and '-sV' in command
        assert not controller.jobs
        await controller.close()
    asyncio.run(scenario())


def test_native_form_saves_effective_options_and_never_launches_by_itself():
    async def scenario():
        app = WardenApp(Path('/unused.sock'))
        with patch('warden.tui.request', side_effect=ConnectionError('fixture')):
            async with app.run_test(size=(110, 40)) as pilot:
                captured = []
                app.push_screen(OptionsDialog('nmap', tool_schema('nmap'), {}), captured.append)
                await pilot.pause()
                app.screen.query_one('#option-native_args', TextArea).load_text('-Pn -sV\n-p22,443 -T3')
                app.screen.query_one('#options-apply', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert captured == [{'service_detection': True, 'ports': '22,443', 'timing': 3}]
                assert not app.selected
    asyncio.run(scenario())


def test_native_argument_payload_bounds():
    assert tokens(['-sV'] * 257) == ['-sV'] * 257
    for invalid in ([123], 'x' * 32769, '"unclosed'):
        with pytest.raises(Rejected):
            tokens(invalid)


def test_unknown_cli_native_flags_pass_through_and_malformed_quotes_are_actionable():
    assert expand_native_options('nmap', {'native_args': '--script arbitrary'})['native_extra'] == ['--script', 'arbitrary']
    assert expand_native('nmap', {'prefix_flags': '', 'native_args': '--script arbitrary'})['native_extra'] == ['--script', 'arbitrary']
    with pytest.raises(Rejected, match='conflicts'):
        expand_native('nmap', {'native_args': '-sV', 'service_detection': False})
    with pytest.raises(SystemExit, match='Native flags:'):
        expand_native_options('nmap', {'native_args': '"unclosed'})
