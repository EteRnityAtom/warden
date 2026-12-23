import asyncio
import re
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from test_tui_selection import ConsoleDaemon, apply_defaults, point_at
from textual.widgets import Input, Static

from warden.adapters import registry
from warden.adapters.native_options import NATIVE_OPTIONS, apply
from warden.cli import main, native_option_values, parser
from warden.core import Rejected, command_for
from warden.native_catalog import describe, inventory
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp
from warden.tui_dialogs import NativeHelpDialog, OptionsDialog


@pytest.mark.parametrize('tool', sorted(NATIVE_OPTIONS))
def test_every_native_binding_is_in_that_tools_captured_native_help(tool):
    # Compare mappings to independent native subprocess evidence, not a second
    # copy of the argv builder. Missing/broken tools cannot silently pass this.
    record = inventory()['tools'][tool]
    assert record['state'] == 'help-captured'
    for rule in NATIVE_OPTIONS[tool].values():
        flags = rule.flags()
        for flag in flags:
            expanded = {row['flag'] for row in record['flags']}
            assert flag in expanded or re.search(r'(?<![\w-])' + re.escape(flag) + r'(?![\w-])', record['help']), (tool, flag)


def test_masscan_wait_has_independent_native_config_echo_evidence():
    record = inventory()['tools']['masscan']
    runs = [run for run in record['runs'] if '--wait' in run['argv'] and '--echo-all' in run['argv']]
    assert runs and runs[0]['returncode'] == 0 and not runs[0]['timed_out']
    assert runs[0]['argv'][runs[0]['argv'].index('--wait') + 1] == '2'
    # Upstream accepts --wait but omits it from its configuration dump.
    # A real successful config parse is independent of Warden's flag table.
    assert '# TARGET SELECTION' in record['help']


def test_sqlmap_high_value_controls_compile_and_technique_is_validated():
    command = apply('sqlmap', ['sqlmap', '-u', 'http://127.0.0.1/', '--batch',
                                '--level', '1', '--risk', '1', '--smart'],
                    {'level': 5, 'risk': 3, 'random_agent': True, 'dbms': 'mysql',
                     'technique': 'BEU'})
    assert command.count('--level') == 1 and command[command.index('--level') + 1] == '5'
    assert command.count('--risk') == 1 and command[command.index('--risk') + 1] == '3'
    assert '--random-agent' in command and '--dbms' in command
    assert command[command.index('--technique') + 1] == 'BEU'
    with pytest.raises(Rejected, match='technique'):
        apply('sqlmap', ['sqlmap', '-u', 'http://127.0.0.1/'], {'technique': 'BX'})
    assert apply('dalfox', ['dalfox', 'url', 'http://127.0.0.1/'],
                 {'deep_domxss': True, 'waf_evasion': True}).count('--deep-domxss') == 1


def test_go_flags_precede_positional_target_and_defaults_are_replaced():
    command = registry.get('cero').build_cmd('127.0.0.1', {'threads': 2, 'ports': '443,8443', 'native_timeout': 7}, 5)
    assert command == ['cero', '-c', '2', '-p', '443,8443', '-t', '7', '-d', '127.0.0.1']
    command = registry.get('hakrawler').build_cmd('http://127.0.0.1/', {'threads': 2, 'depth': 3}, 5)
    assert command.count('-u') == 1
    assert command.count('-d') == command.count('-t') == 1
    # The maintained build has -u (unique URLs only); -i and -dr do not exist.
    assert command[command.index('-d') + 1] == '3'
    assert '-u' in command and '-i' not in command and '-dr' not in command
    command = registry.get('gospider').build_cmd('http://127.0.0.1/', {'threads': 3, 'depth': 2}, 5)
    assert command[command.index('-t') + 1] == '3'
    assert command[command.index('-c') + 1] == '3'
    assert command[command.index('-d') + 1] == '2' and '--no-redirect' in command
    command = command_for('subfinder', 'lab.invalid', {'sources': 'crtsh,github', 'native_timeout': 8}, 5)
    assert '-all' not in command and command.count('-timeout') == 1
    assert command[command.index('-s') + 1] == 'crtsh,github'
    command = command_for('gau', 'lab.invalid', {'native_timeout': 12}, 5)
    assert command.count('--timeout') == 1 and command[command.index('--timeout') + 1] == '12'
    assert command[command.index('--threads') + 1] == '100'


def test_units_repeat_values_and_conflicting_native_defaults(tmp_path):
    command = apply('nmap', ['nmap', '-sT', '127.0.0.1'], {'scan_delay_ms': 100, 'native_host_timeout': 30})
    assert '100ms' in command and '30s' in command
    command = command_for('naabu', '127.0.0.1', {'native_timeout_ms': 1200}, 5)
    assert '1200ms' in command
    command = apply('feroxbuster', ['feroxbuster', '-u', 'http://127.0.0.1/'],
                    {'extensions': 'php,js', 'match_codes': '200-202'})
    assert command.count('--extensions') == 2 and command.count('--status-codes') == 3
    command = apply('gobuster', ['gobuster', 'dir', '-u', 'http://127.0.0.1/'], {'match_codes': '200'})
    assert command[command.index('--status-codes-blacklist') + 1] == ''
    command = command_for('dnsx', 'lab.invalid', {'record_types': 'a,aaaa,mx'}, 5)
    assert all(flag in command for flag in ['-a', '-aaaa', '-mx', '-j'])


@pytest.mark.parametrize('tool,options', [
    ('gau', {'from_date': '202613'}), ('gau', {'from_date': '202612', 'to_date': '202601'}),
    ('subfinder', {'sources': '/tmp/targets'}), ('httpx', {'match_codes': '99'}),
    ('ffuf', {'filter_size': '2-1'}), ('ffuf', {'extensions': '../../outside'}),
    ('tlsx', {'min_tls_version': 'tls13', 'max_tls_version': 'tls12'}),
    ('sqlmap', {'threads': 11}), ('subzy', {'threads': True}),
    ('naabu', {'native_timeout_ms': 0}),
    ('dirsearch', {'minimum_response_size': 100, 'maximum_response_size': 1}),
    ('feroxbuster', {'filter_size': '1-10000000'}),
    ('feroxbuster', {'match_codes': '200', 'filter_codes': '404'}),
    ('gobuster', {'match_codes': '200', 'filter_codes': '404'}),
])
def test_invalid_native_controls_rejected_before_execution(tool, options):
    with pytest.raises(Rejected):
        apply(tool, [tool], options)


def test_nmap_packet_rate_has_no_warden_ceiling():
    command = apply('nmap', ['nmap', '-sT', '127.0.0.1'], {'packet_rate': 100001})
    assert command[command.index('--max-rate') + 1] == '100001'


def test_status_code_ranges_have_no_warden_count_ceiling():
    command = apply('feroxbuster', ['feroxbuster', '-u', 'http://127.0.0.1/'],
                    {'match_codes': '100-599'})
    assert command.count('--status-codes') == 500
    command = apply('httpx', ['httpx', '-u', 'http://127.0.0.1'], {'match_codes': '100-599'})
    assert command[command.index('-mc') + 1].count(',') == 499


def test_unsupported_flags_stay_rejected_and_inspector_is_honest():
    with pytest.raises(Rejected):
        registry.get('sqlmap').build_cmd('http://127.0.0.1/?q=1', {'os_shell': True}, 5)
    with pytest.raises(Rejected):
        command_for('ffuf', 'http://127.0.0.1/', {'from_date': 3}, 5)
    assert 'without configurable flags' in describe('kxss')
    assert 'native mode permits launch' in describe('smuggler')
    assert 'NOT EXPOSED' in describe('nmap')
    assert inventory()['tools']['ctfr']['controls']['timeout'].startswith('Warden')


def test_monitor_start_exposes_the_generated_per_tool_options():
    args = parser().parse_args([
        'monitor-start', 'httpx', 'https://lab.test',
        '--native-timeout', '12', '--body-hash',
    ])
    assert native_option_values(args) == {'body_hash': True, 'native_timeout': 12}


def test_monitor_start_cli_sends_generated_per_tool_options(monkeypatch):
    sent = {}

    async def fake_request(_socket, payload):
        sent.update(payload)
        return {'ok': True, 'result': {}}

    monkeypatch.setattr('warden.cli.request', fake_request)
    monkeypatch.setattr(sys, 'argv', [
        'warden', 'monitor-start', 'httpx', 'https://lab.test',
        '--native-timeout', '12', '--body-hash',
    ])
    main()
    assert sent['cmd'] == 'monitor-start'
    assert sent['options']['native_timeout'] == 12
    assert sent['options']['body_hash'] is True


def test_cli_tui_and_form_use_same_native_values():
    assert parser().parse_args(['run', 'dirsearch', 'http://127.0.0.1/', '--force-extensions']).force_extensions
    args = parser().parse_args(['run', 'httpx', 'http://127.0.0.1/', '--native-timeout', '12', '--title', '--match-codes', '200,302'])
    assert args.native_timeout == 12 and args.title
    values = {'native_timeout': '12', 'title': True, 'match_codes': '200,302'}
    form = parse_form('httpx', tool_schema('httpx'), values)
    data = WardenApp._parse_command('run httpx http://127.0.0.1/ native_timeout=12 title=true match_codes=200,302')
    assert form == data['options'] == {'native_timeout': 12, 'title': True, 'match_codes': '200,302'}
    assert WardenApp._parse_command('smoke httpx http://127.0.0.1/ native_timeout=12')['options']['native_timeout'] == 12
    assert WardenApp._parse_command('monitor-start subfinder lab.invalid max_time=2')['options']['max_time'] == 2


def test_native_help_popup_search_does_not_select_or_launch_and_preserves_form():
    async def scenario():
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(80, 24)) as pilot:
                point_at(app, 'httpx')
                await pilot.press('space')
                assert isinstance(app.screen, OptionsDialog)
                app.screen.query_one('#option-native_timeout', Input).value = '12'
                await pilot.press('f2')
                assert isinstance(app.screen, NativeHelpDialog)
                app.screen.query_one('#native-help-search', Input).value = '-timeout'
                await pilot.pause()
                assert '-timeout' in str(app.screen.query_one('#native-help-content', Static).render())
                await pilot.press('escape')
                assert isinstance(app.screen, OptionsDialog)
                assert app.screen.query_one('#option-native_timeout', Input).value == '12'
                await apply_defaults(app, pilot)
                assert app.selected_options['httpx'] == {'native_timeout': 12}
                assert not daemon.launches
                point_at(app, 'smuggler')
                await pilot.press('f2')
                assert isinstance(app.screen, NativeHelpDialog) and not daemon.launches
                await pilot.press('escape')
    asyncio.run(scenario())
