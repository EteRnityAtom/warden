import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest
from textual.widgets import Button, Input, TextArea

from warden.adapters.native_args import expand
from warden.adapters.native_options import NATIVE_OPTIONS, validate
from warden.adapters.registry import get
from warden.core import Rejected
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog


@pytest.mark.parametrize('text', ['-mc 200 -fs 0', '-mc 200,-fs 0', '-mc 200, -fs 0',
                                '-mc200,-fs0', '-mc=200,-fs=0', '-mc 200\n-fs 0'])
def test_exact_screenshot_and_equivalent_forms(text):
    assert expand('ffuf', {'native_args': text}) == {'match_codes': '200', 'filter_size': '0'}


@pytest.mark.parametrize('text', ['-t 11, -mc 200-299,301', '-t11, -mc200-299,301',
                                '-t=11, --mc=200-299,301', '-t 11,-mc 200-299,301',
                                '-t 11\n,\n-mc 200-299,301'])
def test_thread_count_followed_by_comma_and_status_range(text, tmp_path):
    words = tmp_path / 'words'
    words.write_text('public\n')
    values = parse_form('ffuf', tool_schema('ffuf'), {'native_args': text, 'wordlist': str(words)})
    assert values['threads'] == 11
    assert values['match_codes'] == '200-299,301'
    command = get('ffuf').build_cmd('http://127.0.0.1', values, 5)
    assert command[command.index('-t') + 1] == '1'
    assert command[command.index('-mc') + 1] == '200-299,301'


@pytest.mark.parametrize('tool,text,expected', [
    ('httpx', '-t 11, -timeout 5,', {'threads': 11, 'native_timeout': 5}),
    ('nmap', '-T 3, --max-rate 5,', {'timing': 3, 'packet_rate': 5}),
    ('rustscan', '--timeout 2000, --scan-order serial,', {'native_timeout_ms': 2000, 'scan_order': 'serial'}),
    ('dnsx', '-timeout 2s, -retry 1,', {'native_timeout': 2, 'retries': 1}),
    ('sqlmap', '--threads 2, --delay 0,', {'threads': 2, 'delay_seconds': 0}),
    ('gau', '--from 202601, --to 202611,', {'from_date': '202601', 'to_date': '202611'}),
    ('ffuf', '-fmode and, -mt >10, -p 0.1-0.2,', {'filter_mode': 'and', 'match_time': '>10', 'request_delay': '0.1-0.2'}),
    ('subfinder', '-s crtsh,-timeout 5,', {'sources': 'crtsh', 'native_timeout': 5}),
    ('ffuf', '-e php,-t 11,', {'extensions': 'php', 'threads': 11}),
    ('sqlmap', '-p q,--threads 2,', {'parameters': 'q', 'threads': 2}),
    ('httpx', '-proxy http://127.0.0.1:8080, -t 11,', {'proxy': 'http://127.0.0.1:8080', 'threads': 11}),
    ('masscan', '-e eth0, --rate 5,', {'interface': 'eth0', 'rate': 5}),
])
def test_scalar_separators_cover_native_types_across_tools(tool, text, expected):
    assert expand(tool, {'native_args': text}) == expected


def test_trailing_commas_remain_literal_for_text_and_paths(tmp_path):
    words = tmp_path / 'wordlist,'
    words.write_text('public\n')
    values = parse_form('ffuf', tool_schema('ffuf'), {'native_args': f'-w "{words}" -fr "message," -mr ","'})
    assert values['wordlist'] == str(words)
    assert values['filter_regex'] == 'message,'
    assert values['match_regex'] == ','


def test_whatweb_form_native_concurrency_and_shared_rate_agree_with_controller():
    from warden.core import Controller, Scope

    values = parse_form('whatweb', tool_schema('whatweb', rate_cap=5),
                        {'native_args': '--max-threads 11, --open-timeout 2,', 'rate': '2'})
    assert values['threads'] == 11 and values['rate'] == 2
    with patch('warden.routing.wrapper_path', return_value='/usr/bin/proxychains4'):
        controller = Controller(Scope(['example.com']), True, rate_cap=5)
        effective, command = controller._prepare('whatweb', 'https://example.com', values)
    assert effective['rate'] == 2
    assert '--max-threads=11' in command and '--aggression=3' in command
    # A page that cannot be opened must stay distinguishable from a page with no
    # fingerprints; --no-errors erases the only line that says which happened.
    assert '--no-errors' not in command
    with pytest.raises(Rejected):
        parse_form('whatweb', tool_schema('whatweb', rate_cap=5), {'rate': '6'})


def test_masscan_wait_is_bounded_native_and_replaces_the_default():
    default = get('masscan').build_cmd('127.0.0.1', {}, 5)
    assert default[default.index('--wait') + 1] == '10'
    command = get('masscan').build_cmd('127.0.0.1', {'native_args': '--rate 5, --wait 2,'}, 5)
    assert command.count('--wait') == 1
    assert command[command.index('--wait') + 1] == '2'
    for value in ('forever', '-1', '301'):
        with pytest.raises(Rejected):
            expand('masscan', {'native_args': ['--wait', value]})


@pytest.mark.parametrize('text', ['-t 11,, -mc200', '-timeout 2s,,', '-t , -mc200', '-t 1,2 -mc200'])
def test_scalar_separator_recovery_does_not_hide_malformed_values(text):
    with pytest.raises(Rejected):
        expand('ffuf', {'native_args': text})


@pytest.mark.parametrize('tool,text,expected', [
    ('ffuf', '-mc200 201,-fs0 1 -fw0', {'match_codes': '200,201', 'filter_size': '0,1', 'filter_words': '0'}),
    ('httpx', '-mc 200,201,-timeout10 -fc 404', {'match_codes': '200,201', 'native_timeout': 10, 'filter_codes': '404'}),
    ('dirsearch', '--include-status 200,301,--exclude-status 404', {'match_codes': '200,301', 'filter_codes': '404'}),
    ('feroxbuster', '--filter-size 0 12 --filter-words 0', {'filter_size': '0,12', 'filter_words': '0'}),
    ('wfuzz', '--sc 200-204,--hh 0', {'match_codes': '200-204', 'filter_size': '0'}),
    ('gobuster', '--exclude-length 0 1 --timeout 2s', {'filter_size': '0,1', 'native_timeout': 2}),
    ('nmap', '-Pn,-sV -p22 443,--max-rate 50', {'service_detection': True, 'ports': '22,443', 'packet_rate': 50}),
    ('cero', '-p443,8443,-t5', {'ports': '443,8443', 'native_timeout': 5}),
    ('subfinder', '-timeout10,-recursive', {'native_timeout': 10, 'recursive_sources': True}),
    ('katana', '-s breadth-first,-d3 -timeout5', {'crawl_strategy': 'breadth-first', 'depth': 3, 'native_timeout': 5}),
    ('naabu', '-sV,-p22 -rate50,-retries0', {'service_detection': True, 'service_versions': True, 'ports': '22', 'packet_rate': 50, 'retries': 0}),
    ('sslscan', '--timeout=3,--tls12', {'native_timeout': 3, 'tls_version': 'tls12'}),
    ('sslyze', '--tlsv1_2,--certinfo,--slow_connection', {'tls12': True, 'certificate_info': True, 'slow_connection': True}),
])
def test_shared_parser_handles_multiple_tools(tool, text, expected):
    assert expand(tool, {'native_args': text}) == expected


@pytest.mark.parametrize('text', ['--subs , -mc 200', '--subs , --mc 200', '-subs , -mc200',
                                '--subs, -mc 200', '--subs\n,\n--mc=200'])
def test_gau_reported_standalone_separator_and_dash_forms(text):
    # Match the screenshot through the same form path, not just the lexer.
    values = parse_form('gau', tool_schema('gau'), {'native_args': text})
    assert values == {'include_subdomains': True, 'match_codes': '200'}
    command = get('gau').build_cmd('example.com', values, 5)
    assert '--subs' in command and command[command.index('--mc') + 1] == '200'
    assert ',' not in command and '-mc' not in command


@pytest.mark.parametrize('tool,text,expected', [
    ('ffuf', '--mc 200 , --fs 0', {'match_codes': '200', 'filter_size': '0'}),
    ('httpx', '--title , --mc200', {'title': True, 'match_codes': '200'}),
    ('nmap', '-Pn , -sV , -p22', {'service_detection': True, 'ports': '22'}),
    ('sslyze', '-slow_connection , -certinfo', {'slow_connection': True, 'certificate_info': True}),
    ('sslscan', '-tls12 , -timeout=3', {'tls_version': 'tls12', 'native_timeout': 3}),
    ('gau', '--mc 200 , 201 , --fc 404', {'match_codes': '200,201', 'filter_codes': '404'}),
    ('ffuf', '-fr "," , -mc200', {'filter_regex': ',', 'match_codes': '200'}),
])
def test_standalone_separators_are_shared_and_literal_values_stay_intact(tool, text, expected):
    assert expand(tool, {'native_args': text}) == expected


def test_comma_is_not_skipped_when_an_actual_value_is_missing():
    with pytest.raises(Rejected):
        expand('gau', {'native_args': '--subs --mc , --fc 404'})


def test_gau_screenshot_saves_selection_but_does_not_start_a_job():
    async def scenario():
        app = WardenApp(Path('/unused.sock'))
        with patch('warden.tui.request', side_effect=ConnectionError('fixture')):
            async with app.run_test(size=(125, 45)) as pilot:
                app.selected.add('dirsearch')
                app._configure_tool('gau')
                await pilot.pause()
                app.screen.query_one('#option-native_args', TextArea).load_text('--subs , -mc 200')
                app.screen.query_one('#options-apply', Button).press()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.selected == {'dirsearch', 'gau'}
                assert app.selected_options['gau'] == {'include_subdomains': True, 'match_codes': '200'}
                assert not app._latest_jobs
    asyncio.run(scenario())


@pytest.mark.parametrize('tool,key,rule', [(tool, key, rule) for tool, rules in NATIVE_OPTIONS.items()
                                        for key, rule in rules.items() if rule.grammar == 'counts'])
def test_zero_is_a_valid_count_for_every_filter_adapter(tool, key, rule, tmp_path):
    words = tmp_path / 'words'
    words.write_text('public\n')
    options = expand(tool, {'native_args': [rule.flag, '0']})
    assert options == {key: '0'}
    command = get(tool).build_cmd('http://127.0.0.1', {**options, 'wordlist': str(words)}, 5)
    assert rule.flag in command and '0' in command


def test_regexes_and_quoted_paths_are_not_comma_normalized(tmp_path):
    words = tmp_path / 'words,-fs 0.txt'
    words.write_text('public\n')
    text = f'-w "{words}" -fr "error message,-fs0" -mr "content with spaces" -fmode and -p0.01-0.02 -mt ">10"'
    values = parse_form('ffuf', tool_schema('ffuf'), {'native_args': text})
    assert values['wordlist'] == str(words)
    assert values['filter_regex'] == 'error message,-fs0'
    assert values['match_regex'] == 'content with spaces'
    command = get('ffuf').build_cmd('http://127.0.0.1', values, 5)
    assert 'error message,-fs0' in command


@pytest.mark.parametrize('text', ['-mc200,,201 -fs0', '-mc -fs0', '-fs0,-input-cmd arbitrary',
                                '-fr "unterminated', '--not-a-real-flag 0'])
def test_malformed_values_and_unmanaged_flags_still_fail(text):
    with pytest.raises(Rejected):
        values = expand('ffuf', {'native_args': text})
        get('ffuf').build_cmd('http://127.0.0.1', values, 5)


def test_ffuf_ignores_native_wordlist_and_thread_overrides():
    values = expand('ffuf', {'native_args': '-t1,-w /missing'})
    command = get('ffuf').build_cmd('http://127.0.0.1', values, 5)
    assert command[command.index('-t') + 1] == '1'
    assert command[command.index('-w') + 1].endswith('quick-hits.txt')


@pytest.mark.parametrize('options', [{'request_delay': '2-1'}, {'request_delay': '61'},
                                    {'request_delay': '-1'}, {'match_time': '10'}, {'filter_time': '>3000001'}])
def test_new_ffuf_numeric_controls_are_bounded(options):
    with pytest.raises(Rejected):
        validate('ffuf', options)


def test_editor_keeps_native_draft_and_allows_editing_existing_native_values(tmp_path):
    words = tmp_path / 'words'
    words.write_text('public\n')
    async def scenario():
        app = WardenApp(Path('/unused.sock'))
        with patch('warden.tui.request', side_effect=ConnectionError('fixture')):
            async with app.run_test(size=(110, 45)) as pilot:
                app._configure_tool('ffuf')
                await pilot.pause()
                editor = app.screen.query_one('#option-native_args', TextArea)
                editor.load_text('-mc 200,-fs 0\n-fr "not wanted"')
                app.screen.query_one('#option-wordlist', Input).value = str(words)
                app.screen.query_one('#options-apply', Button).press()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.selected_options['ffuf']['filter_size'] == '0'
                app._configure_tool('ffuf')
                await pilot.pause()
                assert isinstance(app.screen, OptionsDialog)
                editor = app.screen.query_one('#option-native_args', TextArea)
                assert '-mc 200,-fs 0' in editor.text
                assert app.screen.query_one('#option-match_codes', Input).value == ''
                editor.load_text('-mc 201 -fs 0\n-t2')
                editor.focus()
                await pilot.press('enter')
                assert isinstance(app.screen, OptionsDialog)  # Enter edits; it never launches.
                await pilot.press('ctrl+enter')
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert app.selected_options['ffuf']['match_codes'] == '201'
                assert app.selected_options['ffuf']['threads'] == 2
                assert 'native_args' not in app.selected_options['ffuf']
                app._switch_to_profile(app.profile)
                assert not app.native_drafts
    asyncio.run(scenario())
