import asyncio
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from test_tui_selection import ConsoleDaemon, apply_defaults, point_at
from textual.widgets import Button, Checkbox, Input, Select, Static

from warden.adapters import plugins, registry
from warden.adapters.options import OptionMeta, metadata_error
from warden.adapters.spec import SpecAdapter, ToolSpec
from warden.core import Rejected, command_for
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog


def test_every_roster_adapter_has_typed_metadata():
    for name in registry.ADAPTERS:
        assert all(not metadata_error(meta) for meta in tool_schema(name).values()), name
    assert 'sources' in tool_schema('amass')
    assert all('timeout' in tool_schema(name) for name in registry.ADAPTERS if name != 'interactsh-client')
    assert tool_schema('subfinder', 3)['rate'].maximum == 3
    assert tool_schema('ffuf')['wordlist'].required
    assert tool_schema('dmarc-recon')['dmarc_db'].required


def test_default_prefix_flags_cover_every_adapter_and_directory_tools_require_wordlists():
    from warden.adapters.native_args import PINNED, tokens
    from warden.prefix_flags import (DEFAULT_PREFIX_FLAGS, DIRECTORY_BRUTEFORCE_TOOLS,
                                     PINNED_PREFIX_FLAGS, default_prefix_flags,
                                     pinned_prefix_flags)

    assert set(DEFAULT_PREFIX_FLAGS) == set(registry.ADAPTERS)
    assert set(PINNED_PREFIX_FLAGS) == set(registry.ADAPTERS)
    for name in registry.ADAPTERS:
        editable, pinned = default_prefix_flags(name), pinned_prefix_flags(name)
        assert isinstance(editable, str) and isinstance(pinned, str)
        tokens(editable)
        tokens(pinned)
        assert pinned == '', name
    assert default_prefix_flags('ffuf') == '-json -noninteractive' and pinned_prefix_flags('ffuf') == ''
    assert default_prefix_flags('feroxbuster') == '--json --silent --depth 1'
    assert pinned_prefix_flags('feroxbuster') == ''
    assert default_prefix_flags('hakrawler') == '-u' and pinned_prefix_flags('hakrawler') == ''
    assert set(DIRECTORY_BRUTEFORCE_TOOLS) <= set(registry.ADAPTERS)
    for name in DIRECTORY_BRUTEFORCE_TOOLS:
        meta = tool_schema(name)['wordlist']
        assert meta.required and meta.label == 'Wordlist file path (required)'


def test_directory_wordlists_parameter_wordlist_and_nuclei_templates_have_defaults(tmp_path, monkeypatch):
    from warden import inputs
    from warden.prefix_flags import DIRECTORY_BRUTEFORCE_TOOLS

    words = tmp_path / 'big.txt'
    words.write_text('admin\n', encoding='utf-8')
    monkeypatch.setattr(inputs, 'default_wordlist', lambda: '/fallback/common.txt')
    with patch('warden.prefix_flags.DEFAULT_DIRECTORY_WORDLIST', str(words)):
        for tool in sorted(DIRECTORY_BRUTEFORCE_TOOLS):
            assert inputs.default_input(tool, 'wordlist') == str(words), tool
    with patch('warden.prefix_flags.DEFAULT_DIRECTORY_WORDLIST', str(tmp_path / 'missing')):
        for tool in sorted(DIRECTORY_BRUTEFORCE_TOOLS):
            assert inputs.default_input(tool, 'wordlist') == '/fallback/common.txt', tool

    params = tmp_path / 'params.txt'
    params.write_text('q\n', encoding='utf-8')
    monkeypatch.setattr(inputs, 'DEFAULT_PARAMETER_WORDLIST', str(params))
    assert inputs.default_input('x8', 'wordlist') == str(params)
    monkeypatch.setattr(inputs, 'DEFAULT_PARAMETER_WORDLIST', str(tmp_path / 'missing-params'))
    assert inputs.default_input('x8', 'wordlist') is None

    root = tmp_path / 'nuclei'
    curated = root / 'http' / 'exposures'
    curated.mkdir(parents=True)
    with patch('warden.environment.nuclei_templates_dir', return_value=root), \
         patch('warden.environment.nuclei_default_templates', return_value=str(curated)):
        assert inputs.default_input('nuclei', 'templates') == str(curated)
        assert inputs.supply_defaults('nuclei', {})['templates'] == str(curated)
    with patch('warden.environment.nuclei_templates_dir', return_value=root), \
         patch('warden.environment.nuclei_default_templates', return_value=''):
        assert inputs.default_input('nuclei', 'templates') == str(root)


def test_dmarc_recon_requires_its_db_path(tmp_path):
    db = tmp_path / 'reverse.sqlite'
    db.write_text('')
    schema = tool_schema('dmarc-recon')
    with pytest.raises(Rejected):
        parse_form('dmarc-recon', schema, {})
    assert parse_form('dmarc-recon', schema, {'dmarc_db': str(db)})['dmarc_db'] == str(db.resolve())


def test_forms_validate_dependencies_files_and_types(tmp_path):
    words = tmp_path / 'words'
    words.write_text('nest\nchild\n')
    schema = tool_schema('ffuf', 5)
    options = parse_form('ffuf', schema, {'wordlist': str(words), 'rate': '3',
                         'recursion': True, 'recursion_depth': '2', 'recursion_strategy': 'default'})
    assert options['rate'] == 3 and options['recursion_depth'] == 2
    argv = command_for('ffuf', 'http://127.0.0.1:8000/', options, 5)
    assert argv[argv.index('-recursion-depth') + 1] == '2'
    assert '-recursion' in argv and '-recursion-strategy' in argv
    for invalid in ({'rate': '0'}, {'rate': True}, {'rate': '6'}, {'threads': 'abc'},
                    {'recursion_depth': '2'}, {'wordlist': '/missing/file'}, {'bad': 'flag'},
                    {'recursion': True, 'recursion_depth': '6'}):
        with pytest.raises(Rejected):
            parse_form('ffuf', schema, {'wordlist': str(words), **invalid})
    assert parse_form('ffuf', schema, {'wordlist': str(words), 'verb': 'POST'})['verb'] == 'POST'
    assert parse_form('nuclei', tool_schema('nuclei'), {'templates': str(words)})['templates'] == str(words)


def test_reviewed_native_flags_are_honored_and_bounded():
    argv = registry.get('nmap').build_cmd('127.0.0.1', {'ports': '80,443', 'scan_type': 'syn', 'timing': 3}, 5)
    assert '-sS' in argv and '-sT' not in argv and '-T3' in argv
    with pytest.raises(Rejected):
        registry.get('nmap').build_cmd('127.0.0.1', {'timing': 5}, 5)
    argv = command_for('katana', 'http://127.0.0.1/', {'depth': 2, 'js_crawl': True}, 5)
    assert argv[argv.index('-d') + 1] == '2' and '-jc' in argv
    assert WardenApp._parse_command('run ffuf https://lab.invalid recursion=true recursion_depth=2')['options'] == {
        'recursion': True, 'recursion_depth': 2}


def test_plugin_custom_options_have_forms_and_server_validation():
    spec = ToolSpec('custom', 'custom', lambda t, o, cap: ['custom', str(o['depth_limit'])], lambda line: None,
                    options=frozenset({'depth_limit'}))
    assert 'metadata' in plugins.rejection(spec, set())
    spec = replace(spec, option_meta={'depth_limit': OptionMeta('int', 'Custom depth', maximum=8, required=True)})
    assert not plugins.rejection(spec, set())
    adapter = SpecAdapter(spec)
    with patch.dict(registry.ADAPTERS, custom=adapter):
        schema = tool_schema('custom')
        assert parse_form('custom', schema, {'depth_limit': '4'}) == {'depth_limit': 4}
    assert adapter.build_cmd('lab.invalid', {'depth_limit': 4}, 5) == ['custom', '4']
    for options in ({}, {'depth_limit': 9}, {'depth_limit': True}):
        with pytest.raises(Rejected):
            adapter.build_cmd('lab.invalid', options, 5)


def test_popup_cancel_apply_edit_launch_and_workspace_reset():
    async def scenario():
        daemon = ConsoleDaemon()
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/a.sock'), {'a': Path('/a.sock'), 'b': Path('/b.sock')})
            async with app.run_test(size=(110, 32)) as pilot:
                point_at(app, 'subfinder')
                await pilot.press('space')
                assert isinstance(app.screen, OptionsDialog) and not app.selected
                await pilot.press('escape')
                assert not app.selected and not daemon.launches
                await pilot.press('space')
                app.screen.query_one('#option-rate', Input).value = '99'
                app.screen.query_one('#options-apply', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert isinstance(app.screen, OptionsDialog)
                assert 'Invalid' in str(app.screen.query_one('#options-error', Static).render())
                app.screen.query_one('#option-rate', Input).value = '2'
                await apply_defaults(app, pilot)
                assert app.selected == {'subfinder'} and app.selected_options['subfinder'] == {'rate': 2}
                await pilot.press('e')
                assert isinstance(app.screen, OptionsDialog)
                assert app.screen.query_one('#option-rate', Input).value == '2'
                app.screen.query_one('#option-rate', Input).value = '3'
                await apply_defaults(app, pilot)
                point_at(app, 'amass')
                await pilot.press('space')
                await apply_defaults(app, pilot)
                assert not isinstance(app.screen, OptionsDialog)
                app._target_set('lab.invalid')
                await pilot.press('r')
                await app.workers.wait_for_complete()
                assert next(call for call in daemon.launches if call['tool'] == 'subfinder')['options'] == {'rate': 3}
                assert next(call for call in daemon.launches if call['tool'] == 'amass')['options'] == {}
                await pilot.press('p')
                await app.workers.wait_for_complete()
                assert app.profile == 'b' and not app.selected_options and not app.target
    asyncio.run(scenario())


def test_ffuf_popup_displays_recursion_and_accepts_wordlist(tmp_path):
    async def scenario():
        daemon = ConsoleDaemon()
        words = tmp_path / 'words'
        words.write_text('test\n')
        with patch('warden.tui.request', side_effect=daemon.request):
            app = WardenApp(Path('/unused.sock'))
            async with app.run_test(size=(80, 24)) as pilot:
                point_at(app, 'ffuf')
                await pilot.press('space')
                assert isinstance(app.screen, OptionsDialog) and not app.selected
                app.screen.query_one('#option-wordlist', Input).value = str(words)
                app.screen.query_one('#option-recursion', Checkbox).value = True
                app.screen.query_one('#option-recursion_depth', Input).value = '2'
                app.screen.query_one('#option-recursion_strategy', Select).value = 'greedy'
                await apply_defaults(app, pilot)
                assert app.selected == {'ffuf'}
                assert app.selected_options['ffuf']['recursion'] is True
                assert app.selected_options['ffuf']['wordlist'] == str(words)
                assert not daemon.launches
    asyncio.run(scenario())
