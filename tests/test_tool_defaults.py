import json
import os
import stat

import pytest

from warden.core import Rejected
from warden.tool_defaults import ToolDefaultStore


def test_saved_tool_defaults_round_trip_and_remove(tmp_path):
    root = tmp_path / 'defaults'
    store = ToolDefaultStore(root)
    assert store.get('sqlmap') == {}
    saved = store.save('sqlmap', {'level': 5, 'risk': 3, 'random_agent': True})
    assert saved['options']['level'] == 5
    assert store.get('sqlmap')['risk'] == 3
    assert store.list() == [{'tool': 'sqlmap', 'options': {'level': 5, 'risk': 3, 'random_agent': True}, 'error': None}]
    info = (root / 'sqlmap.json').stat()
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_uid == os.getuid()
    assert store.remove('sqlmap') == {'tool': 'sqlmap', 'removed': True}
    assert store.get('sqlmap') == {}


def _saved_ffuf(monkeypatch, tmp_path):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    from warden.tool_defaults import ToolDefaultStore

    wordlist = tmp_path / 'words.txt'
    wordlist.write_text('admin\nlogin\n')
    ToolDefaultStore().save('ffuf', {'wordlist': str(wordlist), 'rate': 100, 'threads': 40})
    return str(wordlist)


def test_saved_defaults_fill_missing_options_and_explicit_values_win(monkeypatch, tmp_path):
    from warden.tool_defaults import apply_defaults

    wordlist = _saved_ffuf(monkeypatch, tmp_path)
    assert apply_defaults('ffuf', {}) == {'wordlist': wordlist, 'rate': 100, 'threads': 40}
    merged = apply_defaults('ffuf', {'rate': 25})
    assert merged == {'wordlist': wordlist, 'rate': 25, 'threads': 40}
    # An empty form field means "not supplied", not "unset the saved default".
    assert apply_defaults('ffuf', {'rate': '', 'threads': None})['rate'] == 100
    # A tool without saved defaults keeps exactly the supplied options.
    assert apply_defaults('not-a-tool', {'rate': 2}) == {'rate': 2}


def test_explicit_native_flags_replace_the_saved_control(monkeypatch, tmp_path):
    from warden.tool_defaults import apply_defaults

    wordlist = _saved_ffuf(monkeypatch, tmp_path)
    merged = apply_defaults('ffuf', {'native_args': '-w /tmp/other.txt -t 8'})
    # -w/-t belong to the operator this run, so the saved values step aside
    # instead of failing as a native-flag conflict.
    assert 'wordlist' not in merged and 'threads' not in merged
    assert merged['native_args'] == '-w /tmp/other.txt -t 8'
    assert merged['rate'] == 100
    assert apply_defaults('ffuf', {})['wordlist'] == wordlist


def test_workflow_node_with_empty_options_inherits_its_saved_defaults(monkeypatch, tmp_path):
    from warden.pipelines import with_tool_defaults

    wordlist = _saved_ffuf(monkeypatch, tmp_path)
    spec = {'nodes': [{'tool': 'ffuf', 'target': 'https://lab.test', 'options': {}},
                      {'tool': 'dirsearch', 'target': 'https://lab.test', 'options': {'rate': 4}},
                      {'tool': 'url-triage', 'options': {}}]}
    merged = with_tool_defaults(spec)
    # A stage that repeats nothing from the preset still launches fully formed.
    assert merged['nodes'][0]['options'] == {'wordlist': wordlist, 'rate': 100, 'threads': 40}
    # A tool with no saved defaults keeps exactly the options the preset gave it,
    # and url-triage (which has no tool options) is left untouched.
    assert merged['nodes'][1]['options'] == {'rate': 4}
    assert merged['nodes'][2]['options'] == {}


def test_saved_rate_is_dropped_above_a_metered_daemon_cap(monkeypatch, tmp_path):
    from warden.core import Controller, Scope
    from warden.tool_defaults import apply_defaults, launch_rate_cap

    wordlist = _saved_ffuf(monkeypatch, tmp_path)
    native = Controller(Scope(['lab.test']), True, native_mode=True)
    assert launch_rate_cap(native, 'ffuf', {}) is None
    assert apply_defaults('ffuf', {}, native)['rate'] == 100

    # Unlimited metered caps impose no ceiling on a saved rate either.
    unlimited = Controller(Scope(['lab.test']), True, native_mode=True, meter_http=True,
                          rate_cap=0, host_rate_cap=0)
    assert launch_rate_cap(unlimited, 'ffuf', {}) is None
    assert apply_defaults('ffuf', {}, unlimited)['rate'] == 100

    # Native mode with --meter-http schedules on the configured caps, so the
    # saved 100 rps could never be admitted; it must not fail every launch.
    metered = Controller(Scope(['lab.test']), True, native_mode=True, meter_http=True,
                         rate_cap=5, host_rate_cap=5)
    assert launch_rate_cap(metered, 'ffuf', {}) == 5
    merged = apply_defaults('ffuf', {}, metered)
    assert 'rate' not in merged and merged['threads'] == 40 and merged['wordlist'] == wordlist
    # The operator's own rate is never removed.
    assert apply_defaults('ffuf', {'rate': 3}, metered)['rate'] == 3


def test_daemon_readiness_merges_saved_defaults_so_the_tool_deck_is_not_blocked(monkeypatch, tmp_path):
    import asyncio
    from unittest.mock import patch

    from warden.daemon import request, serve

    _saved_ffuf(monkeypatch, tmp_path)

    async def scenario():
        tmp_path.chmod(0o700)
        socket = tmp_path / 'daemon.sock'
        server = asyncio.create_task(serve(socket, None, True, 3, 5, native_mode=True,
                                           enforce_scope=False))
        try:
            for _ in range(150):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(.02)
            assert not server.done(), 'daemon failed before opening its socket'
            from warden import inputs as warden_inputs

            real_default = warden_inputs.default_input
            with patch('warden.planning.shutil.which',
                       side_effect=lambda name: '/fixture/ffuf' if name == 'ffuf' else None), \
                 patch('warden.inputs.default_input',
                       side_effect=lambda tool, key: None if tool == 'ffuf' else real_default(tool, key)):
                saved = await request(socket, {'cmd': 'readiness', 'tool': 'ffuf'})
                ToolDefaultStore().remove('ffuf')
                bare = await request(socket, {'cmd': 'readiness', 'tool': 'ffuf'})
            return saved, bare
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    saved, bare = asyncio.run(scenario())
    # The deck reads this row: a saved wordlist makes ffuf launchable, so it
    # must not be listed as needing options the operator already saved.
    assert saved['ok'] and bare['ok']
    merged = saved['result'][0]
    assert merged['required_options'] == [] and merged['ready'] is True, merged
    # Without the default the same row still asks for the wordlist.
    missing = bare['result'][0]
    assert missing['required_options'] == ['wordlist'] and missing['ready'] is False


def test_any_local_wordlist_path_is_saved_literally(monkeypatch, tmp_path):
    from warden.tool_defaults import apply_defaults, save_wordlist_default

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    wordlist = tmp_path / 'my lists' / 'custom words.txt'
    wordlist.parent.mkdir()
    wordlist.write_text('admin\n', encoding='utf-8')
    saved = save_wordlist_default('ffuf', str(wordlist))
    assert saved['options']['wordlist'] == str(wordlist.resolve())
    assert apply_defaults('ffuf', {}) == {'wordlist': str(wordlist.resolve())}


def test_prefix_flags_and_directory_wordlists_persist_without_losing_each_other(monkeypatch, tmp_path):
    from warden.tool_defaults import apply_defaults, save_wordlist_default

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    first = tmp_path / 'first.txt'
    second = tmp_path / 'second.txt'
    first.write_text('admin\n')
    second.write_text('login\n')
    store = ToolDefaultStore()
    store.save('ffuf', {'wordlist': str(first), 'prefix_flags': '-mc 200 -t 2'})
    assert store.get('ffuf')['prefix_flags'] == '-mc 200 -t 2'
    saved = save_wordlist_default('ffuf', str(second))
    assert saved['options']['wordlist'] == str(second.resolve())
    assert saved['options']['prefix_flags'] == '-mc 200 -t 2'
    assert apply_defaults('ffuf', {}) == {'wordlist': str(second.resolve()),
                                         'prefix_flags': '-mc 200 -t 2'}
    # The web dialog pre-fills the editable built-in prefix flags. Leaving
    # them untouched must not override a saved structured option.
    store.save('feroxbuster', {'wordlist': str(first), 'depth': 2})
    merged = apply_defaults('feroxbuster', {'native_args': '--json --silent --depth 1'})
    assert merged == {'wordlist': str(first), 'depth': 2}
    # A custom prefix does override a saved control for that run; an explicit
    # empty prefix clears it.
    merged = apply_defaults('feroxbuster', {'native_args': '--depth 3'})
    assert merged == {'wordlist': str(first), 'native_args': '--depth 3'}
    store.save('ffuf', {'wordlist': str(first), 'prefix_flags': '-mc 200'})
    assert apply_defaults('ffuf', {'native_args': ''}) == {'wordlist': str(first)}
    # Resetting the prefix field to the built-in default drops the saved
    # prefix control for that run while keeping unrelated saved fields.
    store.save('feroxbuster', {'wordlist': str(first), 'prefix_flags': '--depth 3'})
    assert apply_defaults('feroxbuster', {'native_args': '--depth 1'}) == {
        'wordlist': str(first), 'native_args': '--depth 1'}


def test_builtin_prefix_flags_are_editable_and_defaults_still_save(monkeypatch, tmp_path):
    from warden.prefix_flags import default_prefix_flags, pinned_prefix_flags

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    assert default_prefix_flags('ffuf') == '-json -noninteractive'
    assert pinned_prefix_flags('ffuf') == ''
    assert default_prefix_flags('feroxbuster') == '--json --silent --depth 1'
    assert pinned_prefix_flags('feroxbuster') == ''
    store = ToolDefaultStore()
    assert store.save('feroxbuster', {'prefix_flags': '--json --silent --depth 1'})['options'] == {}
    assert store.save('feroxbuster', {'prefix_flags': '--depth 2'})['options'] == {
        'prefix_flags': '--depth 2'}
    for value in ('-json -noninteractive -mc 200', '-json -mc 200', '-json,-s'):
        saved = store.save('ffuf', {'prefix_flags': value})
        assert saved['options']['prefix_flags'] == value


def test_legacy_saved_prefix_flags_are_preserved_for_editing(tmp_path):
    root = tmp_path / 'defaults'
    root.mkdir(mode=0o700)
    path = root / 'ffuf.json'
    path.write_text(json.dumps({'prefix_flags': '-json -noninteractive -mc 200'}))
    os.chmod(path, 0o600)
    assert ToolDefaultStore(root).get('ffuf') == {'prefix_flags': '-json -noninteractive -mc 200'}
    path.write_text(json.dumps({'prefix_flags': '-json -noninteractive'}))
    assert ToolDefaultStore(root).get('ffuf') == {}
    path.write_text(json.dumps({'prefix_flags': '-mc 200'}))
    assert ToolDefaultStore(root).get('ffuf') == {'prefix_flags': '-mc 200'}


def test_defaults_reject_unknown_tools_options_and_foreign_files(tmp_path):
    store = ToolDefaultStore(tmp_path / 'defaults')
    with pytest.raises(Rejected, match='unknown tool'):
        store.save('not-a-real-tool', {'level': 1})
    with pytest.raises(Rejected, match='unknown tool options'):
        store.save('sqlmap', {'not_an_option': True})
    with pytest.raises(Rejected, match='invalid'):
        store.save('../escape', {})
    root = tmp_path / 'defaults'
    root.mkdir(mode=0o700)
    (root / 'sqlmap.json').write_text('[]')
    os.chmod(root / 'sqlmap.json', 0o600)
    with pytest.raises(Rejected, match='object'):
        store.get('sqlmap')
