import asyncio
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from test_tui_selection import ConsoleDaemon
from textual.widgets import Button, Checkbox, Input, Select

from warden.adapters import registry
from warden.cli import parser
from warden.core import Rejected
from warden.custom_tools import CustomAdapter, validate
from warden.daemon import request, serve
from warden.planning import schema_id
from warden.preset_ui import PresetDialog
from warden.presets import PresetStore
from warden.tui import WardenApp
from warden.workspaces import WorkspaceManager


def pipeline(target='https://lab.invalid/'):
    spec = {'version': 1, 'nodes': [{'id': 'discover', 'tool': 'subfinder', 'input': 'target'}]}
    if target is not None:
        spec['target'] = target
    return spec


def test_private_atomic_crud_targets_and_relative_files(tmp_path):
    store = PresetStore(tmp_path / 'presets')
    assert store.list() == [] and not store.root.exists()
    spec = pipeline(None)
    store.save('discovery', spec)
    assert 'target' not in spec and 'target' not in store.get('discovery')
    with pytest.raises(Rejected, match='explicit target'):
        store.resolve('discovery')
    assert store.resolve('discovery', 'https://other.invalid/')['target'] == 'https://other.invalid/'
    with pytest.raises(Rejected, match='already exists'):
        store.save('discovery', pipeline())
    store.save('discovery', pipeline(), replace=True)
    assert store.resolve('discovery')['target'] == 'https://lab.invalid/'
    file = tmp_path / 'workflow.yaml'
    file.write_text('version: 1\nnodes:\n  - id: fuzz\n    tool: ffuf\n    options: {wordlist: words.txt}\n')
    store.import_file('fuzz', file)
    assert store.get('fuzz')['nodes'][0]['options']['wordlist'] == str(tmp_path / 'words.txt')
    assert store.root.stat().st_mode & 0o077 == 0
    assert all(path.stat().st_mode & 0o077 == 0 for path in store.root.iterdir())
    assert store.remove('discovery') == {'removed': 'discovery'}
    assert [row['name'] for row in store.list()] == ['fuzz']


def test_preset_list_reuses_validated_rows_until_the_file_changes(tmp_path, monkeypatch):
    store = PresetStore(tmp_path / 'presets')
    store.save('one', pipeline())
    calls = []
    original = PresetStore.get

    def counted(self, name):
        calls.append(name)
        return original(self, name)

    monkeypatch.setattr(PresetStore, 'get', counted)
    assert store.list()[0]['nodes'] == 1
    assert store.list()[0]['nodes'] == 1
    assert calls == ['one']
    path = store.root / 'one.json'
    path.write_text(json.dumps(pipeline('https://changed.invalid/')))
    assert store.list()[0]['target'] == 'https://changed.invalid/'
    assert calls == ['one', 'one']
    store.save('one', pipeline(), replace=True)
    assert store.list()[0]['target'] == 'https://lab.invalid/'
    assert calls == ['one', 'one', 'one']


def test_invalid_preset_never_replaces_existing_and_stale_data_is_removable(tmp_path):
    store = PresetStore(tmp_path / 'presets')
    store.save('known', pipeline())
    original = (store.root / 'known.json').read_bytes()
    bad = pipeline()
    bad['nodes'][0]['input'] = {'from': ['discover']}
    with pytest.raises(Rejected, match='cycle'):
        store.save('known', bad, replace=True)
    assert (store.root / 'known.json').read_bytes() == original
    for name in ('../escape', '/absolute', '', 'bad name'):
        with pytest.raises(Rejected):
            store.save(name, pipeline())
    (store.root / 'known.json').write_text('{broken')
    assert store.list()[0]['error']
    store.save('known', pipeline(), replace=True)
    (store.root / 'known.json').write_text('{broken')
    assert store.remove('known') == {'removed': 'known'}
    assert store.list() == []


def test_custom_tools_are_resolved_by_the_selected_daemon_not_the_preset_store(tmp_path):
    from warden.core import Controller, Scope
    from warden.pipeline_inspect import preview

    store = PresetStore(tmp_path / 'presets')
    spec = pipeline()
    spec['nodes'][0]['tool'] = 'custom-only-in-another-daemon'
    store.save('remote-custom', spec)
    assert store.resolve('remote-custom')['nodes'][0]['tool'] == 'custom-only-in-another-daemon'

    async def scenario():
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        try:
            result = await preview(controller, store.resolve('remote-custom'))
            assert not result['valid'] and not controller.jobs and not result['execution_performed']
        finally:
            await controller.close()
    asyncio.run(scenario())


def test_preset_links_permissions_and_capacity_are_checked(tmp_path, monkeypatch):
    import warden.presets as module

    store = PresetStore(tmp_path / 'presets')
    store.save('one', pipeline())
    monkeypatch.setattr(module, 'MAX_PRESETS', 1)
    with pytest.raises(Rejected, match='capacity'):
        store.save('two', pipeline())
    foreign = tmp_path / 'outside.json'
    foreign.write_text(json.dumps(pipeline()))
    foreign.chmod(0o600)
    (store.root / 'one.json').unlink()
    (store.root / 'one.json').symlink_to(foreign)
    with pytest.raises(OSError):
        store.remove('one')
    assert foreign.exists()
    (store.root / 'one.json').unlink()
    store.root.chmod(0o777)
    with pytest.raises(Rejected, match='private'):
        store.list()


def test_cli_commands_and_tui_typed_presets_do_not_invent_daemon_actions(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    file = tmp_path / 'workflow.json'
    file.write_text(json.dumps(pipeline(None)))
    assert WardenApp._parse_command(f'preset-save saved "{file}"')['_local']['name'] == 'saved'
    assert len(WardenApp._parse_command('preset-list')['_local']) == 1
    assert WardenApp._parse_command('preset-show saved')['_local']['version'] == 1
    for command in ('preset-preview', 'preset-lint', 'preset-run'):
        value = WardenApp._parse_command(command + ' saved https://other.invalid/')
        assert value['cmd'] == ('run-pipeline' if command == 'preset-run' else 'pipeline-preview')
        assert value['spec']['target'] == 'https://other.invalid/'
        assert parser().parse_args([command, 'saved', '--target', 'https://other.invalid/']).name == 'saved'
    assert WardenApp._parse_command('preset-remove saved')['_local']['removed'] == 'saved'
    assert 'read-only loopback dashboard' not in parser().format_help()


@pytest.mark.parametrize('size', [(150, 45), (80, 24)])
def test_tui_preset_selector_import_preview_remove_and_explicit_launch(tmp_path, monkeypatch, size):
    async def scenario():
        monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
        PresetStore().save('discovery', pipeline())
        daemon = ConsoleDaemon()
        launches = []

        async def router(socket, data):
            if data['cmd'] in {'run-pipeline', 'pipeline-preview'}:
                launches.append(data)
                return {'ok': True, 'result': {'id': 'fixture-run'}}
            return await daemon.request(socket, data)

        with patch('warden.tui.request', side_effect=router):
            app = WardenApp(Path('/test.sock'), workspace_manager=WorkspaceManager(tmp_path / 'managed'))
            async with app.run_test(size=size) as pilot:
                await pilot.press('f6')
                assert isinstance(app.screen, PresetDialog)
                assert all(app.screen.region.contains_region(button.region) for button in app.screen.query('#preset-buttons Button'))
                app.screen.query_one('#preset-select', Select).value = 'discovery'
                await pilot.pause()
                assert not launches
                app.screen.query_one('#preset-preview', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert [row['cmd'] for row in launches] == ['pipeline-preview']
                await pilot.press('f6')
                app.screen.query_one('#preset-select', Select).value = 'discovery'
                app.screen.query_one('#preset-target', Input).value = 'https://chosen.invalid/'
                app.screen.query_one('#preset-run', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert [row['cmd'] for row in launches] == ['pipeline-preview', 'run-pipeline']
                assert launches[-1]['spec']['target'] == 'https://chosen.invalid/'
                await pilot.press('f6')
                app.screen.query_one('#preset-select', Select).value = 'discovery'
                await pilot.pause()
                app.screen.query_one('#preset-confirm-remove', Checkbox).value = True
                app.screen.query_one('#preset-remove', Button).press()
                await pilot.pause()
                assert PresetStore().list() == []
                await pilot.press('escape')
                assert len(launches) == 2
    asyncio.run(scenario())


def test_real_cli_preset_lifecycle_preview_and_run_through_ipc(monkeypatch):
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='wpre-') as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            monkeypatch.setenv('XDG_DATA_HOME', str(root / 'data'))
            socket = root / 'daemon.sock'
            script = root / 'fixture.py'
            script.write_text('import sys\nprint(sys.argv[1]+"/result?q=1",flush=True)\n')
            adapter = CustomAdapter(validate({'name': 'preset-fixture', 'executable': sys.executable,
                'args': [str(script), '{target}'], 'input': {'kind': 'url'}, 'output': {'format': 'lines', 'kind': 'endpoint'}}))
            spec = {'version': 1, 'nodes': [{'id': 'scan', 'tool': adapter.name}], 'timeout': 20}
            file = root / 'workflow.json'
            file.write_text(json.dumps(spec))
            with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
                schema_id.cache_clear()
                server = asyncio.create_task(serve(socket, None, True, 3, 5, native_mode=True, enforce_scope=False))

                async def cli(*args, expected=0):
                    child = await asyncio.create_subprocess_exec(sys.executable, '-m', 'warden', '--socket', str(socket), *args,
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                    try:
                        out, err = await asyncio.wait_for(child.communicate(), 30)
                    except BaseException:
                        child.kill()
                        await child.wait()
                        raise
                    assert child.returncode == expected, err.decode() + out.decode()
                    return json.loads(out)

                try:
                    for _ in range(100):
                        if socket.exists():
                            break
                        await asyncio.sleep(.02)
                    # CLI clients must know the fixture adapter too; use a standard adapter
                    # for on-disk storage, then patch server-side commands only for execution.
                    spec['nodes'][0]['tool'] = 'subfinder'
                    file.write_text(json.dumps(spec))
                    await cli('preset-save', 'fixture', str(file))
                    assert (await cli('preset-list'))[0]['name'] == 'fixture'
                    assert (await cli('preset-show', 'fixture'))['version'] == 1
                    with patch.dict(registry.ADAPTERS, {'subfinder': adapter}):
                        preview = await cli('preset-lint', 'fixture', '--target', 'http://127.0.0.1:9999')
                        assert preview['ok'] and preview['result']['valid']
                        invalid = await cli('preset-lint', 'fixture', '--target', 'not a URL', expected=1)
                        assert invalid['ok'] and not invalid['result']['valid']
                        assert (await request(socket, {'cmd': 'status'}))['result']['jobs'] == 0
                        started = await cli('preset-run', 'fixture', '--target', 'http://127.0.0.1:9999')
                        run = started['result']['id']
                        for _ in range(400):
                            state = (await request(socket, {'cmd': 'run-get', 'run': run}))['result']
                            if state['state'] != 'running':
                                break
                            await asyncio.sleep(.05)
                        assert state['state'] == 'succeeded'
                    assert (await request(socket, {'cmd': 'status'}))['result']['jobs'] == 1
                    assert (await cli('preset-remove', 'fixture')) == {'removed': 'fixture'}
                finally:
                    server.cancel()
                    await asyncio.gather(server, return_exceptions=True)
                    schema_id.cache_clear()
    asyncio.run(scenario())
