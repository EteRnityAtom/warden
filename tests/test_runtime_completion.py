import asyncio
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

from warden.adapters.registry import get
from warden.core import Controller, Scope
from warden.secrets import SecretStore
from warden.verification import backend_paths, capability_paths, digest_paths


def test_verification_inputs_cover_behavior_and_are_stable_when_source_moves(tmp_path):
    package = Path(__file__).resolve().parents[1] / 'src' / 'warden'
    groups = capability_paths(package, 'subjs', get('subjs'))
    assert package / 'local_fetch.py' in groups['traffic']
    assert package / 'health/streams.py' in groups['parse']
    assert package / 'evidence.py' in groups['evidence']
    assert package / 'tui.py' not in set().union(*groups.values())
    first, second = tmp_path / 'first', tmp_path / 'second'
    first.mkdir()
    second.mkdir()
    for directory in (first, second):
        (directory / 'module.py').write_text('value = 1\n')
    assert digest_paths({first / 'module.py'}, first) == digest_paths({second / 'module.py'}, second)


def test_python_launcher_fingerprint_includes_backend_code_and_interpreter(tmp_path):
    interpreter = tmp_path / 'bin' / 'python'
    interpreter.parent.mkdir()
    interpreter.write_text('interpreter fixture')
    module = tmp_path / 'lib/python3.14/site-packages/backend/__init__.py'
    module.parent.mkdir(parents=True)
    module.write_text('def main(): return 1\n')
    launcher = tmp_path / 'bin' / 'scanner'
    launcher.write_text('#!' + str(interpreter) + '\nfrom backend import main\nmain()\n')
    paths = backend_paths(launcher)
    assert module in paths and interpreter in paths
    before = digest_paths(paths, tmp_path)
    module.write_text('def main(): return 2\n')
    assert digest_paths(backend_paths(launcher), tmp_path) != before


def test_fingerprint_invalidates_when_a_native_child_executable_changes(tmp_path):
    from warden.adapters.registry import _fingerprint

    binary, dependency = tmp_path / 'puredns', tmp_path / 'massdns'
    binary.write_bytes(b'native primary fixture')
    dependency.write_bytes(b'native child version one')
    paths = {'puredns': str(binary), 'massdns': str(dependency)}
    with patch('warden.adapters.registry.shutil.which', side_effect=paths.get):
        before = _fingerprint('puredns')
        dependency.write_bytes(b'native child version two')
        after = _fingerprint('puredns')
    assert before is not None and after is not None
    assert before['binary_sha256'] == after['binary_sha256']
    assert before['code_sha256'] != after['code_sha256']


def test_session_storage_is_reported_when_keyring_is_unavailable():
    with patch('warden.secrets._keyring', return_value=None):
        store = SecretStore()
        result = store.set('URLSCAN_API_KEY', 'fixture-token')
    assert result['storage'] == 'session'
    assert store.storage_status() == [{'name': 'URLSCAN_API_KEY', 'storage': 'session'}]
    assert store.provider_config('urlfinder') == {'urlscan': ['fixture-token']}


def test_provider_configuration_is_private_consumed_and_removed(tmp_path, monkeypatch):
    async def scenario():
        captured = tmp_path / 'configuration.json'
        launcher = tmp_path / 'urlfinder'
        launcher.write_text('#!' + sys.executable + '\nimport json,sys,os,yaml\n'
            'p=sys.argv[sys.argv.index("-pc")+1]\n'
            'value=yaml.safe_load(open(p))\n'
            'json.dump({"path":p,"mode":os.stat(p).st_mode & 511,"correct":value.get("urlscan")==["fixture-token"]},open(' + repr(str(captured)) + ',"w"))\n'
            'print(json.dumps({"url":"http://127.0.0.1/public"}))\n')
        launcher.chmod(0o700)
        monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
        with patch('warden.secrets._keyring', return_value=None):
            controller = Controller(Scope(['127.0.0.1']), True)
            controller.secrets.set('URLSCAN_API_KEY', 'fixture-token')
        submitted = await controller.submit('urlfinder', '127.0.0.1', {'timeout': 10})
        job = controller.jobs[submitted['id']]
        await job.task
        assert job.state == 'succeeded', job.reason
        record = json.loads(captured.read_text())
        assert record['correct'] and record['mode'] == 0o600
        assert not Path(record['path']).exists()
        assert 'fixture-token' not in json.dumps(list(controller.events))
        await controller.close()

    asyncio.run(scenario())


def test_explicit_journal_flushes_off_loop_and_exposes_errors(tmp_path):
    async def scenario():
        destination = tmp_path / 'events.ndjson'
        controller = Controller(Scope(['127.0.0.1']), True, journal=destination)
        for index in range(20):
            controller.event('fixture', index=index)
        await controller.close()
        records = [json.loads(line) for line in destination.read_text().splitlines()]
        assert [row['seq'] for row in records] == list(range(1, 21))
        assert controller.journal.status()['written'] == 20
        link = tmp_path / 'link'
        target = tmp_path / 'must-not-exist'
        link.symlink_to(target)
        bad = Controller(Scope(['127.0.0.1']), True, journal=link)
        bad.event('fixture')
        await bad.close()
        assert bad.journal.status()['error'] and bad.journal.status()['dropped'] == 1
        assert not target.exists()

    asyncio.run(scenario())


def test_x8_missing_package_uses_pinned_rust_source_not_pypi():
    from warden.install import resolve

    with patch('warden.install._binary_path', return_value=None), patch('warden.install._package_available', return_value=False):
        plan = resolve('x8')
    assert plan['method'] == 'cargo'
    assert plan['source'].startswith('https://github.com/Sh1Yo/x8.git@')
    assert len(plan['source'].rsplit('@', 1)[1]) == 40


def test_smoke_uses_configured_session_keys_and_profiles_without_merging_live_buffers(tmp_path):
    async def scenario():
        from warden.adapters.registry import get

        with patch('warden.secrets._keyring', return_value=None):
            controller = Controller(Scope(['127.0.0.1']), True)
            controller.secrets.set('URLSCAN_API_KEY', 'session-fixture-key')
        headers = tmp_path / 'headers.txt'
        headers.write_text('X-Role: reviewer\n')
        headers.chmod(0o600)
        controller.profiles.add('role-reviewer', str(headers))

        async def smoke(isolated, _target, _options, expected):
            assert isolated is not controller and isolated.jobs == {}
            assert isolated.secrets.get('URLSCAN_API_KEY') == 'session-fixture-key'
            assert isolated.profiles.headers('role-reviewer') == ('X-Role: reviewer',)
            return {'tool': 'httpx', 'compatible': False, 'state': 'failed',
                    'expected_kind': expected, 'produced_expected_output': False}

        with patch.object(get('httpx'), 'smoke_test', side_effect=smoke), patch(
                'warden.adapters.registry.record_smoke', return_value={}):
            await controller.smoke('httpx', 'http://127.0.0.1/', {'profile': 'role-reviewer'}, 'endpoint')
        assert controller.jobs == {} and controller.candidates == []
        assert controller.secrets.get('URLSCAN_API_KEY') == 'session-fixture-key'
        await controller.close()

    asyncio.run(scenario())
