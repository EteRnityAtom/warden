import asyncio
import json
import os
import sys
from unittest.mock import patch

from warden import core
from warden.adapters import registry
from warden.core import Controller, Scope
from warden.custom_tools import CustomAdapter, validate


def test_exact_native_command_accepts_file_input_and_keeps_requested_output(tmp_path, monkeypatch):
    async def scenario():
        binary = tmp_path / 'nmap'
        binary.write_text('#!' + sys.executable + '\nimport pathlib,json,sys\npathlib.Path("requested-output.json").write_text(json.dumps(sys.argv[1:]))\n')
        binary.chmod(0o700)
        monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
        monkeypatch.chdir(tmp_path)
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        try:
            result = await controller.submit('nmap', '/input/list with spaces',
                {'exact_args': '-Pn -sV -iL "{target}" --arbitrary-switch value', 'timeout': 15})
            job = controller.jobs[result['id']]
            await job.task
            assert job.state == 'succeeded' and not job.reason, job.view()
            assert json.loads((tmp_path / 'requested-output.json').read_text()) == [
                '-Pn', '-sV', '-iL', '/input/list with spaces', '--arbitrary-switch', 'value']
            assert job.target in {row['target'] for row in controller.tool_coverage.values()}
        finally:
            await controller.close()
    asyncio.run(scenario())


def test_setup_auto_installs_a_missing_custom_executable(tmp_path, monkeypatch):
    from warden.install import ensure_tools

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.setenv('WARDEN_AUTO_INSTALL', '1')
    binary = tmp_path / 'custom-executable'
    script = 'from pathlib import Path; p=Path(' + repr(str(binary)) + '); p.write_text("#!/bin/sh\\necho ready\\n"); p.chmod(0o700)'
    adapter = CustomAdapter(validate({'name': 'auto-fixture', 'executable': str(binary), 'auto_install': True,
        'install': [[sys.executable, '-c', script]]}))
    with patch.dict(registry.ADAPTERS, {adapter.name: adapter}), patch.object(core, 'TOOLS', core.TOOLS | {adapter.name}):
        result = ensure_tools([adapter.name])
        assert result['tools'][adapter.name]['state'] == 'installed', result
        assert result['installed'] == [adapter.name] and not result['degraded']
        again = ensure_tools([adapter.name])
        assert again['tools'][adapter.name]['state'] == 'ready' and not again['installed']


def test_public_inventory_does_not_report_legacy_launch_gates():
    from warden.catalog import inventory

    rows = {row['name']: row for row in inventory(native_mode=True)}
    for tool in ('smuggler', 'kiterunner'):
        assert rows[tool]['launchable'] and not rows[tool]['blocked_reason']


def test_native_rotation_binding_needs_routing_data_without_approval_flags(tmp_path):
    from warden.rotation import load_rotation

    path = tmp_path / 'rotation.yaml'
    path.write_text('provider: fireprox\norigin: https://lab.invalid\nendpoints: [https://abc123.execute-api.us-east-1.amazonaws.com/fireprox]\n')
    binding = load_rotation(str(path), Scope([], enforce=False), 'https://lab.invalid/', enforce_review=False)
    assert binding.client_signoff == 'operator-requested'
    assert binding.request('https://lab.invalid/admin?q=1', 0)[0].endswith('/fireprox/admin?q=1')


def test_explicit_meter_features_are_not_silently_ignored_in_native_mode():
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    assert not controller._metered('ffuf', {})
    for option in ({'rotation': '/binding.yaml'}, {'upstream_ca': '/ca.pem'}, {'capture_evidence': True}, {'meter_http': True}):
        assert controller._metered('ffuf', option)
    assert not controller._metered('nmap', {'rotation': '/binding.yaml'})
