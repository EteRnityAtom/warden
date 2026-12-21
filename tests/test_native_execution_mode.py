import asyncio
import json
import os
import sys
from unittest.mock import patch

import pytest

from warden import core
from warden.adapters import registry
from warden.core import Controller, Rejected, Scope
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


def test_closed_authorization_blocks_custom_tools_and_exact_native_submit_and_monitor(tmp_path):
    async def scenario():
        script = tmp_path / 'custom.py'
        script.write_text('print("https://lab.invalid/")\n')
        adapter = CustomAdapter(validate({
            'name': 'gate-fixture', 'executable': sys.executable,
            'args': [str(script), '{target}'],
            'input': {'kind': 'url', 'mode': 'argument'},
            'output': {'format': 'lines', 'kind': 'endpoint', 'field': ''}}))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}), \
                patch.object(core, 'TOOLS', core.TOOLS | {adapter.name}):
            controller = Controller(Scope([], enforce=False), False, native_mode=True)
            try:
                with pytest.raises(Rejected, match='authorization gate is closed'):
                    await controller.submit(adapter.name, 'https://lab.invalid/', {})
                with pytest.raises(Rejected, match='authorization gate is closed'):
                    await controller.monitor_start(adapter.name, 'https://lab.invalid/',
                                                   {}, interval=60)
                with pytest.raises(Rejected, match='authorization gate is closed'):
                    await controller.submit('nmap', '127.0.0.1', {'exact_args': '-Pn {target}'})
                with pytest.raises(Rejected, match='authorization gate is closed'):
                    await controller.monitor_start('nmap', '127.0.0.1',
                                                   {'exact_args': '-Pn {target}'}, interval=60)
                assert not controller.jobs and not controller.monitors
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


def test_native_rotation_binding_uses_the_reviewed_contract(tmp_path):
    from warden.rotation import load_rotation

    path = tmp_path / 'rotation.yaml'
    path.write_text('provider: fireprox\norigin: https://lab.invalid\n'
                    'endpoints: [https://abc123.execute-api.us-east-1.amazonaws.com/fireprox]\n'
                    'cloud_approved: true\nclient_signoff: LAB-OPS-01\n'
                    'redirects_disabled: true\nupstream_tls_verified: true\nheaders_preserved: true\n')
    binding = load_rotation(str(path), Scope([], enforce=False), 'https://lab.invalid/')
    assert binding.client_signoff == 'LAB-OPS-01'
    assert binding.request('https://lab.invalid/admin?q=1', 0)[0].endswith('/fireprox/admin?q=1')


def test_native_mode_rejects_unreviewed_rotation_binding(tmp_path):
    path = tmp_path / 'rotation.yaml'
    path.write_text('provider: fireprox\norigin: https://lab.invalid\n'
                    'endpoints: [https://abc123.execute-api.us-east-1.amazonaws.com/fireprox]\n')

    async def scenario():
        from warden.core import Job

        controller = Controller(Scope(['lab.invalid']), True, native_mode=True)
        job = Job('rotation', 'ffuf', 'https://lab.invalid/admin', ['/bin/true'],
                  options={'rotation': str(path)}, use_meter=True)
        try:
            with pytest.raises(Rejected, match='deployment contract'):
                await controller._run_once(job, 5)
        finally:
            if job.tool_workspace is not None:
                job.tool_workspace.cleanup()
            await controller.close()

    asyncio.run(scenario())


def test_explicit_meter_features_are_not_silently_ignored_in_native_mode():
    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    assert not controller._metered('ffuf', {})
    for option in ({'rotation': '/binding.yaml'}, {'upstream_ca': '/ca.pem'}, {'capture_evidence': True}, {'meter_http': True}):
        assert controller._metered('ffuf', option)
    assert not controller._metered('nmap', {'rotation': '/binding.yaml'})


def test_native_mode_trickest_requires_cloud_approval_signoff_and_reviewed_binding(tmp_path):
    binding = tmp_path / 'binding.yaml'
    binding.write_text('workflow: reviewed\nspace: lab\ntarget_input: input.domain\noutput_nodes: [report]\n')

    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True, native_mode=True)
        controller.secrets.set('TRICKEST_TOKEN', 'fixture-token')
        try:
            with patch('warden.core.shutil.which', return_value='/bin/true'):
                with pytest.raises(Rejected, match='cloud_approved'):
                    await controller.launch_trickest(str(binding), ['127.0.0.1'], False, 'LAB-OPS-01')
                with pytest.raises(Rejected, match='sign-off'):
                    await controller.launch_trickest(str(binding), ['127.0.0.1'], True, '')
                with pytest.raises(Rejected, match='nonrecursive'):
                    await controller.launch_trickest(str(binding), ['127.0.0.1'], True, 'LAB-OPS-01')
            assert not controller.jobs
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_native_mode_notifications_require_external_approval(tmp_path):
    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True, native_mode=True)
        try:
            with pytest.raises(Rejected, match='explicit approval'):
                await controller.notifications_enable(str(tmp_path / 'notify.yaml'), False)
            with patch('warden.notifications.shutil.which', return_value='/bin/notify'):
                with pytest.raises(Rejected, match='config is missing'):
                    await controller.notifications_enable(str(tmp_path / 'missing.yaml'), True)
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_native_mode_burp_handoff_requires_explicit_approval():
    from warden.integrations import burp

    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True, native_mode=True)
        try:
            with pytest.raises(Rejected, match='explicit approval'):
                await burp.push_candidate(controller, 0, False)
            with patch.dict(os.environ, {}, clear=True):
                with pytest.raises(Rejected, match='not configured'):
                    await burp.push_candidate(controller, 0, True)
        finally:
            await controller.close()

    asyncio.run(scenario())
