"""Execute custom/native tools through their real subprocess and IPC paths."""

import asyncio
import base64
import json
import os
import shutil
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

import pytest
from textual.widgets import Button, DataTable, Input, Select, TextArea

from warden.adapters import registry
from warden.core import Controller, Scope
from warden.custom_tool_setup import parser_preview
from warden.custom_tool_ui import CustomToolDialog
from warden.custom_tools import CustomAdapter, validate
from warden.daemon import request, serve
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog
from warden.wordlists import resolve_wordlist


def test_builtin_stdout_tool_captures_full_report(tmp_path):
    async def scenario():
        binary = tmp_path / 'assetfinder'
        binary.write_text('#!/bin/sh\nprintf "a.lab.invalid\\nb.lab.invalid\\n"\n')
        binary.chmod(0o755)
        controller = Controller(Scope(['lab.invalid', '*.lab.invalid']), True, native_mode=True)
        try:
            with patch.dict(os.environ, {'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                result = await controller.submit('assetfinder', 'lab.invalid', {'timeout': 15})
                job = controller.jobs[result['id']]
                await asyncio.wait_for(job.task, 30)
            assert job.state == 'succeeded', job.view()
            assert job.report is not None
            report = controller.tool_reports.get(job.id)
            assert report['source'] == 'stdout' and not report['truncated']
            assert base64.b64decode(report['base64']) == b'a.lab.invalid\nb.lab.invalid\n'
            assert len(controller.candidates) == 2
        finally:
            await controller.close()
    asyncio.run(scenario())


def test_file_jsonl_raw_bytes_and_saved_report_are_preserved(tmp_path):
    async def scenario():
        for form in ('jsonl', 'raw'):
            script = tmp_path / (form + '.py')
            payload = b'\x00\xffRAW\r\n' if form == 'raw' else b'{"url":"https://lab.invalid/A"}\n{"url":"https://lab.invalid/B"}\n'
            script.write_text('import pathlib,sys\npathlib.Path(sys.argv[-1]).write_bytes(' + repr(payload) + ')\n')
            adapter = CustomAdapter(validate({'name': 'report-fixture', 'executable': sys.executable,
                'args': [str(script), '{output_file}'], 'input': {'kind': 'text'},
                'output': {'source': 'file', 'format': form, 'kind': 'endpoint', 'field': 'url'}}))
            with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
                controller = Controller(Scope([], enforce=False), True, native_mode=True)
                try:
                    result = await controller.submit(adapter.name, 'local report', {'timeout': 15})
                    job = controller.jobs[result['id']]
                    await job.task
                    assert job.state == 'succeeded', job.view()
                    assert len(controller.candidates) == (2 if form == 'jsonl' else 0)
                    report = controller.tool_reports.get(job.id)
                    assert base64.b64decode(report['base64']) == payload
                    assert report['bytes'] == report['total_bytes'] == len(payload) and not report['truncated']
                    snapshot = tmp_path / (form + '.sqlite')
                    await controller.save_async(str(snapshot))
                    with sqlite3.connect(snapshot) as db:
                        context = json.loads(db.execute('SELECT data FROM job_context').fetchone()[0])
                        assert base64.b64decode(context['report']['base64']) == payload
                    assert not job.parser_state['output_path'].exists()
                finally:
                    await controller.close()
    asyncio.run(scenario())


def test_fresh_cli_import_install_help_execute_and_report_export(tmp_path, monkeypatch):
    import subprocess

    import yaml

    tmp_path.chmod(0o700)
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'data'))
    monkeypatch.delenv('WARDEN_CUSTOM_TOOLS', raising=False)
    binary = tmp_path / 'a custom executable'
    installer = tmp_path / 'install.py'
    tool_script = '#!' + sys.executable + '\nimport sys,json\n' + (
        'if "--help" in sys.argv: print("--label TEXT --count INT");raise SystemExit(0)\n'
        'print(json.dumps({"url":sys.argv[1],"argv":sys.argv[2:]}))\n')
    installer.write_text('from pathlib import Path\np=Path(' + repr(str(binary)) + ')\np.write_text(' + repr(tool_script) + ')\np.chmod(0o700)\n')
    definition = {'name': 'cli-fixture', 'executable': str(binary), 'args': ['{target}'],
        'input': {'kind': 'url'}, 'output': {'format': 'jsonl', 'field': 'url', 'kind': 'endpoint'},
        'options': {'count': {'flag': '--count', 'type': 'int', 'default': 2}},
        'install': [[sys.executable, str(installer)]], 'auto_install': True}
    config = tmp_path / 'import.yaml'
    config.write_text(yaml.safe_dump(definition))
    socket = tmp_path / 'daemon.sock'

    def cli(*args):
        done = subprocess.run([sys.executable, '-m', 'warden', '--socket', str(socket), *args],
            check=False, text=True, capture_output=True, timeout=30)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    cli('tool-add', '--config', str(config))
    listed = json.loads(cli('tool-list'))
    assert listed['tools'][0]['name'] == 'cli-fixture' and not listed['tools'][0]['installed']
    assert json.loads(cli('tool-install', 'cli-fixture'))['installed']
    assert '--label' in json.loads(cli('tool-help', 'cli-fixture'))['stdout']
    log = (tmp_path / 'daemon.log').open('w')
    daemon = subprocess.Popen([sys.executable, '-m', 'warden', '--socket', str(socket), 'daemon', '--no-auto-setup'], stdout=log, stderr=log)
    try:
        import time
        for _ in range(200):
            if socket.exists():
                break
            if daemon.poll() is not None:
                pytest.fail((tmp_path / 'daemon.log').read_text())
            time.sleep(.025)
        state = json.loads(cli('status'))['result']
        assert state['native_mode'] and not state['scope_enforced']
        job = json.loads(cli('tool-test', 'cli-fixture', 'https://lab.invalid/admin/',
            '--native-args=--label "text with spaces; $(echo literal)" --not-in-catalog=7'))['result']
        assert job['state'] == 'succeeded' and job['candidates'] == 1
        assert job['traffic']['mode'] == 'native'
        path = tmp_path / 'report.jsonl'
        cli('tool-output', job['id'], '--export', str(path))
        record = json.loads(path.read_text())
        assert record['url'].endswith('/admin/')
        assert 'text with spaces; $(echo literal)' in record['argv'] and '--not-in-catalog=7' in record['argv']
        assert '--count' in record['argv']
    finally:
        daemon.terminate()
        daemon.wait(timeout=15)
        log.close()


@pytest.mark.parametrize('size', [(155, 52), (80, 24)])
def test_tui_create_custom_tool_parse_select_launch_without_global_target(tmp_path, monkeypatch, size):
    async def scenario():
        tmp_path.chmod(0o700)
        root = tmp_path / 'custom-tools'
        monkeypatch.setattr('warden.custom_tools.directory', lambda: root)
        monkeypatch.delenv('WARDEN_CUSTOM_TOOLS', raising=False)
        script = tmp_path / 'tool.py'
        script.write_text('import sys,json\nprint(json.dumps({"value":sys.argv[1]}))\n')
        socket = tmp_path / 'daemon.sock'
        daemon = asyncio.create_task(serve(socket, None, True, 3, 5, native_mode=True, enforce_scope=False))
        try:
            for _ in range(100):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            app = WardenApp(socket)
            async with app.run_test(size=size) as pilot:
                await app.refresh_view(force=True)
                await pilot.press('f4')
                assert isinstance(app.screen, CustomToolDialog)
                screen = app.screen
                assert all(screen.region.contains_region(button.region) for button in screen.query('.custom-buttons Button'))
                screen.query_one('#custom-name', Input).value = 'tui-fixture'
                screen.query_one('#custom-executable', Input).value = sys.executable
                screen.query_one('#custom-args', TextArea).load_text('"' + str(script) + '" {target}')
                screen.query_one('#custom-kind', Select).value = 'text'
                screen.query_one('#custom-format', Select).value = 'jsonl'
                screen.query_one('#custom-result', Select).value = 'finding_candidate'
                screen.query_one('#custom-field', Input).value = 'value'
                screen.query_one('#custom-sample', TextArea).load_text('{"value":"/Repo/Case/File.py:7"}')
                screen.query_one('#custom-test', Button).press()
                await app.workers.wait_for_complete()
                screen.query_one('#custom-save', Button).press()
                for _ in range(20):
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    if isinstance(app.screen, OptionsDialog):
                        break
                assert isinstance(app.screen, OptionsDialog), (app.screen, [(w.name, str(w.state), str(w.error)) for w in app.workers], app.roster.keys())
                app.screen.query_one('#option-input_value', TextArea).load_text('/Repo/Case/File.py:7')
                app.screen.query_one('#options-apply', Button).press()
                for _ in range(20):
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    if app.selected == {'tui-fixture'}:
                        break
                assert 'tui-fixture' in app.roster and app.selected == {'tui-fixture'}
                assert app.query_one('#roster', DataTable).get_cell('tui-fixture', 'category').plain == 'Custom'
                assert app.target == '' and not app.query_one('#launch-selected', Button).disabled
                app.action_launch_selected()
                await app.workers.wait_for_complete()
                for _ in range(100):
                    jobs = (await request(socket, {'cmd': 'jobs'}))['result']
                    if jobs and jobs[0]['state'] == 'succeeded':
                        break
                    await asyncio.sleep(.02)
                assert jobs[0]['state'] == 'succeeded', jobs
                candidates = (await request(socket, {'cmd': 'candidates'}))['result']['rows']
                assert candidates[0]['value'] == '/Repo/Case/File.py:7' and not candidates[0]['verified']
        finally:
            daemon.cancel()
            await asyncio.gather(daemon, return_exceptions=True)
            registry.reload_custom(([], []))
    asyncio.run(scenario())


def test_native_ffuf_admin_and_post_without_approval_or_forced_meter(tmp_path):
    if not shutil.which('ffuf'):
        pytest.skip('real ffuf not installed')

    async def scenario():
        received = []
        counter = 0

        async def handler(reader, writer):
            nonlocal counter
            head = await reader.readuntil(b'\r\n\r\n')
            received.append(head.split(b'\r\n', 1)[0].decode())
            counter += 1
            body = b'ok\n' * counter
            writer.write(f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n'
                         f'Connection: close\r\n\r\n'.encode() + body)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handler, '127.0.0.1', 0)
        url = f'http://127.0.0.1:{server.sockets[0].getsockname()[1]}'
        words = tmp_path / 'word list'
        words.write_text('admin\nreset\nx%2fy\n')
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        # This test counts ffuf's requests; the independent OSINT crawler has
        # its own test and must not add a background GET to the fixture server.
        controller.osint.auto = False
        try:
            result = await controller.submit('ffuf', url, {'wordlist': str(words), 'fuzz_url': url + '/admin/FUZZ',
                'verb': 'POST', 'native_args': '-mc all -t 2 -noninteractive -timeout 2', 'timeout': 15})
            job = controller.jobs[result['id']]
            await job.task
            assert job.state == 'succeeded', job.view()
            expected = len(Path(resolve_wordlist('@quick-hits')).read_text().splitlines())
            assert len(received) == expected
            assert all(line.startswith('POST /admin/') for line in received)
            assert job.view()['traffic']['http_requests_measured'] is False
            assert job.requests_held == 0 and len(controller.candidates) == expected
            # The shared meter does not carry this run. FFUF keeps its own
            # pacing switch and is locked to one worker and the quick-hits list.
            assert not job.meter
            assert job.command[job.command.index('-rate') + 1] == str(job.rate)
            assert job.command[job.command.index('-t') + 1] == '1'
            assert job.command[job.command.index('-w') + 1].endswith('quick-hits.txt')
        finally:
            await controller.close()
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())


def test_custom_parser_timeout_and_multiline_csv():
    data = {'name': 'csv-fixture', 'executable': sys.executable, 'output': {'format': 'csv',
        'kind': 'finding_candidate', 'field': 'value'}}
    preview = parser_preview(data, 'value,detail\n"/Repo/A.py:7","line one\nline two"\n')
    assert preview['total'] == 1
    data['output'] = {'format': 'regex', 'pattern': '(?P<value>(a+)+)$'}
    adapter = CustomAdapter(validate(data))
    with pytest.raises(TimeoutError):
        adapter.parse_line('a' * 10000 + '!')


def test_missing_report_is_not_misreported_as_a_missing_executable(tmp_path):
    async def scenario():
        adapter = CustomAdapter(validate({'name': 'missing-report-fixture', 'executable': sys.executable,
            'args': ['-c', 'raise SystemExit(2)', '{output_file}'], 'input': {'kind': 'text'},
            'output': {'format': 'json', 'source': 'file'}}))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                result = await controller.submit(adapter.name, 'local input', {'timeout': 15})
                job = controller.jobs[result['id']]
                await job.task
                assert job.state == 'failed' and job.returncode == 2
                assert 'without creating its configured report file' in job.reason and job.cause != 'missing'
            finally:
                await controller.close()
    asyncio.run(scenario())
