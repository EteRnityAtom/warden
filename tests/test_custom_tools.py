import asyncio
import json
import sys
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.core import Controller, Job, Rejected, Scope
from warden.custom_tools import CustomAdapter, validate


def definition(script, form='jsonl', kind='endpoint', **output):
    return validate({'schema': 1, 'name': 'custom-fixture', 'executable': sys.executable,
        'args': [str(script), '{target}', *(['{output_file}'] if output.get('source') == 'file' else [])],
        'input': {'kind': 'url', 'mode': 'argument'},
        'output': {'format': form, 'kind': kind, 'field': 'url',
                   **({'pattern': r'(?P<value>https?://\S+)'} if form == 'regex' else {}), **output}})


def test_custom_tool_prefix_and_native_flags_do_not_discard_each_other(tmp_path):
    script = tmp_path / 'scanner.py'
    script.write_text('print("https://lab.invalid/")\n')
    adapter = CustomAdapter(validate({
        'name': 'flag-fixture', 'executable': sys.executable,
        'args': [str(script), '{target}'],
        'input': {'kind': 'url', 'mode': 'argument'},
        'output': {'format': 'lines', 'kind': 'endpoint', 'field': ''},
        'options': {'custom_flag': {'flag': '--custom', 'type': 'int'}}}))
    with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
        with pytest.raises(Rejected, match='Use Prefix flags or Native flags'):
            adapter.prepare('https://lab.invalid/', {'prefix_flags': '--custom 1',
                                                     'native_args': '--custom 2'})
        options, command = adapter.prepare('https://lab.invalid/', {
            'prefix_flags': '', 'native_args': '--custom 9'})
    assert options['custom_flag'] == 9
    assert command[command.index('--custom') + 1] == '9'


def test_custom_csv_headers_are_per_job_not_shared_between_concurrent_tools(tmp_path):
    script = tmp_path / 'script.py'
    adapter = CustomAdapter(definition(script, 'csv'))
    first, second = Job('a', adapter.name, 'one', []), Job('b', adapter.name, 'two', [])
    assert adapter.parse_many_for_job(first, 'url,status') == []
    assert adapter.parse_many_for_job(second, 'status,url') == []
    assert adapter.parse_many_for_job(first, 'https://one.invalid/,200')[0].value == 'https://one.invalid/'
    assert adapter.parse_many_for_job(second, '201,https://two.invalid/')[0].value == 'https://two.invalid/'


@pytest.mark.parametrize('form', ['jsonl', 'json', 'regex', 'csv', 'lines'])
def test_real_custom_input_flags_parsers_and_progress(tmp_path, form):
    async def scenario():
        script = tmp_path / 'tool with spaces.py'
        script.write_text('import json,sys\nu=sys.argv[1]\nprint("PROGRESS 2/2",file=sys.stderr)\n' + {
            'jsonl': 'print(json.dumps({"url":u}))\n',
            'json': 'print(json.dumps({"results":[{"url":u}]},indent=2))\n',
            'regex': 'print("RESULT "+u)\n',
            'csv': 'print("url,status");print(u+",200")\n',
            'lines': 'print(u)\n'}[form])
        data = definition(script, form)
        data['progress'] = r'PROGRESS (?P<current>\d+)/(?P<total>\d+)'
        data['options'] = {'custom_flag': {'flag': '--custom', 'type': 'int', 'default': 23}}
        if form == 'json':
            data['output']['field'] = 'results[*].url'
        elif form == 'regex':
            data['output'].update(field='value', pattern=r'RESULT (?P<value>https?://\S+)')
        elif form == 'lines':
            data['output']['field'] = ''
        adapter = CustomAdapter(validate(data))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                submitted = await controller.submit(adapter.name, 'https://outside.invalid/admin/',
                    {'native_args': '--another-native-flag "value with spaces"', 'timeout': 15})
                job = controller.jobs[submitted['id']]
                await job.task
                assert job.state == 'succeeded', job.view()
                assert len(controller.candidates) == 1
                assert controller.candidates[0]['value'] == 'https://outside.invalid/admin/'
                assert job.progress_total == job.progress_current == 2
                assert '--custom' in job.command and 'value with spaces' in job.command
                assert job.view()['last_pid'] and not job.view()['pid']
            finally:
                await controller.close()
    asyncio.run(scenario())


@pytest.mark.parametrize('mode', ['stdin', 'file'])
def test_real_custom_file_and_stdin_input_and_report_output(tmp_path, mode):
    async def scenario():
        script, incoming = tmp_path / 'runner.py', tmp_path / 'input with spaces.txt'
        incoming.write_text('https://lab.invalid/admin/\n')
        original = incoming.read_bytes()
        script.write_text('import json,sys,pathlib\n' + (
            'data=sys.stdin.read()\n' if mode == 'stdin' else 'data=pathlib.Path(sys.argv[1]).read_text()\n') +
            'pathlib.Path(sys.argv[-1]).write_text(json.dumps({"url":data.strip()}))\n')
        data = definition(script, 'json', source='file')
        data['input'] = {'kind': 'path', 'mode': mode}
        data['args'] = [str(script), *(['{input_file}'] if mode == 'file' else []), '{output_file}']
        adapter = CustomAdapter(validate(data))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                submitted = await controller.submit(adapter.name, str(incoming), {'timeout': 15})
                job = controller.jobs[submitted['id']]
                await job.task
                assert job.state == 'succeeded', job.view()
                assert controller.candidates[0]['value'] == 'https://lab.invalid/admin/'
                assert incoming.read_bytes() == original
                assert not job.parser_state['output_path'].exists()
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_custom_source_findings_preserve_file_case_and_remain_candidates(tmp_path):
    async def scenario():
        script = tmp_path / 'scanner.py'
        script.write_text('print("/repo/CaseSensitive/File.py:7")\n')
        data = definition(script, 'lines', 'finding_candidate', field='')
        data['input'] = {'kind': 'path', 'mode': 'argument'}
        adapter = CustomAdapter(validate(data))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                submitted = await controller.submit(adapter.name, str(tmp_path), {'timeout': 15})
                await controller.jobs[submitted['id']].task
                candidate = controller.candidates[0]
                assert candidate['value'] == '/repo/CaseSensitive/File.py:7'
                assert candidate['kind'] == 'finding_candidate' and not candidate['verified']
                assert not controller.assets and not controller.endpoints
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_reload_does_not_change_queued_job_parser_progress_or_exit_codes(tmp_path):
    async def scenario():
        script = tmp_path / 'scanner.py'
        script.write_text('import json,sys\nprint(json.dumps({"old":"/Repo/File.py:7","new":"/wrong"}))\nprint("DONE 2/2",file=sys.stderr)\nraise SystemExit(5)\n')
        data = validate({'name': 'frozen-fixture', 'executable': sys.executable, 'args': [str(script)],
            'input': {'kind': 'text'}, 'output': {'format': 'jsonl', 'kind': 'finding_candidate', 'field': 'old'},
            'progress': r'DONE (?P<current>\d+)/(?P<total>\d+)', 'success_codes': [0, 5]})
        original = CustomAdapter(data)
        changed = CustomAdapter(validate({**data, 'output': {**data['output'], 'field': 'new'}, 'success_codes': [0], 'progress': ''}))
        with patch.dict(registry.ADAPTERS, {original.name: original}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                controller.launch_gate.clear()
                submitted = await controller.submit(original.name, 'local input', {'timeout': 15})
                registry.ADAPTERS[original.name] = changed
                controller.launch_gate.set()
                job = controller.jobs[submitted['id']]
                await job.task
                assert job.state == 'succeeded', job.view()
                assert job.returncode == 5 and job.progress_total == job.progress_current == 2
                assert controller.candidates[0]['value'] == '/Repo/File.py:7'
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_json_selection_preserves_each_finding_record_on_same_file():
    from warden.custom_tool_setup import parser_preview

    data = {'name': 'nested-fixture', 'executable': sys.executable,
            'output': {'format': 'json', 'kind': 'finding_candidate', 'field': 'results[*].path'}}
    sample = json.dumps({'results': [{'path': '/Repo/A.py', 'rule': 'one'}, {'path': '/Repo/A.py', 'rule': 'two'}]})
    result = parser_preview(data, sample)
    assert result['total'] == 2
    assert {json.loads(row['raw'])['rule'] for row in result['candidates']} == {'one', 'two'}


def test_exact_native_arguments_replace_defaults_and_accept_multiline_values(tmp_path):
    from warden.tool_options import parse_form, tool_schema

    adapter = CustomAdapter(validate({'name': 'exact-fixture', 'executable': sys.executable,
        'options': {'required_control': {'flag': '--required', 'required': True, 'default': 'generated'}},
        'input': {'kind': 'text'}, 'args': ['--automatic'], 'output': {'format': 'raw'}}))
    with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
        options = parse_form(adapter.name, tool_schema(adapter.name),
            {'exact_args': '-c\n"print(123)"\n{target}', 'input_value': 'text with spaces'})
        effective, command = adapter.prepare('', options)
        assert command == [sys.executable, '-c', 'print(123)', 'text with spaces']
        assert effective['input_value'] == 'text with spaces'


def test_custom_native_flag_satisfies_required_form_control_without_duplicate(tmp_path):
    from warden.tool_options import parse_form, tool_schema

    words = tmp_path / 'word list'
    words.write_text('public\n')
    adapter = CustomAdapter(validate({'name': 'control-fixture', 'executable': 'cat', 'args': [],
        'options': {'dictionary': {'flag': '-w', 'type': 'path', 'required': True}}}))
    with patch.dict(registry.ADAPTERS, {adapter.name: adapter}):
        options = parse_form(adapter.name, tool_schema(adapter.name), {'native_args': '-w "' + str(words) + '" --new-flag=x'})
        _, command = adapter.prepare('https://lab.invalid/', options)
        assert command.count('-w') == 1 and command[-1] == '--new-flag=x'
