import base64
import json

import pytest

from warden.adapters.native_args import expand
from warden.core import Controller, Job, Rejected, Scope, command_for, scan_wordlist
from warden.ffuf import scoped
from warden.meter import RequestMeter, SharedGovernor
from warden.tool_options import parse_form, tool_schema


@pytest.mark.parametrize('url', ['https://lab.invalid/FUZZ', 'https://lab.invalid/?q=FUZZ',
                                'https://FUZZ.lab.invalid/'])
def test_fuzz_url_is_emitted_at_exact_selected_position(tmp_path, url):
    words = tmp_path / 'words'
    words.write_text('test\n')
    options = {'wordlist': str(words), 'native_args': '-u ' + url}
    command = command_for('ffuf', 'https://lab.invalid/', options, 5)
    assert command[command.index('-u') + 1] == url
    assert command.count('-u') == 1
    scoped('https://lab.invalid/', expand('ffuf', options), Scope(['lab.invalid', '*.lab.invalid']))


def test_arbitrary_payload_content_is_not_interpreted_as_paths_before_launch(tmp_path):
    words = tmp_path / 'words'
    text = '../admin\n?a=<svg>%00\nhttps://outside.invalid/\n\\weird\nadmin\n'
    words.write_text(text)
    assert scan_wordlist(str(words), native_input=True) == 2
    assert words.read_text() == text


def test_body_and_repeated_headers_preserve_native_values_without_method_approval(tmp_path):
    words = tmp_path / 'words'
    words.write_text('one\ntwo\n')
    options = expand('ffuf', {'wordlist': str(words), 'native_args':
        '-d "q=FUZZ" -H "Content-Type: application/x-www-form-urlencoded" -H "X-Test: a,b"'})
    assert json.loads(options['headers']) == ['Content-Type: application/x-www-form-urlencoded', 'X-Test: a,b']
    assert parse_form('ffuf', tool_schema('ffuf'), options)['request_body'] == 'q=FUZZ'
    command = command_for('ffuf', 'https://lab.invalid/search', options, 5)
    assert command[command.index('-X') + 1] == 'POST'
    assert command[command.index('-u') + 1] == 'https://lab.invalid/search'
    assert command[command.index('-d') + 1] == 'q=FUZZ'
    assert command.count('-H') == 2


def test_scope_header_and_auth_contracts_are_enforced_before_launch():
    scope = Scope(['lab.invalid', '*.lab.invalid'])
    with pytest.raises(Rejected, match='outside scope'):
        scoped('https://lab.invalid', {'fuzz_url': 'https://FUZZ.outside.invalid/'}, scope)
    with pytest.raises(Rejected, match='wildcard'):
        scoped('https://lab.invalid', {'fuzz_url': 'https://FUZZ.lab.invalid/'}, Scope(['lab.invalid']))
    with pytest.raises(Rejected, match='auth profiles'):
        scoped('https://lab.invalid', {'headers': '["Host: FUZZ.lab.invalid"]', 'profile': 'role-user'}, scope)
    scoped('https://lab.invalid', {'headers': '["Content-Length: 0"]'}, scope)


def test_optional_meter_allows_arbitrary_paths_but_retains_selected_scope_filter():
    meter = RequestMeter(SharedGovernor(5, 5), Scope(['lab.invalid']), 5, lambda *a, **kw: None,
                         fuzzing=True)
    assert meter.allowed('https://lab.invalid/%2e%2e/public?q=%ff')
    assert not meter.allowed('https://outside.invalid/%2e%2e/public')
    assert meter.allowed('https://lab.invalid/admin')
    meter.allow_sensitive = True
    assert meter.allowed('https://lab.invalid/admin')


def test_body_inputs_are_distinct_candidates_and_held_virtual_hosts_are_not_results():
    controller = Controller(Scope(['127.0.0.1', '*.lab.invalid']), True)
    job = Job('one', 'ffuf', 'http://127.0.0.1/', [], options={'sensitive_approved': True})
    for word in (b'one', b'two'):
        controller._candidate(job, json.dumps({'url': job.target, 'status': 200,
            'input': {'FUZZ': base64.b64encode(word).decode()}}))
    assert len(controller.candidates) == 2
    job.options['headers'] = '["Host: FUZZ.lab.invalid"]'
    controller._candidate(job, json.dumps({'url': job.target, 'status': 403,
        'input': {'FUZZ': base64.b64encode(b'outside.invalid/').decode()}}))
    assert len(controller.candidates) == 2 and controller.dropped == 1
