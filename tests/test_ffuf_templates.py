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


def test_reflected_path_input_dedups_with_other_tools():
    controller = Controller(Scope(['127.0.0.1']), True)
    spider = Job('spider', 'gospider', 'http://127.0.0.1/', [])
    controller._candidate(spider, 'http://127.0.0.1/admin/')
    job = Job('fuzz', 'ffuf', 'http://127.0.0.1/', [])
    controller._candidate(job, json.dumps({
        'url': 'http://127.0.0.1/admin/', 'status': 200, 'length': 120,
        'input': {'FUZZ': base64.b64encode(b'admin').decode()}}))
    assert len(controller.candidates) == 1
    observations = controller.candidates[0].get('observations', [])
    assert any(row.get('job') == job.id for row in observations)


def test_ffuf_wildcard_flush_drops_all_copies_and_keeps_distinct_response():
    controller = Controller(Scope(['127.0.0.1']), True)
    job = Job('wild', 'ffuf', 'http://127.0.0.1/', [])
    for index in range(26):
        controller._candidate(job, json.dumps({
            'url': f'http://127.0.0.1/page-{index}', 'status': 403,
            'length': 4576, 'words': 656, 'lines': 90,
            'input': {'FUZZ': base64.b64encode(f'page-{index}'.encode()).decode()}}))
    controller._candidate(job, json.dumps({
        'url': 'http://127.0.0.1/real', 'status': 200, 'length': 900,
        'words': 100, 'lines': 20,
        'input': {'FUZZ': base64.b64encode(b'real').decode()}}))
    assert len(controller.candidates) == 0
    controller._flush_deferred_candidates(job)
    assert [row['value'] for row in controller.candidates] == ['http://127.0.0.1/real']
    assert job.dropped == 26


def test_body_input_matching_a_url_part_stays_distinct():
    controller = Controller(Scope(['127.0.0.1']), True)
    spider = Job('spider', 'gospider', 'http://127.0.0.1/', [])
    controller._candidate(spider, 'http://127.0.0.1/admin')
    job = Job('body', 'ffuf', 'http://127.0.0.1/admin', [],
              options={'request_body': 'q=FUZZ'})
    controller._candidate(job, json.dumps({
        'url': 'http://127.0.0.1/admin', 'status': 200, 'length': 120,
        'input': {'FUZZ': base64.b64encode(b'admin').decode()}}))
    assert len(controller.candidates) == 2


def test_ffuf_host_fuzz_reflected_in_url_dedups_with_other_tools():
    controller = Controller(Scope(['*.lab.invalid']), True)
    job = Job('host-fuzz', 'ffuf', 'http://lab.invalid/', [])
    controller._candidate(job, json.dumps({
        'url': 'http://api.lab.invalid/', 'status': 200,
        'input': {'FUZZ': base64.b64encode(b'api').decode()}}))
    other = Job('other', 'gospider', 'http://lab.invalid/', [])
    controller._candidate(other, 'http://api.lab.invalid/')
    assert len(controller.candidates) == 1
