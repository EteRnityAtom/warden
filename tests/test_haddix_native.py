"""Regression coverage for the Haddix-native additions.

These tests are local and deterministic: they inspect reviewed argv, the
bundled canary wordlist, same-URL metadata comparator and screenshot path
containment. They do not launch HTTPX, Chrome or a target.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from warden.core import (
    Controller,
    Job,
    Rejected,
    Scope,
    _body_asn,
    _body_hash,
    _body_waf,
    command_for,
)
from warden.triage import classify_url
from warden.web import _screenshot_payload
from warden.wordlists import list_wordlists, resolve_wordlist


def test_haddix_httpx_preset_adds_the_wide_probe_without_duplicating_threads():
    command = command_for('httpx', 'https://lab.test', {
        'haddix_preset': True, 'body_hash': True, 'screenshot': True,
        'threads': 5, 'rate': 2,
    }, 5)
    for flag in ('-sc', '-title', '-cl', '-server', '-asn', '-location', '-fr',
                 '-pa', '-random-agent', '-hash', '-ss', '-esb', '-ehb'):
        assert flag in command, flag
    assert command[command.index('-ports') + 1] == '80,8080,443,8443,4443,8888'
    assert command[command.index('-t') + 1] == '15'
    assert command[command.index('-hash') + 1] == 'sha256'
    assert command.count('-t') == 1


def test_httpx_spells_out_a_status_range_because_its_parser_rejects_one():
    # "-mc 200-500" is a fatal strconv error in the installed httpx build, so
    # the reviewed status grammar's range is expanded before it reaches argv.
    command = command_for('httpx', 'https://lab.test', {'match_codes': '200-500'}, 5)
    codes = command[command.index('-mc') + 1].split(',')
    assert (codes[0], codes[-1], len(codes)) == ('200', '500', 301)
    assert '200-500' not in command


def test_alive_gate_probe_drops_the_per_ip_dialing_but_keeps_the_ports():
    # Measured on five coderabbit.ai hosts: -pa turned 20 URLs into 68 rows at
    # 239 s, while the gate probe emitted the same 20 URLs in 122 s. -ports is
    # what adds the :8080 and :8443 endpoints, so the gate keeps it, and
    # -timeout/-retries made no measurable difference (228.7 s against 239.5 s).
    command = command_for('httpx', 'https://lab.test', {
        'gate_probe': True, 'body_hash': True, 'threads': 5,
    }, 5)
    for flag in ('-sc', '-title', '-cl', '-server', '-asn', '-location', '-fr',
                 '-ports', '-random-agent', '-hash', '-td'):
        assert flag in command, flag
    assert '-pa' not in command
    assert command[command.index('-ports') + 1] == '80,8080,443,8443,4443,8888'
    assert command[command.index('-t') + 1] == '15'


def test_wide_preset_and_gate_probe_are_mutually_exclusive():
    # gate_probe is the wide preset minus -pa, so both together would silently
    # drop the flag haddix_preset documents; the builder refuses instead, with
    # the message the shared predicate owns.
    from warden.adapters.options import probe_preset_conflict

    options = {'haddix_preset': True, 'gate_probe': True}
    message = probe_preset_conflict(options)
    assert message and "mutually exclusive" in message
    assert probe_preset_conflict({'gate_probe': True}) is None
    with pytest.raises(Rejected) as refused:
        command_for('httpx', 'https://lab.test', options, 5)
    assert str(refused.value) == message


def test_pipeline_submit_rejects_conflicting_probe_presets():
    # The builder refuses the pair, but a submitted pipeline used to find out
    # only when its stage launched the first job; it must fail at submit.
    from warden.adapters.options import probe_preset_conflict
    from warden.pipelines import validate

    message = probe_preset_conflict({"haddix_preset": True, "gate_probe": True})
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    try:
        spec = {"version": 1, "target": "https://lab.test/", "nodes": [
            {"id": "probe", "tool": "httpx", "input": "target",
             "output": "endpoint",
             "options": {"haddix_preset": True, "gate_probe": True}}]}
        with pytest.raises(Rejected) as refused:
            validate(controller, spec, check_tools=False)
        # Same predicate, so submit-time and build-time refusals cannot drift.
        assert message in str(refused.value)
        for options in ({"haddix_preset": True}, {"gate_probe": True}):
            spec["nodes"][0]["options"] = dict(options)
            checked = validate(controller, spec, check_tools=False)
            assert checked["nodes"][0]["options"] == options
    finally:
        asyncio.run(controller.close())


def test_haddix_preset_is_opt_in():
    command = command_for('httpx', 'https://lab.test', {'rate': 2}, 5)
    assert '-pa' not in command and '-sc' not in command
    assert command[command.index('-t') + 1] == '5'


def test_screenshot_requires_native_execution_instead_of_bypassing_the_meter():
    controller = Controller(Scope(['lab.test']), True, native_mode=False)

    async def scenario():
        with pytest.raises(Rejected, match='native execution'):
            await controller.submit('httpx', 'https://lab.test', {'screenshot': True})
        await controller.close()

    asyncio.run(scenario())


def test_quick_hits_is_a_bundled_named_wordlist():
    path = Path(resolve_wordlist('@quick-hits'))
    assert path.is_file()
    values = path.read_text(encoding='utf-8').splitlines()
    assert len(values) == 419 and len(set(values)) == 419
    assert 'admin' in values and 'swagger.json' in values
    assert all(value and not value.startswith('#') for value in values)


def test_packaged_wordlist_is_listed_with_its_name():
    rows = asyncio.run(list_wordlists(
        'quick-hits', roots=(Path(resolve_wordlist('@quick-hits')).parent,)))
    assert any(row['name'] in {'quick-hits', 'haddix-quick-hits'} for row in rows)


def test_idor_and_hunt_parameters_are_routing_buckets():
    assert 'idor' in classify_url('https://lab.test/account?account_id=42')
    assert 'idor' in classify_url('https://lab.test/item?item_id=42')
    assert 'sqli' in classify_url('https://lab.test/view?ticket=42')
    assert 'sqli' in classify_url('https://lab.test/view?author=42')


def test_body_hash_asn_and_waf_are_bounded_metadata():
    digest = 'a' * 64
    assert _body_hash({'hash': {'body_sha256': digest}}) == digest
    assert _body_hash({'asn': 'AS64500'}) == ''
    assert _body_asn({'asn': {'asn': 64500, 'org': 'Lab', 'country': 'ZZ'}}) == '64500 | Lab | ZZ'
    assert _body_asn({'asn': {'as_number': 'AS64500', 'as_name': 'Lab', 'as_country': 'ZZ'}}) == 'AS64500 | Lab | ZZ'
    assert _body_waf({'waf': 'Cloudflare'}) == 'Cloudflare'
    assert _body_waf({'cdn': True}) == ''


def test_monitor_metadata_changes_detect_same_url_body_and_asn_drift():
    controller = Controller(Scope(['lab.test']), True)
    job = Job('job', 'httpx', 'https://lab.test', [])
    job.observed.add('https://lab.test/app.js')
    controller.candidates = [{
        'job': 'job', 'value': 'https://lab.test/app.js',
        'body_hash': 'b' * 64, 'asn': '64500 | Lab',
    }]
    metadata = controller._monitor_metadata(job)
    assert metadata['https://lab.test/app.js']['body_hash'] == 'b' * 64
    assert controller._metadata_changes(metadata, {
        'https://lab.test/app.js': {'body_hash': 'a' * 64, 'asn': '64500 | Lab'},
    }) == ['https://lab.test/app.js']
    assert controller._metadata_changes(metadata, metadata) == []
    controller.candidates[0].pop('body_hash')
    disappeared = controller._monitor_metadata(job)
    assert disappeared['https://lab.test/app.js'] == {'asn': '64500 | Lab'}
    assert controller._metadata_changes(disappeared, metadata) == ['https://lab.test/app.js']


def test_monitor_emits_a_same_url_body_change(tmp_path):
    binary = tmp_path / 'httpx'
    marker = tmp_path / 'runs'
    digest = 'a' * 64
    binary.write_text(
        '#!/bin/sh\n'
        f'if [ -f {marker} ]; then d={"b" * 64}; else d={digest}; fi\n'
        f'echo run >> {marker}\n'
        'printf \'{"url":"https://lab.test/app.js","hash":{"body_sha256":"%s"}}\\n\' "$d"\n')
    binary.chmod(0o755)

    async def scenario():
        controller = Controller(Scope(['lab.test']), True)
        monitor = await controller.monitor_start(
            'httpx', 'https://lab.test/app.js', {'rate': 1, 'body_hash': True}, interval=1)
        try:
            for _ in range(40):
                if any(event['kind'] == 'monitor_diff' for event in controller.events):
                    break
                await asyncio.sleep(0.1)
            changed = next(event for event in controller.events
                           if event['kind'] == 'monitor_diff')
            assert changed['changed_count'] == 1
            assert changed['changed'] == ['https://lab.test/app.js']
        finally:
            await controller.monitor_stop(monitor['id'])
            await controller.close()

    with patch.dict('os.environ', {'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
        asyncio.run(scenario())


def test_screenshot_is_copied_out_of_the_job_workspace_and_contained():

    controller = Controller(Scope(['lab.test']), True)
    with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as private:
        root = Path(workspace)
        shot = root / 'output' / 'screenshot' / 'page.png'
        shot.parent.mkdir(parents=True)
        shot.write_bytes(b'\x89PNG\r\n\x1a\nfixture')
        job = Job('abc123def456', 'httpx', 'https://lab.test', [])
        job.tool_workspace = type('Workspace', (), {'name': str(root)})()
        with patch('warden.environment.data_root', return_value=Path(private)):
            relative = controller._persist_screenshot(
                job, {'screenshot_path': 'output/screenshot/page.png'},
                'https://lab.test/')
            assert relative == f'{job.id}/' + relative.split('/')[1]
            assert (Path(private) / 'screenshots' / relative).read_bytes().startswith(b'\x89PNG')
            assert _screenshot_payload(relative)[1] == 'image/png'
            with pytest.raises(FileNotFoundError):
                _screenshot_payload(f'{job.id}/' + '0' * 20 + '.png')


def test_screenshot_path_cannot_escape_the_private_root():
    with pytest.raises(ValueError):
        _screenshot_payload('../outside.png')
    with pytest.raises(ValueError):
        _screenshot_payload('abc123def456/../../outside.png')
