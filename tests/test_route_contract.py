"""Route coverage, fail-closed policy and the updated input contracts."""

import asyncio
import json
import os
from dataclasses import replace
from unittest.mock import patch

import pytest

from warden.adapters import plugins, registry
from warden.adapters.enum import arjun_line
from warden.adapters.extra import subzy_target
from warden.adapters.spec import ToolSpec
from warden.config.subzy import stage_fingerprints, validate_fingerprints
from warden.core import TOOL_OPTIONS, Controller, Rejected, Scope, scan_wordlist
from warden.environment import configure_path
from warden.routing import route_for


def test_every_metered_adapter_is_routable_or_explicitly_blocked():
    for name, adapter in registry.ADAPTERS.items():
        spec = getattr(adapter, 'spec', None)
        if not Controller._uses_meter(name) or getattr(spec, 'blocked_reason', ''):
            continue
        native = 'proxy' in TOOL_OPTIONS.get(name, set()) or (spec is not None and
                 ('proxy' in spec.options or spec.proxy_flag is not None))
        with patch('warden.routing.wrapper_path', return_value='/usr/bin/proxychains4'):
            mode = route_for(name, 'http://127.0.0.1:12345', native, spec)
        assert mode in {'native', 'environment', 'proxychains', 'mediated-fetch'}, name


@pytest.mark.parametrize('tool', ['kiterunner', 'smuggler', 'cloud_enum'])
def test_intentional_blocks_are_visible_and_reject_before_job_creation(tool, tmp_path):
    adapter = registry.get(tool)
    assert adapter.spec.blocked_reason
    row = next(row for row in registry.compatibility() if row['name'] == tool)
    assert row['launchable'] is False and row['blocked_reason']
    controller = Controller(Scope(['lab.invalid']), True)
    target = 'lab.invalid' if tool == 'cloud_enum' else 'http://lab.invalid/'
    kite = tmp_path / 'valid-extension.kite'
    kite.write_bytes(b'fixture')
    with pytest.raises(Rejected, match=tool):
        asyncio.run(controller.submit(tool, target, {'wordlist': str(kite)} if tool == 'kiterunner' else {}))
    assert not controller.jobs


@pytest.mark.parametrize('host', ['admin.lab.invalid', 'auth.lab.invalid', 'reset.lab.invalid'])
def test_host_keyed_subzy_still_uses_meter_without_path_false_positive(host, tmp_path):
    fingerprints = tmp_path / 'fingerprints.json'
    fingerprints.write_text('[{"service":"lab","fingerprint":"fixture","nxdomain":false}]')
    controller = Controller(Scope(['*.lab.invalid']), True)
    options, command = controller._prepare('subzy', host, {'fingerprints': str(fingerprints)})
    assert Controller._uses_meter('subzy')
    assert command[0] == 'warden-subzy' and '--verify_ssl' in command
    assert command[command.index('--target') + 1] == host
    assert options['fingerprints'] == str(fingerprints)


def test_subzy_result_cannot_be_reattributed_from_another_host():
    from warden.adapters.extra import subzy_line

    assert subzy_target('[ VULNERABLE ] - outside.invalid', 'lab.invalid') is None
    assert subzy_target('[ VULNERABLE ] - lab.invalid:1234', 'lab.invalid') is None
    parsed = subzy_target('[ VULNERABLE ] - lab.invalid [ service.example ]', 'lab.invalid')
    assert parsed.value == 'lab.invalid'
    assert subzy_line('[ VULNERABLE ] - lab.invalid [ service.example ]').value == 'lab.invalid'


@pytest.mark.parametrize('name', ['q', 'user[]', 'field.name', 'key-', 'q[0]'])
def test_current_arjun_names_are_not_truncated(name):
    parsed = arjun_line(f'parameter detected: {name}, based on: body length', 'http://lab.invalid/')
    assert parsed.record['parameters'] == [name]


def test_arjun_does_not_accept_a_valid_prefix_of_a_bad_token():
    assert arjun_line('parameter detected: user@invalid, based on: body length', 'http://lab.invalid/') is None


def test_path_priority_is_deterministic_and_idempotent(tmp_path):
    managed, gobin, localbin, unrelated = (tmp_path / 'private', tmp_path / 'go/bin',
                                           tmp_path / '.local/bin', tmp_path / 'python/bin')
    gobin.mkdir(parents=True)
    localbin.mkdir(parents=True)
    with (patch('warden.environment.managed_bin', return_value=managed),
          patch('warden.environment.Path.home', return_value=tmp_path),
          patch.dict(os.environ, {'PATH': os.pathsep.join(map(str, [unrelated, managed, gobin, managed]))})):
        configure_path()
        first = os.environ['PATH']
        configure_path()
        assert os.environ['PATH'] == first
        assert first.split(os.pathsep) == list(map(str, [managed, gobin, localbin, unrelated]))


def test_path_adds_user_local_bin_even_when_parent_path_omits_it(tmp_path):
    managed, unrelated = tmp_path / 'private', tmp_path / 'python/bin'
    localbin = tmp_path / '.local/bin'
    with (patch('warden.environment.managed_bin', return_value=managed),
          patch('warden.environment.Path.home', return_value=tmp_path),
          patch.dict(os.environ, {'PATH': str(unrelated)})):
        configure_path()
        assert os.environ['PATH'].split(os.pathsep) == list(map(str, [managed, unrelated]))
        localbin.mkdir(parents=True)
        configure_path()
        assert os.environ['PATH'].split(os.pathsep) == list(map(str, [managed, localbin, unrelated]))


def test_prompt_reply_cannot_replace_target_stdin():
    base = ToolSpec('fixture', 'fixture', lambda t, o, r: ['fixture'], lambda line: None)
    assert plugins.rejection(replace(base, stdin=True, prompt_reply='quit\n'), set())


def test_subzy_fingerprints_are_local_validated_and_private(tmp_path):
    source = tmp_path / 'fingerprints.json'
    content = '[{"service":"lab","fingerprint":"fixture","nxdomain":false}]'
    source.write_text(content, encoding='utf-8-sig')
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    digest = stage_fingerprints(str(source), str(workspace))
    staged = workspace / 'subzy/fingerprints.json'
    assert len(digest) == 64 and json.loads(staged.read_text())[0]['service'] == 'lab'
    assert staged.stat().st_mode & 0o077 == 0
    with pytest.raises(Rejected):
        validate_fingerprints('{"not":"a list"}')


def test_subzy_installer_uses_private_binary_not_upstream_fallback():
    from warden.install import resolve, shipped_tools

    assert shipped_tools()['subzy'] == 'warden-subzy'
    with patch('warden.install._binary_path', return_value=None):
        plan = resolve('subzy', 'warden-subzy')
    assert plan['method'] == 'subzy-metered' and plan['binary'] == 'warden-subzy'


def test_dns_wordlists_allow_sensitive_host_labels_without_allowing_http_paths(tmp_path):
    words = tmp_path / 'words'
    words.write_text('admin\nauth\nreset\n', encoding='utf-8-sig')
    for tool in ('puredns', 'shuffledns'):
        asyncio.run(Controller._check_wordlist(tool, {'wordlist': str(words)}))
    asyncio.run(Controller._check_wordlist('ffuf', {'wordlist': str(words)}))


def test_dag_preflights_every_http_wordlist_before_any_job_starts(tmp_path):
    words = tmp_path / 'words'
    words.write_text('x' * 65536 + '\n')
    controller = Controller(Scope(['lab.invalid']), True)
    nodes = [{'id': 'probe', 'tool': 'httpx', 'target': 'http://lab.invalid/', 'options': {}, 'after': []},
             {'id': 'content', 'tool': 'feroxbuster', 'target': 'http://lab.invalid/',
              'options': {'wordlist': str(words)}, 'after': ['probe']}]
    with pytest.raises(Rejected, match='overlong'):
        asyncio.run(controller.run_dag(nodes))
    assert not controller.jobs and not controller.runs


def test_wordlist_lines_are_bounded_and_special_files_do_not_block(tmp_path):
    words = tmp_path / 'words'
    words.write_text(' ' * 2000 + '\n')
    with pytest.raises(Rejected, match='overlong'):
        scan_wordlist(str(words))
    fifo = tmp_path / 'fifo'
    os.mkfifo(fifo)
    with pytest.raises(Rejected, match='regular'):
        scan_wordlist(str(fifo))


def test_resource_scope_rejects_fifo_without_waiting_for_writer(tmp_path):
    from warden.ingest import load_resource_scope

    fifo = tmp_path / 'resource-scope.fifo'
    os.mkfifo(fifo)
    with pytest.raises(Rejected, match='regular'):
        load_resource_scope(str(fifo))
