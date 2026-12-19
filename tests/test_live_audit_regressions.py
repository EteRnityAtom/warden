from warden.adapters.native_args import expand
from warden.adapters.registry import get


def test_wfuzz_returns_only_actual_url_results_not_target_banner(tmp_path):
    adapter = get('wfuzz')
    assert adapter.parse_line('Target: https://lab.invalid/FUZZ') is None
    assert adapter.parse_line('https://lab.invalid/FUZZ') is None
    assert adapter.parse_line('default') is None
    assert adapter.parse_line('https://lab.invalid/robots.txt').value.endswith('/robots.txt')
    words = tmp_path / 'words'
    words.write_text('robots.txt\n')
    command = adapter.build_cmd('https://lab.invalid', {'wordlist': str(words)}, 5)
    assert command[command.index('-o') + 1] == 'field'
    assert command[command.index('--field') + 1] == 'url'


def test_declared_proxy_flags_and_urlfinder_rate_are_available_natively():
    from warden.adapters.registry import ADAPTERS

    assert expand('urlfinder', {'native_args': '-rl2 -timeout5'}) == {'rate': 2, 'native_timeout': 5}
    for name, adapter in ADAPTERS.items():
        spec = getattr(adapter, 'spec', None)
        if getattr(spec, 'proxy_flag', None):
            assert expand(name, {'native_args': [spec.proxy_flag, 'http://127.0.0.1:8080']})['proxy'] == 'http://127.0.0.1:8080'


def test_auth_configuration_matches_each_provider_cli():
    assert '-auth=false' in get('asnmap').build_cmd('example.com', {}, 5)
    command = get('urlfinder').build_cmd('example.com', {}, 5)
    assert '-duc' in command
    assert not any(arg.startswith('-auth') for arg in command)


def test_asnmap_without_a_key_is_unlaunchable_instead_of_prompting():
    import pytest
    from unittest.mock import patch

    from warden.core import Controller, Rejected, Scope
    from warden.planning import readiness

    with patch('warden.secrets._keyring', return_value=None):
        controller = Controller(Scope(['example.com']), True)
    # -auth=false only skips the interactive configurator. The API still needs
    # a key: a rejected lookup makes asnmap open /dev/tty, which no headless
    # launch can answer, so the launch is refused with the fix instead.
    with pytest.raises(Rejected, match='PDCP API key'):
        controller._prepare('asnmap', 'example.com', {})
    with patch('warden.secrets._keyring', return_value=None):
        native = Controller(Scope(['example.com']), True, native_mode=True)
    # Native mode is not exempt either: an unauthenticated asnmap printed its
    # banner, answered nothing and left the stage empty with no cause.
    with pytest.raises(Rejected, match='PDCP API key'):
        native._prepare('asnmap', 'example.com', {})
    state = readiness(controller, 'asnmap')
    assert state['ready'] is False
    assert state['missing_keys'] == ['PDCP_API_KEY']
    assert not controller.jobs


def test_asnmap_accepts_a_key_from_the_environment_or_its_own_config(tmp_path, monkeypatch):
    """A host already set up for asnmap outside Warden must not be refused."""
    import pytest
    from unittest.mock import patch

    from warden.core import Controller, Rejected, Scope
    from warden.planning import readiness

    def controller():
        with patch('warden.secrets._keyring', return_value=None):
            return Controller(Scope(['example.com']), True, native_mode=True)

    def allowed(instance):
        try:
            instance._prepare('asnmap', 'example.com', {})
        except Rejected as exc:
            # A different refusal (a missing binary, for instance) is fine; the
            # key must not be the reason.
            assert 'PDCP' not in str(exc)
            return False
        return True

    monkeypatch.delenv('PDCP_API_KEY', raising=False)
    monkeypatch.setenv('XDG_CONFIG_HOME', str(tmp_path))
    without = controller()
    with pytest.raises(Rejected, match='PDCP API key'):
        without._prepare('asnmap', 'example.com', {})
    assert readiness(without, 'asnmap')['missing_keys'] == ['PDCP_API_KEY']

    monkeypatch.setenv('PDCP_API_KEY', 'env-key-not-real')
    from_env = controller()
    assert allowed(from_env)
    assert readiness(from_env, 'asnmap')['missing_keys'] == []

    monkeypatch.delenv('PDCP_API_KEY')
    provider = tmp_path / 'asnmap'
    provider.mkdir()
    (provider / 'config.yaml').write_text('# provider config\napi_key: config-key-not-real\n')
    from_config = controller()
    assert allowed(from_config)
    assert readiness(from_config, 'asnmap')['missing_keys'] == []


def test_a_pipeline_skips_an_optional_asnmap_stage_without_a_key(tmp_path):
    """An optional stage that cannot launch is skipped, not a dead run."""
    import asyncio
    import os
    from unittest.mock import patch

    from warden.core import Controller, Scope

    binary = tmp_path / 'asnmap'
    binary.write_text('#!/bin/sh\nexit 1\n')
    binary.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(['example.com']), True)
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH']}):
                run = await controller.run_pipeline({
                    'version': 1, 'target': 'example.com', 'timeout': 20,
                    'nodes': [{'id': 'asn', 'tool': 'asnmap', 'input': 'target',
                               'output': 'asset', 'on_upstream_failure': 'skip'}]})
                await controller.runs[run['id']]['task']
            return controller.runs[run['id']]
        finally:
            await controller.close()

    with patch('warden.secrets._keyring', return_value=None):
        state = asyncio.run(scenario())
    assert state['nodes']['asn']['state'] == 'skipped'
    assert 'PDCP API key' in state['nodes']['asn']['reason']
    assert any('PDCP API key' in row['reason'] for row in state.get('warnings', []))


def test_a_pipeline_skips_an_optional_stage_whose_binary_is_absent(tmp_path):
    """A binary that is not installed is a readiness gap, not 100 failed jobs.

    A deep recon run spent every urlfinder job failing at spawn with "tool
    executable is missing". The stage must end skipped, with one reason, before
    it submits a job that cannot launch.
    """
    import asyncio
    from unittest.mock import patch

    from warden.core import Controller, Scope

    async def scenario():
        controller = Controller(Scope(['example.com']), True)
        try:
            run = await controller.run_pipeline({
                'version': 1, 'target': 'example.com', 'timeout': 20,
                'nodes': [{'id': 'urlfinder', 'tool': 'urlfinder', 'input': 'target',
                           'output': 'endpoint', 'on_upstream_failure': 'skip'}]})
            await controller.runs[run['id']]['task']
            return controller.runs[run['id']]
        finally:
            await controller.close()

    with patch('shutil.which', return_value=None), \
            patch('warden.environment.installed_binary', return_value=None):
        state = asyncio.run(scenario())
    stage = state['nodes']['urlfinder']
    assert stage['state'] == 'skipped', stage
    assert stage['reason'] == 'urlfinder is not installed on the daemon PATH; run setup'
    assert state['job_ids'] == [], 'an absent binary must submit no job'
    assert any('urlfinder is not installed' in row['reason']
               for row in state.get('warnings', [])), 'the run must warn once'


def test_arjun_native_delay_and_threads_are_not_silently_overwritten():
    import pytest

    from warden.core import Rejected

    adapter = get('arjun')
    command = adapter.build_cmd('https://example.com', {'native_args': '-t2 -d0 -T5'}, 5)
    assert '--stable' not in command
    assert command[command.index('-t') + 1] == '2'
    assert command[command.index('-d') + 1] == '0'
    assert '--stable' in adapter.build_cmd('https://example.com', {'native_args': '--stable -t1'}, 5)
    for raw in ('--stable -t2', '--stable -d1', '-d1 -t2'):
        with pytest.raises(Rejected, match='Arjun'):
            adapter.build_cmd('https://example.com', {'native_args': raw}, 5)


def test_a_stored_pdcp_key_keeps_asnmap_noninteractive_and_travels_in_the_environment(tmp_path):
    """A stored key is what makes asnmap work; -auth stays off so it never prompts."""
    import asyncio
    import os
    from unittest.mock import patch

    from warden.core import Controller, Scope
    from warden.planning import prepare

    binary = tmp_path / 'asnmap'
    binary.write_text('#!/bin/sh\n'
                      'test -n "$PDCP_API_KEY" || exit 3\n'
                      'printf "%s\\n" "$@" > "$ASNMAP_ARGV"\n'
                      'printf "104.16.0.0/14\\n"\n')
    binary.chmod(0o700)
    argv_file = tmp_path / 'argv.txt'

    async def scenario():
        controller = Controller(Scope([], enforce=False), True)
        controller.secrets.set('PDCP_API_KEY', 'test-key-not-real')
        try:
            with patch.dict(os.environ, {
                    'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
                    'ASNMAP_ARGV': str(argv_file)}):
                planned = await prepare(controller, 'asnmap', 'example.com', {})
                submitted = await controller.submit('asnmap', 'example.com', {})
                job = controller.jobs[submitted['id']]
                await job.task
            return job, planned, list(controller.events)
        finally:
            await controller.close()

    with patch('warden.secrets._keyring', return_value=None):
        job, planned, events = asyncio.run(scenario())
    arguments = argv_file.read_text().split()
    # The key travels in the environment; -auth would ask a terminal for it.
    assert '-auth=false' in arguments
    assert '-auth' not in arguments
    assert job.state == 'succeeded'
    assert job.candidates == 1
    # The previewed argv is the launched argv.
    assert planned['argv'] == job.command
    assert 'test-key-not-real' not in ' '.join(planned['argv'])
    assert 'test-key-not-real' not in str(events)
