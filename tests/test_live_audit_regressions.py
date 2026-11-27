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


def test_asnmap_missing_credentials_rejects_before_creating_a_job():
    from unittest.mock import patch

    import pytest

    from warden.core import Controller, Rejected, Scope

    with patch('warden.secrets._keyring', return_value=None):
        controller = Controller(Scope(['example.com']), True)
    with pytest.raises(Rejected, match='requires PDCP_API_KEY'):
        controller._prepare('asnmap', 'example.com', {})
    assert not controller.jobs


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
