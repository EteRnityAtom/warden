"""Linux platform gate and one data-root rule for the launchers and entry points.

``warden.sh`` and ``install.sh`` refused a relative ``XDG_DATA_HOME``, while
``data_root()`` fell back to ``~/.local/share`` without a word. The same
mistyped value therefore selected a different data root depending on which
entry point ran, and a daemon could be serving a root the operator never named.
"""
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from warden import environment
from warden.cli import default_socket, parser
from warden.core import Rejected
from warden.environment import data_root

PROJECT = Path(__file__).resolve().parents[1]


def test_platform_info_accepts_plain_linux_without_wsl(monkeypatch):
    monkeypatch.delenv('WSL_INTEROP', raising=False)
    monkeypatch.delenv('WSL_DISTRO_NAME', raising=False)
    monkeypatch.setattr(environment, '_read_os_release',
                        lambda: {'ID': 'ubuntu', 'ID_LIKE': 'debian',
                                 'NAME': 'Ubuntu', 'PRETTY_NAME': 'Ubuntu 24.04.1 LTS'})
    monkeypatch.setattr(environment, '_kernel_release', lambda: '6.8.0-45-generic')

    info = environment.require_linux()

    assert info['supported'] is True
    assert info['linux'] is True
    assert info['wsl'] is False
    assert info['distro'] == 'ubuntu'
    assert info['id_like'] == ['debian']
    assert info['name'] == 'Ubuntu 24.04.1 LTS'


def test_wsl_is_reported_but_not_required(monkeypatch):
    monkeypatch.setattr(environment, '_read_os_release',
                        lambda: {'ID': 'kali', 'NAME': 'Kali GNU/Linux'})
    monkeypatch.setattr(environment, '_kernel_release',
                        lambda: '5.15.153.1-microsoft-standard-wsl2')

    info = environment.platform_info()

    assert info['wsl'] is True
    assert info['distro'] == 'kali'
    assert info['supported'] is True


def test_os_release_falls_back_to_usr_lib(tmp_path, monkeypatch):
    missing = tmp_path / 'etc-os-release'
    usr_lib = tmp_path / 'usr-lib-os-release'
    usr_lib.write_text('ID=fedora\nID_LIKE="rhel centos fedora"\nNAME="Fedora Linux"\n',
                       encoding='utf-8')
    monkeypatch.setattr(environment, 'OS_RELEASE_PATHS', (str(missing), str(usr_lib)))
    monkeypatch.setattr(environment, '_kernel_release', lambda: '')
    monkeypatch.setattr(environment, 'sys', SimpleNamespace(platform='linux'))

    info = environment.platform_info()

    assert info['distro'] == 'fedora'
    assert info['id_like'] == ['rhel', 'centos', 'fedora']
    assert info['name'] == 'Fedora Linux'
    assert info['supported'] is True


def test_os_release_prefers_etc_over_usr_lib(tmp_path, monkeypatch):
    etc = tmp_path / 'etc-os-release'
    usr_lib = tmp_path / 'usr-lib-os-release'
    etc.write_text('ID=debian\n', encoding='utf-8')
    usr_lib.write_text('ID=fedora\n', encoding='utf-8')
    monkeypatch.setattr(environment, 'OS_RELEASE_PATHS', (str(etc), str(usr_lib)))

    assert environment._read_os_release()['ID'] == 'debian'


def test_os_release_falls_back_when_etc_has_no_fields(tmp_path, monkeypatch):
    etc = tmp_path / 'etc-os-release'
    usr_lib = tmp_path / 'usr-lib-os-release'
    etc.write_text('# no fields here\n', encoding='utf-8')
    usr_lib.write_text('ID=alpine\n', encoding='utf-8')
    monkeypatch.setattr(environment, 'OS_RELEASE_PATHS', (str(etc), str(usr_lib)))

    assert environment._read_os_release()['ID'] == 'alpine'


def test_platform_info_rejects_non_linux(monkeypatch):
    monkeypatch.setattr(environment, 'sys', SimpleNamespace(platform='win32'))

    with pytest.raises(Rejected, match='require Linux'):
        environment.require_linux()


def test_platform_info_rejects_missing_os_release(tmp_path, monkeypatch):
    monkeypatch.setattr(environment, 'OS_RELEASE_PATHS',
                        (str(tmp_path / 'missing-a'), str(tmp_path / 'missing-b')))
    monkeypatch.setattr(environment, 'sys', SimpleNamespace(platform='linux'))

    with pytest.raises(Rejected, match='cannot identify the Linux distribution'):
        environment.platform_info()


def test_data_root_follows_the_selected_absolute_directory(tmp_path, monkeypatch):
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    assert data_root() == tmp_path / 'home' / '.local' / 'share' / 'warden'

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'selected'))
    assert data_root() == tmp_path / 'selected' / 'warden'


def test_relative_data_root_is_refused_instead_of_falling_back(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('XDG_DATA_HOME', 'relative/warden')

    with pytest.raises(Rejected, match='absolute path: relative/warden'):
        data_root()
    with pytest.raises(Rejected, match='relative/warden'):
        default_socket()
    with pytest.raises(Rejected, match='relative/warden'):
        parser()
    # The refusal must not invent a data root or a socket directory.
    assert not (tmp_path / 'home' / '.local').exists()


def test_cli_reports_a_relative_data_root_on_one_line(tmp_path):
    environment = {**os.environ, 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': 'relative/warden',
                   'PYTHONPATH': str(PROJECT / 'src')}
    completed = subprocess.run([sys.executable, '-m', 'warden', 'status'],
                               env=environment, text=True, capture_output=True, timeout=60)

    assert completed.returncode == 1
    assert completed.stdout == ''
    lines = completed.stderr.strip().splitlines()
    assert len(lines) == 1, completed.stderr
    assert 'XDG_DATA_HOME must be an absolute path: relative/warden' in lines[0]
    assert not (tmp_path / 'home' / '.local').exists()


def test_installer_refuses_the_same_relative_value(tmp_path):
    environment = {**os.environ, 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': 'relative/warden',
                   'PYTHONPATH': str(PROJECT / 'src')}
    completed = subprocess.run(['bash', str(PROJECT / 'install.sh')],
                               env=environment, text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert 'XDG_DATA_HOME must be an absolute path: relative/warden' in completed.stderr
    assert 'Traceback' not in completed.stderr


def test_script_refuses_the_same_relative_value_on_one_line(tmp_path):
    # This script sets up PATH before it parses arguments, so the refusal must
    # arrive as the startup line rather than a traceback from the data root.
    script = PROJECT / 'scripts' / 'audit_all_native_inputs.py'
    completed = subprocess.run([sys.executable, str(script), '--help'],
                               env={**os.environ, 'HOME': str(tmp_path / 'home'),
                                    'XDG_DATA_HOME': 'relative/warden',
                                    'PYTHONPATH': str(PROJECT / 'src')},
                               text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert completed.stdout == ''
    assert completed.stderr.strip() == 'XDG_DATA_HOME must be an absolute path: relative/warden'


def test_launcher_refuses_the_same_relative_value(tmp_path):
    environment = {**os.environ, 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': 'relative/warden',
                   'PYTHONPATH': str(PROJECT / 'src')}
    completed = subprocess.run(['bash', str(PROJECT / 'warden.sh'), 'status'],
                               env=environment, text=True, capture_output=True, timeout=60)

    assert completed.returncode == 1
    assert 'XDG_DATA_HOME must be an absolute path: relative/warden' in completed.stderr
    assert not (tmp_path / 'home' / '.local').exists()
