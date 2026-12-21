"""Linux platform gate and one data-root rule for the launchers and entry points.

``warden.sh`` and ``install.sh`` refused a relative ``XDG_DATA_HOME``, while
``data_root()`` fell back to ``~/.local/share`` without a word. The same
mistyped value therefore selected a different data root depending on which
entry point ran, and a daemon could be serving a root the operator never named.
"""
import os
import shutil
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


def test_data_root_defaults_to_home_warden_and_honours_explicit_roots(tmp_path, monkeypatch):
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    monkeypatch.delenv('WARDEN_HOME', raising=False)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    assert data_root() == tmp_path / 'home' / 'warden'

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'selected'))
    assert data_root() == tmp_path / 'selected' / 'warden'

    monkeypatch.setenv('WARDEN_HOME', str(tmp_path / 'explicit'))
    assert data_root() == tmp_path / 'explicit'


def test_relative_warden_home_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.setenv('WARDEN_HOME', 'relative/warden')
    with pytest.raises(Rejected, match='WARDEN_HOME must be an absolute path'):
        data_root()
    environment = {**os.environ, 'HOME': str(tmp_path / 'home'),
                   'WARDEN_HOME': 'relative/warden',
                   'PYTHONPATH': str(PROJECT / 'src')}
    completed = subprocess.run([sys.executable, '-m', 'warden', 'status'],
                               env=environment, text=True, capture_output=True, timeout=60)
    assert completed.returncode == 1
    assert 'WARDEN_HOME must be an absolute path: relative/warden' in completed.stderr
    assert not (tmp_path / 'home' / 'warden').exists()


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


def test_installer_detects_a_non_apt_package_manager(tmp_path):
    tools = tmp_path / 'bin'
    tools.mkdir()
    for name in ('grep', 'dirname'):
        (tools / name).symlink_to(shutil.which(name))
    (tools / 'python3').symlink_to(sys.executable)
    (tools / 'uname').write_text('#!/bin/sh\necho Linux\n', encoding='utf-8')
    (tools / 'id').write_text('#!/bin/sh\necho 0\n', encoding='utf-8')
    log = tmp_path / 'pacman.log'
    pacman = tools / 'pacman'
    pacman.write_text('#!/bin/sh\necho "$@" >> "$PACMAN_LOG"\nexit 0\n', encoding='utf-8')
    for path in (tools / 'uname', tools / 'id', pacman):
        path.chmod(0o755)
    environment = {'PATH': str(tools), 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': 'relative/warden', 'PACMAN_LOG': str(log)}

    completed = subprocess.run([shutil.which('bash'), str(PROJECT / 'install.sh')],
                               env=environment, text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert 'XDG_DATA_HOME must be an absolute path: relative/warden' in completed.stderr
    assert 'No supported package manager found' not in completed.stderr
    assert not log.exists()


def _installer_tools(tmp_path, scripts):
    tools = tmp_path / 'bin'
    tools.mkdir()
    for name in ('chmod', 'dirname', 'grep', 'ln', 'mkdir'):
        found = shutil.which(name)
        if found:
            (tools / name).symlink_to(found)
    for name, content in scripts.items():
        path = tools / name
        path.write_text(content, encoding='utf-8')
        path.chmod(0o755)
    return tools


_NO_VENV_PYTHON = '''#!/bin/sh
case "$*" in
  *"-c import sys;"*) exit 0;;
  *) exit 1;;
esac
'''


def test_installer_runs_the_detected_pacman_commands_for_a_missing_venv(tmp_path):
    log = tmp_path / 'pacman.log'
    tools = _installer_tools(tmp_path, {
        'uname': '#!/bin/sh\necho Linux\n',
        'id': '#!/bin/sh\necho 0\n',
        'python3': _NO_VENV_PYTHON,
        'pacman': '#!/bin/sh\necho "$@" >> "$PACMAN_LOG"\nexit 0\n',
    })
    environment = {'PATH': str(tools), 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': str(tmp_path / 'data'),
                   'PACMAN_LOG': str(log)}

    completed = subprocess.run([shutil.which('bash'), str(PROJECT / 'install.sh')],
                               env=environment, text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert 'Could not create the Warden Python virtual environment with pip.' in completed.stderr
    assert log.read_text(encoding='utf-8').splitlines() == [
        '-Sy --noconfirm',
        '-S --noconfirm --needed python python-pip',
    ]


def test_installer_installs_alpine_python_packages_when_python_is_missing(tmp_path):
    log = tmp_path / 'apk.log'
    fake_python = tmp_path / 'fake-python3'
    fake_python.write_text(_NO_VENV_PYTHON, encoding='utf-8')
    fake_python.chmod(0o755)
    tools = _installer_tools(tmp_path, {
        'uname': '#!/bin/sh\necho Linux\n',
        'id': '#!/bin/sh\necho 0\n',
        'apk': '#!/bin/sh\necho "$@" >> "$APK_LOG"\n'
               'if [ "$1" = add ]; then ln -sf "$FAKE_PYTHON" "$TOOLS_DIR/python3"; fi\n'
               'exit 0\n',
    })
    environment = {'PATH': str(tools), 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': str(tmp_path / 'data'),
                   'APK_LOG': str(log), 'FAKE_PYTHON': str(fake_python),
                   'TOOLS_DIR': str(tools)}

    completed = subprocess.run([shutil.which('bash'), str(PROJECT / 'install.sh')],
                               env=environment, text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert 'Could not create the Warden Python virtual environment with pip.' in completed.stderr
    assert log.read_text(encoding='utf-8').splitlines() == [
        'update',
        'add --no-cache python3 py3-pip',
        'update',
        'add --no-cache python3 py3-pip',
    ]


def test_installer_installs_python311_when_default_python_is_too_old(tmp_path):
    log = tmp_path / 'dnf.log'
    fake_python311 = tmp_path / 'fake-python311'
    fake_python311.write_text(
        '#!/bin/sh\n'
        'case "$*" in\n'
        '  *"import sys; raise SystemExit"*) exit 0;;\n'
        '  *) exit 1;;\n'
        'esac\n',
        encoding='utf-8')
    fake_python311.chmod(0o755)
    tools = _installer_tools(tmp_path, {
        'uname': '#!/bin/sh\necho Linux\n',
        'id': '#!/bin/sh\necho 0\n',
        'python3': '#!/bin/sh\nexit 1\n',
        'dnf': '#!/bin/sh\necho "$@" >> "$DNF_LOG"\n'
               'if [ "$1" = install ]; then\n'
               '  case " $* " in *" python3.11 "*) ln -sf "$FAKE_PYTHON311" "$TOOLS_DIR/python3.11";; esac\n'
               'fi\nexit 0\n',
    })
    environment = {'PATH': str(tools), 'HOME': str(tmp_path / 'home'),
                   'XDG_DATA_HOME': str(tmp_path / 'data'),
                   'DNF_LOG': str(log), 'FAKE_PYTHON311': str(fake_python311),
                   'TOOLS_DIR': str(tools)}

    completed = subprocess.run([shutil.which('bash'), str(PROJECT / 'install.sh')],
                               env=environment, text=True, capture_output=True, timeout=120)

    assert completed.returncode == 1
    assert 'Warden requires Python 3.11 or newer.' not in completed.stderr
    assert 'Could not create the Warden Python virtual environment with pip.' in completed.stderr
    lines = log.read_text(encoding='utf-8').splitlines()
    assert lines[:2] == ['-q makecache', 'install -y python3.11 python3.11-pip']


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


def test_plugin_directory_follows_the_selected_data_root(tmp_path, monkeypatch):
    from warden.adapters.plugins import data_plugins

    monkeypatch.setenv('WARDEN_HOME', str(tmp_path / 'explicit'))
    assert data_plugins() == tmp_path / 'explicit' / 'plugins'


def test_data_layout_and_toolchain_environment_stay_in_the_folder(tmp_path, monkeypatch):
    from warden.environment import ensure_data_layout, toolchain_env

    monkeypatch.setenv('WARDEN_HOME', str(tmp_path / 'warden'))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    root = ensure_data_layout()
    for relative in ('bin', 'cache/pip', 'cache/uv', 'config/go', 'custom-tools',
                     'go/pkg/mod', 'logs', 'pipx', 'plugins', 'presets', 'reports',
                     'resources', 'results/archive', 'run', 'targets', 'templates',
                     'tmp', 'wordlists', 'workspaces'):
        assert (root / relative).is_dir(), relative
    environment = toolchain_env({'PATH': '/usr/bin'})
    for key in ('GOBIN', 'GOPATH', 'GOMODCACHE', 'GOCACHE', 'GOENV', 'GOTMPDIR',
                'CARGO_HOME', 'CARGO_TARGET_DIR', 'PIP_CACHE_DIR', 'UV_CACHE_DIR',
                'XDG_CACHE_HOME', 'PIPX_HOME', 'PIPX_BIN_DIR', 'TMPDIR'):
        assert Path(environment[key]).is_relative_to(root), key
    assert environment['GOTELEMETRY'] == 'off'


def test_data_layout_rejects_symlinked_components(tmp_path, monkeypatch):
    from warden.environment import ensure_data_layout

    monkeypatch.setenv('WARDEN_HOME', str(tmp_path / 'warden'))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    root = tmp_path / 'warden'
    root.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (root / 'cache').symlink_to(outside, target_is_directory=True)
    with pytest.raises(Rejected, match='symlink'):
        ensure_data_layout()

    linked = tmp_path / 'linked'
    linked.symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv('WARDEN_HOME', str(linked))
    with pytest.raises(Rejected, match='symlink'):
        ensure_data_layout()


def test_managed_seclists_copy_is_used_for_defaults_but_explicit_paths_are_literal(
        tmp_path, monkeypatch):
    from warden.inputs import default_input, default_resolvers
    from warden.wordlists import resolve_wordlist

    root = tmp_path / 'warden'
    seclists = root / 'wordlists' / 'seclists'
    files = {
        'Discovery/Web-Content/common.txt': 'admin\n',
        'Discovery/Web-Content/big.txt': 'admin\nlogin\n',
        'Discovery/Web-Content/burp-parameter-names.txt': 'id\n',
        'Miscellaneous/dns-resolvers.txt': '1.1.1.1\n',
    }
    for relative, content in files.items():
        path = seclists / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
    monkeypatch.setenv('WARDEN_HOME', str(root))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    assert resolve_wordlist('@common') == str((seclists / 'Discovery/Web-Content/common.txt').resolve())
    assert default_input('ffuf', 'wordlist') == str(
        (seclists / 'Discovery/Web-Content/big.txt').resolve())
    assert default_input('x8', 'wordlist') == str(
        (seclists / 'Discovery/Web-Content/burp-parameter-names.txt').resolve())
    assert default_resolvers() == str((seclists / 'Miscellaneous/dns-resolvers.txt').resolve())
    # An explicit operator path is never remapped into Warden's managed copy.
    monkeypatch.setattr('warden.wordlists.LEGACY_SECLISTS', tmp_path / 'system-seclists')
    system_big = tmp_path / 'system-seclists' / 'Discovery/Web-Content/big.txt'
    system_big.parent.mkdir(parents=True)
    system_big.write_text('admin\n', encoding='utf-8')
    assert resolve_wordlist(str(system_big)) == str(system_big.resolve())
    arbitrary = tmp_path / 'my lists' / 'custom words.txt'
    arbitrary.parent.mkdir(parents=True)
    arbitrary.write_text('admin\n', encoding='utf-8')
    assert resolve_wordlist(str(arbitrary)) == str(arbitrary.resolve())


def test_deep_crawler_lookup_prefers_the_managed_bin_folder(tmp_path, monkeypatch):
    from warden.deep_crawler_bridge import find_binary

    root = tmp_path / 'warden'
    binary = root / 'bin' / 'deep_crawler'
    binary.parent.mkdir(parents=True)
    binary.write_text('#!/bin/sh\n', encoding='utf-8')
    binary.chmod(0o700)
    monkeypatch.setenv('WARDEN_HOME', str(root))
    monkeypatch.delenv('XDG_DATA_HOME', raising=False)
    monkeypatch.delenv('WARDEN_DEEP_CRAWLER', raising=False)
    monkeypatch.setattr('warden.deep_crawler_bridge.shutil.which', lambda _name: None)
    assert find_binary() == str(binary)
