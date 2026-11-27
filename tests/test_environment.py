"""One data-root rule for the launchers and the Python entry points.

``warden.sh`` and ``install.sh`` refused a relative ``XDG_DATA_HOME``, while
``data_root()`` fell back to ``~/.local/share`` without a word. The same
mistyped value therefore selected a different data root depending on which
entry point ran, and a daemon could be serving a root the operator never named.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from warden.cli import default_socket, parser
from warden.core import Rejected
from warden.environment import data_root

PROJECT = Path(__file__).resolve().parents[1]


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
