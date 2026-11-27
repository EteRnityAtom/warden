"""The CLI default socket must follow the selected data root.

``default_socket()`` used to fall back to a fixed path under ``/tmp`` regardless
of ``XDG_DATA_HOME``. An isolated data root therefore attached to whichever
daemon already owned the shared socket, while its own daemon was unreachable
from the CLI in the same environment.

``test_default_socket_path_follows_xdg_data_home`` checks the path itself and
needs no daemon, so the host gate covers it.
``test_default_socket_follows_xdg_data_home_and_rejects_another_data_root``
drives the real entry point with no ``--socket`` at all, so it needs a Kali
daemon and is the entry listed in ``tests/kali_only.txt``.
"""
import json
import os
import stat
import subprocess
import sys
import time

from warden.cli import default_socket


def _environment(data):
    environment = {**os.environ, 'XDG_DATA_HOME': str(data)}
    environment.pop('XDG_RUNTIME_DIR', None)
    return environment


def _cli(data, *arguments, timeout=30):
    return subprocess.run([sys.executable, '-m', 'warden', *arguments],
                          env=_environment(data), text=True, capture_output=True,
                          timeout=timeout)


def test_default_socket_path_follows_xdg_data_home(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'one'))
    assert default_socket() == tmp_path / 'one' / 'warden' / 'run' / 'warden.sock'

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'two'))
    assert default_socket() == tmp_path / 'two' / 'warden' / 'run' / 'warden.sock'
    assert not (tmp_path / 'two' / 'warden').exists(), 'resolving the path must not create state'


def test_default_socket_follows_xdg_data_home_and_rejects_another_data_root(tmp_path):
    data = tmp_path / 'one'
    other = tmp_path / 'two'
    scope = tmp_path / 'scope.txt'
    scope.write_text('127.0.0.1\n')
    expected = data / 'warden' / 'run' / 'warden.sock'

    with (tmp_path / 'daemon.log').open('w') as log:
        daemon = subprocess.Popen(
            [sys.executable, '-m', 'warden', 'daemon', '--no-auto-setup',
             '--scope', str(scope), '--authorized', '--parallel', '1'],
            env=_environment(data), stdout=log, stderr=log)
        try:
            for _ in range(400):
                if expected.exists() or daemon.poll() is not None:
                    break
                time.sleep(.025)
            assert daemon.poll() is None, (tmp_path / 'daemon.log').read_text()
            assert expected.exists(), 'the daemon did not bind the data-root socket'
            assert stat.S_ISSOCK(expected.stat().st_mode), f'{expected} is not a socket'

            same_root = _cli(data, 'status')
            assert same_root.returncode == 0, same_root.stderr
            assert json.loads(same_root.stdout)['ok'] is True

            foreign = _cli(other, 'status')
            assert foreign.returncode != 0, 'another data root reached this daemon'
            assert 'daemon unavailable' in foreign.stderr
            assert not (other / 'warden' / 'run' / 'warden.sock').exists()
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=15)
