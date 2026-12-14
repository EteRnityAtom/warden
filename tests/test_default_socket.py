"""The CLI default socket must follow the selected data root.

``default_socket()`` used to fall back to a fixed path under ``/tmp`` regardless
of ``XDG_DATA_HOME``. An isolated data root therefore attached to whichever
daemon already owned the shared socket, while its own daemon was unreachable
from the CLI in the same environment.

The path test, the parser-wiring test, the example-profile test, the ``sun_path``
boundary test and ``test_daemon_command_reports_an_unbindable_socket_on_one_line``
start nothing, so the host gate covers them.
``test_connection_refused_names_the_dead_daemon_and_removes_the_stale_socket``
starts no daemon at all, and ``test_status_names_the_socket_and_data_root_that_answered``
and ``test_daemon_starts_cleanly_after_the_cli_removed_the_dead_socket`` run the
daemon in-process, which needs no Kali platform either, so the host gate covers
them too.
``test_default_socket_follows_xdg_data_home_and_rejects_another_data_root``
drives the real entry point with no ``--socket`` at all, so it needs a Kali
daemon and is the entry listed in ``tests/kali_only.txt``.
"""
import asyncio
import json
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from warden import environment
from warden.cli import default_socket, main, parser
from warden.core import Rejected
from warden.daemon import remove_stale_socket, request, serve, socket_path_problem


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


def test_cli_socket_default_is_the_data_root_socket(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path / 'one'))
    assert parser().parse_args(['status']).socket == default_socket()

    chosen = tmp_path / 'explicit.sock'
    assert parser().parse_args(['--socket', str(chosen), 'status']).socket == chosen


def _stale_socket(path):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.parent.chmod(0o700)  # the daemon refuses a group-readable socket dir
    held = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    held.bind(str(path))
    held.close()  # the file stays behind once its listener is gone
    assert stat.S_ISSOCK(path.stat().st_mode)


def test_connection_refused_names_the_dead_daemon_and_removes_the_stale_socket(tmp_path):
    stale = tmp_path / 'run' / 'warden.sock'
    _stale_socket(stale)

    failed = _cli(tmp_path, '--socket', str(stale), 'status')

    assert failed.returncode != 0, 'a stale socket must not look like a working daemon'
    assert 'daemon unavailable' in failed.stderr
    assert 'daemon is dead' in failed.stderr
    assert 'stale socket' in failed.stderr
    assert str(stale) in failed.stderr, 'the operator needs to know which path was dead'
    assert 'removed the dead socket file' in failed.stderr
    assert not stale.exists(), 'the CLI must remove a socket file nothing listens on'

    # With the dead file gone the next command names the real state instead of
    # repeating "stale socket", and tells the operator what to do.
    again = _cli(tmp_path, '--socket', str(stale), 'status')
    assert again.returncode != 0
    assert 'no daemon is listening' in again.stderr
    assert 'start the daemon' in again.stderr


def test_removal_never_unlinks_a_socket_that_something_accepts(tmp_path):
    live = tmp_path / 'run' / 'warden.sock'
    live.parent.mkdir(mode=0o700)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(live))
    listener.listen(1)
    try:
        assert remove_stale_socket(live) is False, 'a live listener is not stale'
        assert live.exists()
    finally:
        listener.close()

    note = tmp_path / 'run' / 'warden.sock'
    note.unlink()
    note.write_text('operator note')
    assert remove_stale_socket(note) is False, 'a regular file is not a socket'
    assert note.read_text() == 'operator note'


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() == 0,
                    reason='root and non-POSIX hosts ignore directory permissions')
def test_removal_that_cannot_lock_reports_failure_instead_of_raising(tmp_path):
    stale = tmp_path / 'run' / 'warden.sock'
    _stale_socket(stale)
    parent = stale.parent
    parent.chmod(0o500)  # the lock file cannot be created here
    try:
        assert remove_stale_socket(stale) is False
        assert stale.exists(), 'an unlocked path must be left alone'
    finally:
        parent.chmod(0o700)


def test_daemon_starts_cleanly_after_the_cli_removed_the_dead_socket(tmp_path, monkeypatch):
    data = tmp_path / 'profile'
    monkeypatch.setenv('XDG_DATA_HOME', str(data))
    socket = default_socket()
    _stale_socket(socket)
    assert _cli(data, 'status').returncode != 0
    assert not socket.exists()

    # Measured: the daemon binds the same path the CLI just cleaned, with no
    # manual unlink in between.
    async def scenario():
        server = asyncio.create_task(serve(socket, None, True, 1, 1,
                                           native_mode=True, enforce_scope=False))
        try:
            for _ in range(400):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(.025)
            assert not server.done(), 'the daemon failed on the cleaned path'
            return await request(socket, {'cmd': 'status'})
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    assert asyncio.run(scenario())['ok'] is True


def test_example_profiles_name_the_default_socket_of_their_data_roots(tmp_path, monkeypatch):
    example = Path(__file__).resolve().parents[1] / 'tui-profiles.example.json'
    profiles = json.loads(example.read_text(encoding='utf-8'))
    assert {'recon', 'sqli'} <= set(profiles), 'the example must document the README profiles'

    # The entries are written against HOME, so resolve them against a temporary
    # one instead of the home directory of the machine running the gate. Each
    # must land on its own data root's default socket; that equality is what lets
    # the README start the TUI under the recon data root, where its default
    # socket is already a mapped profile.
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    for name, value in profiles.items():
        data = tmp_path / 'home' / '.local' / 'share' / f'warden-{name}'
        monkeypatch.setenv('XDG_DATA_HOME', str(data))
        assert Path(value).expanduser() == default_socket(), (
            f'the {name} example must be the default socket of its own data root')

    # The README block names those paths, so editing one file alone would send
    # an operator after a socket no daemon binds.
    readme = example.with_name('README.md').read_text(encoding='utf-8')
    for name, value in profiles.items():
        assert f'`{value}`' in readme, f'the README does not name the {name} example socket'


def test_status_names_the_socket_and_data_root_that_answered(tmp_path, monkeypatch):
    data = tmp_path / 'profile'
    monkeypatch.setenv('XDG_DATA_HOME', str(data))
    socket = default_socket()

    async def scenario():
        server = asyncio.create_task(serve(socket, None, True, 1, 1,
                                           native_mode=True, enforce_scope=False))
        try:
            for _ in range(400):
                if socket.exists() or server.done():
                    break
                await asyncio.sleep(.025)
            assert not server.done(), 'the daemon failed before opening its socket'
            return await request(socket, {'cmd': 'status'})
        finally:
            server.cancel()
            await asyncio.gather(server, return_exceptions=True)

    reply = asyncio.run(scenario())
    assert reply['ok'] is True
    assert reply['result']['socket_path'] == str(socket)
    assert reply['result']['data_root'] == str(data / 'warden')


def test_data_root_too_deep_for_the_socket_limit_is_refused(tmp_path, monkeypatch):
    deep = tmp_path / ('d' * 60) / ('e' * 60)
    monkeypatch.setenv('XDG_DATA_HOME', str(deep))
    path = default_socket()
    assert len(os.fsencode(path)) > 107, 'this data root must exceed the UNIX socket limit'
    scope = tmp_path / 'scope.txt'
    scope.write_text('127.0.0.1\n')

    with pytest.raises(Rejected, match='107-byte UNIX socket limit'):
        asyncio.run(serve(path, scope, True, 1, 1))
    with pytest.raises(ConnectionError, match='107-byte UNIX socket limit'):
        asyncio.run(request(path, {'cmd': 'status'}))
    assert not path.parent.exists(), 'the refused daemon must not create the socket directory'


def test_socket_limit_boundary_matches_the_kernel():
    prefix = '/tmp/warden'
    fits = Path(prefix + 'a' * (107 - len(prefix)))
    over = Path(prefix + 'a' * (108 - len(prefix)))
    assert len(os.fsencode(fits)) == 107 and len(os.fsencode(over)) == 108
    # Measured with bind(): 107 bytes binds, 108 raises AF_UNIX path too long.
    assert socket_path_problem(fits) is None
    assert '108 bytes' in socket_path_problem(over)


def test_daemon_command_reports_an_unbindable_socket_on_one_line(tmp_path, monkeypatch):
    deep = tmp_path / ('d' * 60) / ('e' * 60)
    monkeypatch.setenv('XDG_DATA_HOME', str(deep))
    assert len(os.fsencode(default_socket())) > 107, 'this data root must exceed the limit'
    # The daemon branch checks Kali before it reaches the socket, so stand in for
    # that check; this test still runs on an Ubuntu host in the full gate.
    monkeypatch.setattr(environment, 'require_kali_wsl',
                        lambda: {'wsl': True, 'distro': 'kali', 'supported': True})
    monkeypatch.setattr(sys, 'argv', ['warden', 'daemon', '--no-auto-setup',
                                      '--no-results-db', '--no-checkpoints'])

    with pytest.raises(SystemExit) as failure:
        main()

    message = str(failure.value)
    assert message.startswith('daemon failed to start: socket path is')
    assert '107-byte UNIX socket limit' in message
    assert '\n' not in message
    assert not (deep / 'warden').exists(), 'the refused daemon must not create the data root'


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
            state = json.loads(same_root.stdout)
            assert state['ok'] is True
            # The operator's own terminal can name the daemon it reached.
            assert state['result']['socket_path'] == str(expected)
            assert state['result']['data_root'] == str(data / 'warden')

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
