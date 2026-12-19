"""P0 regression: a daemon shutdown must never delete a socket path it no
longer owns.

Before this fix, ``serve()`` called ``socket.unlink(missing_ok=True)``
unconditionally on shutdown. If something else had already replaced the path
with a new, live daemon's socket in the meantime (a restart script, or the
twin of the startup race the existing probe-before-unlink guard already
covers), the first daemon's shutdown would delete the second daemon's live
listener out from under it -- producing exactly the "listening on an
unlinked warden.sock" / repeated-503 symptom this guards against.
"""
import asyncio
import json
import os
import signal
import socket as socket_module

import pytest

from warden import daemon
from warden.daemon import _claim_socket, request, serve


async def _wait_for_socket(path):
    for _ in range(600):
        if path.exists():
            return
        await asyncio.sleep(.02)
    raise AssertionError('daemon socket did not appear')


def test_claim_socket_reports_the_path_inode_used_at_shutdown(tmp_path):
    """The saved identity must match the socket path, not an AF_UNIX fd inode."""
    path = tmp_path / 'warden.sock'
    bound, identity = _claim_socket(path)
    try:
        info = os.lstat(path)
        assert identity == (info.st_dev, info.st_ino)
    finally:
        bound.close()
        path.unlink(missing_ok=True)


def test_normal_shutdown_still_removes_its_own_socket(tmp_path):
    """Unchanged behaviour: a daemon that owns the path cleans it up."""
    async def scenario():
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n')
        path = tmp_path / 'warden.sock'
        task = asyncio.create_task(serve(path, scope, True, 1, 1))
        try:
            await _wait_for_socket(path)
            reply = await request(path, {'cmd': 'status'})
            assert reply['ok']
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert not path.exists()

    asyncio.run(scenario())


def test_shutdown_does_not_unlink_a_path_replaced_by_another_live_socket(tmp_path):
    """The core P0 scenario: something else now owns this path; don't touch it."""
    async def scenario():
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n')
        path = tmp_path / 'warden.sock'
        task = asyncio.create_task(serve(path, scope, True, 1, 1))
        try:
            await _wait_for_socket(path)
            reply = await request(path, {'cmd': 'status'})
            assert reply['ok']

            # Simulate a restart script (or the opposite side of the startup
            # race) replacing the path with a different, independently live
            # listener while the first daemon is still shutting down.
            impostor = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
            path.unlink()
            impostor.bind(str(path))
            impostor.listen(1)
            # The ground truth is the path's own inode right after the
            # impostor claimed it -- compared against the path's inode again
            # after the original daemon's shutdown runs. Two stats of the
            # same path (rather than a path-stat cross-checked against an
            # fstat on the socket fd) avoids an unrelated WSL interop quirk
            # where those two syscalls can disagree on st_dev for the same
            # file; what actually matters is only "is this still the file the
            # impostor bound, untouched by the other daemon's shutdown."
            claimed = os.stat(path)
            try:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                assert path.exists(), 'the impostor socket file must not be deleted'
                current = os.stat(path)
                assert (current.st_dev, current.st_ino) == (claimed.st_dev, claimed.st_ino), (
                    'the path was unlinked and recreated -- the other daemon touched it')
            finally:
                impostor.close()
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_startup_reclaims_a_stale_socket_file_left_by_a_crashed_daemon(tmp_path):
    """A leftover path with no listener is the one case startup may remove."""
    async def scenario():
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n')
        path = tmp_path / 'warden.sock'
        stale = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
        stale.bind(str(path))
        stale.close()  # the owning process died without unlinking its path

        task = asyncio.create_task(serve(path, scope, True, 1, 1))
        try:
            reply = None
            for _ in range(300):
                try:
                    reply = await request(path, {'cmd': 'status'})
                    break
                except (ConnectionError, OSError):
                    await asyncio.sleep(.02)
            assert reply is not None and reply['ok']
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        assert not path.exists()

    asyncio.run(scenario())


def test_startup_refuses_a_non_socket_file_without_deleting_it(tmp_path):
    """A regular file at the socket path is not Warden's to remove."""
    async def scenario():
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n')
        path = tmp_path / 'warden.sock'
        path.write_text('operator note')
        with pytest.raises(Exception, match='not a socket'):
            await serve(path, scope, True, 1, 1)
        assert path.read_text() == 'operator note'

    asyncio.run(scenario())


def test_repeated_sigterm_does_not_cancel_graceful_cleanup(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()
        handlers = {}
        monkeypatch.setattr(
            loop, "add_signal_handler",
            lambda sig, callback, *args: handlers.__setitem__(sig, callback))
        monkeypatch.setattr(
            loop, "remove_signal_handler",
            lambda sig: handlers.pop(sig, None) is not None)
        started = asyncio.Event()
        cleaning = asyncio.Event()
        cleaned = asyncio.Event()

        async def fake_serve(*args, **kwargs):
            try:
                started.set()
                await asyncio.Event().wait()
            finally:
                cleaning.set()
                await asyncio.sleep(0.05)
                cleaned.set()

        monkeypatch.setattr(daemon, "serve", fake_serve)
        task = asyncio.create_task(daemon.run_service())
        await started.wait()
        callback = handlers[signal.SIGTERM]
        callback()
        await cleaning.wait()
        callback()
        await asyncio.wait_for(task, 1.0)
        assert cleaned.is_set()

    asyncio.run(scenario())


def test_second_daemon_refuses_without_touching_a_live_first_daemons_socket(tmp_path):
    """Startup side (already correct): confirmed still correct after the change."""
    async def scenario():
        scope = tmp_path / 'scope.txt'
        scope.write_text('lab.invalid\n')
        path = tmp_path / 'warden.sock'
        first = asyncio.create_task(serve(path, scope, True, 1, 1))
        try:
            await _wait_for_socket(path)
            with pytest.raises(Exception, match='already running'):
                await serve(path, scope, True, 1, 1)
            # The refusal must not have unlinked the first daemon's socket.
            reply = await request(path, {'cmd': 'status'})
            assert reply['ok']
        finally:
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)

    asyncio.run(scenario())


def test_request_reads_surface_replies_larger_than_the_old_two_megabyte_limit(tmp_path):
    """A full surface payload is multi-megabyte once the 500-row cap is gone."""
    async def scenario():
        path = tmp_path / 'big.sock'
        payload = {'ok': True, 'result': {
            'endpoints': [{'url': f'https://lab.invalid/p{index:05d}', 'status': 200}
                          for index in range(45000)]}}
        encoded = (json.dumps(payload) + '\n').encode()
        assert len(encoded) > 2_000_000

        async def handle(reader, writer):
            await reader.readline()
            writer.write(encoded)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_unix_server(handle, path=str(path))
        try:
            reply = await request(path, {'cmd': 'surface'})
            assert reply['ok']
            assert len(reply['result']['endpoints']) == 45000
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(scenario())
