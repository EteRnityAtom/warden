"""A daemon restart must keep the session's data, and the registry must not lie."""

import asyncio
import os
import tempfile
from pathlib import Path

import pytest

from warden.daemon import _rotate_candidates
from warden.workspaces import INTERRUPTED, WorkspaceManager


def test_candidate_log_is_rotated_instead_of_deleted():
    with tempfile.TemporaryDirectory(prefix='rotate-') as directory:
        path = Path(directory) / 'candidates.sqlite'
        path.write_bytes(b'previous-session')
        Path(str(path) + '-wal').write_bytes(b'wal-commits')
        rotated = _rotate_candidates(path)
        assert rotated == Path(directory) / 'candidates.sqlite.previous'
        assert not path.exists()
        # The WAL travels with the log: dropping it would lose the newest rows.
        assert rotated.read_bytes() == b'previous-session'
        assert Path(str(rotated) + '-wal').read_bytes() == b'wal-commits'
        # A later restart keeps only the newest rotation.
        path.write_bytes(b'newer-session')
        _rotate_candidates(path)
        assert rotated.read_bytes() == b'newer-session'
        # Nothing to rotate is not an error, and no empty log is manufactured.
        assert _rotate_candidates(Path(directory) / 'absent.sqlite') is None


def test_a_hard_killed_daemons_checkpoint_lease_is_taken_over():
    import time

    from warden.store.checkpoints import CheckpointError, CheckpointStore

    with tempfile.TemporaryDirectory(prefix='lease-') as directory:
        path = Path(directory) / 'checkpoints.sqlite'
        crashed = CheckpointStore(path, owner_id='crashed', pid=999_999)
        crashed.open().claim_owner()
        # Simulate SIGKILL: no heartbeat, no close, lease still in the future.
        crashed._db.execute("UPDATE resume_owner SET lease_until=?", (time.time() + 60,))
        crashed._db.commit()
        restarted = CheckpointStore(path, owner_id='restarted')
        restarted.open()
        try:
            # A dead PID makes the claim stale even though the lease is live.
            assert restarted.claim_owner()['owner_id'] == 'restarted'
            # A live PID still owns its lease and must be refused.
            restarted._db.execute("DELETE FROM resume_owner")
            restarted._db.execute("INSERT INTO resume_owner VALUES(?,?,?,?,?)",
                                  ('other', os.getpid(), time.time(), time.time(), time.time() + 60))
            restarted._db.commit()
            with pytest.raises(CheckpointError):
                restarted.claim_owner()
        finally:
            restarted.close()
            crashed._db.close()


def test_reconcile_stops_a_record_whose_daemon_is_gone():
    async def scenario():
        with tempfile.TemporaryDirectory(prefix='reconcile-') as directory:
            manager = WorkspaceManager(Path(directory))
            manager._private(manager.root)
            workspace = manager._directory('apple')
            manager._private(workspace)
            manager._private(workspace / 'run')
            # PID 1 is not a workspace daemon: same check a real restart hits.
            record = {'name': 'apple', 'directory': str(workspace),
                      'scope': str(workspace / 'scope.txt'), 'socket': str(workspace / 'run' / 'warden.sock'),
                      'data': str(workspace / 'data'), 'log': str(workspace / 'daemon.log'),
                      'scope_sha256': '0' * 64, 'auto_setup': False, 'pid': 1, 'state': 'running',
                      'error': '', 'created': 1.0, 'command': ['python', '-m', 'warden'], 'identity': 'x'}
            manager._store(record)

            assert await manager.reconcile() == ['apple']
            stored = manager.records()['apple']
            assert stored['state'] == 'stopped'
            assert stored['pid'] is None
            assert stored['error'] == INTERRUPTED
            # The correction is on disk, not just in the returned record.
            assert manager.records()['apple']['state'] == 'stopped'
            # A second pass has nothing left to fix.
            assert await manager.reconcile() == []
            assert (await manager.status('apple'))['state'] == 'stopped'

    asyncio.run(scenario())
