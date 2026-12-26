"""Workspace operations shared by a local browser session, never arbitrary PIDs."""

import asyncio
import hashlib
import json
import sqlite3
from pathlib import Path

from .daemon import request
from .tui_profiles import hide_profile, load_profiles
from .workspaces import WorkspaceManager


def _archive_counts(path: Path) -> dict:
    """Count rows without opening the archive for writing; never raises."""
    counts = {'candidates': 0, 'jobs': 0}
    if not path.is_file():
        return counts
    try:
        database = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2)
    except sqlite3.Error:
        return counts
    try:
        for key, table in (('candidates', 'candidates'), ('jobs', 'jobs')):
            try:
                counts[key] = database.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            except sqlite3.Error:
                pass
    finally:
        database.close()
    return counts


def retained_data(record) -> dict:
    """Evidence a stopped workspace still holds, so its row is not rendered empty.

    Every table in the console is fetched over the daemon socket. With no
    socket there is nothing to fetch, and a workspace with a 38 MB candidate
    log on disk looked wiped; this reports what the files actually hold.
    """
    def size(path: Path) -> int:
        try:
            return path.stat().st_size
        except OSError:
            return 0

    run = Path(record['socket']).parent
    candidates = [Path(str(run / 'candidates.sqlite') + suffix)
                  for suffix in ('', '-wal', '-shm', '.previous', '.previous-wal', '.previous-shm')]
    results = Path(record['data']) / 'warden' / 'results'
    archives = sorted(results.glob('*.sqlite'), key=lambda path: path.stat().st_mtime,
                      reverse=True) if results.is_dir() else []
    counts = _archive_counts(run / 'candidates.sqlite')
    if archives:
        latest = _archive_counts(archives[0])
        counts = {key: max(counts[key], latest[key]) for key in counts}
    return {'candidate_bytes': sum(size(path) for path in candidates),
            'results_archives': len(archives),
            'results_bytes': sum(size(path) for path in archives),
            'candidates': counts['candidates'], 'jobs': counts['jobs']}


def workspace_revision(record) -> str:
    """Confirmation token that changes on restart, not on process-state churn.

    Hashing the whole registry record made a workspace that stopped itself (or
    whose PID correction was written by status) look changed between inspection
    and deletion. The identity is what a restart replaces, so it is what the
    operator's confirmation is bound to.
    """
    stable = {key: record.get(key) for key in ('name', 'identity', 'directory')}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


class WebSessions:
    def __init__(self, current, *, manager=None, profiles=None):
        self.manager = manager if manager is not None else WorkspaceManager()
        self.profiles = dict(load_profiles(current, manager=self.manager) if profiles is None else profiles)

    def socket_for(self, name):
        if not isinstance(name, str) or name not in self.profiles:
            raise ValueError('unknown workspace connection')
        return self.profiles[name]

    def managed_name(self, name):
        socket = self.socket_for(name)
        return next((key for key, record in self.manager.records().items() if Path(record['socket']) == socket), None)

    async def view(self, current):
        # Correct a registry left claiming a daemon a reboot killed before any
        # row is built from it.
        await self.manager.reconcile()
        records = await asyncio.to_thread(self.manager.records)
        for name, record in records.items():
            socket = Path(record['socket'])
            if name not in self.profiles and socket not in self.profiles.values():
                self.profiles[name] = socket
        gate = asyncio.Semaphore(4)

        async def row(name, socket):
            managed = next((key for key, record in records.items() if Path(record['socket']) == socket), None)
            record = records[managed] if managed else None
            storage = None
            if record is not None and record.get('kind') == 'target':
                from .targets import target_storage_view

                storage = target_storage_view(record)
            result = {'name': name, 'socket': str(socket), 'managed': bool(managed), 'selected': socket == current,
                      'state': 'offline', 'jobs': None, 'candidates': None, 'pid': None,
                      'kind': (record or {}).get('kind', 'workspace') if record else 'external',
                      'workflow': storage.get('workflow') if storage else None,
                      'storage': storage}
            async with gate:
                try:
                    async with asyncio.timeout(1):
                        reply = await request(socket, {'cmd': 'status'})
                    if reply.get('ok'):
                        status = reply['result']
                        if managed and status.get('workspace_id') != records[managed].get('identity'):
                            result['state'] = 'identity mismatch'
                        else:
                            result.update(state='closing' if status.get('closing') else 'running',
                                          jobs=status.get('jobs'), candidates=status.get('candidates'), pid=status.get('daemon_pid'))
                except (OSError, ValueError, ConnectionError, TimeoutError):
                    if managed:
                        result['state'] = 'stopped' if self.manager._owned(records[managed]) is None else 'unavailable'
                        if result['state'] == 'stopped':
                            result['retained'] = retained_data(records[managed])
                            if storage:
                                result['jobs'] = storage.get('jobs')
                                result['candidates'] = storage.get('candidates')
            return result

        return await asyncio.gather(*(row(name, socket) for name, socket in list(self.profiles.items())))

    async def create(self, name, scope_lines, auto_setup, limits, enforce_scope,
                     meter_http=False):
        if name in self.profiles:
            raise ValueError('workspace name already exists')
        record = await self.manager.create(name, scope_lines, True, auto_setup, limits=limits,
                                           enforce_scope=enforce_scope, meter_http=meter_http)
        self.profiles[name] = Path(record['socket'])
        return {'name': name, 'socket': record['socket'], 'state': record['state']}

    async def inspect_delete(self, name):
        socket = self.socket_for(name)
        managed = self.managed_name(name)
        if managed:
            details = await self.manager.status(managed)
            record = details['record']
            if self.manager._owned(record) is not None and details['status'] is None:
                raise ValueError('workspace status unavailable; no process was stopped')
            info = details['status'] or {}
            retained = {} if info else retained_data(record)
            jobs = info.get('jobs', retained.get('jobs', 0))
            candidates = info.get('candidates', retained.get('candidates', 0))
            return {'name': name, 'managed': True, 'revision': workspace_revision(record),
                    'identity': record.get('identity'),
                    'unsaved': bool(info.get('workspace_unsaved') or jobs or candidates
                                    or info.get('runs', 0) or info.get('monitors', 0)),
                    'jobs': jobs, 'candidates': candidates,
                    'retained': retained,
                    'effect': 'Stop the owned session, remove registration and retain files in a private archive.'}
        # The shortcut does not own the daemon, but the confirmation should
        # still reflect the live workspace rather than implying it is empty.
        info = {}
        try:
            async with asyncio.timeout(1):
                reply = await request(socket, {'cmd': 'status'})
            if reply.get('ok'):
                info = reply.get('result') or {}
        except (OSError, ValueError, ConnectionError, TimeoutError):
            pass
        revision = hashlib.sha256((name + '\0' + str(socket)).encode()).hexdigest()
        return {'name': name, 'managed': False, 'revision': revision, 'unsaved': False,
                'jobs': info.get('jobs', 0), 'candidates': info.get('candidates', 0),
                'effect': 'Remove this connection shortcut only. The external daemon and its data remain unchanged.'}

    async def delete(self, name, revision, *, discard=False, save_path=None):
        inspected = await self.inspect_delete(name)
        if inspected['revision'] != revision:
            raise ValueError('workspace changed since confirmation; inspect it again')
        socket = self.socket_for(name)
        managed = self.managed_name(name)
        if not managed and (discard or save_path):
            raise ValueError('external connections do not accept save/discard lifecycle operations')
        # Save the hidden-profile preference first. If it fails, the shortcut
        # stays in memory and on disk; a success reply always means the
        # shortcut will not return after a restart.
        await asyncio.to_thread(hide_profile, socket)
        result = {'removed_shortcut': name, 'daemon_retained': True}
        if managed:
            try:
                # The confirmation token above ignores process-state churn; the
                # registry check inside delete still wants the record's own hash.
                record = self.manager.records().get(managed) or {}
                result = await self.manager.delete(managed, expected_revision=self.manager.revision(record),
                                                   discard=discard, save_path=save_path)
            except BaseException:
                try:
                    await asyncio.to_thread(hide_profile, socket, False)
                except (OSError, ValueError):
                    pass
                raise
        self.profiles.pop(name, None)
        return result
