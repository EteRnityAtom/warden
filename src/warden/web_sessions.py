"""Workspace operations shared by a local browser session, never arbitrary PIDs."""

import asyncio
import hashlib
from pathlib import Path

from .daemon import request
from .tui_profiles import hide_profile, load_profiles
from .workspaces import WorkspaceManager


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
    archives = sorted(results.glob('warden-*.sqlite')) if results.is_dir() else []
    return {'candidate_bytes': sum(size(path) for path in candidates),
            'results_archives': len(archives),
            'results_bytes': sum(size(path) for path in archives)}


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
            result = {'name': name, 'socket': str(socket), 'managed': bool(managed), 'selected': socket == current,
                      'state': 'offline', 'jobs': None, 'candidates': None, 'pid': None}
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
            return result

        return await asyncio.gather(*(row(name, socket) for name, socket in list(self.profiles.items())))

    async def create(self, name, scope_lines, auto_setup, limits, enforce_scope):
        if name in self.profiles:
            raise ValueError('workspace name already exists')
        record = await self.manager.create(name, scope_lines, True, auto_setup, limits=limits, enforce_scope=enforce_scope)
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
            return {'name': name, 'managed': True, 'revision': self.manager.revision(record),
                    'unsaved': bool(info.get('workspace_unsaved') or any(info.get(key, 0) for key in ('jobs', 'candidates', 'runs', 'monitors'))),
                    'jobs': info.get('jobs', 0), 'candidates': info.get('candidates', 0),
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
        result = {'removed_shortcut': name, 'daemon_retained': True}
        if managed:
            result = await self.manager.delete(managed, expected_revision=revision, discard=discard, save_path=save_path)
        elif discard or save_path:
            raise ValueError('external connections do not accept save/discard lifecycle operations')
        try:
            await asyncio.to_thread(hide_profile, socket)
        except (OSError, ValueError) as error:
            result['preference_warning'] = str(error)
        self.profiles.pop(name)
        return result
