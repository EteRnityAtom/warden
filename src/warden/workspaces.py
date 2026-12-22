"""Private, persistent lifecycle for one Warden daemon per engagement workspace."""

from __future__ import annotations

import asyncio
import copy
import fcntl
import hashlib
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import psutil

from .capacity import MAX_WORKSPACES, workspace_limits
from .config.inputs import read_json, read_text
from .core import Rejected, Scope
from .daemon import request
from .environment import data_root, managed_bin

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z')
# Written into a record whose daemon disappeared without stopping.
INTERRUPTED = 'interrupted by host restart'


class WorkspaceManager:
    def __init__(self, root: Path | None = None):
        self.root = root or data_root() / 'workspaces'
        self._children = {}

    @staticmethod
    def _private(path: Path):
        if path.is_symlink():
            raise Rejected('workspace directories must not be symlinks')
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('workspace directories must be owned by this user and private')

    def _directory(self, name):
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise Rejected('workspace name must use 1 to 32 letters, digits, underscores or hyphens')
        return self.root / hashlib.sha256(name.encode()).hexdigest()[:16]

    def _valid_record(self, name, record, directory):
        return not (not isinstance(record, dict) or record.get('name') != name
                    or record.get('directory') != str(directory)
                    or record.get('scope') != str(directory / 'scope.txt')
                    or record.get('socket') != str(directory / 'run' / 'warden.sock')
                    or record.get('data') != str(directory / 'data')
                    or record.get('log') != str(directory / 'daemon.log')
                    or not isinstance(record.get('scope_sha256'), str)
                    or not re.fullmatch(r'[0-9a-f]{64}', record['scope_sha256'])
                    or type(record.get('auto_setup')) is not bool
                    or 'meter_http' in record and type(record.get('meter_http')) is not bool
                    or record.get('state') not in {'stopped', 'starting', 'running', 'failed'}
                    or not isinstance(record.get('error'), str)
                    or record.get('pid') is not None and (
                        type(record.get('pid')) is not int or record['pid'] < 1
                        or type(record.get('created')) not in (int, float) or not math.isfinite(record['created'])
                        or not isinstance(record.get('command'), list)
                        or not all(isinstance(arg, str) for arg in record['command'])
                        or not isinstance(record.get('identity'), str)))

    def _rebase_record(self, name, record, directory):
        """Rewrite a record whose data root was moved to its new folder.

        Migration keeps every relative path and private file intact, but records
        store absolute paths. When the old root is replaced by this one, map
        those paths onto the matching folder only. Anything that does not match
        exactly stays invalid instead of being guessed.
        """
        if not isinstance(record, dict) or record.get('name') != name:
            return None
        old = record.get('directory')
        if not isinstance(old, str) or not old.startswith('/'):
            return None
        old_path = Path(old)
        if old_path.name != directory.name or old == str(directory):
            return None
        candidate = copy.deepcopy(record)
        old_base, new_base = old.rstrip('/'), str(directory).rstrip('/')
        prefix, new_prefix = old_base + '/', new_base + '/'

        def mapped(value):
            if value == old_base:
                return new_base
            if isinstance(value, str) and value.startswith(prefix):
                return new_prefix + value[len(prefix):]
            return value

        for key in ('directory', 'scope', 'socket', 'data', 'log', 'target_file'):
            if key in candidate:
                candidate[key] = mapped(candidate[key])
        if isinstance(candidate.get('command'), list):
            candidate['command'] = [mapped(arg) for arg in candidate['command']]
        if candidate.get('state') in ('running', 'starting'):
            candidate.update(state='stopped', pid=None, error=INTERRUPTED)
        return candidate if self._valid_record(name, candidate, directory) else None

    def _write_registry(self, records):
        descriptor, temporary = tempfile.mkstemp(prefix='.registry-', dir=self.root)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
                json.dump(records, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.root / 'registry.json')
        finally:
            Path(temporary).unlink(missing_ok=True)

    def _read_records(self, persist_migrated=True):
        path = self.root / 'registry.json'
        if not path.exists() and not path.is_symlink():
            return {}
        self._private(self.root)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('workspace registry must be an owned private regular file')
        records = read_json(path)
        if not isinstance(records, dict) or len(records) > MAX_WORKSPACES:
            raise Rejected('invalid workspace registry')
        migrated = False
        for name, record in list(records.items()):
            directory = self._directory(name)
            if not self._valid_record(name, record, directory):
                rebased = self._rebase_record(name, record, directory)
                if rebased is None or not self._valid_record(name, rebased, directory):
                    raise Rejected('workspace registry contains an invalid record')
                records[name] = rebased
                migrated = True
            workspace_limits(records[name].get('limits'))
        if migrated and persist_migrated:
            self._write_registry(records)
        return records

    def records(self):
        return self._read_records(persist_migrated=True)

    def _store(self, record):
        self._private(self.root)
        descriptor = os.open(self.root / '.registry.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Rejected('workspace registry lock must be private and owned')
            fcntl.flock(lock, fcntl.LOCK_EX)
            records = self._read_records(persist_migrated=False)
            if record['name'] not in records and len(records) >= MAX_WORKSPACES:
                raise Rejected(f'workspace capacity is {MAX_WORKSPACES}')
            records[record['name']] = record
            self._write_registry(records)

    def _operation_lock(self, directory):
        descriptor = os.open(directory / '.operation.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Rejected('workspace operation lock is not private and owned')
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor
        except BlockingIOError as exc:
            os.close(descriptor)
            raise Rejected('another client is changing this workspace') from exc
        except BaseException:
            os.close(descriptor)
            raise

    @staticmethod
    def _owned(record):
        try:
            pid = record.get('pid')
            if type(pid) is not int or pid < 1:
                return None
            process = psutil.Process(pid)
            if (process.uids().effective != os.getuid() or process.status() == psutil.STATUS_ZOMBIE
                    or abs(process.create_time() - record['created']) > .01
                    or process.cmdline() != record['command']
                    or Path(process.cwd()) != Path(record['directory'])
                    or os.getpgid(pid) != pid):
                return None
            return process
        except (psutil.Error, OSError, KeyError, TypeError, ValueError, OverflowError):
            return None

    def _augment_record(self, record):
        return record

    @staticmethod
    def _timeout(value):
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 600:
            raise Rejected('workspace startup timeout must be between 0 and 600 seconds')
        return value

    async def create(self, name, scope_lines: list[str], authorized: bool, auto_setup: bool = True,
                     startup_timeout: float = 600, *, limits=None, enforce_scope=False,
                     meter_http: bool = False):
        if type(meter_http) is not bool:
            raise Rejected('meter_http must be true or false')
        if (not isinstance(scope_lines, list) or len(scope_lines) > 1000 or
                any(not isinstance(line, str) for line in scope_lines) or
                len('\n'.join(scope_lines).encode()) > 32768 or type(auto_setup) is not bool):
            raise Rejected('workspace scope must be at most 1000 lines / 32 KiB')
        Scope(scope_lines, enforce=enforce_scope)
        self._timeout(startup_timeout)
        limits = workspace_limits(limits)
        content = '\n'.join(scope_lines) + '\n'
        directory = self._directory(name)
        socket = directory / 'run/warden.sock'
        if len(os.fsencode(socket)) > 107:
            raise Rejected('workspace socket path is too long; choose a shorter Warden data root')
        self._private(self.root)
        if len(self.records()) >= MAX_WORKSPACES:
            raise Rejected(f'workspace capacity is {MAX_WORKSPACES}')
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise Rejected('workspace name already exists; use Start for a stopped workspace') from exc
        self._private(directory / 'run')
        socket = directory / 'run/warden.sock'
        path = directory / 'scope.txt'
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as output:
            output.write(content)
        record = {'name': name, 'directory': str(directory), 'scope': str(path), 'socket': str(socket),
                  'data': str(directory / 'data'), 'log': str(directory / 'daemon.log'),
                  'scope_sha256': hashlib.sha256(content.encode()).hexdigest(), 'auto_setup': auto_setup,
                  'meter_http': meter_http,
                  'pid': None, 'state': 'stopped', 'error': '', 'limits': limits, 'enforce_scope': enforce_scope}
        record = self._augment_record(record)
        try:
            self._store(record)
        except BaseException:
            path.unlink(missing_ok=True)
            (directory / 'run').rmdir()
            directory.rmdir()
            raise
        return await self.start(name, startup_timeout)

    async def start(self, name: str, startup_timeout: float = 600):
        self._timeout(startup_timeout)
        record = (await asyncio.to_thread(self.records)).get(name)
        if record is None:
            raise Rejected('unknown managed workspace')
        directory = self._directory(name)
        if not directory.is_dir():
            raise Rejected('workspace files are missing; registration retained for inspection')
        self._private(directory)
        descriptor = self._operation_lock(directory)
        try:
            record = self.records()[name]
            if self._owned(record) is not None:
                raise Rejected('workspace daemon is already running or starting')
            scope = read_text(record['scope'], 32768)
            Scope(scope.splitlines(), enforce=record.get('enforce_scope', False))
            record['scope_sha256'] = hashlib.sha256(scope.encode()).hexdigest()
            self._private(Path(record['data']))
            identity = uuid.uuid4().hex
            command = [sys.executable, '-m', 'warden', '--socket', record['socket'], 'daemon',
                       '--scope', record['scope']]
            if record.get('enforce_scope', False):
                command.append('--enforce-scope')
            if record.get('persistent_session') is True:
                command.append('--persistent-session')
            for key, value in workspace_limits(record.get('limits')).items():
                command.extend(['--' + key.replace('_', '-'), str(value)])
            if not record['auto_setup']:
                command.append('--no-auto-setup')
            if record.get('meter_http') is True:
                command.append('--meter-http')
            env = {**os.environ, 'XDG_DATA_HOME': record['data'], 'WARDEN_MANAGED_WORKSPACE_ID': identity,
                   'PYTHONPATH': str(Path(__file__).resolve().parents[1]), 'PYTHONUNBUFFERED': '1',
                   'WARDEN_PLUGINS': os.environ.get('WARDEN_PLUGINS', str(data_root() / 'plugins')),
                   'WARDEN_CUSTOM_TOOLS': os.environ.get('WARDEN_CUSTOM_TOOLS', str(data_root() / 'custom-tools')),
                   'PATH': str(managed_bin()) + os.pathsep + os.environ.get('PATH', '')}
            # WARDEN_HOME takes priority over XDG_DATA_HOME in data_root(); an
            # inherited value would point the child at the parent's checkpoint
            # store and its daemon lease would collide with this installation.
            env.pop('WARDEN_HOME', None)
            # A managed child shares reviewed tool executables but owns its state,
            # metadata, keyring namespace and default data files.
            log_fd = os.open(record['log'], os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            try:
                info = os.fstat(log_fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise Rejected('workspace log must be private and owned')
                # Spawn with Popen, not an asyncio subprocess transport: the
                # transport's finalizer kills a still-running child when the
                # short-lived CLI or web request that created it is collected.
                # A managed daemon must outlive the command that started it.
                child = subprocess.Popen(
                    command, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                    stdout=log_fd, stderr=log_fd, start_new_session=True, close_fds=True)
            finally:
                os.close(log_fd)
            self._children[name] = child
            try:
                record.update(pid=child.pid, created=psutil.Process(child.pid).create_time(), command=command,
                              identity=identity, state='starting', error='')
                self._store(record)
                deadline = time.monotonic() + startup_timeout
                while time.monotonic() < deadline:
                    if child.poll() is not None:
                        raise Rejected('workspace daemon exited during startup; inspect its private log')
                    try:
                        async with asyncio.timeout(1):
                            reply = await request(Path(record['socket']), {'cmd': 'status'})
                        if (reply.get('ok') and reply['result'].get('workspace_id') == identity
                                and self._owned(record) is not None):
                            record['state'] = 'running'
                            self._store(record)
                            return record
                    except (OSError, ConnectionError, TimeoutError):
                        pass
                    await asyncio.sleep(.1)
                raise Rejected('workspace startup timed out; inspect its private log')
            except BaseException as exc:
                await self._abort_child(child)
                self._children.pop(name, None)
                record.update(state='failed' if not isinstance(exc, asyncio.CancelledError) else 'stopped',
                              pid=None, error=str(exc)[:500])
                self._store(record)
                raise
        finally:
            os.close(descriptor)

    @staticmethod
    def _child_running(child):
        poll = getattr(child, 'poll', None)
        return poll() is None if callable(poll) else getattr(child, 'returncode', None) is None

    @staticmethod
    async def _wait_child(child):
        if callable(getattr(child, 'poll', None)):
            await asyncio.to_thread(child.wait)
        else:
            await child.wait()

    @staticmethod
    async def _abort_child(child):
        # An unreaped child PID cannot be recycled. Only use this for a process
        # spawned by this manager during its pending startup operation.
        if child.poll() is None:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.to_thread(child.wait, timeout=10)
            except subprocess.TimeoutExpired:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        await asyncio.to_thread(child.wait)

    async def _terminate(self, record):
        process = self._owned(record)
        child = self._children.get(record['name'])
        if process is None:
            if child is not None and not self._child_running(child):
                await self._wait_child(child)
                self._children.pop(record['name'], None)
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and self._owned(record) is not None:
            await asyncio.sleep(.05)
        if self._owned(record) is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if child is not None:
            try:
                await asyncio.wait_for(self._wait_child(child), 2)
            except TimeoutError:
                pass
        self._children.pop(record['name'], None)

    async def status(self, name):
        record = (await asyncio.to_thread(self.records)).get(name)
        if record is None:
            raise Rejected('unknown managed workspace')
        if self._owned(record) is None:
            # A record that claims a live daemon whose PID is gone has to be
            # corrected on disk, not only in this reply: registry.json is what
            # the console, the CLI and the TUI show as the truth.
            if record.get('state') in ('running', 'starting'):
                record.update(state='stopped', pid=None, error=INTERRUPTED)
                await asyncio.to_thread(self._store, record)
            return {'state': 'failed' if record['state'] == 'failed' else 'stopped', 'record': record, 'status': None}
        try:
            async with asyncio.timeout(1):
                result = await request(Path(record['socket']), {'cmd': 'status'})
            if result.get('ok') and result['result'].get('workspace_id') == record.get('identity'):
                return {'state': 'closed' if result['result'].get('closing') else 'running',
                        'record': record, 'status': result['result']}
        except (OSError, ConnectionError, TimeoutError):
            pass
        return {'state': record.get('state', 'unavailable'), 'record': record, 'status': None}

    async def reconcile(self) -> list[str]:
        """Rewrite records whose daemon is gone instead of reporting them live.

        A host restart leaves registry.json claiming ``running`` with a PID that
        no longer exists. The old status view computed that only on the fly, so
        after every reboot and crash the registry kept lying. Correct it once,
        on disk, and report which workspaces were interrupted.
        """
        records = await asyncio.to_thread(self.records)
        corrected = []
        for name, record in records.items():
            if record.get('state') not in ('running', 'starting') or self._owned(record) is not None:
                continue
            record.update(state='stopped', pid=None, error=INTERRUPTED)
            await asyncio.to_thread(self._store, record)
            corrected.append(name)
        return corrected

    async def restore(self, startup_timeout: float = 600) -> list[dict]:
        """Start the workspaces a host restart interrupted.

        Used at boot by scripts/warden-workspaces.service and by the operator
        through ``warden workspaces restore``. start() re-reads and re-hashes the
        scope file, so a scope edited while Warden was down is a refusal rather
        than a silently widened engagement.
        """
        await self.reconcile()
        records = await asyncio.to_thread(self.records)
        results = []
        for name, record in records.items():
            if record.get('error') != INTERRUPTED:
                continue
            try:
                restarted = await self.start(name, startup_timeout)
                results.append({'name': name, 'state': 'running', 'pid': restarted.get('pid')})
            except Rejected as exc:
                results.append({'name': name, 'state': 'failed', 'error': str(exc)[:300]})
        return results

    async def stop(self, name, *, discard: bool = False, save_path: str | None = None, expected_identity=None):
        details = await self.status(name)
        record = details['record']
        if self._owned(record) is None:
            raise Rejected('workspace is stopped or its process identity no longer matches')
        descriptor = self._operation_lock(Path(record['directory']))
        try:
            record = self.records()[name]
            if expected_identity is not None and record.get('identity') != expected_identity:
                raise Rejected('workspace restarted since confirmation; inspect it again')
            if self._owned(record) is None:
                raise Rejected('workspace process identity no longer matches')
            result = await request(Path(record['socket']), {'cmd': 'workspace-prepare-stop',
                'workspace': record['identity'], 'discard': discard, 'save_path': save_path})
            if not result.get('ok'):
                raise Rejected(result.get('error', 'workspace could not be stopped'))
            if not result.get('result', {}).get('ready_to_stop'):
                raise Rejected('workspace did not acknowledge its final snapshot; process retained')
            await self._terminate(record)
            record.update(pid=None, state='stopped', error='')
            await asyncio.to_thread(self._store, record)
            return result['result']
        finally:
            os.close(descriptor)

    @staticmethod
    def revision(record):
        return hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()

    def _archive(self, name, revision):
        record = self.records().get(name)
        if record is None or self.revision(record) != revision or self._owned(record) is not None:
            raise Rejected('workspace changed or restarted; inspect it again before deleting')
        directory = self._directory(name)
        if not directory.is_dir():
            raise Rejected('workspace files are missing; registration retained for inspection')
        self._private(directory)
        if directory.resolve().parent != self.root.resolve():
            raise Rejected('workspace directory is outside its registry root')
        operation = self._operation_lock(directory)
        try:
            descriptor = os.open(self.root / '.registry.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'a') as lock:
                info = os.fstat(lock.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise Rejected('workspace registry lock must be owned and private')
                fcntl.flock(lock, fcntl.LOCK_EX)
                records = self._read_records(persist_migrated=False)
                record = records.get(name)
                if record is None or self.revision(record) != revision or self._owned(record) is not None:
                    raise Rejected('workspace changed or restarted; deletion cancelled')
                archive_root = self.root / '.deleted'
                self._private(archive_root)
                archive = archive_root / (str(int(time.time())) + '-' + uuid.uuid4().hex[:12] + '-' + directory.name)
                original = dict(records)
                records.pop(name)

                def write(data):
                    fd, temporary = tempfile.mkstemp(prefix='.registry-', dir=self.root)
                    try:
                        with os.fdopen(fd, 'w') as stream:
                            json.dump(data, stream, indent=2)
                        os.replace(temporary, self.root / 'registry.json')
                    finally:
                        Path(temporary).unlink(missing_ok=True)

                write(records)
                try:
                    # Remove registration first: if rename fails, the original
                    # directory still blocks a concurrent name reuse and can be
                    # restored in the registry. No recursive deletion occurs.
                    os.replace(directory, archive)
                except BaseException:
                    write(original)
                    raise
                return {'deleted': True, 'name': name, 'archive': str(archive), 'files_retained': True}
        finally:
            os.close(operation)

    async def delete(self, name, *, expected_revision, discard=False, save_path=None):
        details = await self.status(name)
        record = details['record']
        if self.revision(record) != expected_revision:
            raise Rejected('workspace changed since confirmation; inspect it again')
        archive_revision = expected_revision
        if self._owned(record) is not None:
            if details['status'] is None:
                raise Rejected('workspace status is unavailable; no process was terminated')
            archive_revision = self.revision({**record, 'pid': None, 'state': 'stopped', 'error': ''})
            await self.stop(name, discard=discard, save_path=save_path, expected_identity=record.get('identity'))
        return await asyncio.to_thread(self._archive, name, archive_revision)
