"""Persistent per-target Warden folders.

A target is a managed daemon workspace stored under ``<data_root>/targets``.
Each target owns one folder that holds its scope, metadata, daemon log, socket,
candidate database, result database, checkpoints and any archive Warden writes.
Target folders are discovered by scanning that root; there is no central
target registry and no target scan data outside the target folder.
"""

from __future__ import annotations

import asyncio
import copy
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from .capacity import workspace_limits
from .config.inputs import read_json
from .core import Rejected
from .environment import data_root
from .workspaces import WorkspaceManager

HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
SOCKET_PATH_BUDGET = 107
DEFAULT_WORKFLOW = 'deep-recon-2026'
# Exploitation-only needs a parameterized URL, not a host folder.
NON_TARGET_WORKFLOWS = frozenset({'exploitation-only'})


def normalize_target(value: str) -> str:
    """Return a canonical hostname or IP address from a target name or URL.

    Only a bare host, IP address or an ``http(s)://host/`` URL is accepted.
    URLs with paths, queries, credentials or explicit ports are refused because
    a target folder and its scope name a host, not one page on it.
    """
    if not isinstance(value, str):
        raise Rejected('target must be a hostname, IP address or http(s) URL')
    raw = value.strip()
    if not raw or len(raw) > 4096:
        raise Rejected('target must be a hostname, IP address or http(s) URL')
    if any(ord(char) <= 32 or ord(char) == 127 for char in raw):
        raise Rejected('target must not contain spaces or control characters')
    if '://' in raw:
        if any(char in raw for char in ('?', '#')):
            raise Rejected('target URL must not include a query or fragment')
        parts = urlsplit(raw)
        if parts.scheme.lower() not in ('http', 'https'):
            raise Rejected('target URL scheme must be http or https')
        if parts.username is not None or parts.password is not None:
            raise Rejected('target URL must not include credentials')
        if parts.path not in ('', '/'):
            raise Rejected('target URL must not include a path; give only the host')
        try:
            port = parts.port
        except ValueError as exc:
            raise Rejected('target URL has an invalid port') from exc
        if port is not None:
            raise Rejected('target must not include a port; give only the host or IP address')
        host = parts.hostname
    else:
        if any(char in raw for char in '/\\?#@'):
            raise Rejected('target must be a hostname or IP address, not a path or URL')
        host = raw
        if host.startswith('[') and host.endswith(']'):
            host = host[1:-1]
    if not isinstance(host, str) or not host:
        raise Rejected('target must include a hostname or IP address')
    if '%' in host:
        raise Rejected('target IP addresses must not include a zone identifier')
    host = host.rstrip('.').lower()
    if not host:
        raise Rejected('target must include a hostname or IP address')
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise Rejected('target hostname is not valid IDNA text') from exc
    if len(host) > 253:
        raise Rejected('target hostname is longer than 253 characters')
    labels = host.split('.')
    if any(not HOST_LABEL.fullmatch(label) for label in labels):
        raise Rejected('target must be a valid hostname or IP address')
    return host


def target_scope_lines(name: str) -> list[str]:
    """Scope for a target folder: the host plus subdomains for DNS names."""
    canonical = normalize_target(name)
    try:
        ipaddress.ip_address(canonical)
    except ValueError:
        return [canonical, f'*.{canonical}']
    return [canonical]


def target_folder_key(name: str, root: Path) -> str:
    """Readable folder name that stays below the UNIX socket path limit."""
    canonical = normalize_target(name)
    safe = re.sub(r'[^a-z0-9.-]+', '-', canonical).strip('.-')
    needs_hash = safe != canonical or len(safe) > 48
    base = safe[:48].strip('.-') or 'target'
    digest = hashlib.sha256(canonical.encode()).hexdigest()[:10]
    while True:
        candidate = f'{base}-{digest}' if needs_hash else base
        socket = root / candidate / 'run' / 'warden.sock'
        if len(os.fsencode(socket)) <= SOCKET_PATH_BUDGET:
            return candidate
        if not needs_hash:
            needs_hash = True
            continue
        shrunken = base[:-1].rstrip('.-')
        if not shrunken:
            raise Rejected('target socket path is too long; choose a shorter Warden data root')
        base = shrunken


def _workflow_name(value) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 120


def _scan_entry(value) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get('run') is not None and not isinstance(value.get('run'), str):
        return False
    for key in ('workflow', 'state'):
        if value.get(key) is not None and (not isinstance(value.get(key), str) or len(value[key]) > 120):
            return False
    submitted = value.get('submitted_at')
    return type(submitted) in (int, float) and math.isfinite(submitted)


def _table_counts(path: Path, tables=('candidates', 'jobs')) -> dict:
    counts = {table: 0 for table in tables}
    if not path.is_file():
        return counts
    try:
        database = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=2)
    except sqlite3.Error:
        return counts
    try:
        for table in tables:
            try:
                counts[table] = database.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            except sqlite3.Error:
                pass
    finally:
        database.close()
    return counts


def target_storage_view(record: dict) -> dict:
    """Describe the stored files and retained counts for one target folder."""
    directory = Path(record['directory'])
    run = Path(record['socket']).parent
    results = Path(record['data']) / 'warden' / 'results'
    archive_dir = results / 'archive'
    current = results / 'current.sqlite'
    checkpoints = Path(record['data']) / 'warden' / 'resume' / 'checkpoints.sqlite'
    candidate_db = run / 'candidates.sqlite'
    archives = sorted((path for path in archive_dir.glob('*.sqlite') if path.is_file()),
                      key=lambda path: path.stat().st_mtime, reverse=True) if archive_dir.is_dir() else []
    results_files = [path for path in (current, *archives) if path.is_file()]
    latest_results = max(results_files, key=lambda path: path.stat().st_mtime) if results_files else None
    result_counts = _table_counts(latest_results) if latest_results is not None else {'candidates': 0, 'jobs': 0}
    candidate_counts = _table_counts(candidate_db, ('candidates',))
    return {
        'target': record['name'],
        'directory': str(directory),
        'target_file': str(directory / 'target.json'),
        'scope_file': record['scope'],
        'daemon_log': record['log'],
        'socket': record['socket'],
        'candidates_db': str(candidate_db),
        'candidates': max(candidate_counts['candidates'], result_counts['candidates']),
        'jobs': result_counts['jobs'],
        'results_db': str(current),
        'results_archives': [str(path) for path in archives],
        'checkpoints_db': str(checkpoints),
        'workflow': record.get('workflow'),
        'last_scan': record.get('last_scan'),
    }


class TargetManager(WorkspaceManager):
    """One persistent folder and one managed daemon per target."""

    def __init__(self, root: Path | None = None):
        super().__init__(root or data_root() / 'targets')

    def _directory(self, name):
        if not isinstance(name, str):
            raise Rejected('target must be a hostname or IP address')
        canonical = normalize_target(name)
        if canonical != name:
            raise Rejected('target name must be a canonical hostname or IP address')
        return self.root / target_folder_key(canonical, self.root)

    def records(self):
        if not self.root.exists() and not self.root.is_symlink():
            return {}
        self._private(self.root)
        records = {}
        for directory in sorted(self.root.iterdir(), key=lambda path: path.name):
            if directory.name.startswith('.'):
                continue
            if directory.is_symlink():
                raise Rejected('target folders must not be symlinks')
            if not directory.is_dir():
                continue
            metadata = directory / 'target.json'
            if not metadata.exists() and not metadata.is_symlink():
                continue
            record = self._read_record(directory, metadata)
            if record['name'] in records:
                raise Rejected('duplicate target record')
            records[record['name']] = record
        return records

    def _read_record(self, directory: Path, metadata: Path):
        info = metadata.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise Rejected('target metadata must be an owned private regular file')
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('target metadata must be an owned private regular file')
        record = read_json(metadata)
        if not isinstance(record, dict):
            raise Rejected('invalid target metadata')
        name = record.get('name')
        if not isinstance(name, str) or not name:
            raise Rejected('invalid target metadata')
        try:
            canonical = normalize_target(name)
            expected = self._directory(name)
            if canonical != name or expected != directory:
                raise Rejected('target folder does not match its target metadata')
            rebased = False
            if not super()._valid_record(name, record, directory):
                candidate = self._rebase_record(name, record, directory)
                if candidate is None:
                    raise Rejected('invalid target metadata')
                record = candidate
                rebased = True
            workspace_limits(record.get('limits'))
        except Rejected as exc:
            raise Rejected('invalid target metadata') from exc
        last_scan = record.get('last_scan')
        workflow = record.get('workflow')
        if (record.get('kind') != 'target' or record.get('persistent_session') is not True
                or record.get('enforce_scope') is not True
                or workflow is not None and not _workflow_name(workflow)
                or last_scan is not None and not _scan_entry(last_scan)):
            raise Rejected('invalid target metadata')
        if rebased:
            self._write_metadata(directory, record)
        return record

    @contextmanager
    def _target_lock(self):
        self._private(self.root)
        descriptor = os.open(self.root / '.targets.lock',
                             os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Rejected('target registry lock must be private and owned')
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @staticmethod
    def _write_metadata(directory, record):
        descriptor, temporary = tempfile.mkstemp(prefix='.target-', dir=directory)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
                json.dump(record, output, indent=2)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, directory / 'target.json')
        finally:
            Path(temporary).unlink(missing_ok=True)

    def _store(self, record):
        name = record.get('name')
        directory = self._directory(name)
        if record.get('directory') != str(directory):
            raise Rejected('target record does not match its folder')
        workflow = record.get('workflow')
        last_scan = record.get('last_scan')
        if workflow is not None and not _workflow_name(workflow):
            raise Rejected('invalid target workflow metadata')
        if last_scan is not None and not _scan_entry(last_scan):
            raise Rejected('invalid target scan metadata')
        self._private(directory)
        with self._target_lock():
            self.records()
            if record.get('kind') != 'target' or record.get('persistent_session') is not True:
                raise Rejected('target record is missing persistent target fields')
            self._write_metadata(directory, record)

    def _augment_record(self, record):
        record.setdefault('workflow', None)
        record.setdefault('last_scan', None)
        record.setdefault('meter_http', False)
        record.update(kind='target', persistent_session=True, enforce_scope=True)
        return record

    @staticmethod
    def _stored_meter_http(record) -> bool:
        value = record.get('meter_http')
        if type(value) is bool:
            return value
        # Older target records did not store the field; recover an explicit
        # flag from the last command instead of silently resetting it.
        return '--meter-http' in (record.get('command') or [])

    async def ensure(self, target, *, authorized: bool, auto_setup: bool = True,
                     startup_timeout: float = 600, limits=None, meter_http: bool | None = None):
        """Create or reopen a target folder and return its running daemon.

        ``meter_http=None`` preserves the target's stored setting; only an
        explicit true/false changes it. The previous default of False silently
        disabled a configured meter whenever the target was reopened without
        repeating the flag.
        """
        if authorized is not True:
            raise Rejected('target scans require explicit authorization (--authorized)')
        if meter_http is not None and type(meter_http) is not bool:
            raise Rejected('meter_http must be true or false')
        name = normalize_target(target)
        existing = (await asyncio.to_thread(self.records)).get(name)
        if existing is not None:
            stored = self._stored_meter_http(existing)
            changed = meter_http is not None and existing.get('meter_http') != meter_http
            if changed:
                existing['meter_http'] = meter_http
                stored = meter_http
                await asyncio.to_thread(self._store, existing)
            elif 'meter_http' not in existing:
                existing['meter_http'] = stored
            details = await self.status(name)
            if self._owned(existing) is not None and details['state'] in ('running', 'closed'):
                if not changed:
                    return details['record']
                # A changed meter flag must take effect in the live process,
                # not only in target.json for some later restart.
                await self.stop(name)
                return await self.start(name, startup_timeout)
            return await self.start(name, startup_timeout)
        selected = False if meter_http is None else meter_http
        try:
            return await self.create(name, target_scope_lines(name), True, auto_setup,
                                     startup_timeout, enforce_scope=True, limits=limits,
                                     meter_http=selected)
        except Rejected:
            if (await asyncio.to_thread(self.records)).get(name) is None:
                raise
            return await self.start(name, startup_timeout)

    async def record_scan(self, name, *, run=None, workflow=None, state='submitted'):
        """Record the last submitted scan in the target folder metadata."""
        canonical = normalize_target(name)
        record = (await asyncio.to_thread(self.records)).get(canonical)
        if record is None:
            raise Rejected('unknown target')
        if workflow is not None:
            if not _workflow_name(workflow):
                raise Rejected('workflow must be a short name')
            record['workflow'] = workflow
        clean_state = state if isinstance(state, str) and 0 < len(state) <= 120 else 'submitted'
        record['last_scan'] = {'run': run if isinstance(run, str) else None,
                               'workflow': record.get('workflow'),
                               'state': clean_state,
                               'submitted_at': time.time()}
        await asyncio.to_thread(self._store, record)
        return record

    async def update_scan_state(self, name, run, state):
        """Update the stored scan state without changing its submission time."""
        canonical = normalize_target(name)
        record = (await asyncio.to_thread(self.records)).get(canonical)
        if record is None:
            raise Rejected('unknown target')
        last = record.get('last_scan')
        if isinstance(last, dict) and last.get('run') == run:
            last['state'] = (state if isinstance(state, str) and 0 < len(state) <= 120 else 'unknown')
            record['last_scan'] = last
            await asyncio.to_thread(self._store, record)
        return record

    async def list_targets(self) -> list[dict]:
        """Discover target folders and report their state and stored data."""
        await self.reconcile()
        records = await asyncio.to_thread(self.records)
        rows = []
        for name in sorted(records):
            details = await self.status(name)
            record = details['record']
            row = target_storage_view(record)
            row.update(state=details['state'], pid=record.get('pid'),
                       error=record.get('error', ''))
            rows.append(row)
        return rows

    def _archive(self, name, revision):
        record = self.records().get(name)
        if record is None or self.revision(record) != revision or self._owned(record) is not None:
            raise Rejected('target changed or restarted; inspect it again before deleting')
        directory = self._directory(name)
        if not directory.is_dir():
            raise Rejected('target files are missing; registration retained for inspection')
        self._private(directory)
        if directory.resolve().parent != self.root.resolve():
            raise Rejected('target directory is outside its target root')
        operation = self._operation_lock(directory)
        try:
            with self._target_lock():
                record = self.records().get(name)
                if record is None or self.revision(record) != revision or self._owned(record) is not None:
                    raise Rejected('target changed or restarted; deletion cancelled')
                archive_root = self.root / '.deleted'
                self._private(archive_root)
                archive = archive_root / (str(int(time.time())) + '-'
                                          + uuid.uuid4().hex[:12] + '-' + directory.name)
                os.replace(directory, archive)
                return {'deleted': True, 'name': name, 'archive': str(archive),
                        'files_retained': True}
        finally:
            os.close(operation)


def clamp_pipeline_rates(spec: dict, limits=None) -> dict:
    """Fit workflow rate options inside the target daemon's declared ceiling.

    Archetype pipelines describe upstream defaults (often 100000 requests per
    second). A managed target starts with its own limits, so submitting those
    values unchanged made every workflow with a rate option fail validation.
    Packet scanners keep their packet-rate band, which is separate from the
    HTTP request ceiling.
    """
    normalized = workspace_limits(limits)
    positive_caps = [value for value in (normalized['rate_cap'],
                                         normalized['host_rate_cap']) if value > 0]
    if not positive_caps:
        return spec
    ceiling = min(positive_caps)
    for node in spec.get('nodes', ()):
        if not isinstance(node, dict) or node.get('tool') in {'naabu', 'masscan'}:
            continue
        options = node.get('options')
        if not isinstance(options, dict):
            continue
        if type(options.get('rate')) is int and options['rate'] > ceiling:
            options['rate'] = ceiling
    return spec


async def ensure_rotator_ready(socket, *, timeout: float = 300.0) -> dict:
    """Start the target daemon's IP rotator and wait for its mubeng gateway.

    Strict rotation requires the loopback gateway before any pipeline stage is
    validated. The CLI target command and the web target dialog share this so
    neither submits a rotated workflow against a stopped rotator.
    """
    from .daemon import request

    endpoint = Path(socket)
    reply = await request(endpoint, {"cmd": "iprotator"})
    view = (reply.get("result") or {}) if reply.get("ok") else {}
    if view.get("gateway_ready"):
        return view
    if not view.get("running"):
        start_reply = await request(endpoint, {"cmd": "iprotator-start"})
        if not start_reply.get("ok"):
            raise Rejected(start_reply.get("error", "could not start the IP rotator"))
    deadline = time.monotonic() + max(1.0, float(timeout))
    while time.monotonic() < deadline:
        await asyncio.sleep(1)
        reply = await request(endpoint, {"cmd": "iprotator"})
        view = (reply.get("result") or {}) if reply.get("ok") else {}
        if view.get("gateway_ready"):
            return view
        if not view.get("running") and view.get("state") == "failed":
            raise Rejected("IP rotator failed: " + str(view.get("last_error") or "no live proxy"))
        if not view.get("refreshing") and view.get("last_error") and not view.get("gateway_ready"):
            raise Rejected("IP rotator failed: " + str(view.get("last_error")))
    raise Rejected("IP rotator is not ready yet; wait for the mubeng gateway and retry the target")


def target_pipeline(target: str, workflow: str = DEFAULT_WORKFLOW, *,
                    rotate_ip: bool = False, limits=None) -> dict:
    """Build a pipeline for one target folder and one selected workflow."""
    from .workflow_archetypes import get_archetype

    name = normalize_target(target)
    if not _workflow_name(workflow):
        raise Rejected('workflow must be a short name')
    if workflow in NON_TARGET_WORKFLOWS:
        raise Rejected('exploitation-only requires a parameterized URL; use the exploitation action')
    try:
        archetype = get_archetype(workflow)
    except ValueError as exc:
        raise Rejected(f'unknown workflow: {workflow}') from exc
    spec = copy.deepcopy(archetype['pipeline'])
    spec['target'] = name
    spec['name'] = workflow
    if rotate_ip is True:
        spec['rotate_ip'] = True
    return clamp_pipeline_rates(spec, limits)


def target_recon_pipeline(target: str) -> dict:
    """Build the recon-only full-surface pipeline for a target folder."""
    return target_pipeline(target, DEFAULT_WORKFLOW)


class UnifiedWorkspaceManager:
    """Route workspace actions to workspace or target records by name."""

    def __init__(self, workspaces_root: Path | None = None, targets_root: Path | None = None):
        self.workspaces = WorkspaceManager(workspaces_root)
        self.targets = TargetManager(targets_root)
        self.root = self.workspaces.root

    @property
    def _children(self):
        return {**self.workspaces._children, **self.targets._children}

    @staticmethod
    def _child_running(child):
        return WorkspaceManager._child_running(child)

    @staticmethod
    async def _wait_child(child):
        await WorkspaceManager._wait_child(child)

    def records(self):
        workspaces = self.workspaces.records()
        targets = self.targets.records()
        overlap = sorted(set(workspaces) & set(targets))
        if overlap:
            raise Rejected('workspace and target names conflict: ' + ', '.join(overlap))
        return {**workspaces, **targets}

    def _owner(self, name):
        if name in self.targets.records():
            return self.targets
        if name in self.workspaces.records():
            return self.workspaces
        return None

    def _owned(self, record):
        if isinstance(record, dict) and record.get('kind') == 'target':
            return self.targets._owned(record)
        return self.workspaces._owned(record)

    def _directory(self, name):
        if name in self.targets.records():
            return self.targets._directory(name)
        return self.workspaces._directory(name)

    @staticmethod
    def revision(record):
        return WorkspaceManager.revision(record)

    async def reconcile(self):
        corrected = await self.workspaces.reconcile()
        corrected.extend(await self.targets.reconcile())
        return corrected

    async def restore_targets(self, startup_timeout: float = 120):
        return await self.targets.restore(startup_timeout)

    async def status(self, name):
        manager = self._owner(name)
        if manager is None:
            raise Rejected('unknown managed workspace')
        return await manager.status(name)

    async def start(self, name: str, startup_timeout: float = 600):
        manager = self._owner(name)
        if manager is None:
            raise Rejected('unknown managed workspace')
        return await manager.start(name, startup_timeout)

    async def stop(self, name, **kwargs):
        manager = self._owner(name)
        if manager is None:
            raise Rejected('unknown managed workspace')
        return await manager.stop(name, **kwargs)

    async def delete(self, name, **kwargs):
        manager = self._owner(name)
        if manager is None:
            raise Rejected('unknown managed workspace')
        return await manager.delete(name, **kwargs)

    async def create(self, name, scope_lines: list[str], authorized: bool,
                     auto_setup: bool = True, startup_timeout: float = 600, *,
                     limits=None, enforce_scope=False, meter_http: bool = False):
        if name in self.targets.records():
            raise Rejected('workspace name conflicts with a persistent target folder')
        return await self.workspaces.create(name, scope_lines, authorized, auto_setup,
                                            startup_timeout, limits=limits,
                                            enforce_scope=enforce_scope, meter_http=meter_http)


__all__ = ['TargetManager', 'UnifiedWorkspaceManager', 'clamp_pipeline_rates',
           'ensure_rotator_ready', 'normalize_target', 'target_folder_key', 'target_pipeline',
           'target_recon_pipeline', 'target_scope_lines', 'target_storage_view']
