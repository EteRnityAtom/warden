"""Private, data-only pipeline presets shared by local operator clients."""

from __future__ import annotations

import copy
import fcntl
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from .config.inputs import read_document
from .errors import Rejected

MAX_PRESETS = 256
MAX_BYTES = 1_000_000


def _normalise(spec, base=None):
    from .pipelines import validate
    from .tool_options import tool_schema

    if not isinstance(spec, dict):
        raise Rejected('preset must contain a pipeline object')
    pending, count = [(spec, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > 64 or count > 100_000:
            raise Rejected('preset exceeds its depth/item bounds')
        if isinstance(value, dict):
            if any(not isinstance(key, str) for key in value):
                raise Rejected('preset object keys must be text')
            pending.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            pending.extend((child, depth + 1) for child in value)
    try:
        encoded = json.dumps(spec, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise Rejected('preset must contain JSON-compatible data') from error
    if len(encoded.encode()) > MAX_BYTES:
        raise Rejected('preset exceeds 1 MB')
    spec = copy.deepcopy(spec)
    target_missing = 'target' not in spec
    if target_missing:
        spec['target'] = 'https://preset.invalid/'
    scope = SimpleNamespace(allows=lambda value: isinstance(value, str) and bool(value)
        and len(value) <= 131072 and '\x00' not in value)
    try:
        # Storage checks the data graph. Only the selected daemon knows its
        # current custom adapters and decides what can actually be launched.
        spec = validate(SimpleNamespace(authorized=True, native_mode=True, scope=scope), spec, check_tools=False)
    except (TypeError, KeyError, RecursionError) as error:
        raise Rejected('invalid pipeline preset') from error
    if target_missing:
        spec.pop('target')
    if base is not None:
        base = Path(base).expanduser().absolute()
        for node in spec['nodes']:
            try:
                schema = tool_schema(node['tool'])
            except ValueError:
                schema = {}
            from .cli import resolve_tool_files

            resolve_tool_files(node['options'], base)
            for key, value in node['options'].items():
                if schema.get(key) and schema[key].kind == 'path' and isinstance(value, str) and not value.startswith('@'):
                    path = Path(value).expanduser()
                    node['options'][key] = str((path if path.is_absolute() else base / path).absolute())
    return spec


class PresetStore:
    def __init__(self, root: Path | None = None):
        from .environment import data_root

        self.root = Path(root) if root is not None else data_root() / 'presets'
        # /api/presets is polled by the console. Re-validating every file on
        # every poll is wasteful, so cache the validated row by file identity.
        self._cache = {}

    def _path(self, name):
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', name):
            raise Rejected('preset name must be 1..64 letters, digits, underscores or hyphens')
        return self.root / (name + '.json')

    def _private(self, create=False):
        if create:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.root.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('preset directory must be owned and private')
        return True

    @contextmanager
    def _lock(self):
        self._private(create=True)
        descriptor = os.open(self.root / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Rejected('preset lock must be owned and private')
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def _read(self, name):
        path = self._path(name)
        if not self._private():
            raise Rejected('unknown preset')
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError as error:
            raise Rejected('unknown preset') from error
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > MAX_BYTES:
                raise Rejected('preset must be an owned private regular file up to 1 MB')
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise Rejected('preset exceeds 1 MB')
        return content

    def get(self, name):
        try:
            return _normalise(json.loads(self._read(name)))
        except (UnicodeError, ValueError, RecursionError) as error:
            raise Rejected(f'invalid preset {name}: {error}') from error

    def list(self):
        if not self._private():
            return []
        paths = sorted(self.root.glob('*.json'))
        if len(paths) > MAX_PRESETS:
            raise Rejected(f'preset capacity is {MAX_PRESETS}')
        rows = []
        for path in paths:
            try:
                info = path.lstat()
                signature = (info.st_mtime_ns, info.st_size, info.st_ino,
                             info.st_mode, info.st_uid, info.st_ctime_ns)
            except OSError:
                signature = None
            cached = self._cache.get(path)
            if signature is not None and cached is not None and cached[0] == signature:
                rows.append(dict(cached[1]))
                continue
            row = {'name': path.stem, 'nodes': None, 'target': None, 'path': str(path)}
            try:
                spec = self.get(path.stem)
                row.update(nodes=len(spec['nodes']), target=spec.get('target'))
            except (OSError, ValueError) as error:
                row['error'] = str(error)
            if signature is not None:
                self._cache[path] = (signature, row)
            rows.append(dict(row))
        live = set(paths)
        self._cache = {path: value for path, value in self._cache.items() if path in live}
        return rows

    def save(self, name, spec, base=None, replace=False):
        path = self._path(name)
        if type(replace) is not bool:
            raise Rejected('replace must be a boolean')
        spec = _normalise(spec, base)
        content = (json.dumps(spec, indent=2, allow_nan=False) + '\n').encode()
        if len(content) > MAX_BYTES:
            raise Rejected('preset exceeds 1 MB')
        with self._lock():
            exists = path.exists() or path.is_symlink()
            if exists:
                if not replace:
                    raise Rejected('preset already exists; explicitly replace it')
                self._read(name)  # Reject links, special files and foreign permissions.
            elif len(list(self.root.glob('*.json'))) >= MAX_PRESETS:
                raise Rejected(f'preset capacity is {MAX_PRESETS}')
            descriptor, temporary = tempfile.mkstemp(prefix='.preset-', dir=self.root)
            try:
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                Path(temporary).unlink(missing_ok=True)
            self._cache.pop(path, None)
        return {'name': name, 'nodes': len(spec['nodes']), 'target': spec.get('target'), 'path': str(path)}

    def import_file(self, name, path, replace=False):
        path = Path(path).expanduser().absolute()
        return self.save(name, read_document(path), base=path.parent, replace=replace)

    def remove(self, name):
        path = self._path(name)
        with self._lock():
            self._read(name)
            path.unlink()
            self._cache.pop(path, None)
        return {'removed': name}

    def resolve(self, name, target=None):
        spec = self.get(name)
        if target is not None:
            if not isinstance(target, str) or not target.strip():
                raise Rejected('preset target must be non-empty text')
            spec['target'] = target
        if 'target' not in spec:
            raise Rejected('this preset needs an explicit target')
        return _normalise(spec)
