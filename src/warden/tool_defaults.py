"""Private, per-tool saved option defaults.

This is deliberately smaller than a pipeline preset: it stores only the option
object for one reviewed tool. The daemon still prepares and validates every run,
so a stale or edited default cannot bypass scope, readiness or argv limits.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shlex
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .errors import Rejected

MAX_TOOLS = 256
MAX_BYTES = 64 * 1024
TOOL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _normalise(tool, options, *, strict_pinned=True):
    from .adapters import registry
    from .adapters.native_options import validate as validate_native
    from .tool_options import tool_schema

    if not isinstance(tool, str) or not TOOL_NAME.fullmatch(tool):
        raise Rejected('tool name is invalid')
    if registry.get(tool) is None:
        raise Rejected('unknown tool')
    if not isinstance(options, dict) or len(options) > 128:
        raise Rejected('tool defaults must be an object with at most 128 entries')
    try:
        encoded = json.dumps(options, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise Rejected('tool defaults must contain JSON-compatible data') from error
    if len(encoded.encode()) > MAX_BYTES:
        raise Rejected('tool defaults exceed 64 KB')
    unknown = set(options) - (set(tool_schema(tool)) | {'prefix_flags'})
    if unknown:
        raise Rejected('unknown tool options: ' + ', '.join(sorted(unknown)))
    if 'prefix_flags' in options:
        from .adapters.native_args import PINNED, pinned_flags, tokens
        from .prefix_flags import default_prefix_flags

        parsed = tokens(options['prefix_flags'])
        locked = pinned_flags(tool, parsed)
        if locked:
            if strict_pinned:
                raise Rejected('These Warden-pinned flags are fixed: ' + ' '.join(locked)
                               + '. Remove them from Prefix flags.')
            pinned = PINNED.get(tool, ())
            cleaned = []
            for token in parsed:
                if token.startswith('-'):
                    parts = [part for part in token.split(',')
                             if part and part.partition('=')[0] not in pinned]
                    if not parts:
                        continue
                    token = ','.join(parts)
                cleaned.append(token)
            parsed = cleaned
            options = dict(options)
            if parsed:
                options['prefix_flags'] = shlex.join(parsed)
            else:
                options = {key: item for key, item in options.items() if key != 'prefix_flags'}
        if 'prefix_flags' in options:
            value = options['prefix_flags']
            if isinstance(value, str) and value.strip() == default_prefix_flags(tool):
                options = {key: item for key, item in options.items() if key != 'prefix_flags'}
    validate_native(tool, options)
    return json.loads(json.dumps(options, allow_nan=False))


def launch_rate_cap(controller, tool=None, options=None):
    """Rate ceiling a saved default must respect for this controller.

    This mirrors ``Controller._prepare``: native mode schedules on the hard
    ceiling only while the tool is not on the shared HTTP meter, so a daemon
    started with both native mode and ``--meter-http`` uses its configured caps
    exactly like a non-native one. A saved value above those caps would make
    every launch of that tool fail.
    """
    from .capacity import MAX_RATE_CAP

    try:
        metered = bool(tool) and controller._metered(tool, options or {})
        if controller.native_mode and not metered:
            return MAX_RATE_CAP
        return min(int(controller.rate_cap), int(controller.host_rate_cap))
    except (AttributeError, TypeError, ValueError):
        return None


def apply_defaults(tool, options, controller=None):
    """Fill a stage's missing options from the operator's saved defaults.

    A workflow or a single launch can then list only what this engagement
    changes (a smaller wordlist, one extra flag) and still inherit the reviewed
    preset for the tool. Explicit options always win. A saved default that no
    longer validates is ignored rather than blocking the launch: the run then
    fails on the option it actually lacks, and the operator can re-save it.
    When ``controller`` is given, a saved rate that daemon could not schedule
    is dropped so the controller's own rate applies.
    """
    if not isinstance(options, dict):
        raise Rejected('tool options must be an object')
    try:
        saved = ToolDefaultStore().get(tool)
    except (Rejected, OSError):
        return dict(options)
    if not saved:
        return dict(options)
    merged = dict(saved)
    from .prefix_flags import default_prefix_flags

    saved_native = saved.get('prefix_flags', saved.get('native_args'))
    native_present = any(key in options for key in ('native_args', 'prefix_flags'))
    native = options.get('prefix_flags' if 'prefix_flags' in options else 'native_args')
    # The web dialog pre-fills the researched default prefix flags. When the
    # operator leaves that default untouched it must not displace a saved
    # structured option (for example a saved feroxbuster depth).
    untouched_default = (native_present and isinstance(native, str)
                         and native.strip() == default_prefix_flags(tool)
                         and not saved_native)
    if native_present and not untouched_default:
        # An explicit native flag is the operator's own choice for that
        # control, so it replaces the saved value instead of conflicting with
        # it (``-w other.txt`` next to a saved wordlist used to be rejected).
        from .execution import expand_native

        merged.pop('native_args', None)
        merged.pop('prefix_flags', None)
        for source in (saved_native, native):
            if not source:
                continue
            try:
                for key in expand_native(tool, {'prefix_flags': source}):
                    merged.pop(key, None)
            except Rejected:
                pass
    explicit = {key: value for key, value in options.items()
                # An empty field in a form or a YAML document means "not
                # supplied", not "unset the saved default". An explicit empty
                # prefix field already cleared the saved prefix above.
                if value is not None and value != ''}
    if untouched_default:
        explicit = {key: value for key, value in explicit.items()
                    if key not in {'native_args', 'prefix_flags'}}
    merged.update(explicit)
    if controller is not None and 'rate' in merged and 'rate' not in explicit:
        # Only the saved rate is dropped when this daemon could not schedule
        # it; the operator's own rate is never removed.
        cap = launch_rate_cap(controller, tool, merged)
        if cap is not None:
            try:
                if int(merged['rate']) > int(cap):
                    merged.pop('rate')
            except (TypeError, ValueError):
                pass
    return merged


def save_wordlist_default(tool, value, store=None):
    """Persist a directory-brute wordlist path without losing other defaults."""
    from .prefix_flags import DIRECTORY_BRUTEFORCE_TOOLS
    from .wordlists import resolve_wordlist

    if tool not in DIRECTORY_BRUTEFORCE_TOOLS:
        raise Rejected('wordlist defaults are for directory brute-force tools')
    if not isinstance(value, str) or not value.strip():
        raise Rejected('wordlist path is required')
    path = resolve_wordlist(value.strip())
    store = store or ToolDefaultStore()
    options = dict(store.get(tool))
    options['wordlist'] = path
    return store.save(tool, options)


class ToolDefaultStore:
    def __init__(self, root: Path | None = None):
        from .environment import data_root

        self.root = Path(root) if root is not None else data_root() / 'tool_defaults'

    def _path(self, tool):
        if not isinstance(tool, str) or not TOOL_NAME.fullmatch(tool):
            raise Rejected('tool name is invalid')
        return self.root / (tool + '.json')

    def _private(self, create=False):
        if create:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            info = self.root.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('tool defaults directory must be owned and private')
        return True

    @contextmanager
    def _lock(self):
        self._private(create=True)
        descriptor = os.open(self.root / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, 'a') as lock:
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Rejected('tool defaults lock must be owned and private')
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def get(self, tool):
        path = self._path(tool)
        if not self._private():
            return {}
        try:
            descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > MAX_BYTES:
                raise Rejected('tool defaults must be an owned private regular file up to 64 KB')
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            raise Rejected('tool defaults exceed 64 KB')
        try:
            options = json.loads(content)
        except (UnicodeError, ValueError, RecursionError) as error:
            raise Rejected(f'invalid tool defaults: {error}') from error
        return _normalise(tool, options, strict_pinned=False)

    def list(self):
        if not self._private():
            return []
        paths = sorted(self.root.glob('*.json'))
        if len(paths) > MAX_TOOLS:
            raise Rejected(f'tool defaults capacity is {MAX_TOOLS}')
        rows = []
        for path in paths:
            row = {'tool': path.stem, 'options': None, 'error': None}
            try:
                row['options'] = self.get(path.stem)
            except (OSError, ValueError) as error:
                row['error'] = str(error)
            rows.append(row)
        return rows

    def save(self, tool, options):
        options = _normalise(tool, options)
        path = self._path(tool)
        content = (json.dumps(options, indent=2, allow_nan=False) + '\n').encode()
        with self._lock():
            exists = path.exists() or path.is_symlink()
            if exists:
                self.get(tool)
            elif len(list(self.root.glob('*.json'))) >= MAX_TOOLS:
                raise Rejected(f'tool defaults capacity is {MAX_TOOLS}')
            descriptor, temporary = tempfile.mkstemp(prefix='.default-', dir=self.root)
            try:
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                Path(temporary).unlink(missing_ok=True)
        return {'tool': tool, 'options': options}

    def remove(self, tool):
        path = self._path(tool)
        with self._lock():
            if not path.exists() and not path.is_symlink():
                raise Rejected('unknown tool defaults')
            if path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid():
                raise Rejected('tool defaults must be an owned regular file')
            path.unlink()
        return {'tool': tool, 'removed': True}


__all__ = ['MAX_BYTES', 'MAX_TOOLS', 'ToolDefaultStore', 'apply_defaults', 'launch_rate_cap',
           'save_wordlist_default']
