"""Named daemon sockets; independent processes own independent scan sessions."""

import fcntl
import json
import os
import re
import stat
import tempfile
from pathlib import Path

from .capacity import MAX_WORKSPACES
from .config.inputs import read_json
from .core import Rejected
from .environment import data_root


def hidden_profiles():
    path = data_root() / 'tui-profile-hidden.json'
    if not path.exists() and not path.is_symlink():
        return set()
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Rejected('profile preferences must be an owned private file')
    data = read_json(path)
    if not isinstance(data, list) or len(data) > 4096 or any(
            not isinstance(value, str) or not Path(value).is_absolute() or len(os.fsencode(value)) > 107 for value in data):
        raise Rejected('invalid hidden profile preferences')
    return set(data)


def hide_profile(socket, hide=True):
    from .workspaces import WorkspaceManager

    root = data_root()
    WorkspaceManager._private(root)
    descriptor = os.open(root / '.tui-profile.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'a') as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Rejected('profile preference lock must be owned and private')
        fcntl.flock(lock, fcntl.LOCK_EX)
        hidden = hidden_profiles()
        value = str(Path(socket).expanduser().resolve())
        hidden.add(value) if hide else hidden.discard(value)
        if len(hidden) > 4096:
            raise Rejected('profile preference capacity reached')
        descriptor, temporary = tempfile.mkstemp(prefix='.profile-', dir=root)
        try:
            with os.fdopen(descriptor, 'w') as stream:
                json.dump(sorted(hidden), stream)
            os.replace(temporary, root / 'tui-profile-hidden.json')
        finally:
            Path(temporary).unlink(missing_ok=True)


def load_profiles(current: Path, config: Path | None = None, *, restore=False, manager=None) -> dict[str, Path]:
    """Merge configured connections with a manager's registered workspaces.

    The default manager retains normal discovery. Tests and alternate clients
    can supply their own manager without reading the operator's real registry.
    Preferences still follow XDG_DATA_HOME, independently of the registry root.
    """
    explicit = config is not None or bool(os.environ.get('WARDEN_TUI_PROFILES'))
    config = config or Path(os.environ.get('WARDEN_TUI_PROFILES') or data_root() / 'tui-profiles.json')
    profiles = {}
    if explicit or config.exists():
        data = read_json(config)
        if not isinstance(data, dict) or not 0 <= len(data) <= MAX_WORKSPACES:
            raise Rejected(f'TUI profiles require a JSON object with 0 to {MAX_WORKSPACES} named sockets')
        for name, value in data.items():
            if (not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name)
                    or not isinstance(value, str) or not value or any(ord(c) < 32 for c in value)):
                raise Rejected('invalid TUI profile name or socket path')
            path = Path(value).expanduser()
            path = (config.absolute().parent / path).resolve() if not path.is_absolute() else path.resolve()
            if len(os.fsencode(path)) > 107 or path in profiles.values():
                raise Rejected('profile sockets must be distinct UNIX paths up to 107 bytes')
            profiles[name] = path
    current = current.expanduser().resolve()
    from .workspaces import WorkspaceManager
    manager = WorkspaceManager() if manager is None else manager
    managed_sockets = set()
    for name, record in manager.records().items():
        path = Path(record['socket'])
        managed_sockets.add(str(path))
        if name in profiles and profiles[name] != path:
            raise Rejected('managed workspace conflicts with a configured profile name')
        if path not in profiles.values():
            profiles[name] = path
    hidden = hidden_profiles()
    if restore:
        for path in {*profiles.values(), current}:
            hide_profile(path, False)
        hidden = set()
    profiles = {name: path for name, path in profiles.items() if str(path) not in hidden or str(path) in managed_sockets}
    if current not in profiles.values() and (str(current) not in hidden or str(current) in managed_sockets):
        name = 'current'
        while name in profiles:
            name += '-socket'
        profiles = {name: current, **profiles}
    return profiles
