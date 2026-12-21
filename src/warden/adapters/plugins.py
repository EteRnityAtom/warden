"""Drop-in tool definitions: one file, one ``ToolSpec``, no core edits.

A plugin is a ``.py`` file in ``$WARDEN_PLUGINS`` or ``<data_root>/plugins`` that
exports ``SPECS``, a tuple of :class:`~warden.adapters.spec.ToolSpec`::

    from warden.adapters.spec import ToolSpec, http_url

    SPECS = (
        ToolSpec("myscan", "myscan",
                 lambda target, options, rate_cap: ["myscan", http_url(target, "myscan")],
                 lambda line: ParsedLine(line.strip()) if line.strip() else None,
                 http=True),
    )

Loading errors are isolated: a plugin that fails to import, does not export
``SPECS``, reuses a built-in name, or declares an unusable spec is recorded as a
problem and skipped. One broken file must never take the registry - or a live
engagement - down with it.

Plugins deliberately resolve the data directory themselves instead of importing
:mod:`warden.environment`: the registry is imported from ``warden.core`` at
module load, and ``environment`` imports ``core``, so that import would close the
cycle.
"""

from __future__ import annotations

import importlib.util
import inspect
import os
import re
import stat
import sys
import warnings
from pathlib import Path

from .options import OPTION_META, metadata_error
from .spec import ToolSpec

NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
RATE_UNITS = frozenset({"requests", "packets"})
ENV = "WARDEN_PLUGINS"


# Scaffold written by ``warden plugins --init``. The leading underscore keeps it
# inactive until the operator edits it and renames the file.
EXAMPLE = '''"""Example Warden tool spec - rename this file to enable it.

A plugin is loaded from this directory at start-up. See the plugin section of
docs/playbook.md.
"""
from warden.adapters.base import ParsedLine
from warden.adapters.spec import ToolSpec, http_url


def argv(target, options, rate_cap):
    return ["myscan", http_url(target, "myscan"), "--rate", str(options["rate"])]


def parse(line):
    value = line.strip()
    return ParsedLine(value) if value else None


SPECS = (
    ToolSpec("myscan", "myscan", argv, parse,
             options=frozenset({"rate"}), http=True,
             proxy_flag="--proxy",
             notes="one line per endpoint; a reward:  warden smoke myscan <url>"),
)
'''


def data_plugins() -> Path:
    """``<data_root>/plugins``; mirrors ``environment.data_root()``."""
    warden_home = os.environ.get("WARDEN_HOME")
    if warden_home and Path(warden_home).is_absolute():
        return Path(warden_home) / "plugins"
    configured = os.environ.get("XDG_DATA_HOME")
    if configured and Path(configured).is_absolute():
        return Path(configured) / "warden" / "plugins"
    return Path.home() / "warden" / "plugins"


def directories() -> list[Path]:
    override = os.environ.get(ENV)
    roots = [Path(override).expanduser()] if override else []
    roots.append(data_plugins())
    return roots


def _import(path: Path):
    """Import a plugin under a name unique to its path, never shadowing a module."""
    module_name = f"warden_plugin_{path.stem}_{abs(hash(str(path.resolve())))}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError("file is not importable as a module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def _problem(path: Path, tool: str, reason: str) -> dict:
    return {"path": str(path), "tool": tool, "reason": reason}


def rejection(spec, taken: set[str]) -> str:
    """Why this spec cannot be registered, or an empty string when it can."""
    if not isinstance(spec, ToolSpec):
        return f"not a ToolSpec (got {type(spec).__name__})"
    if not isinstance(spec.name, str) or not NAME.fullmatch(spec.name):
        return "name must be lower-case letters, digits, '_' or '-' (max 32)"
    if spec.name in taken:
        return f"name {spec.name!r} is already registered"
    if (not isinstance(spec.binary, str) or not spec.binary
            or any(character.isspace() or ord(character) < 32 for character in spec.binary)):
        return "binary must be one executable name or path, without spaces"
    if not callable(spec.argv):
        return "argv must be callable"
    if not callable(spec.parse):
        return "parse must be callable"
    if not isinstance(spec.rate_unit, str) or spec.rate_unit not in RATE_UNITS:
        return "rate_unit must be 'requests' or 'packets'"
    if (not isinstance(spec.options, (set, frozenset)) or
            not all(isinstance(option, str) and NAME.fullmatch(option) for option in spec.options)):
        return "options must be a set of option names"
    if not isinstance(spec.option_meta, dict) or set(spec.option_meta) - set(spec.options):
        return 'option_meta must describe only declared options'
    for name in spec.options:
        meta = spec.option_meta.get(name, OPTION_META.get(name))
        reason = metadata_error(meta)
        if reason:
            return f'{name}: {reason}; declare custom OptionMeta in option_meta'
    if any(type(getattr(spec, key)) is not bool
           for key in ("stdin", "http", "long_running", "proxychains", "proxy_env")):
        return "capability switches must be booleans"
    if spec.prompt_reply is not None and (not isinstance(spec.prompt_reply, str)
                                          or not spec.prompt_reply
                                          or len(spec.prompt_reply) > 1024):
        return "prompt_reply must be a short non-empty string when set"
    if spec.prompt_reply is not None and spec.stdin:
        return "prompt_reply and target stdin are mutually exclusive"
    if not isinstance(spec.blocked_reason, str) or len(spec.blocked_reason) > 2000:
        return "blocked_reason must be short text"
    if spec.proxy_flag is not None and (not isinstance(spec.proxy_flag, str) or
            not spec.proxy_flag.startswith("-") or
            any(char.isspace() or ord(char) < 32 for char in spec.proxy_flag)):
        return "proxy_flag must be a single command flag"
    if (not isinstance(spec.nonzero_ok, (set, frozenset)) or
            any(type(code) is not int or not 1 <= code <= 255 for code in spec.nonzero_ok)):
        return "nonzero_ok must be a set of exit codes from 1 to 255"
    if spec.progress_re is not None and (not isinstance(spec.progress_re, re.Pattern) or
                                        spec.progress_re.groups < 2):
        return "progress_re must have current and total capture groups"
    if not isinstance(spec.notes, str):
        return "notes must be text"
    if not isinstance(spec.stdin_kind, str) or spec.stdin_kind not in {"host", "url"}:
        return "stdin_kind must be host or url"
    for callback, arity in ((spec.argv, 3), (spec.parse, 1),
                             (spec.parse_target, 2), (spec.parse_many, 1), (spec.parse_many_target, 2)):
        if callback is None:
            continue
        if not callable(callback) or inspect.iscoroutinefunction(callback):
            return "adapter callbacks must be synchronous callables"
        try:
            inspect.signature(callback).bind(*([None] * arity))
        except (TypeError, ValueError):
            return f"adapter callback must accept {arity} positional arguments"
    return ""


def load(roots: list[Path] | None = None,
         reserved: frozenset[str] | set[str] = frozenset(),
         ) -> tuple[tuple[ToolSpec, ...], list[dict], list[dict]]:
    """Load operator-reviewed Python plugins and report invalid declarations.

    Imports execute Python with the operator's privileges; this is not a sandbox.

    Returns ``(specs, loaded, problems)``. ``reserved`` holds names already owned
    by built-in adapters so a plugin can never shadow the tool it pretends to
    extend.
    """
    specs: list[ToolSpec] = []
    loaded: list[dict] = []
    problems: list[dict] = []
    taken = set(reserved)
    for directory in roots if roots is not None else directories():
        if not directory.is_dir():
            continue
        # Plugin files are imported and executed with the operator's privileges,
        # so a directory another user can write to is a local code-execution
        # vector. Refuse to load from one that is not owned by this user or is
        # group/world-writable (mirrors the notify-config and socket-dir checks).
        try:
            info = directory.stat()
        except OSError as exc:
            problems.append(_problem(directory, "", f"cannot stat plugin directory: {exc}"))
            continue
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            problems.append(_problem(
                directory, "",
                "plugin directory must be owned by this user and not group/world-writable"))
            continue
        for path in sorted(directory.glob("*.py")):
            if path.name.startswith("_"):
                continue
            try:
                info = path.lstat()
            except OSError as exc:
                problems.append(_problem(path, "", f"cannot stat plugin file: {type(exc).__name__}"))
                continue
            if (not stat.S_ISREG(info.st_mode) or path.is_symlink()
                    or info.st_uid != os.getuid() or info.st_mode & 0o022):
                problems.append(_problem(path, "", "plugin files must be owned, non-writable by others and not symlinks"))
                continue
            try:
                declared = getattr(_import(path), "SPECS", None)
            except (Exception, SystemExit) as exc:  # noqa: BLE001 - isolate plugin startup failures
                problems.append(_problem(path, "", f"cannot import: {type(exc).__name__}: {exc}"))
                continue
            if declared is None:
                problems.append(_problem(path, "", "does not export SPECS"))
                continue
            try:
                if not isinstance(declared, (tuple, list)) or len(declared) > 128:
                    raise TypeError
                candidates = tuple(declared)
            except TypeError:
                problems.append(_problem(path, "", "SPECS is not an iterable of ToolSpec"))
                continue
            if not candidates:
                problems.append(_problem(path, "", "SPECS is empty"))
                continue
            for candidate in candidates:
                reason = rejection(candidate, taken)
                if reason:
                    problems.append(_problem(path, getattr(candidate, "name", ""), reason))
                    continue
                taken.add(candidate.name)
                specs.append(candidate)
                loaded.append({"name": candidate.name, "binary": candidate.binary,
                               "path": str(path)})
    for problem in problems:
        warnings.warn(f"warden plugin {problem['path']}: {problem['reason']}",
                      RuntimeWarning, stacklevel=2)
    return tuple(specs), loaded, problems


def scaffold(root: Path | None = None) -> Path:
    """Write the inactive example spec into the plugin directory, once."""
    root = data_plugins() if root is None else root
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = root / "_example_tool.py"
    if path.exists():
        raise FileExistsError(str(path))
    path.write_text(EXAMPLE, encoding="utf-8")
    path.chmod(0o600)
    return path


__all__ = ["ENV", "EXAMPLE", "data_plugins", "directories", "load", "rejection",
           "scaffold"]
