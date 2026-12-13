"""Declared capability inputs and bounded launcher/backend dependencies."""

from __future__ import annotations

import ast
import hashlib
import inspect
import os
import shlex
import shutil
import sys
from functools import lru_cache
from importlib import metadata
from pathlib import Path

_FILE_HASH_CACHE = {}


@lru_cache(maxsize=1)
def runtime_paths():
    paths = {Path(sys.executable).resolve()}
    for name in ('httpx', 'httpcore', 'h11', 'cryptography', 'certifi', 'psutil', 'PyYAML', 'regex'):
        try:
            distribution = metadata.distribution(name)
            paths.update(Path(distribution.locate_file(entry)).resolve()
                         for entry in distribution.files or () if str(entry).endswith('.dist-info/RECORD'))
        except metadata.PackageNotFoundError:
            pass
    return paths


def file_hash(path: Path) -> str:
    info = path.stat()
    key = (str(path), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if key not in _FILE_HASH_CACHE:
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            while chunk := stream.read(1_048_576):
                digest.update(chunk)
        if len(_FILE_HASH_CACHE) >= 4096:
            _FILE_HASH_CACHE.clear()
        _FILE_HASH_CACHE[key] = digest.hexdigest()
    return _FILE_HASH_CACHE[key]


@lru_cache(maxsize=8)
def _package_inventory(package: Path) -> frozenset[str]:
    """Relative paths of every package file, walked once per process.

    Fingerprint construction runs for every adapter at import. Resolving or
    stat-ing each candidate path separately on a slow 9p mount costs tens of
    seconds, so one directory walk replaces hundreds of repeated lookups.
    """
    files = set()
    for root, directories, names in os.walk(package):
        # Bytecode and caches are never fingerprint inputs.
        directories[:] = [name for name in directories if name != '__pycache__']
        prefix = Path(root).relative_to(package).as_posix()
        for name in names:
            files.add(name if prefix == '.' else f'{prefix}/{name}')
    return frozenset(files)


def _compiled_name(relative: str, available: frozenset[str]) -> str | None:
    """Extension file that replaces ``relative`` in a protected build.

    ``scripts/build_protected.py`` compiles each module and drops its ``.py``.
    The fingerprint has to cover the loaded extension instead of quietly
    dropping the file from the digest.
    """
    if not relative.endswith('.py'):
        return None
    prefix = relative[:-3] + '.'
    for candidate in available:
        if candidate.startswith(prefix) and candidate.endswith('.so') and '/' not in candidate[len(prefix):]:
            return candidate
    return None


_SOURCE_FILE_PATHS: dict[str, Path] = {}
_CALLBACK_SOURCES: dict = {}


def _source_path(callback) -> Path | None:
    try:
        cached = _CALLBACK_SOURCES.get(callback, _CALLBACK_SOURCES)
        cacheable = True
    except TypeError:
        # ToolSpec accepts synchronous callable instances, including dataclass
        # instances whose equality implementation intentionally disables hashing.
        cached, cacheable = _CALLBACK_SOURCES, False
    if cached is not _CALLBACK_SOURCES:
        return cached
    # A Python function already records its source file; asking inspect to
    # rediscover it walks import caches and stats the module path again.
    code = getattr(callback, '__code__', None)
    source = getattr(code, 'co_filename', None)
    if source is None:
        subject = getattr(callback, 'func', callback)
        if not inspect.isclass(subject) and not inspect.isroutine(subject) and callable(subject):
            subject = type(subject).__call__
        try:
            source = inspect.getsourcefile(subject)
        except (TypeError, OSError):
            source = None
    resolved = _SOURCE_FILE_PATHS.get(source) if source is not None else None
    if source is not None and resolved is None:
        resolved = Path(source).resolve()
        if not resolved.exists():
            # A compiled module keeps the original .py name in co_filename, so
            # the reported path does not exist in a protected build. Attest the
            # extension file that is actually loaded rather than losing the
            # callback from the fingerprint entirely.
            package = Path(__file__).resolve().parent
            relative = str(source).replace('\\', '/')
            marker = relative.rfind('warden/')
            if marker >= 0:
                relative = relative[marker + len('warden/'):]
            candidate = package / relative
            if candidate.is_file():
                resolved = candidate.resolve()
            else:
                compiled = _compiled_name(relative, _package_inventory(package))
                if compiled is not None:
                    resolved = (package / compiled).resolve()
        if len(_SOURCE_FILE_PATHS) >= 4096:
            _SOURCE_FILE_PATHS.clear()
        _SOURCE_FILE_PATHS[source] = resolved
    if cacheable:
        if len(_CALLBACK_SOURCES) >= 4096:
            _CALLBACK_SOURCES.clear()
        _CALLBACK_SOURCES[callback] = resolved
    return resolved


def capability_paths(package: Path, name: str, adapter, existing_cache=None) -> dict[str, set[Path]]:
    shared = {'core.py', 'errors.py', 'verification.py', 'adapters/registry.py', 'adapters/base.py',
              'environment.py', 'capacity.py', 'tool_reports.py', 'health/streams.py', 'health/supervisor.py', 'health/processes.py',
              'health/taxonomy.py', 'health/remediate.py', 'supervisor.py', 'taxonomy.py', 'anomalies.py'}
    build = {'execution.py', 'custom_tools.py', 'adapters/options.py', 'adapters/native_args.py', 'adapters/native_options.py',
             'adapters/launch.py', 'adapters/preflight.py',
             'tool_options.py', 'native_catalog.py', 'data/native_flags.json', 'config/inputs.py',
             'wordlists.py', 'config/wordlists.py', 'config/trickest_assets.py'}
    traffic = {'meter.py', 'payload_transport.py', 'routing.py', 'rotation.py', 'profiles.py', 'secrets.py', 'traffic.py'}
    evidence = {'evidence.py', 'config/coverage.py', 'coverage.py', 'data/checklist_v32_index.md'}
    if name in {'gitleaks', 'trufflehog'}:
        shared.add('source_jobs.py')
    if name == 'subjs':
        traffic.add('local_fetch.py')
    if name == 'ffuf':
        build.add('ffuf.py')
        traffic.add('ffuf.py')
    if name == 'nuclei':
        build.add('config/templates.py')
    if name == 'subzy':
        build.add('config/subzy.py')
    if name == 'deep-crawler':
        # The adapter runs this bridge instead of the crawler binary directly.
        build.add('deep_crawler_bridge.py')
    if name == 'gau':
        # core.py runs every gau provider through this bridge.
        build.add('gau_bridge.py')
    if name in {'dmarc-recon', 'openintel-subs', 'tracking-relations'}:
        # install.py stages these bundled scripts as the tool binaries.
        build.add(f'data/{name.replace("-", "_")}.py')
    if name == 'trickest':
        # The hosted binding and the source sync decide what trickest submits.
        build.update({'trickest_hosted.py', 'trickest_sources.py'})
    if name == 'arjun':
        # The adapter runs this script to keep arjun's output parseable.
        build.add('adapters/arjun_compat.py')
    if name == 'xss-chrome':
        # The engine, not just the spec that calls it, decides what is confirmed.
        build.update({'xss_chrome.py', 'data/xss_payloads.json'})
    if name == 'masscan':
        build.update({'config/masscan.py', 'install.py', 'bootstrap.py'})
    if name == 'x8':
        build.add('data/x8.Cargo.lock')
    if name == 'nomore403':
        build.add('config/nomore403.py')
        build.update(str(path.relative_to(package)) for path in (package / 'data/nomore403').rglob('*') if path.is_file())
    callbacks = [type(adapter)] if adapter is not None else []
    spec = getattr(adapter, 'spec', None)
    if spec is not None:
        callbacks.extend(callback for callback in
                         (spec.argv, spec.parse, spec.parse_target, spec.parse_many, spec.parse_many_target)
                         if callback is not None)
    callback_paths = {path for callback in callbacks if (path := _source_path(callback)) is not None}

    def existing(names):
        key = frozenset(names)
        if existing_cache is not None and key in existing_cache:
            return existing_cache[key]
        available = _package_inventory(package)
        resolved = set()
        for relative in names:
            if relative in available:
                resolved.add(relative)
                continue
            compiled = _compiled_name(relative, available)
            if compiled is not None:
                resolved.add(compiled)
        paths = {package / relative for relative in resolved}
        if existing_cache is not None:
            existing_cache[key] = paths
        return paths

    common = existing(shared) | callback_paths
    definition = getattr(adapter, 'definition_path', None)
    if definition is not None:
        common.add(definition.resolve())
    common.update(runtime_paths())
    return {'build': common | existing(build), 'parse': common,
            'traffic': common | existing(traffic), 'evidence': common | existing(evidence),
            'progress': common | existing({'traffic.py'})}


def path_label(path: Path, package: Path) -> str:
    try:
        return path.relative_to(package).as_posix()
    except ValueError:
        return 'external:' + str(path)


def digest_paths(paths, package: Path, hashes: dict | None = None) -> str:
    """Digest paths, using already-loaded hashes when the caller has them."""
    digest = hashlib.sha256()
    for path in sorted(paths, key=lambda value: path_label(value, package)):
        digest.update(path_label(path, package).encode())
        digest.update((file_hash(path) if hashes is None else hashes[path]).encode())
    return digest.hexdigest()


def related_backends(name: str) -> set[Path]:
    """Executable dependencies used by reviewed adapters, when installed."""
    commands = {'puredns': ('massdns',), 'shuffledns': ('massdns',),
                'naabu': ('nmap',), 'testssl': ('warden-testssl-openssl',)}
    paths = set()
    for command in commands.get(name, ()):
        executable = shutil.which(command)
        if executable:
            paths.update(backend_paths(Path(executable)))
    return paths


def backend_paths(executable: Path) -> set[Path]:
    """Follow fixed exec launchers and Python packages without importing tools."""
    paths, pending, seen = set(), [(executable, None)], set()
    for _ in range(4):
        if not pending:
            break
        script, inherited = pending.pop()
        script = script.resolve()
        if script in seen or not script.is_file():
            continue
        seen.add(script)
        paths.add(script)
        if script.stat().st_size > 16_384:
            continue
        text = script.read_text(encoding='utf-8', errors='replace')
        interpreter = inherited
        if text.startswith('#!'):
            first = shlex.split(text.splitlines()[0][2:])
            if first:
                candidate = first[-1] if first[0].endswith('/env') else first[0]
                if 'python' in Path(candidate).name:
                    located = candidate if Path(candidate).is_absolute() else shutil.which(candidate)
                    interpreter = interpreter or (Path(located) if located else None)
        for line in text.splitlines()[1:]:
            if line.startswith('exec '):
                for token in shlex.split(line[5:]):
                    candidate = Path(token)
                    if candidate.is_absolute() and candidate.is_file():
                        paths.add(candidate.resolve())
                        if 'python' in candidate.name:
                            interpreter = candidate
                        elif candidate.suffix in {'.py', '.sh'} or token == shlex.split(line[5:])[0]:
                            pending.append((candidate, interpreter))
        if interpreter is None:
            continue
        if interpreter.is_file():
            paths.add(interpreter.resolve())
        root = interpreter.parent.parent
        for record in root.glob('lib/python*/site-packages/*.dist-info/RECORD'):
            paths.add(record.resolve())
        for config in (root / 'pyvenv.cfg',):
            if config.is_file():
                paths.add(config.resolve())
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == 'os'
                    and node.func.attr in {'execv', 'execve'} and node.args
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                reference = Path(node.args[0].value)
                if reference.is_absolute() and reference.is_file():
                    paths.add(reference.resolve())
        modules = {node.module.split('.')[0] for node in ast.walk(tree)
                   if isinstance(node, ast.ImportFrom) and node.module}
        for site in root.glob('lib/python*/site-packages'):
            for module in modules:
                location = site / module
                if location.is_dir():
                    files = list(location.rglob('*.py'))
                    if len(files) > 2000:
                        raise ValueError('backend package exceeds fingerprint file limit')
                    paths.update(path.resolve() for path in files)
                elif location.with_suffix('.py').is_file():
                    paths.add(location.with_suffix('.py').resolve())
    return paths
