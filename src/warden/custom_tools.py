"""Data-only custom tools: argument/stdin/file input and configurable parsers."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import re
import shlex
import shutil
import stat
import tempfile
from pathlib import Path

import yaml

from .adapters.base import ParsedLine, Progress
from .adapters.options import COMMON_OPTIONS, OptionMeta, metadata_error
from .adapters.plugins import data_plugins
from .adapters.spec import SpecAdapter, ToolSpec

NAME = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z')
VARIABLE = re.compile(r'\{(target|host|url|input_file|output_file|option\.[a-z][a-z0-9_]*)\}')
FORMATS = ('lines', 'jsonl', 'json', 'regex', 'csv', 'raw')
KINDS = ('auto', 'asset', 'endpoint', 'service', 'finding_candidate')
LIMIT = 8_000_000


def reject(message):
    from .errors import Rejected

    raise Rejected('Custom tool: ' + message)


def directory():
    return data_plugins().parent / 'custom-tools'


def directories():
    roots = [directory()]
    if os.environ.get('WARDEN_CUSTOM_TOOLS'):
        roots.append(Path(os.environ['WARDEN_CUSTOM_TOOLS']).expanduser())
    return list(dict.fromkeys(path.absolute() for path in roots))


def arguments(value):
    try:
        value = shlex.split(value) if isinstance(value, str) else value
    except ValueError as error:
        reject('unbalanced argument quotes: ' + str(error))
    if (not isinstance(value, list) or len(value) > 2048
            or any(not isinstance(item, str) or '\x00' in item for item in value)
            or sum(map(len, value)) > 131072):
        reject('arguments must be a bounded list of strings without NUL bytes')
    return value


def compile_pattern(value):
    import regex

    if not isinstance(value, str) or len(value) > 4096:
        reject('parser pattern must be text up to 4096 characters')
    try:
        return regex.compile(value)
    except regex.error as error:
        reject('invalid parser pattern: ' + str(error))


def validate(data):
    if not isinstance(data, dict) or type(data.get('schema', 1)) is not int or data.get('schema', 1) != 1:
        reject('expected a schema: 1 tool definition')
    # Safe YAML can still contain aliases/cycles. Bound the expanded JSON shape
    # before copying it, so a tiny definition cannot allocate an enormous JSON
    # document or recurse indefinitely while being imported/reloaded.
    pending, count, text_bytes = [(data, 0)], 0, 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > 64 or count > 100_000:
            reject('definition exceeds its expanded depth/item bounds')
        if isinstance(item, dict):
            if any(not isinstance(key, str) for key in item):
                reject('definition object keys must be text')
            if count + len(pending) + 2 * len(item) > 100_000:
                reject('definition exceeds its expanded depth/item bounds')
            pending.extend((child, depth + 1) for child in item.values())
            pending.extend((key, depth + 1) for key in item)
        elif isinstance(item, list):
            if count + len(pending) + len(item) > 100_000:
                reject('definition exceeds its expanded depth/item bounds')
            pending.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            try:
                text_bytes += len(item.encode('utf-8'))
            except UnicodeError:
                reject('definition text must be valid UTF-8')
            if text_bytes > 1_000_000:
                reject('definition exceeds its expanded 1 MB text bound')
        elif item is not None and type(item) not in (bool, int, float):
            reject('definition values must be JSON-compatible data')
        elif type(item) is float and not math.isfinite(item):
            reject('definition numbers must be finite')
    try:
        serialized = json.dumps(data, ensure_ascii=False, allow_nan=False)
        if len(serialized.encode('utf-8')) > 1_000_000:
            reject('definition exceeds its expanded 1 MB bound')
        data = json.loads(serialized)  # detach caller-owned mutable data
    except (ValueError, TypeError, RecursionError, UnicodeError) as error:
        reject('definition must contain bounded JSON-compatible data: ' + str(error))
    if not isinstance(data.get('name'), str) or not NAME.fullmatch(data['name']):
        reject('name must use 1–32 lowercase letters, digits, underscores or hyphens')
    executable = data.get('executable')
    if not isinstance(executable, str) or not executable or '\x00' in executable or len(executable) > 4096:
        reject('enter an executable name or absolute path')
    data['args'] = arguments(data.get('args', ['{target}']))
    incoming = data.setdefault('input', {})
    if not isinstance(incoming, dict):
        reject('input must be an object')
    incoming.setdefault('kind', 'url')
    incoming.setdefault('mode', 'argument')
    if incoming['kind'] not in {'url', 'host', 'path', 'text'} or incoming['mode'] not in {'argument', 'stdin', 'file'}:
        reject('input kind is url/host/path/text; mode is argument/stdin/file')
    output = data.setdefault('output', {})
    if not isinstance(output, dict):
        reject('output must be an object')
    output.setdefault('format', 'lines')
    output.setdefault('kind', 'auto')
    output.setdefault('source', 'stdout')
    if output['format'] not in FORMATS or output['kind'] not in KINDS or output['source'] not in {'stdout', 'file'}:
        reject('unknown output format, kind or source')
    if output['format'] == 'regex':
        pattern = compile_pattern(output.get('pattern'))
        if 'value' not in pattern.groupindex:
            reject('output regex needs a (?P<value>...) capture')
    field = output.get('field', '')
    if not isinstance(field, str) or len(field) > 512:
        reject('output field must be a short dotted path, for example results[*].url')
    if output['format'] == 'csv' and (not isinstance(output.get('delimiter', ','), str) or len(output.get('delimiter', ',')) != 1):
        reject('CSV delimiter must be one character')
    if output['source'] == 'file' and not any('{output_file}' in token for token in data['args']):
        reject('file output needs {output_file} in Arguments')
    options = data.setdefault('options', {})
    if not isinstance(options, dict) or len(options) > 128:
        reject('options must be an object with up to 128 controls')
    for key, option in options.items():
        if not isinstance(key, str) or not NAME.fullmatch(key) or key in COMMON_OPTIONS or key in {'native_args', 'native_extra', 'input_value'}:
            reject('option name is invalid or reserved: ' + str(key))
        if not isinstance(option, dict) or option.get('type', 'str') not in {'str', 'int', 'bool', 'path', 'choice'}:
            reject('option type must be str/int/bool/path/choice')
        if not isinstance(option.get('flag'), str) or not option['flag'].startswith('-') or any(c.isspace() or ord(c) < 32 for c in option['flag']):
            reject('each option needs its native flag, for example --threads')
        metadata(key, option)
    if data.get('progress'):
        pattern = compile_pattern(data['progress'])
        if not {'current', 'total'} <= pattern.groupindex.keys():
            reject('progress regex needs named current and total captures')
    if not isinstance(data.get('install', []), list):
        reject('install must be a list of argument arrays')
    for command in data.get('install', []):
        if not arguments(command):
            reject('installer commands cannot be empty')
    for key in ('auto_install', 'long_running'):
        if key in data and type(data[key]) is not bool:
            reject(key + ' must be true or false')
    proxy = data.get('proxy_flag')
    if proxy is not None and (not isinstance(proxy, str) or not proxy.startswith('-') or any(c.isspace() or ord(c) < 32 for c in proxy)):
        reject('proxy_flag must be one native switch')
    data['help_args'] = arguments(data.get('help_args', ['--help']))
    if data.get('cwd') and not Path(data['cwd']).expanduser().is_dir():
        reject('working directory does not exist')
    codes = data.get('success_codes', [0])
    if not isinstance(codes, list) or not codes or any(type(code) is not int or not 0 <= code <= 255 for code in codes):
        reject('success_codes must list native exit codes (0..255)')
    return data


def metadata(key, option):
    minimum, maximum = option.get('min', 0), option.get('max', 2**31 - 1)
    if type(minimum) is not int or type(maximum) is not int or minimum > maximum:
        reject('invalid integer bounds for ' + key)
    choices = option.get('choices', [])
    if not isinstance(choices, list) or any(not isinstance(item, str) for item in choices) or option.get('type') == 'choice' and not choices:
        reject('choices must be a list of text values')
    for boolean in ('required', 'directory'):
        if boolean in option and type(option[boolean]) is not bool:
            reject(boolean + ' must be true or false')
    meta = OptionMeta(option.get('type', 'str'), option.get('label', key.replace('_', ' ').title()),
        minimum=minimum, maximum=maximum, choices=tuple(choices), required=option.get('required', False),
        help=option.get('help', 'Native ' + option['flag']), directory=option.get('directory', False))
    if problem := metadata_error(meta):
        reject(key + ': ' + problem)
    if 'default' in option:
        meta.validate(option['default'])
    return meta


def save(data, *, overwrite=False, root=None):
    data = validate(data)
    from .adapters.registry import RESERVED_NAMES

    if data['name'] in RESERVED_NAMES:
        reject('that name is used by an existing adapter; choose a unique tool name')
    root = Path(root) if root else directory()
    if root.is_symlink():
        reject('definition directory must not be a symlink')
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = root.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        reject('definition directory must be owned by you with mode 0700')
    destination = root / (data['name'] + '.yaml')
    descriptor, temporary = tempfile.mkstemp(prefix='.tool-', dir=root)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            yaml.safe_dump(data, stream, sort_keys=False)
        if overwrite:
            if destination.is_symlink():
                reject('definition destination must not be a symlink')
            os.replace(temporary, destination)
        else:
            os.link(temporary, destination)
    except FileExistsError:
        reject('tool already exists; select Edit or supply --replace')
    finally:
        Path(temporary).unlink(missing_ok=True)
    return destination


def load(reserved=()):
    adapters, problems, taken = [], [], set(reserved)
    for root in directories():
        if not root.exists():
            continue
        try:
            info = root.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                reject('definition directory must be owned and private')
            for path in sorted([*root.glob('*.yaml'), *root.glob('*.yml'), *root.glob('*.json')]):
                try:
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 1_000_000:
                        reject('definition must be an owned private regular file up to 1 MB')
                    data = validate(yaml.safe_load(path.read_text()))
                    if data['name'] in taken:
                        reject('duplicate/reserved tool name ' + data['name'])
                    adapters.append(CustomAdapter(data, path))
                    taken.add(data['name'])
                except (OSError, ValueError, TypeError, ImportError, yaml.YAMLError) as error:
                    problems.append({'path': str(path), 'reason': str(error)})
        except (OSError, ValueError) as error:
            problems.append({'path': str(root), 'reason': str(error)})
    return adapters, problems


def selected(record, path):
    values = [(item, item) for item in record] if isinstance(record, list) else [(record, record)]
    if not path:
        return values
    for part in path.split('.'):
        wildcard = part.endswith('[*]')
        key = part[:-3] if wildcard else part
        following = []
        for value, context in values:
            child = value.get(key) if isinstance(value, dict) and key else value
            if wildcard and isinstance(child, list):
                following.extend((item, item if isinstance(item, dict) else context) for item in child)
            elif child is not None:
                following.append((child, context))
        values = following
    return values


class CustomAdapter(SpecAdapter):
    def __init__(self, definition, origin=None):
        self.definition, self.definition_path = definition, Path(origin) if origin else None
        options = {key: metadata(key, value) for key, value in definition['options'].items()}
        incoming = definition['input']
        options['input_value'] = OptionMeta('path' if incoming['kind'] == 'path' else 'str',
            'Tool input (optional override of Target)', directory=incoming['kind'] == 'path')
        spec = ToolSpec(definition['name'], definition['executable'], self.command, self.parse_line,
            options=frozenset(options), option_meta=options, stdin=incoming['mode'] == 'stdin',
            stdin_kind='url', http=incoming['kind'] == 'url',
            proxy_flag=definition.get('proxy_flag'),
            nonzero_ok=frozenset(definition.get('success_codes', [0])) - {0},
            long_running=definition.get('long_running', False),
            notes=definition.get('description', 'User-defined tool'))
        super().__init__(spec)
        self.pattern = compile_pattern(definition['output']['pattern']) if definition['output']['format'] == 'regex' else None
        self.progress_pattern = compile_pattern(definition['progress']) if definition.get('progress') else None

    def defaults(self):
        return {key: value['default'] for key, value in self.definition['options'].items() if 'default' in value}

    def prepare(self, target, options):
        from .core import host_of
        from .execution import expand_native

        options = expand_native(self.name, options)
        target = options.get('input_value', target)
        if not isinstance(target, str) or not target or '\x00' in target or len(target) > 131072:
            reject('tool input must be nonempty text without NUL bytes')
        kind = self.definition['input']['kind']
        if kind == 'host':
            target = host_of(target)
        elif kind == 'url':
            host_of(target)
            if not target.startswith(('http://', 'https://')):
                target = 'https://' + target
        elif kind == 'path':
            target = str(Path(target).expanduser().absolute())
            if not Path(target).exists():
                reject('input path does not exist')
            if self.definition['input']['mode'] == 'stdin' and not Path(target).is_file():
                reject('stdin file input must be a regular file')
        values = {**self.defaults(), **options}
        if options.get('exact_args'):
            from .execution import raw_arguments

            raw_arguments(options['exact_args'])
            values['input_value'] = target
            return values, self.command(target, values)
        for key, option in self.definition['options'].items():
            if values.get(key) is not None and values.get(key) != '':
                metadata(key, option).validate(values[key])
            elif option.get('required'):
                reject(option.get('label', key) + ' is required')
        values['input_value'] = target
        return values, self.command(target, values, 0)

    def command(self, target, options, cap=0):
        from .core import host_of
        from .execution import raw_arguments

        try:
            host = host_of(target)
        except ValueError:
            host = target
        variables = {'target': target, 'host': host, 'url': target,
            'input_file': options.get('_input_file', '<per-job-input-file>'),
            'output_file': options.get('_output_file', '<per-job-output-file>')}
        variables.update({'option.' + key: str(value) for key, value in options.items()})

        def fill(token):
            def replace(match):
                if match[1] not in variables:
                    reject('missing value for ' + match[0])
                return str(variables[match[1]])
            return VARIABLE.sub(replace, token)

        if options.get('exact_args'):
            return [self.definition['executable'], *[fill(token) for token in raw_arguments(options['exact_args'])]]
        command = [self.definition['executable'], *[fill(token) for token in self.definition['args']]]
        native = raw_arguments(options.get('native_extra', []))
        native_flags = {token.partition('=')[0] for token in native if token.startswith('-')}
        for key, option in self.definition['options'].items():
            if option['flag'] in native_flags:
                continue
            value = options.get(key, option.get('default'))
            if value is None or value == '' or option.get('type') == 'bool' and not value:
                continue
            command.append(option['flag'])
            if option.get('type') != 'bool':
                command.append(str(value))
        command.extend(native)
        if options.get('proxy') and self.definition.get('proxy_flag'):
            command.extend([self.definition['proxy_flag'], options['proxy']])
        return arguments(command)

    def build_cmd(self, target, options, rate_cap):
        return self.prepare(target, options)[1]

    def _records(self, record):
        output = self.definition['output']
        records = []
        field = output.get('field', '')
        if isinstance(record, list):
            return [row for item in record for row in self._records(item)]
        if not field and isinstance(record, dict):
            field = next((key for key in ('url', 'host', 'value', 'target', 'path') if key in record), '')
        for item, context in selected(record, field):
            if isinstance(item, (str, int, float)) and str(item).strip():
                value = str(item).strip()
                records.append(ParsedLine(value, context if isinstance(context, dict) else {'value': item},
                    'FINDING' if output['kind'] == 'finding_candidate' else 'OPEN_TCP_PORT' if output['kind'] == 'service' else ''))
        return records

    def parse_many_for_job(self, job, line):
        output, form = self.definition['output'], self.definition['output']['format']
        if form == 'raw':
            return []
        if form == 'json':
            size = job.parser_state.get('size', 0) + len(line.encode()) + 1
            if size > LIMIT:
                reject('JSON document exceeds the 8 MB parser buffer')
            job.parser_state['size'] = size
            job.parser_state.setdefault('document', []).append(line)
            return []
        if form == 'csv':
            pending = job.parser_state.get('csv_pending', '') + line + '\n'
            if len(pending.encode()) > LIMIT:
                reject('CSV record exceeds the 8 MB parser buffer')
            try:
                parsed = list(csv.reader(io.StringIO(pending), delimiter=output.get('delimiter', ','), strict=True))
            except csv.Error as error:
                if 'unexpected end of data' not in str(error):
                    reject('invalid CSV record: ' + str(error))
                job.parser_state['csv_pending'] = pending
                return []
            job.parser_state.pop('csv_pending', None)
            row = parsed[0] if parsed else []
            if output.get('header', True) and 'csv_columns' not in job.parser_state:
                job.parser_state['csv_columns'] = row
                return []
            columns = job.parser_state.get('csv_columns', output.get('columns', []))
            record = dict(zip(columns, row, strict=False)) if columns else {str(index): value for index, value in enumerate(row)}
            return self._records(record)
        return self._parse(line)

    def _parse(self, line):
        form = self.definition['output']['format']
        if form == 'jsonl':
            try:
                return self._records(json.loads(line))
            except json.JSONDecodeError:
                return []
        if form == 'regex':
            match = self.pattern.search(line, timeout=.02)
            return self._records({'value': match['value'], **match.groupdict()}) if match else []
        return self._records(line.strip()) if form == 'lines' and line.strip() else []

    def parse_line(self, line):
        rows = self._parse(line)
        return rows[0] if rows else None

    def finish(self, job, document=None):
        if document is None:
            document = '\n'.join(job.parser_state.pop('document', []))
        if self.definition['output']['format'] == 'json':
            return self._records(json.loads(document))
        if self.definition['output']['format'] == 'csv':
            output = self.definition['output']
            reader = csv.reader(document.splitlines(keepends=True), delimiter=output.get('delimiter', ','))
            columns = next(reader, []) if output.get('header', True) else output.get('columns', [])
            return [record for row in reader for record in self._records(
                dict(zip(columns, row, strict=False)) if columns else {str(i): value for i, value in enumerate(row)})]
        rows = []
        for line in document.splitlines():
            rows.extend(self.parse_many_for_job(job, line))
        return rows

    def progress(self, line):
        if self.progress_pattern:
            match = self.progress_pattern.search(line, timeout=.02)
            if match:
                current, total = int(match['current']), int(match['total'])
                if 0 <= current <= total and total > 0:
                    return Progress(current, total)
        return None

    def report(self):
        return {'name': self.name, 'path': str(self.definition_path) if self.definition_path else None,
                'executable': self.definition['executable'], 'installed': bool(shutil.which(self.definition['executable'])),
                'definition': self.definition, 'sha256': hashlib.sha256(json.dumps(self.definition, sort_keys=True).encode()).hexdigest()}
