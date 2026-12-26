"""Native argv handling. Tool syntax belongs to the selected executable."""

import shlex


def raw_arguments(value):
    from .core import Rejected

    try:
        values = shlex.split(value) if isinstance(value, str) else list(value)
    except (TypeError, ValueError) as error:
        raise Rejected('Native arguments need balanced quotes or a JSON array') from error
    if (len(values) > 2048 or any(not isinstance(item, str) or '\x00' in item for item in values)
            or sum(len(item) for item in values) > 131072):
        raise Rejected('Native argv exceeds the IPC argument bounds or contains a NUL byte')
    return values


def _select_native(raw_prefix, raw_native, fallback=None):
    """Pick prefix_flags or native_args the same way the native parser does."""
    from .core import Rejected

    prefix = raw_arguments(raw_prefix) if raw_prefix is not None else []
    native = raw_arguments(raw_native) if raw_native is not None else []
    if prefix and native:
        raise Rejected('Use Prefix flags or Native flags, not both')
    if prefix or native:
        return prefix or native
    return raw_arguments(fallback) if fallback is not None else []


def expand_native(tool, options):
    from .adapters.native_args import BASE, expand
    from .core import Rejected

    if not isinstance(options, dict):
        raise Rejected('options must be an object')
    from .adapters.registry import get

    adapter = get(tool)
    if hasattr(adapter, 'definition'):
        result = dict(options)
        explicit_native = 'prefix_flags' in result or 'native_args' in result
        raw_prefix = result.pop('prefix_flags', None)
        raw_native = result.pop('native_args', None)
        fallback = None if explicit_native else result.get('native_extra', [])
        extra = _select_native(raw_prefix, raw_native, fallback)
        controls = {option['flag']: (key, option) for key, option in adapter.definition['options'].items()}
        for index, token in enumerate(extra):
            flag, equal, inline = token.partition('=')
            if flag in controls:
                key, option = controls[flag]
                value = True if option.get('type') == 'bool' else inline if equal else extra[index + 1] if index + 1 < len(extra) else ''
                if option.get('type') == 'int':
                    try:
                        value = int(value)
                    except (ValueError, TypeError):
                        pass
                result.setdefault(key, value)
        if extra:
            result['native_extra'] = extra
        return result
    if 'native_args' in options and 'prefix_flags' in options:
        if raw_arguments(options['native_args']) and raw_arguments(options['prefix_flags']):
            raise Rejected('Use Prefix flags or Native flags, not both')
    try:
        return expand(tool, options)
    except Rejected as error:
        if 'native_args' not in options and 'prefix_flags' not in options:
            raise
        if not getattr(error, 'unknown_native_flag', False):
            raise
    result = dict(options)
    extra = _select_native(result.pop('prefix_flags', None),
                           result.pop('native_args', None))
    result['native_extra'] = extra
    # Keep required file controls usable when an otherwise unfamiliar switch is
    # present. The complete original argv still reaches the native parser.
    files = {'wordlist', 'templates', 'resolvers', 'trusted_resolvers', 'fuzz_url', 'request_body', 'verb'}
    for index, token in enumerate(extra):
        flag, equals, inline = token.partition('=')
        key = BASE.get(tool, {}).get(flag)
        if key in files:
            value = inline if equals else extra[index + 1] if index + 1 < len(extra) else ''
            if key == 'wordlist' and ':' in value:
                from pathlib import Path

                path, _colon, _keyword = value.rpartition(':')
                if Path(path).is_file():
                    value = path
            result.setdefault(key, value)
    return result


POSITIONAL = {'assetfinder', 'gau', 'whatweb', 'nmap', 'rustscan', 'sslscan', 'testssl', 'cero'}


def strip_absent_prefix_flags(tool, command, raw_tokens):
    """Remove reviewed default flags omitted from a replacement prefix.

    Only flags named by REVIEWED_PREFIX_FLAGS for this tool are considered.
    Value-taking defaults (for example ``--wait 10``) remove their value with
    the flag; inline ``--flag=value`` tokens remove as one token.
    """
    from .prefix_flags import PROTECTED_PREFIX_FLAGS, REVIEWED_PREFIX_FLAGS

    default = raw_arguments(REVIEWED_PREFIX_FLAGS.get(tool, ""))
    protected = PROTECTED_PREFIX_FLAGS.get(tool, frozenset())
    present = {token.partition('=')[0] for token in raw_tokens if token.startswith('-')}
    groups = []
    index = 0
    while index < len(default):
        token = default[index]
        if not token.startswith('-'):
            index += 1
            continue
        flag = token.partition('=')[0]
        takes_value = ('=' not in token and index + 1 < len(default)
                      and not default[index + 1].startswith('-'))
        groups.append((flag, takes_value))
        index += 2 if takes_value else 1
    result = list(command)
    for flag, takes_value in groups:
        if flag in present or flag in protected:
            continue
        output, index = [result[0]], 1
        while index < len(result):
            token = result[index]
            if token.partition('=')[0] == flag:
                inline = '=' in token
                index += 1
                if takes_value and not inline and index < len(result) and not result[index].startswith('-'):
                    index += 1
                continue
            output.append(token)
            index += 1
        result = output
    return result


def compose(tool, command, extra, target, keep_rate=True):
    from .adapters.native_args import PINNED, bindings

    rules = bindings(tool)
    flags = {item.partition('=')[0] for item in extra if item.startswith('-')}
    overridden = {rules[flag][0] for flag in flags if flag in rules}
    removals = set(flags)
    removals.update(flag for flag, binding in rules.items() if binding[0] in overridden)
    if not keep_rate:
        removals.update(flag for flag, binding in rules.items() if binding[0] == 'rate')
        if tool == 'nomore403':
            removals.update({'--delay', '--rate-limit'})
    booleans = set(PINNED.get(tool, ())) | {flag for flag, binding in rules.items() if binding[1].meta.kind == 'bool'}
    output, index = [command[0]], 1
    while index < len(command):
        token = command[index]
        flag = token.partition('=')[0]
        if flag in removals:
            index += 1
            if ('=' not in token and flag not in booleans and index < len(command)
                    and not command[index].startswith('-')):
                index += 1
            continue
        output.append(token)
        index += 1
    position = output.index(target) if tool in POSITIONAL and target in output else len(output)
    output[position:position] = extra
    return output
