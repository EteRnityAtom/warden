"""Native spellings for reviewed adapter controls, with no shell evaluation.

Translate before scope/routing/file checks so native input cannot bypass them.
Target and parser contracts remain with Warden; unknown switches fail visibly.
"""
from __future__ import annotations

import json
import re
import shlex
from decimal import Decimal

from .native_options import NATIVE_OPTIONS, NativeOption
from .options import OPTION_META

# Existing controls implemented in core or declarative argv builders.
BASE = {
    'subfinder': {'-rl': 'rate', '-proxy': 'proxy'},
    'httpx': {'-rl': 'rate', '-t': 'threads', '-proxy': 'proxy'},
    'ffuf': {'-rate': 'rate', '-t': 'threads', '-w': 'wordlist', '-X': 'verb', '-x': 'proxy',
             '-u': 'fuzz_url', '-d': 'request_body', '-H': 'headers',
             '-recursion': 'recursion', '-recursion-depth': 'recursion_depth', '-recursion-strategy': 'recursion_strategy'},
    'nuclei': {'-rl': 'rate', '-c': 'threads', '-t': 'templates', '-severity': 'severity', '-tags': 'tags', '-p': 'proxy'},
    'katana': {'-rl': 'rate', '-c': 'threads', '-d': 'depth', '-jc': 'js_crawl', '-proxy': 'proxy'},
    'dnsx': {'-rl': 'rate', '-t': 'threads'},
    'naabu': {'-c': 'threads', '-p': 'ports', '-s': 'scan_type', '-scan-type': 'scan_type'},
    'gau': {'--threads': 'threads'}, 'whatweb': {'--max-threads': 'threads', '--proxy': 'proxy'},
    'urlfinder': {'-rl': 'rate'},
    'puredns': {'--resolvers': 'resolvers', '--resolvers-trusted': 'trusted_resolvers', '--trusted-only': 'trusted_only', '--threads': 'threads', '--rate-limit': 'rate'},
    'shuffledns': {'-w': 'wordlist', '-r': 'resolvers', '-tr': 'trusted_resolvers', '-t': 'threads'},
    'gospider': {'-c': 'threads', '-p': 'proxy'},
    'masscan': {'-p': 'ports', '--rate': 'rate', '--max-rate': 'rate'},
    'nmap': {'-p': 'ports', '-T': 'timing'}, 'rustscan': {'-p': 'ports', '-b': 'threads'},
    'feroxbuster': {'-w': 'wordlist', '-t': 'threads', '--rate-limit': 'rate'},
    'dirsearch': {'-w': 'wordlist', '-t': 'threads', '--max-rate': 'rate'},
    'gobuster': {'-w': 'wordlist', '-t': 'threads', '--proxy': 'proxy'},
    'wfuzz': {'-w': 'wordlist', '-t': 'threads'},
    'arjun': {'-w': 'wordlist', '-t': 'threads', '--rate-limit': 'rate'},
    'x8': {'-w': 'wordlist', '-c': 'threads', '-x': 'proxy'},
    'kiterunner': {'-w': 'wordlist'},
    'subzy': {'--proxy': 'proxy'},
}
PINNED = {
    'nmap': {'-Pn', '-n'}, 'rustscan': {'--greppable', '-g', '--no-config', '-n'},
    'subfinder': {'-silent', '-duc'}, 'httpx': {'-silent', '-json', '-j', '-duc', '-td'},
    'ffuf': {'-json', '-s', '-noninteractive'}, 'nuclei': {'-jsonl', '-omit-raw', '-ni', '-dr', '-duc', '-stats'},
    'deep-crawler': {'--no-params'}, 'kiterunner': {'-q'},
    'httpx-waf': {'-silent', '-json', '-j', '-duc', '-td', '-title'},
    'katana': {'-jsonl', '-omit-raw', '-omit-body', '-dr', '-duc'},
    'dnsx': {'-silent', '-duc', '-j', '-json'}, 'naabu': {'-j', '-json', '-silent', '-duc', '-no-stdin'},
    'gau': {'--json'}, 'whatweb': {'--no-errors'}, 'amass': {'-norecursive', '-silent'},
    'puredns': {'-q'}, 'shuffledns': {'-silent', '-duc'}, 'asnmap': {'-silent'},
    'alterx': {'-silent'}, 'tlsx': {'-silent', '-json', '-j', '-duc'}, 'urlfinder': {'-silent', '-duc'},
    'gospider': {'-q', '--no-redirect'}, 'hakrawler': {'-i', '-dr', '-u'},
    'feroxbuster': {'--json', '--silent'}, 'dirsearch': {'--full-url', '--no-color'},
    'gobuster': {'--no-error', '-q'}, 'arjun': {'--disable-redirects'},
    'x8': {'--disable-colors', '--disable-progress-bar', '--disable-custom-parameters'},
    'dalfox': {'--silence', '--no-spinner'}, 'sqlmap': {'--batch', '--smart', '--flush-session'},
    'ghauri': {'--batch'}, 'commix': {'--batch', '--ignore-stdin'}, 'crlfuzz': {'-s'},
    'graphw00f': {'-d'}, 'sslscan': {'--no-colour'}, 'interactsh-client': {'-json'},
    'nomore403': {'--json', '--no-banner', '--unique', '--rate-limit'},
    'smuggler': {'-q', '--no-color'}, 'subzy': {'--hide_fails', '--verify_ssl'}, 'cero': {'-d'},
    'testssl': {'--quiet'},
}
SUBCOMMAND = {'amass': 'enum', 'puredns': 'bruteforce', 'gobuster': 'dir', 'dalfox': 'url', 'subzy': 'run', 'kiterunner': 'scan'}
_ABSENT = object()
LIST_GRAMMARS = frozenset({'status', 'status_all', 'counts', 'ports', 'severity', 'dns_records', 'gau_providers',
                         'names', 'extensions', 'parameters', 'bypass_techniques'})
NUMERIC_LISTS = frozenset({'status', 'status_all', 'counts', 'ports'})
SEPARATOR_GRAMMARS = LIST_GRAMMARS | {'month', 'time_compare', 'delay_range', 'interface', 'proxy'}


def tokens(value):
    from warden.core import Rejected

    if isinstance(value, str):
        if len(value) > 32768:
            raise Rejected('Native flags exceed 32 KiB')
        try:
            value = shlex.split(value)
        except ValueError as exc:
            raise Rejected('Native flags contain an unclosed quote') from exc
    if (not isinstance(value, list) or len(value) > 256 or
            any(not isinstance(item, str) or not item or len(item) > 4096 or
                any(ord(char) < 32 or ord(char) == 127 for char in item) for item in value) or
            sum(map(len, value)) > 32768):
        raise Rejected('Native flags must be a bounded string or list of text arguments')
    return list(value)


def pinned_flags(tool, value):
    """Return Warden-pinned flags present in native flag text or tokens."""
    pinned = PINNED.get(tool, ())
    if not pinned:
        return []
    found = []
    for token in tokens(value):
        if not token.startswith('-'):
            continue
        for part in token.split(','):
            flag = part.partition('=')[0]
            if flag in pinned and flag not in found:
                found.append(flag)
    return found


def bindings(tool):
    from warden.adapters.registry import get
    from warden.native_catalog import inventory

    result = {}
    for flag, key in BASE.get(tool, {}).items():
        meta = OPTION_META[key]
        grammar = {'ports': 'ports', 'severity': 'severity', 'tags': 'names', 'proxy': 'proxy'}.get(key, '')
        result[flag] = (key, NativeOption(flag, meta, grammar, style='switch' if meta.kind == 'bool' else 'value'), _ABSENT)
    spec = getattr(get(tool), 'spec', None)
    if getattr(spec, 'proxy_flag', None):
        flag = spec.proxy_flag
        result.setdefault(flag, ('proxy', NativeOption(flag, OPTION_META['proxy'], 'proxy'), _ABSENT))
    for key, rule in NATIVE_OPTIONS.get(tool, {}).items():
        if rule.style == 'naabu_service':
            continue  # Never expose the arbitrary -nmap-cli string.
        for flag in rule.flags():
            constant = (flag[1:] if rule.style == 'dns_records' else
                        next(value for value in rule.meta.choices if rule.flag.format(value=value) == flag)
                        if rule.style == 'choice_switch' else _ABSENT)
            result[flag] = (key, rule, constant)
    # Alias groups in captured help share the reviewed CONTROL disposition.
    for row in inventory().get('tools', {}).get(tool, {}).get('flags', []):
        keys = row.get('reason', '').split(', ')
        if row.get('state') == 'CONTROL' and len(keys) == 1 and row['flag'] not in result:
            matches = [value for value in result.values() if value[0] == keys[0] and value[2] is _ABSENT]
            if matches:
                result[row['flag']] = matches[0]
    # Accept either dash spelling for a reviewed multi-letter option, then
    # emit the canonical spelling through its existing adapter builder.
    # Do not overwrite an explicitly declared alias with different semantics.
    for flag, binding in list(result.items()):
        name = flag.lstrip('-')
        if len(name) > 1:
            result.setdefault('-' + name, binding)
            result.setdefault('--' + name, binding)
    return result


def _value(rule, raw):
    from warden.core import Rejected

    if rule.meta.kind == 'int':
        try:
            if rule.style in {'seconds', 'milliseconds'} and re.search('[A-Za-z]', raw):
                units = {'ms': Decimal('.001'), 's': Decimal(1), 'm': Decimal(60), 'h': Decimal(3600)}
                parts = re.findall(r'(\d+(?:\.\d+)?)(ms|s|m|h)', raw)
                if not parts or ''.join(number + unit for number, unit in parts) != raw:
                    raise ValueError('duration')
                number = sum(Decimal(number) * units[unit] for number, unit in parts)
                if rule.style == 'milliseconds':
                    number *= 1000
                if number != int(number):
                    raise ValueError('duration precision')
                raw = int(number)
            else:
                raw = int(raw)
        except (ValueError, ArithmeticError) as exc:
            raise Rejected(f'{rule.flag} requires an integer in the displayed units') from exc
    return rule.meta.validate(raw)


def _resolve_flag(token, rules):
    flag, separator, inline = token.partition('=')
    if flag in rules or separator and token.startswith('--'):
        return flag, separator, inline
    if token.startswith('-'):
        for candidate in sorted(rules, key=len, reverse=True):
            _key, rule, constant = rules[candidate]
            if (constant is not _ABSENT or rule.meta.kind == 'bool'
                    or not token.startswith(candidate) or token == candidate):
                continue
            suffix = token[len(candidate):]
            # Preserve ordinary compact short flags and accept compact numeric
            # long flags such as -fs0/-timeout10 without guessing string options.
            if (len(candidate) == 2 and not candidate.startswith('--')) or ((rule.meta.kind == 'int' or rule.grammar in NUMERIC_LISTS)
                                       and re.match(r'\d', suffix)):
                return candidate, '=', suffix
    return flag, '', inline


def _is_flag(tool, token, rules):
    flag, _separator, _inline = _resolve_flag(token, rules)
    return flag in rules or token in PINNED.get(tool, ()) or (
        tool == 'nmap' and token in {'-sT', '-sS'}) or (
        tool == 'naabu' and token in {'-sD', '-sV', '-service-discovery', '-service-version'})


def _separated_value(tool, value, rule, rules):
    # Recover a comma accidentally used between numeric/enum values and a
    # known option: 200,-fs 0 => 200 -fs 0. This also applies to structured
    # name/extension/parameter lists. Never rewrite regexes, filenames or
    # unconstrained text containing comma+dash.
    if rule.grammar in SEPARATOR_GRAMMARS or rule.meta.kind in {'int', 'choice'}:
        # A comma after a complete scalar is an option separator too:
        # -t 11, -mc 200-299,301. Never trim arbitrary text/path/regex values
        # or conceal malformed repeated commas.
        if value.endswith(',') and not value.endswith(',,'):
            value = value[:-1]
        parts = value.split(',')
        for offset, part in enumerate(parts[1:], 1):
            if _is_flag(tool, part, rules):
                return ','.join(parts[:offset]), ','.join(parts[offset:])
    return value, None


def _list_value(tool, raw_value, rule, args, index, rules):
    raw_value, tail = _separated_value(tool, raw_value, rule, rules)
    if tail is not None:
        args.insert(index, tail)
    if rule.grammar in LIST_GRAMMARS:
        if raw_value.endswith(',') and not raw_value.endswith(',,'):
            raw_value = raw_value[:-1]
        # Multiple native list values can be entered with spaces as well as
        # commas. A following option, including a compact one, ends the list.
        while index < len(args) and not args[index].startswith('-'):
            if args[index] == ',':
                index += 1
                continue
            next_value, tail = _separated_value(tool, args[index], rule, rules)
            if next_value.endswith(',') and not next_value.endswith(',,'):
                next_value = next_value[:-1]
            raw_value += ',' + next_value
            if tail is not None:
                args[index] = tail
                break
            index += 1
    return raw_value, index


def expand(tool, options):
    """Consume native_args and return canonical options for existing validators."""
    from warden.core import Rejected

    if not isinstance(options, dict):
        raise Rejected('options must be an object')
    output = dict(options)
    raw = output.pop('native_args', None)
    prefix = output.pop('prefix_flags', None)
    raw_tokens = tokens(raw) if raw is not None else []
    prefix_tokens = tokens(prefix) if prefix is not None else []
    if raw_tokens and prefix_tokens:
        raise Rejected('Use Prefix flags or Native flags, not both')
    args = raw_tokens or prefix_tokens
    if not args:
        return output
    rules, parsed = bindings(tool), {}
    if args and args[0] == tool:
        args.pop(0)
    if args and args[0] == SUBCOMMAND.get(tool):
        args.pop(0)

    def put(key, value, rule=None):
        if tool == 'ffuf' and key == 'headers':
            parsed[key] = json.dumps([*json.loads(parsed.get(key, '[]')), value], separators=(',', ':'))
            return
        if key in parsed and parsed[key] != value:
            if rule and rule.grammar in LIST_GRAMMARS and rule.grammar != 'ports':
                value = parsed[key] + ',' + value
            else:
                raise Rejected(f'Conflicting native values for {key}')
        parsed[key] = value

    index = 0
    while index < len(args):
        if len(args) > 256:
            raise Rejected('Native flags expand to more than 256 arguments')
        token = args[index]
        if token == ',' and index > 0:
            # This position follows a complete option. A comma here is a
            # separator, while commas consumed as regex/path values stay literal.
            index += 1
            continue
        if ',' in token:
            parts = token.split(',')
            first_flag, _separator, _inline = _resolve_flag(parts[0], rules)
            first = rules.get(first_flag)
            switch = first and (first[1].meta.kind == 'bool' or first[2] is not _ABSENT)
            switch = switch or parts[0] in PINNED.get(tool, ()) or (
                tool == 'nmap' and parts[0] in {'-sT', '-sS'}) or (
                tool == 'naabu' and parts[0] in {'-sV', '-sD'})
            if switch and parts[-1] == '':
                parts[-1] = ','
            if switch and all(part == ',' or _is_flag(tool, part, rules) for part in parts):
                if len(args) + len(parts) - 1 > 256:
                    raise Rejected('Native flags expand to more than 256 arguments')
                args[index:index + 1] = parts
                token = args[index]
        flag, separator, inline = token.partition('=')
        index += 1
        if token in PINNED.get(tool, ()):
            continue
        if tool == 'nmap' and flag in {'-sT', '-sS'} and not separator:
            put('scan_type', 'connect' if flag == '-sT' else 'syn')
            continue
        if tool == 'naabu' and flag in {'-sD', '-service-discovery', '-sV', '-service-version'} and not separator:
            put('service_detection', True)
            if flag in {'-sV', '-service-version'}:
                put('service_versions', True)
            continue
        flag, separator, inline = _resolve_flag(token, rules)
        binding = rules.get(flag)
        if binding is None:
            if not token.startswith('-'):
                raise Rejected('Unexpected positional value in Native flags. Put the target in Warden’s target field and keep each flag with its value.')
            error = Rejected(
                f'Native flag {flag!r} is not an exposed control for {tool}; '
                f'inspect flags {tool}. Target, input, output, scope and child '
                'commands are managed by Warden.')
            error.unknown_native_flag = True
            raise error
        key, rule, constant = binding
        if constant is not _ABSENT:
            if separator:
                raise Rejected(f'{flag} takes no value')
            if rule.style == 'dns_records':
                put(key, constant, rule)
            else:
                put(key, constant)
            continue
        if rule.meta.kind == 'bool':
            if separator and inline not in {'true', 'false'}:
                raise Rejected(f'{flag} expects true or false')
            value = inline != 'false'
            put(key, not value if rule.style == 'inverse_switch' else value)
            continue
        if separator:
            raw_value = inline
        elif index < len(args):
            raw_value, index = args[index], index + 1
        else:
            raise Rejected(f'{flag} requires a value')
        if rule.grammar not in LIST_GRAMMARS:
            raw_value, tail = _separated_value(tool, raw_value, rule, rules)
            if tail is not None:
                args.insert(index, tail)
        if rule.grammar in LIST_GRAMMARS:
            raw_value, index = _list_value(tool, raw_value, rule, args, index, rules)
        try:
            value = _value(rule, raw_value)
            if rule.grammar in NUMERIC_LISTS and not (
                    rule.grammar == 'status_all' and value == 'all') and not re.fullmatch(
                    r'\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*', value):
                raise Rejected(f'{flag} expects comma-separated numbers/ranges' + (' or all' if rule.grammar == 'status_all' else ''))
        except Rejected as exc:
            raise Rejected(f'{flag}: {exc}') from exc
        if rule.style == 'repeat' and rule.grammar not in LIST_GRAMMARS:
            while index < len(args) and not args[index].startswith('-'):
                value += ',' + _value(rule, args[index])
                index += 1
        put(key, value, rule)
    # Do not silently override an explicitly selected form/CLI option.
    for key, value in parsed.items():
        existing = output.get(key, _ABSENT)
        if isinstance(existing, str) and type(value) is int:
            try:
                existing = int(existing)
            except ValueError:
                pass
        if existing is not _ABSENT and existing != value:
            raise Rejected(f'Native flag conflicts with the explicit {key} setting')
        output[key] = value
    return output
