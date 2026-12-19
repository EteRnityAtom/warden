"""Combine legacy/MVP and declarative option contracts for TUI forms."""

from dataclasses import replace
from pathlib import Path

from .adapters.options import OPTION_META, OptionMeta


def tool_schema(tool: str, rate_cap: int | None = None) -> dict[str, OptionMeta]:
    from .adapters.native_options import NATIVE_OPTIONS
    from .adapters.registry import get
    from .core import TOOL_OPTIONS, Controller

    adapter = get(tool)
    if adapter is None:
        raise ValueError('unknown tool')
    spec = getattr(adapter, 'spec', None)
    names = set(spec.options) if spec is not None else set(TOOL_OPTIONS.get(tool, ()))
    schema = {name: (spec.option_meta.get(name, OPTION_META.get(name)) if spec else OPTION_META.get(name))
              for name in sorted(names)}
    if any(meta is None for meta in schema.values()):
        raise ValueError('tool is missing option form metadata')
    schema.update({name: rule.meta for name, rule in NATIVE_OPTIONS.get(tool, {}).items()})
    if Controller._uses_meter(tool) and (not hasattr(adapter, 'definition') or adapter.definition.get('proxy_flag')):
        schema.setdefault('meter_http', OPTION_META['meter_http'])
        schema.setdefault('profile', OPTION_META['profile'])
        schema.setdefault('rate', replace(OPTION_META['rate'], label='Shared HTTP meter limit (requests/sec)'))
        schema.setdefault('proxy', OPTION_META['proxy'])
        schema.setdefault('upstream_ca', OptionMeta('path', 'Additional upstream CA bundle'))
        schema.setdefault('capture_evidence', OptionMeta('bool', 'Capture redacted HTTP evidence in memory'))
    if not getattr(spec, 'long_running', False):
        for name in ('timeout', 'stall_timeout', 'attempt_timeout'):
            schema.setdefault(name, OPTION_META[name])
    from .prefix_flags import DIRECTORY_BRUTEFORCE_TOOLS

    for name in ('wordlist', 'resolvers'):
        if name in schema and tool in {'ffuf', 'puredns', 'shuffledns', 'feroxbuster', 'dirsearch', 'gobuster', 'wfuzz', 'x8', 'kiterunner'}:
            schema[name] = replace(schema[name], required=True)
    if tool in DIRECTORY_BRUTEFORCE_TOOLS and 'wordlist' in schema:
        schema['wordlist'] = replace(schema['wordlist'], required=True,
                                    label='Wordlist file path (required)')
    if tool == 'nuclei':
        for name in ('templates',):
            schema[name] = replace(schema[name], required=True)
    if tool == 'dmarc-recon' and 'dmarc_db' in schema:
        schema['dmarc_db'] = replace(schema['dmarc_db'], required=True)
    if tool == 'openintel-subs' and 'openintel_db' in schema:
        schema['openintel_db'] = replace(schema['openintel_db'], required=True)
    if 'rate' in schema:
        if tool == 'masscan':
            schema['rate'] = replace(schema['rate'], label='Rate (packets/sec)')
        elif tool in {'puredns', 'dnsx'}:
            schema['rate'] = replace(schema['rate'], label='Rate (DNS queries/sec)')
        elif tool == 'naabu':
            schema['rate'] = replace(schema['rate'], label='Native packet rate within scheduler cap (packets/sec)', help='Use packet_rate for a separately bounded native port-scan rate.')
        if tool in {'gau', 'assetfinder', 'waybackurls'}:
            schema['rate'] = replace(schema['rate'], maximum=1)
        elif tool != 'masscan' and rate_cap is not None:
            schema['rate'] = replace(schema['rate'], maximum=min(schema['rate'].maximum, rate_cap))
    if tool == 'shuffledns' and 'trusted_resolvers' in schema:
        schema['trusted_resolvers'] = replace(schema['trusted_resolvers'], help='This native build appends :53; use IPv4 or bracketed IPv6 addresses without port numbers.')
    if tool in {'gau', 'assetfinder', 'waybackurls'} and 'threads' in schema:
        schema['threads'] = replace(schema['threads'], maximum=1)
    for retired in ('sensitive_approved', 'unsafe_verb_approved', 'templates_approved',
                    'allow_domains'):
        schema.pop(retired, None)
    schema.setdefault('exact_args', OPTION_META['exact_args'])
    return {'native_args': OptionMeta('str', 'Prefix flags (native tool syntax)', help='Use spaces or new lines between flags; quote text/path values. F2 shows native help.'), **schema}


def parse_form(tool: str, schema: dict[str, OptionMeta], values: dict) -> dict:
    from .adapters.registry import get
    from .cli import resolve_tool_files
    from .core import Rejected, validated_ports, validated_proxy
    from .execution import expand_native as expand

    adapter = get(tool)
    defaults = adapter.defaults() if hasattr(adapter, 'defaults') else {}
    values = {name: value for name, value in values.items() if name not in {
        'sensitive_approved', 'unsafe_verb_approved', 'templates_approved'}}
    if 'prefix_flags' in values:
        if 'native_args' in values and str(values['native_args']).strip():
            raise Rejected('Use Prefix flags or Native flags, not both')
        values = dict(values)
        values['native_args'] = values.pop('prefix_flags')
    values = {name: value for name, value in values.items()
              if value is not None and value != '' and not (schema.get(name) and schema[name].kind == 'bool'
                  and value is False and defaults.get(name) is not True)}
    values = expand(tool, values)
    native_extra = values.pop('native_extra', None)
    if values.get('exact_args'):
        schema = {key: meta for key, meta in schema.items() if key in {'exact_args', 'input_value', 'timeout', 'stall_timeout', 'attempt_timeout'}}
        values = {key: value for key, value in values.items() if key in schema}
    result = {}
    if set(values) - set(schema):
        raise Rejected('form contains unsupported options')
    for name, meta in schema.items():
        value = values.get(name)
        if value is None or value == '' or meta.kind == 'bool' and value is False and (meta.required or defaults.get(name) is not True):
            if meta.required:
                raise Rejected(f'{meta.label} is required')
            continue
        if meta.kind == 'int' and isinstance(value, str):
            try:
                value = int(value)
            except ValueError as exc:
                raise Rejected(f'{meta.label} must be an integer') from exc
        text_input = (name == 'input_value' and hasattr(adapter, 'definition') and adapter.definition['input']['kind'] == 'text')
        if text_input:
            if not isinstance(value, str) or '\x00' in value or len(value) > 131072:
                raise Rejected('Tool input must be text without NUL bytes, up to 128 KiB')
        elif name == 'exact_args':
            from .execution import raw_arguments

            raw_arguments(value)
        else:
            value = meta.validate(value)
        if meta.kind == 'path':
            if name == 'wordlist':
                from .wordlists import resolve_wordlist
                value = resolve_wordlist(value)
            elif value.startswith('@trickest/') and name in {'resolvers', 'trusted_resolvers', 'templates'}:
                from .config.trickest_assets import resolve_asset
                value = resolve_asset(value, 'cve' if name == 'templates' else 'resolvers', allow_directory=meta.directory)
            else:
                path = Path(value).expanduser()
                if not path.is_file() and not (meta.directory and path.is_dir()):
                    raise Rejected(f'{meta.label} must exist')
                value = str(path.resolve())
        if name == 'ports':
            validated_ports(value)
        if name == 'proxy':
            validated_proxy(value)
        result[name] = value
    if result.get('trusted_only') and not result.get('trusted_resolvers'):
        raise Rejected('Trusted-only mode needs a trusted resolver list')
    if any(name in result for name in ('recursion_depth', 'recursion_strategy')) and not result.get('recursion'):
        raise Rejected('Enable recursion before setting recursion depth/strategy')
    if 'severity' in result and any(value not in {'info', 'low', 'medium', 'high', 'critical', 'unknown'}
                                    for value in result['severity'].split(',')):
        raise Rejected('Invalid Nuclei severity list')
    if 'tags' in result:
        import re
        if len(result['tags'].split(',')) > 50 or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}(,[A-Za-z0-9_-]{1,64})*', result['tags']):
            raise Rejected('Invalid Nuclei tag list')
    from .adapters.native_options import validate
    validate(tool, result)
    if native_extra is not None:
        result['native_extra'] = native_extra
    return resolve_tool_files(result)
