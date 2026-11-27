"""Reviewed local workflow bindings; downloaded code is never evaluated."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

from .config.inputs import read_json, read_text
from .core import Rejected
from .pipelines import validate


def inspect_workflow(path: str, nodes_path=None) -> dict:
    text = read_text(path)
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        import yaml

        class Loader(yaml.SafeLoader):
            def compose_node(self, parent, index):
                if self.check_event(yaml.AliasEvent):
                    raise Rejected('workflow YAML aliases are unsupported')
                return super().compose_node(parent, index)

        try:
            value = yaml.load(text, Loader=Loader)
        except (yaml.YAMLError, RecursionError) as exc:
            raise Rejected('workflow export must be valid JSON or safe YAML') from exc
    pending, count = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > 64 or count > 100_000:
            raise Rejected('workflow document exceeds depth or item limits')
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    route = nodes_path if nodes_path is not None else ['nodes']
    if not isinstance(route, list) or len(route) > 8 or any(not isinstance(key, str) for key in route):
        raise Rejected('nodes_path must be a short list of object keys')
    for key in route:
        if not isinstance(value, dict) or key not in value:
            raise Rejected('nodes_path does not identify workflow nodes; supply a reviewed binding')
        value = value[key]
    if isinstance(value, dict):
        identities = list(value)
    elif isinstance(value, list) and all(isinstance(row, dict) for row in value):
        identities = [row.get('id') or row.get('name') or row.get('alias') for row in value]
    else:
        raise Rejected('workflow nodes must be an object or list of objects')
    if len(identities) > 1000 or any(not isinstance(identity, str) or not 1 <= len(identity) <= 256 for identity in identities):
        raise Rejected('workflow node identifiers are invalid or exceed limits')
    if len(identities) != len(set(identities)):
        raise Rejected('workflow has duplicate node identifiers')
    return {'source_sha256': hashlib.sha256(text.encode()).hexdigest(), 'nodes_path': route,
            'node_ids': identities, 'execution': 'not run', 'binding_required': True}


def import_workflow(controller, source_path: str, binding_path: str, target: str) -> dict:
    binding = read_json(binding_path)
    fields = {'version', 'reviewed', 'source_sha256', 'nodes_path', 'mappings',
              'name', 'max_targets', 'max_jobs', 'timeout', 'params_only'}
    if (not isinstance(binding, dict) or set(binding) - fields or binding.get('reviewed') is not True
            or type(binding.get('version')) is not int or binding.get('version') != 1):
        raise Rejected('workflow binding needs version=1, reviewed=true and reviewed node mappings')
    source = inspect_workflow(source_path, binding.get('nodes_path'))
    if binding.get('source_sha256') != source['source_sha256']:
        raise Rejected('workflow changed since binding review; inspect and review it again')
    mappings = binding.get('mappings')
    if not isinstance(mappings, list) or not 1 <= len(mappings) <= 100:
        raise Rejected('binding needs 1 to 100 explicit node mappings')
    nodes, mapped = [], set()
    for row in mappings:
        if not isinstance(row, dict) or 'source_node' not in row:
            raise Rejected('each mapping needs source_node and a local pipeline node')
        source_node = row['source_node']
        if not isinstance(source_node, str) or source_node not in source['node_ids'] or source_node in mapped:
            raise Rejected('mapping references an unknown or repeated source node')
        mapped.add(source_node)
        node = {key: copy.deepcopy(value) for key, value in row.items() if key != 'source_node'}
        if not isinstance(node.get('options', {}), dict):
            raise Rejected('workflow node options must be an object')
        for key in ('wordlist', 'templates', 'resolvers', 'trusted_resolvers', 'fingerprints', 'rotation', 'upstream_ca'):
            value = node.get('options', {}).get(key)
            if isinstance(value, str) and not value.startswith('@') and not Path(value).is_absolute():
                node['options'][key] = str(Path(binding_path).absolute().parent / value)
        nodes.append(node)
    spec = {'version': 1, 'target': target, 'nodes': nodes, 'name': binding.get('name', 'imported-workflow')}
    for key in ('max_targets', 'max_jobs', 'timeout', 'params_only'):
        if key in binding:
            spec[key] = binding[key]
    spec = validate(controller, spec)
    return {'pipeline': spec, 'source_sha256': source['source_sha256'],
            'binding_sha256': hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest(),
            'unmapped_nodes': sorted(set(source['node_ids']) - mapped), 'execution': 'not run'}


def harness_plan(controller, kit_root: Path, name: str, target: str, tools: list[str],
                 options=None, max_targets=0) -> dict:
    from .doctor import HARNESSES
    from .pipelines import url_params

    if name not in HARNESSES:
        raise Rejected('unknown kit harness')
    root = Path(kit_root).resolve()
    path = root / name
    if path.is_symlink() or not path.is_file() or path.resolve().parent != root:
        raise Rejected('harness script is unavailable or escapes the kit root')
    text = read_text(path)
    if not isinstance(tools, list) or not tools:
        raise Rejected('select harness tools explicitly')
    for tool in tools:
        if not isinstance(tool, str) or not re.search(r'(?<![A-Za-z0-9_-])' + re.escape(tool) + r'(?![A-Za-z0-9_-])', text, re.IGNORECASE):
            raise Rejected('a selected tool is not declared by this harness')
    options = options or {}
    flow_tools = {'subfinder', 'amass', 'assetfinder', 'httpx', 'katana', 'gau', 'waybackurls',
                  'waymore', 'urlfinder', 'gospider', 'hakrawler', 'arjun', 'x8'}
    if set(tools) <= flow_tools and set(tools) & {'katana', 'gau', 'waybackurls', 'waymore', 'urlfinder', 'gospider', 'hakrawler', 'arjun', 'x8'}:
        spec = url_params(target, tools, options, max_targets)
        # Harness execution does not impose the parameter-only presentation.
        spec['params_only'] = False
    else:
        if not isinstance(options, dict) or set(options) - set(tools):
            raise Rejected('harness options must refer to selected tools')
        spec = {'version': 1, 'target': target, 'max_targets': max_targets, 'nodes': [
            {'id': f'tool_{index}', 'tool': tool, 'input': 'target', 'options': options.get(tool, {})}
            for index, tool in enumerate(dict.fromkeys(tools))]}
    spec['name'] = name
    return {'pipeline': validate(controller, spec), 'harness': str(path),
            'source_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'mode': 'governed-adapter-stages', 'execution': 'not run'}
