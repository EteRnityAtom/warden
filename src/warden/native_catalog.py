"""Read-only native flag evidence, separate from selectable adapter controls."""
import json
from functools import lru_cache
from importlib.resources import files


@lru_cache(maxsize=1)
def inventory():
    path = files('warden').joinpath('data/native_flags.json')
    return json.loads(path.read_text(encoding='utf-8'))


def describe(tool):
    from .adapters.native_args import PINNED, bindings
    from .adapters.registry import get
    from .traffic import summary

    adapter = get(tool)
    if hasattr(adapter, 'definition'):
        import shlex

        definition = adapter.definition
        return (f"Custom tool: {tool}\nExecutable: {definition['executable']}\n"
                'Arguments: ' + shlex.join(definition['args']) + '\n'
                'Run tool-help ' + tool + ' or use F4 → Tool help for this executable’s native flags.\n'
                'Native flags pass directly to the executable. Editable controls:\n' +
                '\n'.join(f"  {key}: {option['flag']} ({option.get('type', 'str')})" for key, option in definition['options'].items()))

    record = inventory().get('tools', {}).get(tool)
    if record is None:
        return f'No captured native help for {tool}. Trusted custom plugins should document their option_meta fields.'
    lines = [f'Native flag audit: {tool}', f"Captured: {inventory()['checked_utc']}",
             f"Captured executable: {record.get('binary_path', record.get('binary_name', tool))}",
             'Help-only evidence; this does not prove a scan or parser pass.',
             'CONTROL/MANAGED/NOT EXPOSED below describe the older captured form catalog. Native flags now pass through; Exact arguments replaces generated argv.', '']
    lines.extend([summary(tool), '',
                  'Native syntax: run TOOL TARGET -- <flags>; or enter flags in the tool form.',
                  'Native aliases mapped to existing controls: ' + ', '.join(sorted(bindings(tool))),
                  'Accepted existing framework switches: ' + ', '.join(sorted(PINNED.get(tool, ()))), ''])
    controls = record.get('controls', {})
    if record.get('blocked_reason'):
        lines.extend(['Historical adapter note (native mode permits launch): ' + record['blocked_reason'], ''])
    if controls:
        lines.append('Selectable options (native flags and Warden runtime limits):')
        lines.extend(f"  {name}: {value}" for name, value in sorted(controls.items()))
        lines.append('')
    lines.extend(f"{row['flag']}  [{row['state']}] {row['reason']}" for row in record.get('flags', []))
    if not record.get('flags'):
        lines.append(record.get('reason', record['state']))
    lines.extend(['', 'Captured native help (for this installed version):', record.get('help', '')])
    return '\n'.join(lines)
