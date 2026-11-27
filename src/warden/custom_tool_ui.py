"""Guided, data-only custom adapter setup inside the TUI."""

import yaml
from textual import work
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Select, Static, TextArea

from .adapters import registry
from .custom_tool_setup import help_for, install, parser_preview, read_definition
from .custom_tools import directory, save, validate


class CustomToolDialog(ModalScreen[str | None]):
    BINDINGS = (('escape', 'cancel', 'Close'),)
    DEFAULT_CSS = '''
    CustomToolDialog { align: center middle; }
    #custom-dialog { width: 95%; height: 95%; border: thick $primary; padding: 1 2; background: $surface; }
    #custom-fields { height: 1fr; }
    #custom-fields TextArea { height: 6; margin-bottom: 1; }
    #custom-message { height: 3; overflow-y: auto; }
    .custom-buttons { height: 3; }
    .custom-buttons Button { width: 1fr; min-width: 0; margin-right: 1; padding: 0; }
    '''

    def __init__(self, selected=None):
        super().__init__()
        adapter = registry.get(selected) if selected else None
        self.initial = adapter.definition if hasattr(adapter, 'definition') else None
        self.extra = {}
        self.busy = False

    def compose(self):
        names = [row['name'] for row in registry.custom_report()]
        with Vertical(id='custom-dialog'):
            yield Static('Custom tools — configure, inspect help and test parsing before launching', markup=False)
            with VerticalScroll(id='custom-fields'):
                yield Select([('New custom tool', ''), *[(name, name) for name in names]],
                             value=self.initial['name'] if self.initial else '', allow_blank=False, id='custom-existing')
                yield Static('Import a YAML/JSON definition (optional)', markup=False)
                yield Input(placeholder='/path/to/tool.yaml', id='custom-import-path')
                yield Button('Import file', id='custom-import')
                for key, label, placeholder in (
                    ('name', 'Unique tool name', 'my-tool'),
                    ('executable', 'Executable name or Linux path', '/path/to/tool'),
                    ('description', 'Description', 'Optional description')):
                    yield Static(label, markup=False)
                    yield Input(placeholder=placeholder, id='custom-' + key)
                yield Static('Arguments: quote paths with spaces. Placeholders: {target}, {host}, {url}, {input_file}, {output_file}, {option.NAME}. No shell expansion.', markup=False)
                yield TextArea('{target}', id='custom-args', tab_behavior='focus')
                for key, label, choices, default in (
                    ('kind', 'Input type', ('url', 'host', 'path', 'text'), 'url'),
                    ('mode', 'Input delivery', ('argument', 'stdin', 'file'), 'argument'),
                    ('format', 'Output format', ('lines', 'jsonl', 'json', 'regex', 'csv', 'raw'), 'lines'),
                    ('source', 'Read results from', ('stdout', 'file'), 'stdout'),
                    ('result', 'Candidate type', ('auto', 'asset', 'endpoint', 'service', 'finding_candidate'), 'auto')):
                    yield Static(label, markup=False)
                    yield Select([(choice, choice) for choice in choices], value=default, allow_blank=False, id='custom-' + key)
                for key, label, placeholder in (
                    ('field', 'JSON / CSV result field (blank = auto)', 'results[*].url'),
                    ('pattern', 'Output regex, only for regex format', r'RESULT (?P<value>\S+)'),
                    ('progress', 'Optional progress regex', r'(?P<current>\d+)/(?P<total>\d+)'),
                    ('cwd', 'Optional working directory', '/path/to/repo')):
                    yield Static(label, markup=False)
                    yield Input(placeholder=placeholder, id='custom-' + key)
                yield Static('Editable flag controls (optional YAML). Example: threads: {flag: --threads, type: int, default: 4}. Native flags remain available without controls.', markup=False)
                yield TextArea('{}', id='custom-options', tab_behavior='focus')
                yield Static('Help arguments', markup=False)
                yield Input(value='--help', id='custom-help')
                yield Static('Optional installer commands (YAML list of argv lists). Example: [[pipx, install, PACKAGE]]', markup=False)
                yield TextArea('[]', id='custom-install', tab_behavior='focus')
                yield Checkbox('Install missing executable during setup', id='custom-auto-install')
                yield Checkbox('Long-running tool (stop explicitly)', id='custom-long-running')
                yield Static('Sample output for a parser-only test; no tool is executed', markup=False)
                yield TextArea('', id='custom-sample', tab_behavior='focus')
            yield Static('Save adds the tool to the roster. Launch remains your explicit choice.', id='custom-message', markup=False)
            with Horizontal(classes='custom-buttons'):
                yield Button('Save / select', id='custom-save', variant='primary')
                yield Button('Test parser', id='custom-test')
                yield Button('Tool help', id='custom-inspect')
            with Horizontal(classes='custom-buttons'):
                yield Button('Install', id='custom-install-now')
                yield Button('Remove', id='custom-remove', variant='error')
                yield Button('Close', id='custom-close')

    def on_mount(self):
        if self.initial:
            self.fill(self.initial)
        self.query_one('#custom-name', Input).focus()

    def fill(self, data):
        import shlex

        self.extra = dict(data)
        for key in ('name', 'executable', 'description', 'progress', 'cwd'):
            self.query_one('#custom-' + key, Input).value = str(data.get(key, ''))
        self.query_one('#custom-args', TextArea).load_text(shlex.join(data['args']))
        for key, value in {'kind': data['input']['kind'], 'mode': data['input']['mode'],
                           'format': data['output']['format'], 'source': data['output']['source'],
                           'result': data['output']['kind']}.items():
            self.query_one('#custom-' + key, Select).value = value
        for key in ('field', 'pattern'):
            self.query_one('#custom-' + key, Input).value = data['output'].get(key, '')
        self.query_one('#custom-options', TextArea).load_text(yaml.safe_dump(data.get('options', {}), sort_keys=False))
        self.query_one('#custom-install', TextArea).load_text(yaml.safe_dump(data.get('install', [])))
        self.query_one('#custom-help', Input).value = shlex.join(data.get('help_args', ['--help']))
        for key in ('auto_install', 'long_running'):
            self.query_one('#custom-' + key.replace('_', '-'), Checkbox).value = data.get(key, False)

    def definition(self):
        text = lambda key: self.query_one('#custom-' + key, Input).value.strip()
        choice = lambda key: self.query_one('#custom-' + key, Select).value
        output = {**self.extra.get('output', {}), 'format': choice('format'), 'kind': choice('result'),
                  'source': choice('source'), 'field': text('field')}
        if text('pattern'):
            output['pattern'] = text('pattern')
        data = {**self.extra, 'schema': 1, 'name': text('name'), 'executable': text('executable'),
            'description': text('description'), 'args': self.query_one('#custom-args', TextArea).text,
            'input': {'kind': choice('kind'), 'mode': choice('mode')}, 'output': output,
            'progress': text('progress'), 'options': yaml.safe_load(self.query_one('#custom-options', TextArea).text) or {},
            'help_args': text('help'), 'install': yaml.safe_load(self.query_one('#custom-install', TextArea).text) or [],
            'auto_install': self.query_one('#custom-auto-install', Checkbox).value,
            'long_running': self.query_one('#custom-long-running', Checkbox).value}
        if text('cwd'):
            data['cwd'] = text('cwd')
        else:
            data.pop('cwd', None)
        return validate(data)

    def on_select_changed(self, event: Select.Changed):
        if event.select.id == 'custom-existing' and self.is_mounted:
            adapter = registry.get(event.value) if event.value else None
            if hasattr(adapter, 'definition'):
                self.fill(adapter.definition)
            elif event.value == '':
                self.fill(validate({'name': 'my-tool', 'executable': 'my-tool'}))

    def action_cancel(self):
        if not self.busy:
            self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'custom-close':
            self.action_cancel()
        elif not self.busy:
            self.perform(event.button.id)

    @work(group='custom-tool-setup', exclusive=True, exit_on_error=False)
    async def perform(self, action):
        import asyncio
        import json

        self.busy = True
        message = self.query_one('#custom-message', Static)
        try:
            if action == 'custom-import':
                data = await asyncio.to_thread(read_definition, self.query_one('#custom-import-path', Input).value)
                self.fill(data)
                message.update('Imported. Inspect the settings, then Save.')
                return
            data = self.definition()
            if action == 'custom-test':
                result = await asyncio.to_thread(parser_preview, data, self.query_one('#custom-sample', TextArea).text)
                message.update(json.dumps(result, ensure_ascii=False))
            elif action == 'custom-inspect':
                message.update('Running the configured help command…')
                result = await help_for(data)
                message.update(f"Exit {result['returncode']}\n" + result['stdout'] + result['stderr'])
            elif action == 'custom-install-now':
                message.update('Running the configured installer commands…')
                message.update(json.dumps(await install(data)))
            elif action in {'custom-save', 'custom-remove'}:
                adapter = registry.get(data['name'])
                if action == 'custom-remove':
                    origin = getattr(adapter, 'definition_path', None)
                    if origin is None or origin.parent != directory().absolute():
                        raise ValueError('Select a local custom tool to remove it')
                    origin.unlink()
                else:
                    await asyncio.to_thread(save, data, overwrite=hasattr(adapter, 'definition'))
                loaded = await asyncio.to_thread(registry.read_custom)
                registry.reload_custom(loaded)
                self.dismiss(data['name'] if action == 'custom-save' else '')
        except (OSError, ValueError, TypeError, TimeoutError, yaml.YAMLError) as error:
            if self.is_mounted:
                message.update(str(error))
        finally:
            self.busy = False
