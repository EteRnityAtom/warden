"""Explicit pipeline preset selection and local library management."""

from pathlib import Path

from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Select, Static

from .presets import PresetStore


class PresetDialog(ModalScreen[dict | None]):
    BINDINGS = (('escape', 'cancel', 'Cancel'),)
    DEFAULT_CSS = '''
    PresetDialog { align: center middle; background: $background 70%; }
    #preset-dialog { width: 90%; height: 90%; border: thick $accent; background: $surface; padding: 1 2; }
    #preset-fields { height: 1fr; }
    #preset-fields Static { height: auto; }
    #preset-error { height: auto; color: $error; }
    #preset-buttons { height: 3; }
    #preset-buttons Button { width: 1fr; min-width: 0; }
    #preset-library-buttons { height: 3; }
    #preset-library-buttons Button { width: 1fr; min-width: 0; }
    '''

    def __init__(self, target='', store=None):
        super().__init__()
        self.target = target
        self.store = store if store is not None else PresetStore()

    def compose(self):
        with Vertical(id='preset-dialog'):
            yield Static('Pipeline presets — selection never starts a scan', markup=False)
            with VerticalScroll(id='preset-fields'):
                yield Static('Saved preset', markup=False)
                yield Select([], allow_blank=True, prompt='Choose a preset', id='preset-select')
                yield Static('Target override — blank uses the saved target', markup=False)
                yield Input(value=self.target, placeholder='https://lab.example/ or host', id='preset-target')
                yield Static('Import/update a JSON or YAML pipeline file', markup=False)
                yield Input(placeholder='Preset name', id='preset-name', max_length=64)
                yield Input(placeholder='/path/pipeline.yaml', id='preset-path')
                yield Checkbox('Replace an existing preset with this name', id='preset-replace')
                yield Checkbox('Confirm removal of the selected preset', id='preset-confirm-remove')
                with Horizontal(id='preset-library-buttons'):
                    yield Button('Save file', id='preset-save')
                    yield Button('Remove', id='preset-remove', variant='error')
                    yield Button('Refresh', id='preset-refresh')
                yield Static('Only listed pipeline tools run. Results remain in the selected daemon until explicitly saved.', markup=False)
            yield Static('', id='preset-error', markup=False)
            with Horizontal(id='preset-buttons'):
                yield Button('Preview / lint', id='preset-preview')
                yield Button('Run preset', id='preset-run', variant='success')
                yield Button('Cancel', id='preset-cancel', variant='primary')

    def on_mount(self):
        self._refresh()
        self.query_one('#preset-select', Select).focus()

    def _refresh(self, selected=None):
        try:
            rows = self.store.list()
            picker = self.query_one('#preset-select', Select)
            previous = picker.value
            with picker.prevent(Select.Changed):
                picker.set_options([(row['name'] + (' — invalid' if row.get('error') else f" — {row['nodes']} steps"), row['name']) for row in rows])
                candidate = selected or previous
                picker.value = candidate if candidate in {row['name'] for row in rows} else Select.NULL
            self.query_one('#preset-error', Static).update('' if rows else 'No presets yet. Import a pipeline file using Save file.')
        except (OSError, ValueError) as error:
            self.query_one('#preset-error', Static).update(str(error))

    def on_select_changed(self, event: Select.Changed):
        if event.select.id == 'preset-select' and event.value is not Select.NULL:
            self.query_one('#preset-name', Input).value = str(event.value)
            self.query_one('#preset-confirm-remove', Checkbox).value = False

    def action_cancel(self):
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        identity = event.button.id
        if identity == 'preset-cancel':
            self.dismiss(None)
            return
        try:
            if identity == 'preset-refresh':
                self._refresh()
                return
            if identity == 'preset-save':
                name = self.query_one('#preset-name', Input).value.strip()
                path = self.query_one('#preset-path', Input).value.strip()
                if not path:
                    raise ValueError('Choose a JSON or YAML pipeline file to save')
                self.store.import_file(name, Path(path), replace=self.query_one('#preset-replace', Checkbox).value)
                self._refresh(name)
                self.query_one('#preset-replace', Checkbox).value = False
                return
            name = self.query_one('#preset-select', Select).value
            if name is Select.NULL:
                raise ValueError('Select a saved preset first')
            if identity == 'preset-remove':
                if not self.query_one('#preset-confirm-remove', Checkbox).value:
                    raise ValueError('Confirm removal first; the preset file will be removed, not scan results')
                self.store.remove(name)
                self.query_one('#preset-confirm-remove', Checkbox).value = False
                self._refresh()
                return
            if identity in {'preset-preview', 'preset-run'}:
                target = self.query_one('#preset-target', Input).value.strip() or None
                self.dismiss({'cmd': 'run-pipeline' if identity == 'preset-run' else 'pipeline-preview',
                              'spec': self.store.resolve(name, target)})
        except (OSError, ValueError) as error:
            self.query_one('#preset-error', Static).update(str(error))
