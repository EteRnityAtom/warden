"""Typed tool forms and explicit engagement-workspace lifecycle dialogs."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Select, Static, TextArea

from .capacity import DEFAULT_LIMITS, MAX_PARALLEL, MAX_RATE_CAP, workspace_limits
from .core import Scope
from .tool_options import parse_form
from .workspaces import NAME

NO_SELECTION = getattr(Select, 'NULL', Select.BLANK)


class NativeHelpDialog(ModalScreen):
    BINDINGS = (('escape', 'close', 'Close'), ('f2', 'close', 'Close'))

    def __init__(self, tool):
        super().__init__()
        self.tool = tool

    def compose(self):
        from .native_catalog import describe

        self.full_text = describe(self.tool)
        with Vertical(id='native-help-dialog'):
            yield Input(placeholder='Search native flags or descriptions', id='native-help-search', max_length=128)
            with VerticalScroll():
                yield Static(self.full_text, id='native-help-content', markup=False)
            yield Button('Close native flags', id='native-help-close', variant='primary')

    def on_input_changed(self, event: Input.Changed):
        if event.input.id == 'native-help-search':
            query = event.value.casefold().strip()
            lines = self.full_text.splitlines()
            indexes = {neighbor for index, line in enumerate(lines) if query in line.casefold()
                       for neighbor in range(max(0, index - 1), min(len(lines), index + 3))}
            self.query_one('#native-help-content', Static).update(
                self.full_text if not query else '\n'.join(lines[index] for index in sorted(indexes)) or 'No matching flags')

    def action_close(self):
        self.dismiss()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        self.dismiss()


class OptionsDialog(ModalScreen[dict | None]):
    BINDINGS = (('escape', 'cancel', 'Cancel'), ('f2', 'native_help', 'Native flags'), ('ctrl+enter', 'apply', 'Apply'))

    def __init__(self, tool, schema, preset, native_mode=False, store=None):
        super().__init__()
        self.tool, self.schema, self.preset = tool, schema, dict(preset)
        self.native_mode = native_mode
        self.store = store
        self._applying = False
        self._save_default = False
        self.saved_native_text = None
        self.saved_native_fields = set()

    def compose(self) -> ComposeResult:
        from .adapters.registry import get
        from .traffic import summary

        adapter = get(self.tool)
        defaults = adapter.defaults() if hasattr(adapter, 'defaults') else {}
        with Vertical(id='options-dialog'):
            yield Static(f'Options — {self.tool}', markup=False)
            yield Static('Native flags go to the tool. Exact arguments replace all generated arguments. * fields apply only to the standard form. Saved defaults pre-fill this form; Apply does not overwrite them.', markup=False)
            with VerticalScroll(id='options-fields'):
                yield Static('Traffic: native tool execution. Shared HTTP measurement is optional below.' if self.native_mode else summary(self.tool), id='options-traffic', markup=False)
                for name, meta in self.schema.items():
                    label = meta.label + (' *' if meta.required else '')
                    value = self.preset.get(name)
                    if meta.kind == 'bool':
                        value = self.preset.get(name, defaults.get(name))
                        widget = Checkbox(label, value=value is True, id='option-' + name)
                    else:
                        yield Static(label, markup=False)
                        text_input = name == 'input_value' and hasattr(adapter, 'definition') and adapter.definition['input']['kind'] == 'text'
                        if name in {'native_args', 'exact_args'} or text_input:
                            widget = TextArea('' if value is None else str(value), id='option-' + name,
                                              soft_wrap=True, tab_behavior='focus',
                                              placeholder='Quote values with spaces. Exact arguments may use {target}, {host}, {url}.')
                            yield widget
                            yield Static('Separate flags with spaces or new lines. Lists accept commas or spaces; quote text/path values. Ctrl+Enter applies.', markup=False)
                            widget.tooltip = meta.help or label
                            continue
                        elif meta.kind == 'choice':
                            widget = Select([(choice, choice) for choice in meta.choices],
                                            value=value if value is not None else NO_SELECTION,
                                            prompt='Use daemon default', id='option-' + name)
                        else:
                            widget = Input('' if value is None else str(value), placeholder=label,
                                           max_length=4096, id='option-' + name)
                    widget.tooltip = meta.help or label
                    yield widget
            yield Static('', id='options-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Apply / select', id='options-apply', variant='primary')
                yield Button('Save as default', id='options-default')
                yield Button('Cancel', id='options-cancel')
                yield Button('Native flags (F2)', id='options-native-help')

    def action_native_help(self):
        self.app.push_screen(NativeHelpDialog(self.tool))

    def action_cancel(self):
        self.dismiss(None)

    def action_apply(self):
        self._save()

    def on_input_submitted(self, event: Input.Submitted):
        event.stop()
        self._save()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'options-apply':
            self._save()
        elif event.button.id == 'options-default':
            self._save_default = True
            self._save()
        elif event.button.id == 'options-native-help':
            self.action_native_help()
        else:
            self.dismiss(None)

    def _save(self):
        if self._applying:
            return
        values = {}
        for name in self.schema:
            widget = self.query_one('#option-' + name)
            value = widget.text.strip() if isinstance(widget, TextArea) else widget.value
            if isinstance(widget, Select) and value is NO_SELECTION:
                value = None
            if isinstance(widget, Input):
                value = value.strip()
            values[name] = value
        self._applying = True
        self.query_one('#options-apply', Button).disabled = True
        self._validate(values)

    @work(group='option-validation', exit_on_error=False)
    async def _validate(self, values):
        import asyncio

        try:
            options = await asyncio.to_thread(parse_form, self.tool, self.schema, values)
            if self._save_default:
                from .tool_defaults import ToolDefaultStore
                store = self.store or ToolDefaultStore()
                await asyncio.to_thread(store.save, self.tool, options)
            from .execution import expand_native as expand

            native_text = values.get('native_args', '')
            native_fields = set(expand(self.tool, {'native_args': native_text})) if native_text else set()
            if self.is_mounted:
                self.saved_native_text, self.saved_native_fields = native_text, native_fields
                self.dismiss(options)
        except (OSError, ValueError) as exc:
            if self.is_mounted:
                self.query_one('#options-error', Static).update(str(exc))
        finally:
            self._applying = False
            if self.is_mounted:
                self.query_one('#options-apply', Button).disabled = False


class CommandPreviewDialog(ModalScreen[dict | None]):
    """Editable view of the compiled argv; Run carries the matching plan receipt."""

    BINDINGS = (('escape', 'cancel', 'Cancel'), ('ctrl+enter', 'run', 'Run with plan'))

    def __init__(self, tool, target, plan, reprepare, options=None):
        super().__init__()
        self.tool, self.target, self.plan = tool, target, dict(plan)
        self.reprepare = reprepare
        self.options = dict(options or {})
        self.prepared_native = str((plan.get('options') or {}).get('native_args', '')).strip()
        self._preparing = False

    def _command(self):
        import shlex

        argv = self.plan.get('argv') or []
        return shlex.join(str(token) for token in argv).replace(shlex.quote(self.target), '$TARGET')

    def compose(self) -> ComposeResult:
        with Vertical(id='command-preview-dialog'):
            yield Static(f'Command preview — {self.tool}', markup=False)
            yield Static('$TARGET is the daemon-validated target slot. Edit native flags, re-prepare, then run exactly this plan. Nothing launches until Run.', markup=False)
            yield Static(self._command(), id='command-preview-text', markup=False)
            yield Static('', id='command-preview-plan', markup=False)
            yield Static('Native flags (parsed and re-prepared; no raw shell)', markup=False)
            yield TextArea(str((self.plan.get('options') or {}).get('native_args', '')), id='command-preview-native')
            yield Static('', id='command-preview-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Re-prepare', id='command-preview-refresh')
                yield Button('Run with plan', id='command-preview-run', variant='primary')
                yield Button('Cancel', id='command-preview-cancel')

    def _refresh_preview(self):
        self.query_one('#command-preview-text', Static).update(self._command())
        self.query_one('#command-preview-plan', Static).update(
            f"plan {self.plan.get('plan', '?')} · ready {self.plan.get('valid')} · target {self.target}")

    def action_cancel(self):
        self.dismiss(None)

    def action_run(self):
        if not self.plan.get('valid'):
            self.query_one('#command-preview-error', Static).update('Prepare a valid plan before running')
            return
        native = self.query_one('#command-preview-native', TextArea).text.strip()
        if native != self.prepared_native:
            self.query_one('#command-preview-error', Static).update('Native flags changed; re-prepare before running')
            return
        self.dismiss({'run': True, 'plan': self.plan['plan'], 'native_args': native,
                      'options': self.options})

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'command-preview-cancel':
            self.dismiss(None)
        elif event.button.id == 'command-preview-run':
            self.action_run()
        elif event.button.id == 'command-preview-refresh':
            self._prepare()

    @work(group='command-preview', exclusive=True, exit_on_error=False)
    async def _prepare(self):
        if self._preparing:
            return
        self._preparing = True
        try:
            native = self.query_one('#command-preview-native', TextArea).text.strip()
            result = await self.reprepare(native)
            if not result.get('valid'):
                self.query_one('#command-preview-error', Static).update('; '.join(result.get('errors') or ['plan invalid']))
                return
            self.plan = result
            self.options = result.get('_candidate_options', self.options)
            self.prepared_native = native
            self._refresh_preview()
            self.query_one('#command-preview-error', Static).update('')
        except (OSError, ValueError, ConnectionError) as exc:
            self.query_one('#command-preview-error', Static).update(str(exc))
        finally:
            self._preparing = False


class NewWorkspaceDialog(ModalScreen[dict | None]):
    BINDINGS = (('escape', 'cancel', 'Cancel'),)

    def compose(self) -> ComposeResult:
        with Vertical(id='new-workspace-dialog'):
            yield Static('New engagement workspace — separate scope and daemon', markup=False)
            yield Static('Each workspace has separate jobs, processes and candidates.', markup=False)
            with VerticalScroll():
                yield Input(placeholder='Workspace name', id='workspace-name', max_length=32)
                yield Static('Optional scope filter: domain, *.domain or CIDR per line. No tools run on creation.', markup=False)
                yield TextArea(id='workspace-scope')
                yield Checkbox('Enforce the scope filter above', id='workspace-enforce-scope')
                yield Checkbox('Check/install required tools at startup', value=True, id='workspace-setup')
                yield Checkbox('Switch here when ready', value=True, id='workspace-switch')
                yield Static(f'Per-workspace execution limits (parallel up to {MAX_PARALLEL}, rate up to {MAX_RATE_CAP}; 0 = no limit for candidates/output)', markup=False)
                for key in ('parallel', 'host_parallel', 'rate_cap', 'host_rate_cap',
                            'max_candidates', 'max_output_lines'):
                    yield Static(key.replace('_', ' ').capitalize(), markup=False)
                    yield Input(value=str(DEFAULT_LIMITS[key]), id='workspace-' + key, type='integer')
            yield Static('', id='workspace-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Create and start', id='workspace-create', variant='primary')
                yield Button('Cancel', id='workspace-cancel')

    def on_mount(self):
        self.query_one('#workspace-name', Input).focus()

    def action_cancel(self):
        self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted):
        event.stop()
        self._save()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'workspace-create':
            self._save()
        else:
            self.dismiss(None)

    def _save(self):
        name = self.query_one('#workspace-name', Input).value.strip()
        content = self.query_one('#workspace-scope', TextArea).text
        enforce_scope = self.query_one('#workspace-enforce-scope', Checkbox).value
        try:
            if not NAME.fullmatch(name):
                raise ValueError('Use 1–32 letters, digits, underscores or hyphens for the name')
            if len(content.encode()) > 32768 or len(content.splitlines()) > 1000:
                raise ValueError('Scope is limited to 1000 lines / 32 KiB')
            Scope(content.splitlines(), enforce=enforce_scope)
            limits = workspace_limits({key: int(self.query_one('#workspace-' + key, Input).value)
                for key in ('parallel', 'host_parallel', 'rate_cap', 'host_rate_cap',
                            'max_candidates', 'max_output_lines')})
        except ValueError as exc:
            self.query_one('#workspace-error', Static).update(str(exc))
            return
        self.dismiss({'name': name, 'scope_lines': content.splitlines(), 'authorized': True,
                      'auto_setup': self.query_one('#workspace-setup', Checkbox).value, 'enforce_scope': enforce_scope,
                      'limits': limits,
                      'switch': self.query_one('#workspace-switch', Checkbox).value})


class StopWorkspaceDialog(ModalScreen[tuple[str | None, bool] | None]):
    BINDINGS = (('escape', 'cancel', 'Cancel'),)

    def __init__(self, name, status):
        super().__init__()
        self.workspace_name, self.status = name, status

    def compose(self) -> ComposeResult:
        with Vertical(id='stop-workspace-dialog'):
            yield Static(f'Stop engagement workspace {self.workspace_name}', markup=False)
            yield Static(' | '.join(f'{key}: {self.status.get(key, 0)}' for key in
                                    ('jobs', 'candidates', 'monitors', 'runs')), markup=False)
            yield Static('Running jobs/watches stop first. Save a complete final snapshot, or explicitly discard it.', markup=False)
            yield Input(placeholder='Snapshot destination for Save and stop', id='workspace-save-path', max_length=4096)
            yield Checkbox('Discard this workspace session without saving', id='workspace-discard')
            yield Static('', id='workspace-stop-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Save and stop', id='workspace-save-stop', variant='primary')
                yield Button('Discard and stop', id='workspace-discard-stop', variant='error')
                yield Button('Cancel', id='workspace-stop-cancel')

    def action_cancel(self):
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed):
        from .cli import client_path

        event.stop()
        if event.button.id == 'workspace-save-stop':
            path = self.query_one('#workspace-save-path', Input).value.strip()
            if not path or any(ord(char) < 32 for char in path):
                self.query_one('#workspace-stop-error', Static).update('Choose a snapshot destination')
                return
            self.dismiss((client_path(path), False))
        elif event.button.id == 'workspace-discard-stop':
            if not self.query_one('#workspace-discard', Checkbox).value:
                self.query_one('#workspace-stop-error', Static).update('Check the explicit discard box first')
                return
            self.dismiss((None, True))
        else:
            self.dismiss(None)
