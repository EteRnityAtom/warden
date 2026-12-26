"""Attachable Textual client. The daemon owns all scan state."""
from __future__ import annotations

import asyncio
import json
import shlex
import time
from collections import deque
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.events import Resize
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    RichLog,
    Select,
    Static,
    TabbedContent,
    TabPane,
)

from .adapters import attack, cloud, enum, extra, recon, registry
from .cli import client_path, resolve_stage_files, resolve_tool_files
from .config.inputs import read_json
from .core import HTTP_TOOLS, MONITOR_TOOLS, host_of, is_bare_host
from .daemon import request
from .profile_dialogs import DeleteProfileDialog
from .tool_options import tool_schema
from .tui_dialogs import (
    CommandPreviewDialog,
    NativeHelpDialog,
    NewWorkspaceDialog,
    OptionsDialog,
    StopWorkspaceDialog,
)
from .targets import UnifiedWorkspaceManager

KEY_HELP = (
    "Tab/Shift+Tab: move focus. In the roster: arrows browse, Space toggles a tool, "
    "T sets target, Enter/R launches only selected tools, X clears selection. "
    "C cycles candidate filters; V toggles coverage; W watches the roster tool; "
    "E edits options (saved defaults prefill, Save as default stores them); F2 shows native flags; F3 previews and edits the exact argv/plan. U runs selected discovery plus optional dalfox/sqlmap/ghauri/commix/nuclei stages as a parameter-URL pipeline. "
    "N creates an engagement workspace; P switches workspaces; F6 opens pipeline presets. "
    "Enter on a process shows its detail/output. "
    "To test one page for XSS, type: xss URL. It tries GET parameters and POST form fields. "
    "F1 or ?: help. F5: refresh. Ctrl+C: detach (daemon jobs continue)."
)
COMMAND_HELP = (
    "Command input (Enter submits the typed command):\n"
    "run TOOL TARGET [rate=N] [threads=N] [wordlist=PATH] [verb=GET]\n"
    "run nmap TARGET -- -Pn -sV -p22,443 (native syntax; exact_args supplies complete native arguments)\n"
    "xss URL [params=a,b] [max_params=N] [max_payloads=N] (headless Chrome; GET parameters and POST form fields)\n"
    "run-source TOOL PATH SOURCE_ROOT | run-urls kxss FILE\n"
    "preview TOOL TARGET [options] | readiness [TOOL]\n"
    "jobs | status | events | candidates [OFFSET] [kind=endpoint] [params_only=true] [job=ID]\n"
    "pause | resume | parallel N [HOST_N]\n"
    "candidate-get INDEX | candidate-handoff INDEX | candidate-verify INDEX PROOF\n"
    "evidence-list [JOB] | evidence-get ID | candidate-evidence INDEX ID\n"
    "candidate-burp INDEX approved=true | burp-inspect\n"
    "attach-bbot PATH TARGET | launch-bbot TARGET [profile=NAME] [rate=N] [keep_raw=true] [skip_keyless=false]\n"
    "run-dag FILE | run-pipeline FILE | pipeline-preview FILE | run-progress ID\n"
    "pipeline-schedule FILE [interval=N] [name=NAME] | pipeline-schedules | pipeline-unschedule ID\n"
    "preset-list | preset-show NAME | preset-save NAME FILE [replace=true] | preset-remove NAME\n"
    "preset-preview NAME [TARGET] | preset-lint NAME [TARGET] | preset-run NAME [TARGET]\n"
    "run-recipe NAME TARGET [max_hosts=N] [spec=PATH]\n"
    "run-recipe url-params TARGET tools=subfinder,amass,katana | run-results ID\n"
    "workflow-inspect FILE | workflow-import FILE BINDING TARGET | workflow-run FILE BINDING TARGET\n"
    "harness-plan NAME TARGET tools=A,B [spec=PATH] | harness-run NAME TARGET tools=A,B [spec=PATH]\n"
    "harness-job ACTION [TARGET] | ingest FILE [format=auto] [resource_scope=FILE]\n"
    "runs | run-get ID | run-stop ID | monitor-start TOOL TARGET [interval=N]\n"
    "monitors | monitor-stop ID | coverage [TARGET]\n"
    "coverage-mark TARGET NUMBER STATUS [NOTE] | harness ACTION [TARGET]\n"
    "wordlists [SEARCH] | profile-add NAME FILE | profile-remove NAME | profile-list\n"
    "profile-diff TARGET TOOL LEFT RIGHT | health | recipes\n"
    "trickest-inspect URL | trickest-inspect WORKFLOW SPACE [PROJECT]\n"
    "run-trickest BINDING SEED SIGNOFF cloud_approved=true\n"
    "notify-enable CONFIG [provider=NAME] external_approved=true\n"
    "notify-disable | notify-status | key-list | key-remove NAME\n"
    "smoke TOOL TARGET [expected=KIND] [rate=N] [wordlist=PATH]\n"
    "save PATH [force=true] | export PATH FORMAT [kind=endpoint] [params_only=true] [job=ID] | help\n\n"
    "Filters do not modify a full session save. Use explicit filtered export for a result slice.\n"
    "Export view saves all matching candidates across pages with the current kind/job filter.\n"
    "P switches workspaces. N creates an explicitly authorized scope and starts its separate daemon. "
    "Workspaces tab starts/stops managed daemons; ready daemons survive TUI detach. Auth header profiles are separate.\n"
    "W opens an explicit watch confirmation with a configurable interval (default 86400 seconds). "
    "Stop a watch from its Watches tab; external notifications remain opt-in.\n"
    "Select a process to see its metadata, recent retained output and candidate slice. "
    "The global log keeps monitor alerts visible; output retention is bounded.\n\n"
    "Space opens a typed options form before selecting configurable tools; E edits those options. "
    "Blank optional fields use reviewed defaults. Cancel leaves the selection unchanged. Daemon rejection reasons "
    "appear in the events log. Nothing starts just by selecting or setting a target.\n"
    "For a bare hostname, web tools use HTTPS. For a URL, host tools use its hostname. "
    "Each submitted target is printed in the events log. Scope and authorization "
    "are always checked by the daemon. This selection is independent jobs, not a recipe.\n"
    "The roster shows target adapters; source scanners and BBOT use their explicit commands. "
    "Processes shows Job ID, PID and workspace. K / Stop selected job stops that job only. "
    "Job/state history is up to 500 jobs, active first. When history is truncated, "
    "unobserved tool states are unknown. Last-candidates is the newest visible job count."
)


def normalize_target(target: str) -> str:
    host = host_of(target)
    if "://" in target:
        return target
    if not is_bare_host(target, host) and target.lower() != f"[{host}]":
        raise ValueError("Enter a bare hostname/IP or an HTTP(S) URL")
    return host


class TargetDialog(ModalScreen[str | None]):
    def __init__(self, target: str):
        super().__init__()
        self.target = target

    BINDINGS = (("escape", "cancel", "Cancel"),)

    def compose(self) -> ComposeResult:
        with Vertical(id="target-dialog"):
            yield Static("Set target for selected tools", markup=False)
            yield Input(value=self.target, placeholder="example.com or https://example.com/", id="target-input", max_length=4096)
            yield Static("", id="target-error", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Set target", id="target-save", variant="primary")
                yield Button("Cancel", id="target-cancel")

    def on_mount(self):
        self.query_one("#target-input", Input).focus()

    def action_cancel(self):
        self.dismiss(None)

    def _save(self):
        target = self.query_one("#target-input", Input).value.strip()
        try:
            target = normalize_target(target)
        except ValueError as exc:
            self.query_one("#target-error", Static).update(str(exc))
            return
        self.dismiss(target)

    def on_input_submitted(self, message: Input.Submitted):
        message.stop()
        self._save()

    def on_button_pressed(self, message: Button.Pressed):
        message.stop()
        if message.button.id == "target-save":
            self._save()
        else:
            self.dismiss(None)


class HelpDialog(ModalScreen):
    BINDINGS = (("escape", "close", "Close"), ("f1", "close", "Close"))

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            with VerticalScroll():
                yield Static("Warden controls\n\n" + KEY_HELP + "\n\n" + COMMAND_HELP, markup=False)
            yield Button("Close help", id="help-close", variant="primary")

    def action_close(self):
        self.dismiss()

    def on_button_pressed(self, message: Button.Pressed):
        message.stop()
        self.dismiss()


class WatchDialog(ModalScreen[int | None]):
    BINDINGS = (("escape", "cancel", "Cancel"),)

    def __init__(self, tool: str, target: str):
        super().__init__()
        self.tool, self.target = tool, target

    def compose(self) -> ComposeResult:
        with Vertical(id='watch-dialog'):
            yield Static(f'Watch {self.tool} on {self.target}', markup=False)
            yield Static('Interval in seconds (at least 1). Jobs repeat until stopped.', markup=False)
            yield Input('86400', id='watch-interval')
            yield Static('', id='watch-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Start watch', id='watch-save', variant='primary')
                yield Button('Cancel', id='watch-cancel')

    def on_mount(self):
        self.query_one('#watch-interval', Input).focus()

    def action_cancel(self):
        self.dismiss(None)

    def _save(self):
        value = self.query_one('#watch-interval', Input).value
        if not value.isascii() or not value.isdigit() or int(value) < 1:
            self.query_one('#watch-error', Static).update('Interval must be at least 1 second')
            return
        self.dismiss(int(value))

    def on_input_submitted(self, event: Input.Submitted):
        event.stop()
        self._save()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'watch-save':
            self._save()
        else:
            self.dismiss(None)


class ExportDialog(ModalScreen[tuple[str, str] | None]):
    BINDINGS = (("escape", "cancel", "Cancel"),)

    def __init__(self, description: str):
        super().__init__()
        self.description = description

    def compose(self) -> ComposeResult:
        with Vertical(id='export-dialog'):
            yield Static('Export current candidate view — all matching pages', markup=False)
            yield Static(self.description, markup=False)
            yield Input(placeholder='/path/to/results.ndjson', id='export-path', max_length=4096)
            yield Static('Format: ndjson, csv or markdown', markup=False)
            yield Input('ndjson', id='export-format', max_length=8)
            yield Static('', id='export-error', markup=False)
            with Horizontal(classes='dialog-buttons'):
                yield Button('Export', id='export-save', variant='primary')
                yield Button('Cancel', id='export-cancel')

    def on_mount(self):
        self.query_one('#export-path', Input).focus()

    def action_cancel(self):
        self.dismiss(None)

    def _save(self):
        path = self.query_one('#export-path', Input).value.strip()
        fmt = self.query_one('#export-format', Input).value.strip()
        if not path or any(ord(char) < 32 for char in path) or fmt not in {'ndjson', 'csv', 'markdown'}:
            self.query_one('#export-error', Static).update('Enter an output path and ndjson, csv or markdown')
            return
        self.dismiss((client_path(path), fmt))

    def on_input_submitted(self, event: Input.Submitted):
        event.stop()
        self._save()

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == 'export-save':
            self._save()
        else:
            self.dismiss(None)


class WardenApp(App):
    TITLE = "Warden"
    CSS = """
    Screen { layout: vertical; }
    #main { height: 1fr; }
    #summary { height: 3; padding: 0 1; }
    #selection { height: 2; padding: 0 1; }
    #controls { height: 3; }
    #controls Button { width: 1fr; min-width: 8; padding: 0; }
    #profile-bar { height: 3; }
    #profile-label { width: 10; content-align: left middle; }
    #profile-select { width: 1fr; }
    #delete-profile { width: 18; min-width: 0; padding: 0; }
    #main.short #profile-bar, #main.short #profile-select, #main.short #delete-profile { height: 1; min-height: 1; border: none; }
    #main.short #profile-select SelectCurrent { height: 1; border: none; padding: 0 1; }
    #workspace { height: 1fr; }
    #roster-pane { width: 47%; padding-right: 1; }
    #activity-pane { width: 1fr; }
    #main.compact #workspace { layout: vertical; }
    #main.compact #roster-pane { width: 100%; height: 1fr; padding-right: 0; }
    #main.compact #activity-pane { width: 100%; height: 1fr; }
    #main.compact #selection { height: 1; }
    #main.short #summary { height: 1; }
    #main.short #controls { height: 1; }
    #main.short #controls Button, #main.short #candidate-controls Button, #main.short #stop-watch {
        height: 1; min-height: 1; border: none; padding: 0 1;
    }
    #main.compact.short #roster-pane { height: 6; }
    #main.short #candidate-controls { height: 1; }
    #main.short #candidate-title { height: 1; }
    #main.short #job-metadata { max-height: 4; }
    #roster-title, #jobs-title { height: 1; }
    #process-controls { height: 3; }
    #process-controls #jobs-title { height: 3; width: 1fr; content-align: left middle; }
    #stop-job, #stop-detail-job { height: 3; min-width: 18; }
    #main.short #process-controls, #main.short #stop-job, #main.short #stop-detail-job,
    #main.short #process-controls #jobs-title { height: 1; min-height: 1; border: none; }
    #roster { height: 1fr; border: solid $primary; }
    #activity-tabs { height: 1fr; }
    #jobs, #candidates, #monitors, #job-output, #workspaces { height: 1fr; }
    #workspace-controls { height: 3; }
    #workspace-controls Button { min-width: 8; width: 1fr; padding: 0; }
    #workspace-detail { height: auto; max-height: 3; }
    #job-detail { height: auto; }
    #job-metadata { height: auto; max-height: 10; }
    #candidate-title { height: 2; }
    #candidate-controls { height: 3; }
    #candidate-controls Button { min-width: 9; margin-right: 1; }
    #coverage-title { height: 1; }
    #coverage { height: 1fr; }
    #events { height: 1fr; }
    #command { height: 3; border: solid $accent; }
    TargetDialog, HelpDialog, WatchDialog, ExportDialog, OptionsDialog, NewWorkspaceDialog, StopWorkspaceDialog, NativeHelpDialog, CommandPreviewDialog { align: center middle; background: $background 70%; }
    #command-preview-dialog { width: 92%; height: 80%; border: thick $accent; background: $surface; padding: 1 2; }
    #command-preview-text { height: 6; overflow: auto; background: $boost; padding: 1; }
    #command-preview-native { height: 8; }
    #command-preview-error { height: auto; color: $error; }
    #native-help-dialog { width: 90%; height: 90%; padding: 1 2; border: thick $accent; background: $surface; }
    #native-help-dialog VerticalScroll { height: 1fr; }
    #options-dialog, #new-workspace-dialog, #stop-workspace-dialog { width: 85%; height: 85%; padding: 1 2; border: thick $accent; background: $surface; }
    #options-fields { height: 1fr; }
    #options-fields Static { height: auto; }
    #option-native_args { height: 5; min-height: 4; }
    #options-error, #workspace-error, #workspace-stop-error { height: auto; color: $error; }
    #workspace-scope { height: 5; min-height: 3; }
    #new-workspace-dialog > VerticalScroll { height: 1fr; }
    #target-dialog, #watch-dialog, #export-dialog { width: 72; height: auto; padding: 1 2; border: thick $accent; background: $surface; }
    #target-error, #watch-error, #export-error { height: auto; color: $error; }
    .dialog-buttons { height: 3; }
    .dialog-buttons Button { margin-right: 1; }
    #help-dialog { width: 85%; height: 85%; padding: 1 2; border: thick $accent; background: $surface; }
    """
    BINDINGS = (
        Binding("ctrl+c", "quit", "Detach"), Binding("f5", "refresh_view", "Refresh"),
        Binding("space", "toggle_select", "Select"), Binding("t", "set_target", "Target"),
        Binding("r", "launch_selected", "Launch"), Binding("x", "clear_selection", "Clear"),
        Binding('c', 'cycle_candidates', 'Results'), Binding('v', 'toggle_coverage', 'v32'),
        Binding('w', 'watch_tool', 'Watch'), Binding('p', 'switch_profile', 'Profile'),
        Binding('e', 'edit_options', 'Options'), Binding('n', 'new_workspace', 'New workspace'),
        Binding('f2', 'native_flags', 'Native flags'),
        Binding('f3', 'preview_tool', 'Preview'),
        Binding('f4', 'custom_tools', 'Custom tools'),
        Binding('f6', 'presets', 'Presets'),
        Binding('u', 'url_params', 'Selected → param URLs'),
        Binding('k', 'stop_selected_job', 'Stop job'),
        Binding("enter", "launch_from_roster", show=False, priority=True),
        Binding("f1", "show_help", "Help", priority=True), Binding("question_mark", "show_help", show=False),
    )

    def __init__(self, socket: Path, profiles: dict[str, Path] | None = None, workspace_manager=None):
        super().__init__()
        self.socket = socket
        self.profiles = dict({'current': socket} if profiles is None else profiles)
        self.workspace_manager = workspace_manager or UnifiedWorkspaceManager()
        for name, record in self.workspace_manager.records().items():
            path = Path(record['socket'])
            if name in self.profiles and self.profiles[name] != path:
                raise ValueError('workspace name conflicts with a configured profile')
            if path not in self.profiles.values():
                self.profiles[name] = path
        self._workspace_busy = False
        self._workspace_worker = None
        self._workspace_probe = None
        self._workspace_timer = None
        self._rate_cap = None
        self._native_mode = False
        self.profile = next((name for name, path in self.profiles.items() if path == socket), '')
        if self.profiles and not self.profile:
            raise ValueError('current socket must be included in TUI profiles')
        if not self.profiles:
            self.socket = None
        self._epoch = 0
        self.last_seq = 0
        self._events_evicted = 0
        self._event_backlog = False
        self._pending_eviction_note = 0
        self.coverage_target = None
        self._refresh_timer = None
        self.selected: set[str] = set()
        self.selected_options: dict[str, dict] = {}
        self.native_drafts: dict[str, tuple[str, set[str]]] = {}
        self.target = ""
        self._launching = False
        self._refreshing = None
        self._refresh_task = None
        self._connected = False
        self._daemon_closing = False
        self._latest_jobs: list[dict] = []
        self._history_truncated = False
        self.cand_filter = None
        self._candidate_run = None
        self.cand_offset = 0
        self._cand_next = 0
        self._cand_previous: list[int] = []
        self.show_coverage = False
        self.focus_job: str | None = None
        self._job_events: deque[dict] = deque(maxlen=2000)
        self._detail_version = None
        self._output_job = None
        self._output_seq = 0
        self._output_stderr = ()
        self._watch_pending = False
        self._new_asset_count = 0
        self._mutations = 0
        self._table_rows: dict[str, set[str]] = {}
        self._table_cols = {}
        categories = {spec.name: category for module, category in
                      ((recon, "Recon"), (enum, "Web enum"), (attack, "Checks"),
                       (cloud, "Cloud"), (extra, "Extra")) for spec in module.SPECS}
        self.roster = {name: {"category": categories.get(name, "Custom" if hasattr(adapter, 'definition') else "Recon / web"),
                              "blocked_reason": getattr(getattr(adapter, "spec", None), "blocked_reason", "")}
                       for name, adapter in sorted(registry.ADAPTERS.items())}

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical(id="main"):
            with Horizontal(id='profile-bar'):
                yield Static('Profile', id='profile-label', markup=False)
                yield Select([(name, name) for name in self.profiles], value=self.profile if self.profile else Select.NULL,
                             prompt='Choose profile' if self.profiles else 'No profiles — create one with N', allow_blank=True, id='profile-select')
                yield Button('Delete profile', id='delete-profile', variant='error', disabled=not bool(self.profile))
            yield Static("Connecting to Warden daemon...", id="summary")
            yield Static("Target: not set | Selected: 0", id="selection")
            with Horizontal(id="controls"):
                yield Button("Target (T)", id="set-target")
                yield Button("Launch (R)", id="launch-selected", variant="success", disabled=True)
                yield Button("Clear (X)", id="clear-selection")
                yield Button("Help (F1)", id="show-help")
                yield Button('Profile (P)', id='switch-profile')
                yield Button('New (N)', id='new-workspace')
                yield Button('Tools (F4)', id='custom-tools')
                yield Button('Presets', id='presets')
            with Horizontal(id="workspace"):
                with Vertical(id="roster-pane"):
                    yield Static("Tools — arrows + Space to select", id="roster-title", markup=False)
                    yield DataTable(id="roster", cursor_type="row", zebra_stripes=True)
                with Vertical(id="activity-pane"), TabbedContent(id='activity-tabs'):
                    with TabPane('Processes', id='process-tab'):
                        with Horizontal(id='process-controls'):
                            yield Static('Jobs — active first; PID retained after exit', id='jobs-title', markup=False)
                            yield Button('Stop selected (K)', id='stop-job', variant='error', disabled=True)
                        yield DataTable(id='jobs', cursor_type='row')
                    with TabPane('Candidates', id='candidate-tab'):
                        yield Static('All candidates', id='candidate-title', markup=False)
                        yield DataTable(id='candidates', cursor_type='row')
                        with Horizontal(id='candidate-controls'):
                            yield Button('Filter (C)', id='cycle-candidates')
                            yield Button('Previous', id='candidate-prev', disabled=True)
                            yield Button('Next', id='candidate-next', disabled=True)
                            yield Button('All jobs', id='clear-job')
                            yield Button('Export view', id='export-candidates')
                    with TabPane('Job output', id='job-tab'):
                        with VerticalScroll(id='job-metadata'):
                            yield Static('Select a process row to inspect its output.', id='job-detail', markup=False)
                        yield Button('Stop this job (K)', id='stop-detail-job', variant='error', disabled=True)
                        yield RichLog(id='job-output', markup=False, wrap=True, max_lines=1000)
                    with TabPane('Watches', id='watch-tab'):
                        yield Static('W: schedule the roster tool. First run sets a baseline; later runs show added/removed assets.', markup=False)
                        yield DataTable(id='monitors', cursor_type='row')
                        yield Button('Stop selected watch', id='stop-watch')
                    with TabPane('Workspaces', id='workspace-tab'):
                        yield DataTable(id='workspaces', cursor_type='row')
                        yield Static('Managed daemons have separate scope/state. External sockets can be switched to, never stopped here.', id='workspace-detail', markup=False)
                        with Horizontal(id='workspace-controls'):
                            yield Button('Switch', id='workspace-switch-to')
                            yield Button('Start', id='workspace-start')
                            yield Button('Stop', id='workspace-stop')
                            yield Button('Cancel start', id='workspace-cancel-start')
                    with TabPane('v32', id='coverage-tab'):
                        yield Static('v32 coverage — partial evidence', id='coverage-title', markup=False)
                        yield DataTable(id='coverage')
                    with TabPane('Events', id='event-tab'):
                        yield RichLog(id="events", highlight=True, markup=False, wrap=True, max_lines=2000)
            yield Input(placeholder="Type help, or run TOOL TARGET [rate=N] [wordlist=PATH]", id="command")
        yield Footer()

    async def on_mount(self):
        # Restore persistent target folders interrupted by a reboot, then
        # correct any remaining record that claims a daemon that is gone.
        restore_targets = getattr(self.workspace_manager, 'restore_targets', None)
        if restore_targets is not None:
            try:
                restored = await restore_targets(120)
            except (OSError, ValueError) as exc:
                self._log(f'Target workspaces could not be restored: {exc}', show=True)
            else:
                for item in restored:
                    if item.get('state') == 'failed':
                        self._log(f"Target workspace {item['name']} was not restored: "
                                  f"{item.get('error', '')}", show=True)
        await self.workspace_manager.reconcile()
        roster = self.query_one("#roster", DataTable)
        for key, title in (("tool", "Tool"), ("category", "Category"), ("state", "State"), ("count", "Last-candidates")):
            roster.add_column(title, key=key)
        for name, row in self.roster.items():
            roster.add_row("[ ] " + name, row["category"], "blocked" if row["blocked_reason"] else "unknown", "—", key=name)
        self._columns('jobs', [('Tool', 14), ('Job ID', 13), ('PID', 9), ('Workspace', 14),
                               ('State', 11), ('Progress', 15), ('Cand', 5)])
        self._columns('coverage', [(title, None) for title in ('#', 'Category', 'Severity', 'State', 'Title')])
        self._columns('candidates', [('#', 7), ('Kind', 17), ('Value', None)])
        self._columns('monitors', [('Tool', 14), ('Target', 22), ('State', 9), ('Last diff', 17)])
        self._columns('workspaces', [('Name', 18), ('State', 12), ('Owner', 9), ('Daemon PID', 10),
                                    ('Run/Queue', 10), ('Jobs/Cand', 12)])
        self.query_one('#activity-tabs', TabbedContent).hide_tab('coverage-tab')
        self.query_one('#coverage').display = False
        self.query_one('#coverage-title').display = False
        command = self.query_one("#command", Input)
        command.border_title = "Command — Enter submits | F1 help | Tab to tools"
        command.focus()
        self._log("No tools selected. Choose tools and a target before launching. " + KEY_HELP)
        for category in sorted({row["category"] for row in self.roster.values()}):
            self._log(category + ": " + ", ".join(name for name, row in self.roster.items() if row["category"] == category))
        self._update_selection()
        self._resize_layout()
        await self.refresh_view()
        self._refresh_timer = self.set_interval(1.0, self.refresh_view)
        self._probe_workspaces()
        self._workspace_timer = self.set_interval(5, self._probe_workspaces)

    def on_unmount(self):
        if self._refresh_timer is not None:
            self._refresh_timer.stop()
        if self._refresh_task is not None:
            self._refresh_task.cancel()
        if self._workspace_timer is not None:
            self._workspace_timer.stop()
        if self._workspace_probe is not None:
            self._workspace_probe.cancel()
        if self._workspace_worker is not None:
            self._workspace_worker.cancel()

    def on_resize(self, event: Resize):
        self._resize_layout(event.size.width, event.size.height)

    def _resize_layout(self, width: int | None = None, height: int | None = None):
        try:
            main = self.screen_stack[0].query_one("#main", Vertical)
        except (NoMatches, IndexError):
            return
        main.set_class((self.size.width if width is None else width) < 200, "compact")
        main.set_class((self.size.height if height is None else height) < 32, 'short')

    async def action_refresh_view(self):
        # F5 means "show me the daemon now": a coalesced call would repaint the
        # snapshot of a poll that started before the keypress.
        await self.refresh_view(force=True)

    async def refresh_view(self, force=False):
        """Poll the daemon and repaint the panels.

        Without ``force`` a call coalesces into a refresh already in flight for
        this epoch and then returns without a pass of its own, so the painted
        state can predate the call. Callers that need a read beginning after the
        call - every mutation path, and F5 - pass ``force=True``, which cancels
        the in-flight pass before starting its own.
        """
        if not self.is_running or not self.is_mounted:
            return
        if not self.profile:
            self.query_one('#summary', Static).update('No profiles. Create a workspace with N. Removed external connections can be restored with tui --restore-profiles.')
            self._connected = False
            return
        epoch = self._epoch
        if self._refreshing == epoch:
            if not force:
                return
            pending = self._refresh_task
            if pending is not None and pending is not asyncio.current_task():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            if epoch != self._epoch or not self.is_mounted or not self.is_running:
                return
        self._refreshing = epoch
        task = asyncio.create_task(self._refresh_view(epoch, self.socket))
        self._refresh_task = task
        try:
            await task
        except asyncio.CancelledError:
            pass  # Profile/filter changes cancel only the read-only poll.
        except NoMatches:
            if self.is_running:
                raise
        finally:
            if self._refresh_task is task:
                self._refresh_task = None
                self._refreshing = None

    async def _refresh_view(self, epoch: int, socket: Path):
        if not self.is_mounted or not self.is_running:
            return
        try:
            polls = [asyncio.create_task(self._rpc(socket, data)) for data in (
                {'cmd': 'status'}, {'cmd': 'jobs', 'limit': 500, 'active_first': True},
                {'cmd': 'events', 'limit': 500, 'after': self.last_seq}, {'cmd': 'monitors'})]
            try:
                status, jobs, events, monitors = await asyncio.gather(*polls)
                # A response from the previous workspace must never mutate this
                # one's view state, even if it arrives after the switch.
                if epoch != self._epoch:
                    return
                if isinstance(events, dict):
                    payload = events
                    collected = list(payload.get('events') or [])
                    for _ in range(3):
                        if not payload.get('has_more'):
                            break
                        payload = await self._rpc(socket, {'cmd': 'events', 'limit': 500,
                                                          'after': payload['next_after']})
                        if epoch != self._epoch:
                            return
                        collected.extend(payload.get('events') or [])
                    events = {**payload, 'events': collected}
                # The daemon pages from the cursor and reports its backlog, so a
                # burst is walked forward instead of losing its first page.
                if isinstance(events, dict):
                    payload = events
                    events = payload.get("events") or []
                    self._event_backlog = bool(payload.get("has_more"))
                    evicted = int(payload.get("evicted") or 0)
                    if evicted > self._events_evicted:
                        self._events_evicted = evicted
                        self._pending_eviction_note = evicted
            finally:
                for poll in polls:
                    if not poll.done():
                        poll.cancel()
                await asyncio.gather(*polls, return_exceptions=True)
        except (OSError, ConnectionError, RuntimeError) as exc:
            if epoch != self._epoch:
                return
            self._connected = False
            self._update_stop_controls()
            try:
                self.query_one("#summary", Static).update(Text(
                    f"Daemon unavailable ({self.profile}): {exc}\nSocket: {socket}"))
                self.query_one('#jobs-title', Static).update('Last process snapshot — daemon unavailable')
                self._render_roster()
            except NoMatches:
                pass
            return
        if epoch != self._epoch or not self.is_mounted or not self.is_running:
            return
        info = status
        self._native_mode = bool(info.get('native_mode'))
        if (info.get('capabilities', {}).get('prepare_run') and
                not info.get('capabilities', {}).get('job_process_identity') and
                not getattr(self, '_pid_warning', False)):
            self._pid_warning = True
            self._log('This daemon predates PID tracking. Save its current session and restart it to load process IDs.')
        self._can_prepare = bool(info.get('capabilities', {}).get('prepare_run'))
        self._can_pipeline = bool(info.get('capabilities', {}).get('pipelines'))
        self._schema_mismatch = False
        if self._can_prepare:
            from .planning import schema_id

            self._schema_mismatch = info.get('protocol', {}).get('tool_schema') != schema_id()
        self._rate_cap = info.get('rate_cap')
        self._daemon_closing = info.get('closing', False)
        self._connected = True
        self._instance_id = info.get('instance_id')
        self._latest_jobs = jobs
        self._history_truncated = info["jobs"] > len(self._latest_jobs)
        # IPC can complete after the screen has begun unmounting. Resolve all
        # widgets after the final await and leave quietly if they are gone.
        try:
            summary = self.query_one("#summary", Static)
            log = self.query_one("#events", RichLog)
        except NoMatches:
            return
        self._render_roster()
        self.query_one('#jobs-title', Static).update(
            f'{self.profile}: {len(jobs)}/{info["jobs"]} jobs · active first · PID retained after exit')
        rows = []
        from .traffic import progress_text

        for job in jobs:
            progress = progress_text(job)
            pid = job.get('pid') or job.get('last_pid')
            rows.append((job['id'], [job['tool'], job['id'], str(pid) if pid else '—', self.profile,
                                     job['state'], progress, str(job['candidates'])]))
        self._sync_table('jobs', rows)
        self._update_stop_controls()
        self._sync_table('monitors', [(m['id'], [m['tool'], m['target'], m['state'],
                         self._monitor_diff(m.get('last_diff'))]) for m in monitors])
        if self._pending_eviction_note:
            log.write(f"Event buffer evicted {self._pending_eviction_note} older events")
            self._pending_eviction_note = 0
        fresh_events = [event for event in events if event["seq"] > self.last_seq]
        if fresh_events and fresh_events[0]["seq"] > self.last_seq + 1:
            missed = fresh_events[0]["seq"] - self.last_seq - 1
            log.write(f"Event view skipped {missed} earlier events; query the daemon for recent history")
        for event in fresh_events:
            self._job_events.append(event)
            detail = event.get("line") or event.get("reason") or event.get("message") or ""
            if event['kind'] == 'monitor_diff' and event.get('added_count'):
                if self.query_one('#activity-tabs', TabbedContent).active != 'event-tab':
                    self._new_asset_count += event['added_count']
                log.write(Text(f"NEW ASSETS ({event['added_count']}): " +
                               ', '.join(event.get('added', [])[:20]), style='bold yellow'))
            else:
                log.write(f"{event['kind']} {event.get('job', '')} {str(detail)[:400]}")
            self.last_seq = event["seq"]
        summary.update(Text(
            f"Daemon: {self.profile}  New assets: {self._new_asset_count}  Execution: {'native' if self._native_mode else 'metered'}  Scope filter: {'on' if info.get('scope_enforced', True) else 'off'}  "
            f"Jobs: {info['jobs']}  Scheduler: {'closed — save/stop only' if self._daemon_closing else 'paused' if info['paused'] else 'running'}  "
            f"Candidates: {info['candidates']}  Dropped: {info['dropped']}\n"
            f"Declared rate reserved: {info['reserved_rate']}/{info['rate_cap']}  "
            f"Host cap: {info['host_rate_cap']}  "
            f"Scope warnings: {len(info['scope_warnings'])}  Runs: {info['runs']}  "
            f"Monitors: {info['monitors']}  Notify: {'on' if info['notifications']['enabled'] else 'off'}"))
        await self._refresh_candidates(epoch, socket)
        if epoch != self._epoch or not self.is_running:
            return
        if self.show_coverage:
            try:
                target = self.coverage_target
                coverage = await self._rpc(socket, {'cmd': 'coverage', 'target': target})
                if self.is_running and epoch == self._epoch and self.show_coverage and target == self.coverage_target:
                    self._sync_table('coverage', [(str(r['number']), [str(r['number']), r['label'], r['severity'],
                                         r.get('status', 'not-run'), r['title']]) for r in coverage['categories']])
                    self.query_one('#coverage-title', Static).update(Text(
                        f"v32 — {target or 'all targets'}; automatic marks are partial evidence"))
            except (OSError, ConnectionError, RuntimeError) as exc:
                if epoch == self._epoch:
                    self._log(f'Coverage unavailable: {exc}')
        await self._refresh_job_detail(epoch, socket)

    @staticmethod
    async def _rpc(socket: Path, data: dict):
        if socket is None:
            raise ConnectionError('No profile selected. Create a workspace with N.')
        response = await request(socket, data)
        if not response.get('ok'):
            raise RuntimeError(response.get('error', 'daemon error'))
        return response['result']

    def _columns(self, identity: str, columns: list[tuple[str, int | None]]):
        table = self.query_one('#' + identity, DataTable)
        self._table_cols[identity] = [table.add_column(title, key=str(index), width=width)
                                      for index, (title, width) in enumerate(columns)]
        self._table_rows[identity] = set()

    def _sync_table(self, identity: str, rows: list[tuple[str, list[str]]]):
        table = self.query_one('#' + identity, DataTable)
        known = self._table_rows[identity]
        cursor = table.cursor_coordinate
        cursor_key = table.coordinate_to_cell_key(cursor).row_key if table.row_count else None
        seen = set()
        for key, values in rows:
            seen.add(key)
            cells = [Text(value) for value in values]
            if key in known:
                for column, value in zip(self._table_cols[identity], cells, strict=True):
                    if table.get_cell(key, column) != value:
                        table.update_cell(key, column, value)
            else:
                table.add_row(*cells, key=key)
        for key in known - seen:
            table.remove_row(key)
        if identity == 'jobs' and rows:
            rank = {key: index for index, (key, _values) in enumerate(rows)}
            table.sort(self._table_cols[identity][1], key=lambda value: rank[value.plain])
        if cursor_key is not None and cursor_key.value in seen:
            table.move_cursor(row=table.get_row_index(cursor_key), column=cursor.column, scroll=False)
        self._table_rows[identity] = seen

    @staticmethod
    def _monitor_diff(diff):
        return ('no diff yet' if diff is None else
                f"+{diff['added']} -{diff['removed']}" + (' partial' if diff.get('incomplete') else ''))

    def _candidate_options(self):
        return {'kind': self.cand_filter if self.cand_filter in {'endpoint', 'finding_candidate'} else None,
                'params_only': self.cand_filter == 'params', 'job': self.focus_job,
                **({'run': self._candidate_run} if self._candidate_run else {})}

    async def _refresh_candidates(self, epoch: int, socket: Path):
        filters, offset = self._candidate_options(), self.cand_offset
        try:
            result = await self._rpc(socket, {'cmd': 'candidates', 'limit': 200, 'offset': offset, **filters})
            if not self.is_running or epoch != self._epoch or filters != self._candidate_options() or offset != self.cand_offset:
                return
            active_filters = {key: value for key, value in filters.items()
                              if value is not None and value is not False}
            if active_filters and any(result.get('filters', {}).get(key) != value
                                     for key, value in active_filters.items()):
                raise RuntimeError('daemon does not support candidate filters; save state and restart the updated daemon')
            self._sync_table('candidates', [(str(r['index']), [str(r['index']), r['kind'], r['value']]) for r in result['rows']])
            self._cand_next = result['next_offset']
            label = {None: 'All', 'endpoint': 'Endpoints', 'params': 'URLs with params', 'finding_candidate': 'Finding candidates'}[self.cand_filter]
            self.query_one('#candidate-title', Static).update(Text(
                f"{label} | {result['total']} results | offset {offset} | job: {self.focus_job or 'all'} | run: {self._candidate_run or 'all'}"))
            self.query_one('#candidate-prev', Button).disabled = not self._cand_previous
            self.query_one('#candidate-next', Button).disabled = not result['has_more']
        except (OSError, ConnectionError, RuntimeError) as exc:
            if self.is_running and epoch == self._epoch:
                self._sync_table('candidates', [])
                self.query_one('#candidate-title', Static).update(Text(f'Results unavailable: {exc}'))
                self.query_one('#candidate-prev', Button).disabled = True
                self.query_one('#candidate-next', Button).disabled = True

    async def _refresh_job_detail(self, epoch: int, socket: Path):
        identity = self.focus_job
        if not identity:
            return
        try:
            job = await self._rpc(socket, {'cmd': 'why', 'job': identity})
            if not self.is_running or epoch != self._epoch or identity != self.focus_job:
                return
            elapsed = int((job['ended'] or time.time()) - job['started']) if job['started'] else 0
            self.query_one('#job-detail', Static).update(Text(
                f"Workspace: {self.profile} | Job ID: {job['id']} | {job['tool']} | {job['target']}\n"
                f"PID: {job.get('pid') or 'none'} | Last PID: {job.get('last_pid') or 'none'} | Child PIDs: {job.get('child_pids', [])}\n"
                f"State: {job['state']} | Auth profile: {job['profile']} | Elapsed: {elapsed}s\n"
                f"Candidates: {job['candidates']} | Dropped: {job['dropped']} | Attempts: {job['attempts']}\n"
                f"Lines: {job['lines']} | HTTP requests: {job.get('traffic', {}).get('http_requests') if job.get('traffic', {}).get('http_requests_measured') else 'not measured'} | Reason: {job['reason']}\n"
                f"Requests held by optional scope/transport checks: {job.get('requests_held', 0)}\n"
                f"Traffic: {job.get('traffic', {}).get('mode', job.get('proxy_route', 'unknown'))} | Native limits: {job.get('traffic', {}).get('limits', {})}\n"
                f"{job.get('traffic', {}).get('note', '')}\n" +
                (f"Captured tool report: {job['report']['bytes']} bytes. CLI: tool-output {identity} --export PATH\n" if job.get('report') else '') +
                "Recent retained output below; candidate tab is filtered to this job. Use All jobs to clear."))
            version = (identity, tuple(job.get('stderr', [])), tuple(e['seq'] for e in self._job_events if e.get('job') == identity))
            if version != self._detail_version:
                self._render_job_output(job.get('stderr', []))
                self._detail_version = version
        except (OSError, ConnectionError, RuntimeError) as exc:
            if self.is_running and epoch == self._epoch and identity == self.focus_job:
                self.query_one('#job-detail', Static).update(Text(f'Job detail unavailable: {exc}'))

    def _render_job_output(self, stderr=None):
        if not self.focus_job:
            return
        log = self.query_one('#job-output', RichLog)
        context = (self._epoch, self.focus_job)
        if self._output_job != context:
            log.clear()
            self._output_job = context
            self._output_seq = 0
            self._output_stderr = ()
        follow = log.is_vertical_scroll_end
        changed = False
        for event in self._job_events:
            if event.get('job') == self.focus_job and event['seq'] > self._output_seq:
                detail = event.get('line') or event.get('reason') or event.get('message') or ''
                log.write(f"{event['kind']}: {detail}", scroll_end=False)
                self._output_seq = event['seq']
                changed = True
        if stderr is not None:
            current = tuple(stderr)
            extra = current[len(self._output_stderr):] if current[:len(self._output_stderr)] == self._output_stderr else current
            for line in extra:
                log.write('stderr: ' + line, scroll_end=False)
                changed = True
            self._output_stderr = current
        if follow and changed:
            self.call_after_refresh(lambda: log.scroll_end(animate=False)
                                    if (self._epoch, self.focus_job) == context else None)

    def _log(self, value: str, *, show: bool = False):
        try:
            self.query_one("#events", RichLog).write(value)
            if show:
                self.query_one('#activity-tabs', TabbedContent).active = 'event-tab'
        except NoMatches:
            pass

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated):
        if event.pane.id == 'event-tab':
            self._new_asset_count = 0

    def _kick_refresh(self):
        if self._refresh_task is not None:
            self._refresh_task.cancel()
        self._refreshing = None
        self.run_worker(self.refresh_view(), group='view-refresh', exit_on_error=False)

    def _reset_candidate_page(self):
        self.cand_offset = 0
        self._cand_previous.clear()
        self._cand_next = 0
        if self.is_mounted:
            self._sync_table('candidates', [])
            self.query_one('#candidate-title', Static).update('Loading filtered candidates...')
            self.query_one('#candidate-prev', Button).disabled = True
            self.query_one('#candidate-next', Button).disabled = True

    def action_cycle_candidates(self):
        order = [None, 'endpoint', 'params', 'finding_candidate']
        self.cand_filter = order[(order.index(self.cand_filter) + 1) % len(order)]
        self._reset_candidate_page()
        self.query_one('#activity-tabs', TabbedContent).active = 'candidate-tab'
        self._kick_refresh()

    def action_toggle_coverage(self):
        self.show_coverage = not self.show_coverage
        tabs = self.query_one('#activity-tabs', TabbedContent)
        for identity in ('#coverage', '#coverage-title'):
            self.query_one(identity).display = self.show_coverage
        if self.show_coverage:
            tabs.show_tab('coverage-tab')
            tabs.active = 'coverage-tab'
        else:
            if tabs.active == 'coverage-tab':
                tabs.active = 'process-tab'
            tabs.hide_tab('coverage-tab')
        self._kick_refresh()

    def action_clear_job(self):
        self.focus_job = None
        self._candidate_run = None
        self._detail_version = None
        self.query_one('#job-output', RichLog).clear()
        self.query_one('#job-detail', Static).update('Select a process row to inspect its output.')
        self._reset_candidate_page()
        self._kick_refresh()

    def action_candidate_next(self):
        if not self.query_one('#candidate-next', Button).disabled:
            self._cand_previous.append(self.cand_offset)
            self.cand_offset = self._cand_next
            self.query_one('#candidate-prev', Button).disabled = True
            self.query_one('#candidate-next', Button).disabled = True
            self._kick_refresh()

    def action_candidate_previous(self):
        if self._cand_previous:
            self.cand_offset = self._cand_previous.pop()
            self.query_one('#candidate-prev', Button).disabled = True
            self.query_one('#candidate-next', Button).disabled = True
            self._kick_refresh()

    def action_export_candidates(self):
        if not self._connected:
            self._log('Connect to a daemon before exporting candidates.', show=True)
            return
        filters, socket, epoch = self._candidate_options(), self.socket, self._epoch
        description = f"Filter: {self.cand_filter or 'all'} | Job: {self.focus_job or 'all'}"
        self.push_screen(ExportDialog(description), lambda choice: self._export_confirmed(
            choice, filters, socket, epoch))

    def _export_confirmed(self, choice, filters, socket, epoch):
        if choice is not None and epoch == self._epoch:
            path, fmt = choice
            self._send_control({'cmd': 'export', 'path': path, 'format': fmt, **filters}, socket, epoch)

    def on_data_table_row_selected(self, event: DataTable.RowSelected):
        if event.data_table.id == 'workspaces':
            self._switch_to_profile(str(event.row_key.value))
            return
        if event.data_table.id == 'jobs':
            self.focus_job = str(event.row_key.value)
            self._candidate_run = None
            self._detail_version = None
            self._reset_candidate_page()
            self._render_job_output()
            self.query_one('#activity-tabs', TabbedContent).active = 'job-tab'
            self._kick_refresh()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted):
        if event.data_table.id == 'jobs':
            self._update_stop_controls()
            return
        if event.data_table.id != 'workspaces':
            return
        name = str(event.row_key.value)
        try:
            record = next((row for row in self.workspace_manager.records().values()
                           if Path(row['socket']) == self.profiles.get(name)), None)
            message = (f"{name}: {record['state']} | Log: {record['log']} | {record['error']}" if record else
                       f'{name}: external socket {self.profiles.get(name)}; lifecycle managed by the operator')
            self.query_one('#workspace-detail', Static).update(Text(message))
        except (OSError, ValueError, NoMatches):
            pass

    def action_watch_tool(self):
        if self._watch_pending or not self._connected or self._daemon_closing or not self.target:
            self._log('Set a target and connect to a daemon before starting a watch.', show=True)
            return
        table = self.query_one('#roster', DataTable)
        name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        if not self._native_mode and name not in MONITOR_TOOLS:
            self._log(f'{name} is not supported by this older daemon’s monitor interface.', show=True)
            return
        target = self._target_for_tool(name, self.target)
        socket, epoch = self.socket, self._epoch
        self._watch_pending = True
        self.push_screen(WatchDialog(name, target), lambda interval: self._watch_confirmed(
            name, target, interval, socket, epoch))

    def _watch_confirmed(self, tool, target, interval, socket, epoch):
        self._watch_pending = False
        if interval is not None and epoch == self._epoch:
            self._send_control({'cmd': 'monitor-start', 'tool': tool, 'target': target,
                                'interval': interval, 'options': dict(self.selected_options.get(tool, {}))}, socket, epoch)
            self.query_one('#activity-tabs', TabbedContent).active = 'watch-tab'

    def action_stop_watch(self):
        table = self.query_one('#monitors', DataTable)
        if not table.row_count or not self._connected:
            self._log('Choose a watch in a connected profile first.')
            return
        identity = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        self._send_control({'cmd': 'monitor-stop', 'monitor': identity}, self.socket, self._epoch)

    def _send_control(self, data, socket, epoch):
        self._mutations += 1
        self._update_selection()
        self._control_request(data, socket, epoch)

    def _stop_job_choice(self):
        tabs = self.query_one('#activity-tabs', TabbedContent)
        if tabs.active == 'job-tab':
            return self.focus_job
        table = self.query_one('#jobs', DataTable)
        return str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value) if table.row_count else None

    def _update_stop_controls(self):
        if not self.is_mounted:
            return
        table = self.query_one('#jobs', DataTable)
        row_id = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value) if table.row_count else None
        for button, identity in (('#stop-job', row_id), ('#stop-detail-job', self.focus_job)):
            job = next((row for row in self._latest_jobs if row['id'] == identity), None)
            self.query_one(button, Button).disabled = (not self._connected or self._mutations > 0 or
                job is None or job['state'] not in {'running', 'queued'})

    def action_stop_selected_job(self):
        identity = self._stop_job_choice()
        job = next((row for row in self._latest_jobs if row['id'] == identity), None)
        if not self._connected or self._mutations or not job or job['state'] not in {'running', 'queued'}:
            return
        payload = {'cmd': 'kill', 'job': identity}
        if getattr(self, '_instance_id', None):
            payload['expected_instance'] = self._instance_id
        self._log(f'Stopping {job["tool"]} · job {identity} · workspace {self.profile}')
        self._send_control(payload, self.socket, self._epoch)
        self._update_stop_controls()

    @work(group='monitor-controls', exit_on_error=False)
    async def _control_request(self, data, socket, epoch):
        try:
            result = await self._rpc(socket, data)
            if epoch == self._epoch:
                self._log(f"{data['cmd']}: {result}", show=data['cmd'] == 'export')
        except (OSError, ConnectionError, RuntimeError) as exc:
            if epoch == self._epoch:
                self._log(f"{data['cmd']} failed: {exc}", show=True)
        finally:
            self._mutations -= 1
            if self.is_mounted:
                self._update_selection()
        if epoch == self._epoch:
            await self.refresh_view(force=True)

    def action_switch_profile(self):
        if self._launching or self._mutations or self._watch_pending or self._workspace_busy:
            self._log('Wait for the current submission before switching daemon profiles.')
            return
        names = list(self.profiles)
        if not names:
            self._log('No profiles configured. Create one with New (N).', show=True)
            return
        if len(names) == 1:
            self._log('Only one workspace configured. Use New (N) to create another, or tui --profiles FILE for existing sockets.', show=True)
            return
        self._switch_to_profile(names[(names.index(self.profile) + 1) % len(names)])

    def _sync_profile_picker(self):
        if not self.is_mounted:
            return
        picker = self.query_one('#profile-select', Select)
        with picker.prevent(Select.Changed):
            picker.prompt = 'Choose profile' if self.profiles else 'No profiles — create one with N'
            picker.set_options([(name, name) for name in self.profiles])
            picker.value = self.profile if self.profile else Select.NULL

    def on_select_changed(self, event: Select.Changed):
        if event.select.id != 'profile-select':
            return
        if event.value is Select.NULL:
            self._sync_profile_picker()
        elif event.value != self.profile:
            if self._workspace_busy or self._launching or self._mutations or self._watch_pending:
                self._sync_profile_picker()
                return
            self._switch_to_profile(event.value)

    def action_delete_profile(self):
        if not self.profile or self._workspace_busy or self._launching or self._mutations or self._watch_pending:
            return
        self._workspace_busy = True
        self._update_selection()
        self._inspect_profile_delete(self.profile, self.socket)

    @work(group='profile-delete-inspection', exit_on_error=False)
    async def _inspect_profile_delete(self, profile, socket):
        try:
            name = self._managed_name(profile)
            revision, info = None, {}
            if name:
                details = await self.workspace_manager.status(name)
                if self.workspace_manager._owned(details['record']) is not None and details['status'] is None:
                    raise ValueError('Managed daemon status is unavailable. No process was stopped.')
                revision = self.workspace_manager.revision(details['record'])
                info = details['status'] or {}
            self.push_screen(DeleteProfileDialog(profile, bool(name), info),
                lambda choice: self._profile_delete_confirmed(profile, socket, name, revision, choice))
        except (OSError, ValueError, RuntimeError) as error:
            self._log(f'Profile retained: {error}', show=True)
        finally:
            self._workspace_busy = False
            self._update_selection()

    def _profile_delete_confirmed(self, profile, socket, managed, revision, choice):
        if choice is None or self.profiles.get(profile) != socket or self._workspace_busy:
            return
        self._workspace_busy = True
        self._update_selection()
        self._delete_profile(profile, socket, managed, revision, choice)

    @work(group='profile-delete', exit_on_error=False)
    async def _delete_profile(self, profile, socket, managed, revision, choice):
        from .tui_profiles import hide_profile

        try:
            result = {'removed_shortcut': True, 'daemon_retained': True}
            await asyncio.to_thread(hide_profile, socket)
            try:
                if managed:
                    save, discard = choice
                    result = await self.workspace_manager.delete(managed, expected_revision=revision,
                        save_path=save, discard=discard)
            except BaseException:
                try:
                    await asyncio.to_thread(hide_profile, socket, False)
                except (OSError, ValueError):
                    pass
                raise
            if self.profiles.get(profile) == socket:
                self.profiles.pop(profile)
                if self.profile == profile:
                    self._switch_to_profile(next(iter(self.profiles), ''))
                else:
                    self._sync_profile_picker()
            self._log(f'Deleted profile {profile}: {result}', show=True)
        except (OSError, ValueError, RuntimeError) as error:
            self._log(f'Profile retained: {error}', show=True)
        finally:
            self._workspace_busy = False
            self._update_selection()
            self._probe_workspaces()

    def _switch_to_profile(self, name):
        if self._launching or self._mutations or self._watch_pending:
            self._log('Wait for the pending submission before switching workspaces.')
            return
        if name and name not in self.profiles:
            return
        self.profile = name
        self.socket = self.profiles.get(name)
        self._sync_profile_picker()
        self._epoch += 1
        self._instance_id = None
        self._pid_warning = False
        self.last_seq = 0
        self._events_evicted = 0
        self._event_backlog = False
        self._pending_eviction_note = 0
        self._can_prepare = False
        self._can_pipeline = False
        self.selected.clear()
        self.selected_options.clear()
        self.native_drafts.clear()
        self._rate_cap = None
        self._native_mode = False
        self.target = ''
        self.focus_job = None
        self.coverage_target = None
        self.cand_filter = None
        self._candidate_run = None
        self._reset_candidate_page()
        self._detail_version = None
        self._job_events.clear()
        self._new_asset_count = 0
        self._latest_jobs = []
        self._history_truncated = False
        self._connected = False
        self._daemon_closing = False
        if self.show_coverage:
            self.action_toggle_coverage()
        self.query_one('#activity-tabs', TabbedContent).active = 'process-tab'
        for identity in self._table_rows:
            if identity == 'workspaces':
                continue
            self.query_one('#' + identity, DataTable).clear()
            self._table_rows[identity].clear()
        self.query_one('#events', RichLog).clear()
        self.query_one('#job-output', RichLog).clear()
        self.query_one('#job-detail', Static).update('Select a process row to inspect its output.')
        self.query_one('#candidate-title', Static).update('Connecting to daemon profile...')
        self.query_one('#summary', Static).update(Text(f'Connecting to daemon profile {self.profile}: {self.socket}'))
        self._render_roster()
        self._update_stop_controls()
        self._kick_refresh()

    def _workspace_choice(self):
        table = self.query_one('#workspaces', DataTable)
        return str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value) if table.row_count else None

    def _managed_name(self, profile):
        socket = self.profiles.get(profile)
        try:
            return next((name for name, record in self.workspace_manager.records().items()
                         if Path(record['socket']) == socket), None)
        except (OSError, ValueError) as exc:
            self._log(f'Workspace registry unavailable: {exc}', show=True)
            return None

    def _probe_workspaces(self):
        if self._workspace_probe is None or self._workspace_probe.done():
            self._workspace_probe = asyncio.create_task(self._refresh_workspaces())

    async def _refresh_workspaces(self):
        try:
            records = await asyncio.to_thread(self.workspace_manager.records)
            added = False
            for name, record in records.items():
                path = Path(record['socket'])
                if name not in self.profiles and path not in self.profiles.values():
                    self.profiles[name] = path
                    added = True
            snapshot = list(self.profiles.items())
            gate = asyncio.Semaphore(4)

            async def probe(name, socket):
                managed = next((record for record in records.values() if Path(record['socket']) == socket), None)
                state, counts, pid, running = 'offline', '—', '—', '—'
                async with gate:
                    try:
                        async with asyncio.timeout(1):
                            reply = await request(socket, {'cmd': 'status'})
                        if reply.get('ok'):
                            info = reply['result']
                            state = 'closed' if info.get('closing') else 'running'
                            counts = f"{info.get('jobs', 0)}/{info.get('candidates', 0)}"
                            pid = str(info.get('daemon_pid') or (managed.get('pid') if managed else None) or '—')
                            running = f"{info.get('running_jobs', 0)}/{info.get('queued_jobs', '?')}"
                            if managed and info.get('workspace_id') != managed.get('identity'):
                                state, counts, pid, running = 'mismatch', '—', '—', '—'
                    except (OSError, ConnectionError, TimeoutError, ValueError):
                        if managed:
                            state = (managed.get('state', 'stopped') if self.workspace_manager._owned(managed)
                                     else 'failed' if managed['state'] == 'failed' else 'stopped')
                return name, [name + (' *' if name == self.profile else ''), state,
                              'managed' if managed else 'external', pid, running, counts]

            rows = await asyncio.gather(*(probe(name, socket) for name, socket in snapshot))
            if self.is_mounted and self.is_running:
                if added:
                    self._sync_profile_picker()
                self._sync_table('workspaces', rows)
        except (OSError, ValueError) as exc:
            if self.is_mounted:
                self._log(f'Workspace registry unavailable: {exc}')

    def action_new_workspace(self):
        if self._workspace_busy:
            self._log('Wait for the pending workspace operation, or cancel its startup.', show=True)
            return
        epoch = self._epoch
        self.push_screen(NewWorkspaceDialog(), lambda choice: self._new_workspace_confirmed(choice, epoch))

    def _new_workspace_confirmed(self, choice, epoch):
        if choice is None or self._workspace_busy:
            return
        if choice['name'] in self.profiles:
            self._log('That workspace name already exists. Use Start for a stopped managed workspace.', show=True)
            return
        self._workspace_busy = self._workspace_starting = True
        self._workspace_worker = self._start_workspace(choice['name'], choice, epoch)

    def action_workspace_switch(self):
        name = self._workspace_choice()
        if name is not None:
            self._switch_to_profile(name)

    def action_workspace_start(self):
        profile = self._workspace_choice()
        if self._workspace_busy or profile is None:
            return
        name = self._managed_name(profile)
        if name is None:
            self._log('Only Warden-managed workspaces can be started here. External profiles remain operator-managed.', show=True)
            return
        self._workspace_busy = self._workspace_starting = True
        self._workspace_worker = self._start_workspace(name, None, self._epoch)

    def action_cancel_workspace_start(self):
        if self._workspace_busy and getattr(self, '_workspace_starting', False) and self._workspace_worker is not None:
            self._workspace_worker.cancel()

    @work(group='workspace-lifecycle', exit_on_error=False)
    async def _start_workspace(self, name, choice, epoch):
        try:
            self._log(f'Starting workspace {name}; waiting for ready status. No scans submitted. '
                      f'Log: {self.workspace_manager._directory(name) / "daemon.log"}')
            if choice is None:
                record = await self.workspace_manager.start(name)
            else:
                record = await self.workspace_manager.create(name, choice['scope_lines'], choice['authorized'],
                    choice['auto_setup'], limits=choice.get('limits'), enforce_scope=choice.get('enforce_scope', False))
            path = Path(record['socket'])
            profile = next((key for key, value in self.profiles.items() if value == path), name)
            self.profiles[profile] = path
            self._sync_profile_picker()
            if self.is_mounted:
                self._log(f'Workspace {name} is ready. Private log: {record["log"]}')
                if choice and choice['switch'] and epoch == self._epoch:
                    self._switch_to_profile(profile)
        except asyncio.CancelledError:
            if self.is_mounted:
                self._log(f'Workspace {name} startup cancelled; pending child cleaned up.')
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            if self.is_mounted:
                self._log(f'Workspace {name} could not start: {exc}', show=True)
        finally:
            self._workspace_busy = self._workspace_starting = False
            if self.is_mounted:
                self._probe_workspaces()

    def action_workspace_stop(self):
        profile = self._workspace_choice()
        if self._workspace_busy or profile is None or self._launching or self._mutations:
            return
        name = self._managed_name(profile)
        if name is None:
            self._log('External daemons cannot be stopped here; Warden has no owned-process identity for them.', show=True)
            return
        self._workspace_busy = True
        self._workspace_worker = self._inspect_workspace_stop(name)

    @work(group='workspace-lifecycle', exit_on_error=False)
    async def _inspect_workspace_stop(self, name):
        try:
            details = await self.workspace_manager.status(name)
            if details['status'] is None:
                raise ValueError('Workspace is stopped or unavailable; no process was terminated')
            identity = details['record']['identity']
            info = details['status']
            if info.get('workspace_unsaved') or any(info.get(key, 0) for key in ('jobs', 'candidates', 'monitors', 'runs')):
                self.push_screen(StopWorkspaceDialog(name, info),
                                 lambda choice: self._stop_workspace_confirmed(name, identity, choice))
            else:
                self._stop_workspace_confirmed(name, identity, (None, False), already_busy=True)
                return
        except (OSError, ValueError, RuntimeError) as exc:
            self._log(f'Cannot stop {name}: {exc}', show=True)
        finally:
            if not getattr(self, '_workspace_stopping', False):
                self._workspace_busy = False

    def _stop_workspace_confirmed(self, name, identity, choice, already_busy=False):
        if choice is None or self._workspace_busy and not already_busy:
            return
        self._workspace_busy = self._workspace_stopping = True
        self._workspace_worker = self._stop_workspace(name, identity, choice)

    @work(group='workspace-stop', exit_on_error=False)
    async def _stop_workspace(self, name, identity, choice):
        try:
            path, discard = choice
            result = await self.workspace_manager.stop(name, save_path=path, discard=discard, expected_identity=identity)
            if self.is_mounted:
                if self.socket == Path(self.workspace_manager.records()[name]['socket']):
                    self._switch_to_profile(self.profile)
                self._log(f'Workspace {name} stopped. {result}', show=True)
        except (OSError, ValueError, RuntimeError) as exc:
            if self.is_mounted:
                self._log(f'Workspace {name} retained: {exc}', show=True)
        finally:
            self._workspace_busy = self._workspace_stopping = False
            if self.is_mounted:
                self._probe_workspaces()

    def _update_selection(self):
        if not self.is_running or not self.is_mounted:
            return
        names = ", ".join(sorted(self.selected)) or "none"
        self.query_one("#selection", Static).update(Text(
            f"Target: {self.target or 'not set'} | Selected ({len(self.selected)}): {names}"))
        self.query_one("#launch-selected", Button).disabled = (
            self._launching or not self._has_inputs() or not self.selected or not self._connected or self._daemon_closing)
        self.query_one("#clear-selection", Button).disabled = self._launching
        self.query_one('#switch-profile', Button).disabled = bool(self._launching or self._mutations or self._watch_pending)
        self.query_one('#profile-select', Select).disabled = not bool(self.profiles) or bool(self._launching or self._mutations or self._watch_pending or self._workspace_busy)
        self.query_one('#delete-profile', Button).disabled = not bool(self.profile) or bool(self._launching or self._mutations or self._watch_pending or self._workspace_busy)

    def _blocked(self, name):
        return '' if self._native_mode else self.roster.get(name, {}).get('blocked_reason', '')

    def _has_inputs(self):
        return bool(self.target) or bool(self.selected) and all(
            self.selected_options.get(name, {}).get('input_value') for name in self.selected)

    def action_custom_tools(self):
        from .custom_tool_ui import CustomToolDialog

        table = self.query_one('#roster', DataTable)
        name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value) if table.row_count else None
        self.push_screen(CustomToolDialog(name), self._custom_tool_saved)

    def action_presets(self):
        from .preset_ui import PresetDialog

        epoch, socket = self._epoch, self.socket
        self.push_screen(PresetDialog(self.target), lambda data: self._preset_chosen(data, socket, epoch))

    @work(group='preset-command', exit_on_error=False)
    async def _preset_chosen(self, data, socket, epoch):
        if data is None or epoch != self._epoch:
            return
        if socket is None:
            self._log('Create or select a running workspace before previewing/running a preset.', show=True)
            return
        self._mutations += 1
        self._update_selection()
        try:
            response = await request(socket, data)
            if epoch == self._epoch and self.is_running:
                self._log(json.dumps(response.get('result', response), ensure_ascii=False), show=True)
        except (OSError, ValueError, ConnectionError) as error:
            if epoch == self._epoch:
                self._log(f'Preset request failed: {error}. Check runs before retrying a launch.', show=True)
        finally:
            self._mutations -= 1
            self._update_selection()
        if epoch == self._epoch:
            await self.refresh_view(force=True)

    @work(group='custom-tool-reload', exit_on_error=False)
    async def _custom_tool_saved(self, name):
        if name is None:
            return
        epoch, socket = self._epoch, self.socket
        table = self.query_one('#roster', DataTable)
        current = set(registry.names())
        for old in set(self.roster) - current:
            table.remove_row(old)
            self.roster.pop(old, None)
            self.selected.discard(old)
            self.selected_options.pop(old, None)
            self.native_drafts.pop(old, None)
        for tool in sorted(current - set(self.roster)):
            self.roster[tool] = {'category': 'Custom', 'blocked_reason': ''}
            table.add_row('[ ] ' + tool, 'Custom', 'idle', '—', key=tool)
        if socket is None:
            self._log('Definition saved. Create a workspace with N to run it.', show=True)
            return
        try:
            result = await request(socket, {'cmd': 'tool-reload'})
            if not result.get('ok'):
                self._log('Definition saved. This daemon needs an update/restart to load it: ' + str(result.get('error')), show=True)
                return
            self._log('Custom tools reloaded for this workspace. Active jobs keep their original parser.', show=True)
            if result['result'].get('problems'):
                self._log(str(result['result']['problems']), show=True)
        except (OSError, ConnectionError) as error:
            self._log(f'Definition saved. Start the daemon to load it: {error}', show=True)
            return
        if epoch == self._epoch:
            await self.refresh_view(force=True)
            if name and name in self.roster:
                self._configure_tool(name)

    def _render_roster(self):
        table = self.query_one("#roster", DataTable)
        jobs_by_tool: dict[str, list[dict]] = {}
        for job in self._latest_jobs:
            jobs_by_tool.setdefault(job["tool"], []).append(job)
        for name, row in self.roster.items():
            jobs = jobs_by_tool.get(name, [])
            latest = max(enumerate(jobs), key=lambda pair: (
                max(pair[1].get('started') or 0, pair[1].get('ended') or 0,
                    pair[1].get('last_output') or 0), pair[0]), default=(None, None))[1]
            active = [job for job in jobs if job["state"] == "running"]
            queued = [job for job in jobs if job["state"] == "queued"]
            state = ("unknown" if not self._connected else "running" if active else
                     "queued" if queued else "blocked" if self._blocked(name) else
                     "unknown" if self._history_truncated else "idle")
            if self._blocked(name) and not self._connected:
                state = "blocked"
            style = "bold green" if state == "running" else "yellow" if state == "queued" else "dim" if state == "blocked" else ""
            values = {"tool": f"[{'x' if name in self.selected else ' '}] {name}",
                      "category": row["category"], "state": state,
                      "count": str(latest["candidates"]) if latest else "—"}
            for key, value in values.items():
                table.update_cell(name, key, Text(value, style=style))
        self._update_selection()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        controls = {"toggle_select", "set_target", "launch_selected", "launch_from_roster", "clear_selection", "show_help",
                    'cycle_candidates', 'toggle_coverage', 'watch_tool', 'switch_profile', 'edit_options', 'new_workspace', 'native_flags', 'preview_tool', 'url_params', 'stop_selected_job', 'custom_tools', 'presets'}
        if action not in controls:
            return True
        if isinstance(self.screen, ModalScreen):
            return False
        if action in {"show_help", 'custom_tools', 'presets'}:
            return True
        if isinstance(self.focused, Input):
            return False  # Spaces, letters and Enter must still edit/submit commands.
        if action == 'stop_selected_job':
            return self.query_one('#activity-tabs', TabbedContent).active in {'process-tab', 'job-tab'} and not self._mutations
        if action in {"toggle_select", "launch_from_roster", 'watch_tool', 'edit_options', 'native_flags'}:
            return self.focused is self.query_one("#roster", DataTable) and not self._launching
        return not self._launching

    def action_toggle_select(self):
        if self._launching:
            return
        table = self.query_one("#roster", DataTable)
        name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        reason = self._blocked(name)
        if reason:
            self._log(f"Cannot select {name}: {reason}", show=True)
            return
        if name in self.selected:
            self.selected.remove(name)
        else:
            self._configure_tool(name)
        self._render_roster()

    def action_edit_options(self):
        table = self.query_one('#roster', DataTable)
        if table.row_count:
            name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
            self._configure_tool(name)

    def action_native_flags(self):
        table = self.query_one('#roster', DataTable)
        if table.row_count:
            name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
            self.push_screen(NativeHelpDialog(name))

    @work(group='preview', exclusive=True, exit_on_error=False)
    async def action_preview_tool(self):
        table = self.query_one('#roster', DataTable)
        if not table.row_count:
            return
        name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        value = self.selected_options.get(name, {}).get('input_value') or self.target
        if not value:
            self._log('Set a Target or the custom tool input before previewing.', show=True)
            return
        epoch, socket = self._epoch, self.socket
        target = self._target_for_tool(name, value)
        options = resolve_tool_files(dict(self.selected_options.get(name, {})))

        try:
            reply = await request(socket, {'cmd': 'prepare-run', 'tool': name,
                                           'target': target, 'options': options})
            plan = reply.get('result', reply)
            if not reply.get('ok') or not plan.get('valid'):
                if epoch == self._epoch:
                    self._log(f"Preview failed: {plan.get('errors', reply.get('error'))}", show=True)
                return
            if epoch != self._epoch:
                return
            displayed = str((plan.get('options') or {}).get('native_args', ''))

            async def reprepare(native):
                candidate = dict(options)
                if native != displayed:
                    if native and '[redacted]' in native:
                        raise ValueError('Native flags still contain [redacted]; re-enter the full flags before re-preparing.')
                    if native:
                        candidate['native_args'] = native
                    else:
                        candidate.pop('native_args', None)
                reply = await request(socket, {'cmd': 'prepare-run', 'tool': name,
                                               'target': target, 'options': candidate})
                result = reply.get('result', reply)
                result['_candidate_options'] = candidate
                return result

            await self.push_screen(CommandPreviewDialog(name, target, plan, reprepare, options),
                                   lambda choice: self._run_preview(name, target, options, choice, socket, epoch))
        except (OSError, ConnectionError) as exc:
            if epoch == self._epoch:
                self._log(f'Preview failed: {exc}', show=True)

    @work(group='selection-launch', exit_on_error=False)
    async def _run_preview(self, name, target, options, choice, socket, epoch):
        if not choice or not choice.get('run') or epoch != self._epoch:
            return
        candidate = resolve_tool_files(dict(choice.get('options') or options))
        payload = {'cmd': 'run', 'tool': name, 'target': target,
                   'options': candidate, 'plan': choice['plan']}
        try:
            reply = await request(socket, payload)
            if epoch != self._epoch:
                return
            if reply.get('ok'):
                self.selected.discard(name)
                self._render_roster()
                self._log(f"Queued previewed plan for {name}: job {reply['result']['id']}", show=True)
                await self.refresh_view(force=True)
            else:
                self._log(f"Not launched {name}: {reply.get('error', 'daemon rejected the request')}", show=True)
        except (OSError, ConnectionError, ValueError) as exc:
            if epoch == self._epoch:
                self._log(f'Plan run failed: {exc}', show=True)

    @work(group='pipeline', exclusive=True, exit_on_error=False)
    async def action_url_params(self):
        if not self.target or not self.selected:
            self._log('Set a target and explicitly select discovery/crawl/parameter tools first.', show=True)
            return
        if not getattr(self, '_can_pipeline', False):
            self._log('This daemon does not advertise pipelines; save and restart the updated daemon.', show=True)
            return
        if getattr(self, '_schema_mismatch', False):
            self._log('Client and daemon tool schemas differ; reconnect using the same updated checkout.', show=True)
            return
        epoch, socket = self._epoch, self.socket
        self._launching = True
        try:
            tools = sorted(self.selected)
            reply = await request(socket, {'cmd': 'run-recipe', 'name': 'url-params',
                'target': self.target, 'tools': tools,
                'options': {tool: resolve_tool_files(dict(self.selected_options.get(tool, {}))) for tool in tools}})
            if epoch != self._epoch:
                return
            if not reply.get('ok'):
                self._log(f"Pipeline not started: {reply.get('error')}", show=True)
                return
            self._candidate_run = reply['result']['id']
            self.focus_job = None
            self.cand_filter = 'params'
            self._reset_candidate_page()
            self._log(f"Started selected-tool pipeline {self._candidate_run}: {', '.join(tools)}", show=True)
            self.selected.difference_update(tools)
            self.query_one('#activity-tabs', TabbedContent).active = 'candidate-tab'
        except (OSError, ConnectionError, ValueError) as exc:
            if epoch == self._epoch:
                self._log(f'Pipeline submission failed: {exc}', show=True)
        finally:
            self._launching = False
        await self.refresh_view(force=True)

    def _configure_tool(self, name):
        reason = self._blocked(name)
        if reason:
            self._log(f'Cannot select {name}: {reason}', show=True)
            return
        try:
            schema = tool_schema(name, None if self._native_mode else self._rate_cap)
        except ValueError as exc:
            self._log(f'Cannot configure {name}: {exc}', show=True)
            return
        if not schema:
            self.selected.add(name)
            self._render_roster()
            return
        epoch = self._epoch
        native_text, native_fields = self.native_drafts.get(name, ('', set()))
        adapter = registry.get(name)
        defaults = adapter.defaults() if hasattr(adapter, 'defaults') else {}
        try:
            from .tool_defaults import ToolDefaultStore
            saved = ToolDefaultStore().get(name)
        except (OSError, ValueError):
            saved = {}
        preset = {key: value for key, value in {**defaults, **saved, **self.selected_options.get(name, {})}.items() if key not in native_fields}
        if native_text:
            preset['native_args'] = native_text
        dialog = OptionsDialog(name, schema, preset, native_mode=self._native_mode)
        self.push_screen(dialog,
                         lambda options: self._tool_configured(name, options, epoch, dialog.saved_native_text, dialog.saved_native_fields))

    def _tool_configured(self, name, options, epoch, native_text=None, native_fields=None):
        if options is not None and epoch == self._epoch:
            self.selected_options[name] = dict(options)
            if native_text:
                self.native_drafts[name] = (native_text, set(native_fields or ()))
            elif native_text is not None:
                self.native_drafts.pop(name, None)
            self.selected.add(name)
            self._render_roster()

    def action_clear_selection(self):
        if not self._launching:
            self.selected.clear()
            self._render_roster()

    def action_set_target(self):
        self.push_screen(TargetDialog(self.target), self._target_set)

    def _target_set(self, target: str | None):
        if target is not None:
            self.target = target
            self._log(f"Target set: {target}. No jobs submitted.")
            self._update_selection()

    def action_show_help(self):
        self.push_screen(HelpDialog())

    def on_button_pressed(self, message: Button.Pressed):
        actions = {"set-target": self.action_set_target, "launch-selected": self.action_launch_selected,
                   "clear-selection": self.action_clear_selection, "show-help": self.action_show_help,
                   'cycle-candidates': self.action_cycle_candidates, 'candidate-prev': self.action_candidate_previous,
                   'candidate-next': self.action_candidate_next, 'clear-job': self.action_clear_job,
                   'stop-watch': self.action_stop_watch, 'switch-profile': self.action_switch_profile}
        actions['export-candidates'] = self.action_export_candidates
        actions.update({'stop-job': self.action_stop_selected_job, 'stop-detail-job': self.action_stop_selected_job})
        actions['custom-tools'] = self.action_custom_tools
        actions['presets'] = self.action_presets
        actions['delete-profile'] = self.action_delete_profile
        actions.update({'new-workspace': self.action_new_workspace,
                        'workspace-switch-to': self.action_workspace_switch,
                        'workspace-start': self.action_workspace_start,
                        'workspace-stop': self.action_workspace_stop,
                        'workspace-cancel-start': self.action_cancel_workspace_start})
        action = actions.get(message.button.id)
        if action is not None:
            message.stop()
            action()

    @staticmethod
    def _target_for_tool(tool: str, target: str) -> str:
        if hasattr(registry.get(tool), 'definition'):
            return target
        target = normalize_target(target)
        host = host_of(target)
        if tool in HTTP_TOOLS and tool != "subzy":
            if "://" in target:
                return target
            return "https://" + (f"[{host}]" if ":" in host else host)
        return host

    def action_launch_from_roster(self):
        self.action_launch_selected()

    def action_launch_selected(self):
        if self._launching:
            return
        if not self.selected or not self._has_inputs():
            self._log("Select tools and set a Target or each custom tool's input before launching.", show=True)
            return
        if not self._connected or self._daemon_closing:
            self._log("Daemon unavailable or closed. Use a running workspace before launching selected tools.", show=True)
            return
        # Snapshot the explicit choice before any await; subsequent refreshes
        # cannot add tools or start a second overlapping launch batch.
        self._launching = True
        self.query_one('#activity-tabs', TabbedContent).active = 'process-tab'
        self._update_selection()
        self._launch_selected(tuple(sorted(self.selected)), self.target, self.socket, self._epoch,
                              {name: dict(self.selected_options.get(name, {})) for name in self.selected})

    @work(group="selection-launch", exit_on_error=False)
    async def _launch_selected(self, names: tuple[str, ...], target: str, socket: Path, epoch: int, options=None):
        try:
            if getattr(self, '_schema_mismatch', False):
                self._log('Client and daemon tool schemas differ; reconnect using the same updated checkout.', show=True)
                return
            for name in names:
                reason = self._blocked(name)
                if reason:
                    self._log(f"Not launched {name}: {reason}")
                    continue
                submitted_target = self._target_for_tool(name, (options or {}).get(name, {}).get('input_value') or target)
                self._log(f"Submitting selected tool: {name} → {submitted_target}")
                payload = {"cmd": "run", "tool": name, "target": submitted_target,
                           "options": resolve_tool_files(dict((options or {}).get(name, {})))}
                if getattr(self, '_can_prepare', False):
                    planned = await request(socket, {**payload, 'cmd': 'prepare-run'})
                    plan = planned.get('result', {})
                    if not planned.get('ok') or not plan.get('valid'):
                        self._log(f"Not launched {name}: {plan.get('errors', planned.get('error'))}", show=True)
                        continue
                    payload['plan'] = plan['plan']
                    self._log(f"Plan {name}: {plan['argv']}")
                reply = await request(socket, payload)
                if reply.get("ok"):
                    self.selected.discard(name)
                    self._log(f"Queued {name}: job {reply['result']['id']}")
                else:
                    self._log(f"Not launched {name}: {reply.get('error', 'daemon rejected the request')}", show=True)
        except (ValueError, OSError, ConnectionError) as exc:
            self._log(f"Selection launch stopped: {exc}. Check jobs before retrying; "
                      "a missing reply does not prove a request was rejected. Pending selections are kept.", show=True)
        finally:
            self._launching = False
            if self.is_mounted:
                self._render_roster()
        await self.refresh_view(force=True)

    async def on_input_submitted(self, message: Input.Submitted):
        if message.input.id != "command":
            return
        message.input.value = ""
        self.execute_command(message.value)

    @work(group="commands", exit_on_error=False)
    async def execute_command(self, value: str):
        epoch, socket = self._epoch, self.socket
        try:
            data = await asyncio.to_thread(self._parse_command, value)
            if epoch != self._epoch:
                return
            if data is None:
                self._log(KEY_HELP + "\n" + COMMAND_HELP, show=True)
                return
            if '_local' in data:
                self._log(json.dumps(data['_local'], ensure_ascii=False), show=True)
                return
            if socket is None:
                raise ConnectionError('No profile selected. Create a workspace with N.')
            if data.get("cmd") == "coverage":
                self.coverage_target = data.get("target")
                if not self.show_coverage:
                    self.action_toggle_coverage()
            response = await request(socket, data)
            if epoch != self._epoch:
                return
            self.query_one("#events", RichLog).write(str(response.get("result") if response.get("ok") else response.get("error"))[:1000])
            if data.get('cmd') != 'coverage':
                self.query_one('#activity-tabs', TabbedContent).active = 'event-tab'
        except (ValueError, OSError, ConnectionError) as exc:
            if epoch == self._epoch:
                self._log(f"Command error: {exc}", show=True)
        except NoMatches:
            return
        if epoch == self._epoch:
            await self.refresh_view(force=True)

    @staticmethod
    def _parse_command(value: str) -> dict | None:
        parts = shlex.split(value)
        if not parts or parts[0] == "help":
            return None
        cmd, *args = parts
        if cmd.startswith('preset-'):
            from .presets import PresetStore

            store = PresetStore()
            if cmd == 'preset-list' and not args:
                return {'_local': store.list()}
            if cmd == 'preset-show' and len(args) == 1:
                return {'_local': store.get(args[0])}
            if cmd == 'preset-remove' and len(args) == 1:
                return {'_local': store.remove(args[0])}
            if cmd == 'preset-save' and len(args) in {2, 3}:
                if len(args) == 3 and args[2] != 'replace=true':
                    raise ValueError('Use preset-save NAME FILE [replace=true]')
                return {'_local': store.import_file(args[0], Path(args[1]), replace=len(args) == 3)}
            if cmd in {'preset-preview', 'preset-lint', 'preset-run'} and len(args) in {1, 2}:
                return {'cmd': 'run-pipeline' if cmd == 'preset-run' else 'pipeline-preview',
                        'spec': store.resolve(args[0], args[1] if len(args) == 2 else None)}
            raise ValueError('Use preset-list/show/save/remove/preview/lint/run; F6 opens the preset selector')
        if cmd in {"run", 'preview'} and len(args) >= 2:
            options = WardenApp._parse_tool_options(args[0], args[2:])
            return {"cmd": 'prepare-run' if cmd == 'preview' else cmd, "tool": args[0], "target": args[1],
                    "options": resolve_tool_files(options)}
        if cmd == "xss" and args:
            # One page URL is enough: GET parameters and POST form fields are found by the tool.
            options = WardenApp._parse_tool_options("xss-chrome", args[1:])
            return {"cmd": "run", "tool": "xss-chrome", "target": args[0],
                    "options": resolve_tool_files(options)}
        if cmd == "run-source" and len(args) == 3:
            return {"cmd": cmd, "tool": args[0], "path": client_path(args[1]), "source_root": client_path(args[2])}
        if cmd == "run-urls" and len(args) == 2:
            from .config.url_inputs import read_urls
            return {"cmd": cmd, "tool": args[0], "urls": read_urls(client_path(args[1]))}
        if cmd == "evidence-list" and len(args) <= 1:
            return {"cmd": cmd, "job": args[0] if args else None}
        if cmd == "evidence-get" and len(args) == 1:
            return {"cmd": cmd, "id": args[0]}
        if cmd == "candidate-evidence" and len(args) == 2:
            return {"cmd": cmd, "index": int(args[0]), "id": args[1]}
        if cmd in {"candidate-get", "candidate-handoff"} and len(args) == 1:
            return {"cmd": cmd, "index": int(args[0])}
        if cmd == "attach-bbot" and len(args) == 2:
            return {"cmd": cmd, "path": client_path(args[0]), "target": args[1]}
        if cmd == "launch-bbot" and 1 <= len(args) <= 5:
            options = {"cmd": cmd, "target": args[0]}
            for pair in args[1:]:
                key, separator, raw = pair.partition("=")
                if not separator or key not in {"profile", "rate", "keep_raw", "skip_keyless"}:
                    raise ValueError("BBOT option must be profile=NAME, rate=N, keep_raw=true or skip_keyless=false")
                if key in {"keep_raw", "skip_keyless"}:
                    if raw not in {"true", "false"}:
                        raise ValueError(f"{key} must be true or false")
                    options[key] = raw == "true"
                else:
                    options[key] = int(raw) if key == "rate" else raw
            return options
        if cmd == "run-trickest":
            if len(args) != 4 or args[3] != "cloud_approved=true":
                raise ValueError("run-trickest needs BINDING SEED SIGNOFF cloud_approved=true")
            return {"cmd": cmd, "binding": client_path(args[0]), "seeds": [args[1]],
                    "client_signoff": args[2], "cloud_approved": True}
        if cmd == "trickest-inspect" and len(args) in {1, 2, 3}:
            if len(args) == 1:
                return {"cmd": cmd, "url": args[0]}
            return {"cmd": cmd, "workflow": args[0], "space": args[1],
                    "project": args[2] if len(args) == 3 else None}
        if cmd == "run-dag" and len(args) == 1:
            spec = Path(args[0]).expanduser().absolute()
            nodes = read_json(spec)
            if isinstance(nodes, list):
                for node in nodes:
                    if isinstance(node, dict) and isinstance(node.get("options"), dict):
                        resolve_tool_files(node["options"], spec.parent)
            return {"cmd": cmd, "nodes": nodes}
        if cmd in {'run-pipeline', 'pipeline-preview'} and len(args) == 1:
            from .config.inputs import read_document

            spec = Path(args[0]).expanduser().absolute()
            value = read_document(spec)
            if isinstance(value, dict) and isinstance(value.get('nodes'), list):
                for node in value.get('nodes', []):
                    if isinstance(node, dict) and isinstance(node.get('options'), dict):
                        resolve_tool_files(node['options'], spec.parent)
            return {'cmd': cmd, 'spec': value}
        if cmd == 'pipeline-schedule' and 1 <= len(args) <= 3:
            from .config.inputs import read_document

            spec = Path(args[0]).expanduser().absolute()
            value = read_document(spec)
            data = {'cmd': cmd, 'spec': value, 'interval': 3600}
            for option in args[1:]:
                key, separator, raw = option.partition('=')
                if not separator or key not in {'interval', 'name'}:
                    raise ValueError('pipeline schedule options are interval=N and name=NAME')
                data[key] = int(raw) if key == 'interval' else raw
            if isinstance(value, dict) and isinstance(value.get('nodes'), list):
                for node in value.get('nodes', []):
                    if isinstance(node, dict) and isinstance(node.get('options'), dict):
                        resolve_tool_files(node['options'], spec.parent)
            return data
        if cmd == 'pipeline-schedules' and not args:
            return {'cmd': cmd}
        if cmd == 'pipeline-unschedule' and len(args) == 1:
            return {'cmd': cmd, 'schedule': args[0]}
        if cmd == 'run-results' and len(args) == 1:
            return {'cmd': cmd, 'run': args[0]}
        if cmd == 'readiness' and len(args) <= 1:
            return {'cmd': cmd, **({'tool': args[0]} if args else {})}
        if cmd == "run-recipe" and 2 <= len(args) <= 6:
            data = {"cmd": cmd, "name": args[0], "target": args[1], "max_hosts": 0}
            for pair in args[2:]:
                key, separator, raw = pair.partition("=")
                if not separator or key not in {"max_hosts", "spec", "tools", "timeout"}:
                    raise ValueError("recipe options are max_hosts=N, timeout=N, tools=A,B and spec=PATH")
                if key in {"max_hosts", "timeout"}:
                    data[key] = int(raw)
                elif key == 'tools':
                    data['tools'] = raw.split(',')
                else:
                    spec = Path(raw).expanduser().absolute()
                    data["options"] = resolve_stage_files(
                        read_json(spec), spec.parent)
            return data
        if cmd == "coverage" and len(args) <= 1:
            return {"cmd": cmd, "target": args[0] if args else None}
        if cmd == "parallel" and len(args) in {1, 2}:
            return {"cmd": cmd, "value": int(args[0]),
                    "host_parallel": int(args[1]) if len(args) == 2 else None}
        if cmd == 'candidates':
            offset = int(args.pop(0)) if args and '=' not in args[0] else 0
            return {'cmd': cmd, 'offset': offset, 'limit': 100, **WardenApp._parse_candidate_filters(args)}
        if cmd == "candidate-verify" and len(args) >= 2:
            return {"cmd": cmd, "index": int(args[0]), "proof": " ".join(args[1:])}
        if cmd == "wordlists" and len(args) <= 1:
            return {"cmd": cmd, "search": args[0] if args else ""}
        if cmd == "notify-enable" and 1 <= len(args) <= 3:
            provider = None
            approved = False
            for option in args[1:]:
                key, separator, value = option.partition("=")
                if not separator:
                    raise ValueError("notification options are provider=NAME and external_approved=true")
                if key == "external_approved":
                    if value != "true":
                        raise ValueError("external_approved must be true")
                    approved = True
                elif key == "provider" and value:
                    provider = value
                else:
                    raise ValueError("notification options are provider=NAME and external_approved=true")
            if not approved:
                raise ValueError("notify-enable needs external_approved=true")
            return {"cmd": cmd, "config": client_path(args[0]), "external_approved": True,
                    "provider": provider}
        if cmd in {"harness", 'harness-job'} and len(args) in {1, 2}:
            target_dir = args[1] if len(args) == 2 else None
            if target_dir and args[0] in {"status", "vuln-report"}:
                target_dir = client_path(target_dir)
            return {"cmd": cmd, "action": args[0], "target_dir": target_dir}
        if cmd in {'harness-plan', 'harness-run'} and len(args) >= 3:
            data = {'cmd': cmd, 'name': args[0], 'target': args[1]}
            for pair in args[2:]:
                key, separator, value = pair.partition('=')
                if not separator or key not in {'tools', 'spec', 'max_hosts'}:
                    raise ValueError('harness options are tools=A,B, spec=PATH and max_hosts=N')
                if key == 'tools':
                    data['tools'] = value.split(',')
                elif key == 'max_hosts':
                    data[key] = int(value)
                else:
                    spec = Path(value).expanduser().absolute()
                    data['options'] = resolve_stage_files(read_json(spec), spec.parent)
            if not data.get('tools'):
                raise ValueError('select harness tools explicitly with tools=A,B')
            return data
        if cmd == 'workflow-inspect' and len(args) in {1, 2}:
            data = {'cmd': cmd, 'path': client_path(args[0])}
            if len(args) == 2:
                key, separator, value = args[1].partition('=')
                if key != 'nodes_path' or not separator:
                    raise ValueError('workflow inspection option is nodes_path=KEY.KEY')
                data['nodes_path'] = value.split('.') if value else []
            return data
        if cmd in {'workflow-import', 'workflow-run'} and len(args) == 3:
            return {'cmd': cmd, 'path': client_path(args[0]), 'binding': client_path(args[1]), 'target': args[2]}
        if cmd == 'ingest' and 1 <= len(args) <= 3:
            data = {'cmd': cmd, 'path': client_path(args[0])}
            for pair in args[1:]:
                key, separator, value = pair.partition('=')
                if not separator or key not in {'format', 'resource_scope'}:
                    raise ValueError('ingest options are format=NAME and resource_scope=FILE')
                data[key] = client_path(value) if key == 'resource_scope' else value
            return data
        if cmd == "monitor-start" and len(args) >= 2:
            pairs, interval = [], 3600
            for index, pair in enumerate(args[2:]):
                if pair.startswith('-'):
                    pairs.extend(args[index + 2:])
                    break
                key, separator, raw = pair.partition("=")
                if not separator:
                    raise ValueError(f"invalid monitor option: {pair}")
                if key == "interval":
                    interval = int(raw)
                else:
                    pairs.append(pair)
            options = WardenApp._parse_tool_options(args[0], pairs)
            return {"cmd": cmd, "tool": args[0], "target": args[1],
                    "interval": interval, "options": resolve_tool_files(options)}
        if cmd in {"monitor-stop", "run-stop", "run-get", 'run-progress'} and len(args) == 1:
            return {"cmd": cmd, "monitor" if cmd == "monitor-stop" else "run": args[0]}
        if cmd == "coverage-mark" and len(args) >= 3:
            return {"cmd": cmd, "target": args[0], "number": int(args[1]),
                    "status": args[2], "note": " ".join(args[3:])}
        if cmd in {"kill", "why", "fix"} and len(args) == 1:
            return {"cmd": cmd, "job": args[0]}
        if cmd == "key-remove" and len(args) == 1:
            return {"cmd": cmd, "name": args[0]}
        if cmd == "profile-add" and len(args) == 2:
            return {"cmd": cmd, "name": args[0], "headers_file": client_path(args[1])}
        if cmd == "profile-remove" and len(args) == 1:
            return {"cmd": cmd, "name": args[0]}
        if cmd == "profile-diff" and len(args) == 4:
            return {"cmd": cmd, "target": args[0], "tool": args[1],
                    "left": args[2], "right": args[3]}
        if cmd == "save" and (len(args) == 1 or
                              (len(args) == 2 and args[1] == "force=true")):
            return {"cmd": cmd, "path": client_path(args[0]), "force": len(args) == 2}
        if cmd == "export" and len(args) >= 2:
            return {"cmd": cmd, "path": client_path(args[0]), "format": args[1],
                    **WardenApp._parse_candidate_filters(args[2:])}
        if cmd == "smoke" and len(args) >= 2:
            pairs = []
            expected = "asset"
            for index, pair in enumerate(args[2:]):
                if pair.startswith('-'):
                    pairs.extend(args[index + 2:])
                    break
                key, separator, raw = pair.partition("=")
                if not separator:
                    raise ValueError(f"invalid smoke option: {pair}")
                if key == "expected":
                    if raw not in {"asset", "endpoint", "service", "finding_candidate"}:
                        raise ValueError("invalid expected candidate kind")
                    expected = raw
                else:
                    pairs.append(pair)
            options = WardenApp._parse_tool_options(args[0], pairs)
            return {"cmd": cmd, "tool": args[0], "target": args[1],
                    "expected": expected, "options": resolve_tool_files(options)}
        if cmd == "candidate-burp":
            if len(args) != 2 or args[1] != "approved=true":
                raise ValueError("candidate-burp needs INDEX approved=true")
            return {"cmd": cmd, "index": int(args[0]), "approved": True}
        if cmd in {"jobs", "status", "events", "runs", "monitors", "pipeline-schedules",
                   "pause", "resume", "notify-disable", "notify-status", "key-list",
                   "profile-list", "health", "recipes", "burp-inspect"} and not args:
            return {"cmd": cmd}
        raise ValueError("unknown command or wrong arguments; type help")

    @staticmethod
    def _parse_tool_options(tool, pairs):
        from .execution import expand_native as expand

        pairs = list(pairs)
        native = None
        if '--' in pairs:
            position = pairs.index('--')
            pairs, native = pairs[:position], pairs[position + 1:]
        else:
            position = next((index for index, pair in enumerate(pairs) if pair.startswith('-')), None)
            if position is not None:
                pairs, native = pairs[:position], pairs[position:]
        schema = tool_schema(tool)
        extras = {'upstream_ca': 'str', 'rotation': 'str', 'capture_evidence': 'bool', 'proxy': 'str'}
        result = {}
        for pair in pairs:
            key, separator, raw = pair.partition('=')
            if separator and key in {'sensitive_approved', 'unsafe_verb_approved', 'templates_approved'}:
                continue
            meta = schema.get(key)
            kind = meta.kind if meta else extras.get(key)
            if not separator or kind is None or key in result:
                raise ValueError(f'invalid or duplicate option: {pair}')
            if kind == 'bool':
                if raw != 'true':
                    raise ValueError(f'{key} must be true')
                result[key] = True
            else:
                result[key] = int(raw) if kind == 'int' else raw
        if native is not None:
            if 'native_args' in result:
                raise ValueError('Use either native_args or the -- native flag tail')
            result['native_args'] = native
        return expand(tool, result)

    @staticmethod
    def _parse_candidate_filters(args: list[str]) -> dict:
        result = {}
        for pair in args:
            key, separator, value = pair.partition('=')
            if not separator or key in result or key not in {'kind', 'params_only', 'job', 'run'}:
                raise ValueError('candidate filters are kind=KIND, params_only=true, job=ID and run=ID')
            if key == 'params_only':
                if value not in {'true', 'false'}:
                    raise ValueError('params_only must be true or false')
                result[key] = value == 'true'
            elif key == 'kind':
                if value not in {'asset', 'endpoint', 'service', 'finding_candidate'}:
                    raise ValueError('invalid candidate kind')
                result[key] = value
            elif not value:
                raise ValueError('job ID must not be empty')
            else:
                result[key] = value
        return result
