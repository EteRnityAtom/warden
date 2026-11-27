"""Confirm removal of one daemon shortcut or managed workspace."""

from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Input, Static


class DeleteProfileDialog(ModalScreen[tuple[str | None, bool] | None]):
    BINDINGS = (('escape', 'cancel', 'Cancel'),)
    DEFAULT_CSS = '''
    DeleteProfileDialog { align: center middle; }
    #delete-profile-dialog { width: 85%; height: auto; max-height: 90%; border: thick $error; padding: 1 2; background: $surface; }
    #delete-profile-fields { height: auto; max-height: 15; }
    #delete-profile-dialog Static { height: auto; }
    #delete-profile-error { color: $error; }
    #delete-profile-buttons { height: 3; }
    #delete-profile-buttons Button { width: 1fr; min-width: 0; }
    '''

    def __init__(self, name, managed, info=None):
        super().__init__()
        self.profile_name, self.managed, self.info = name, managed, info or {}
        self.unsaved = bool(self.info.get('workspace_unsaved') or any(self.info.get(key, 0) for key in ('jobs', 'candidates', 'runs', 'monitors')))

    def compose(self):
        with Vertical(id='delete-profile-dialog'):
            yield Static('Delete profile: ' + self.profile_name, markup=False)
            with VerticalScroll(id='delete-profile-fields'):
                yield Static(('The owned daemon will stop and its profile registration will be removed. '
                    'Workspace files are kept in a private archive; no scan files are erased.' if self.managed else
                    'Remove this connection shortcut only. Its external daemon, jobs, results and files remain running and unchanged.'), markup=False)
                if self.managed and self.unsaved:
                    yield Static(f"Live session: {self.info.get('jobs', 0)} jobs, {self.info.get('candidates', 0)} candidates. Save it or explicitly discard the in-memory session.", markup=False)
                    yield Input(placeholder='SQLite save path', id='delete-profile-save')
                    yield Checkbox('Discard the unsaved in-memory session', id='delete-profile-discard')
            yield Static('', id='delete-profile-error', markup=False)
            with Horizontal(id='delete-profile-buttons'):
                yield Button('Delete profile', id='delete-profile-confirm', variant='error')
                yield Button('Cancel', id='delete-profile-cancel', variant='primary')

    def on_mount(self):
        self.query_one('#delete-profile-cancel', Button).focus()

    def action_cancel(self):
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id != 'delete-profile-confirm':
            self.dismiss(None)
            return
        path, discard = None, False
        if self.managed and self.unsaved:
            path = self.query_one('#delete-profile-save', Input).value.strip() or None
            discard = self.query_one('#delete-profile-discard', Checkbox).value
            if bool(path) == discard:
                self.query_one('#delete-profile-error', Static).update('Choose a save path OR discard; Cancel keeps the profile unchanged.')
                return
        self.dismiss((path, discard))
