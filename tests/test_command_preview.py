import pytest

pytest.importorskip("textual")

from warden.tui_dialogs import CommandPreviewDialog

TARGET = 'https://lab.invalid/?id=1'
PLAN = 'a' * 64


def test_command_preview_shows_the_managed_target_slot():
    plan = {'valid': True, 'plan': PLAN, 'options': {'native_args': '--level 5'},
            'argv': ['sqlmap', '-u', TARGET, '--batch', '--level', '5']}
    dialog = CommandPreviewDialog('sqlmap', TARGET, plan, None)
    command = dialog._command()
    assert '$TARGET' in command and TARGET not in command
    assert '--level 5' in command
