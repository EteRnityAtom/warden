import asyncio
import sys
from pathlib import Path
from unittest.mock import patch

from test_tui_selection import ConsoleDaemon
from textual.widgets import Button, Checkbox

from warden.adapters import registry
from warden.custom_tools import CustomAdapter, validate
from warden.tool_options import parse_form, tool_schema
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog
from warden.workspaces import WorkspaceManager


def test_tui_shows_true_defaults_and_preserves_explicit_uncheck(tmp_path):
    async def scenario():
        adapter = CustomAdapter(validate({'name': 'boolean-fixture', 'executable': sys.executable,
            'args': ['{target}'], 'input': {'kind': 'url'}, 'options': {
                'enabled': {'type': 'bool', 'flag': '--enabled', 'default': True},
                'disabled': {'type': 'bool', 'flag': '--disabled', 'default': False}}}))
        with patch.dict(registry.ADAPTERS, {adapter.name: adapter}), patch('warden.tui.request', side_effect=ConsoleDaemon().request):
            schema = tool_schema(adapter.name)
            values = parse_form(adapter.name, schema, {'enabled': False, 'disabled': False})
            assert values == {'enabled': False}
            assert '--enabled' not in adapter.build_cmd('https://lab.invalid/', values, 5)
            choices = []
            app = WardenApp(Path('/fixture.sock'), workspace_manager=WorkspaceManager(tmp_path / 'managed'))
            async with app.run_test() as pilot:
                app.push_screen(OptionsDialog(adapter.name, schema, {}, native_mode=True), choices.append)
                await pilot.pause()
                assert app.screen.query_one('#option-enabled', Checkbox).value is True
                assert app.screen.query_one('#option-disabled', Checkbox).value is False
                app.screen.query_one('#option-enabled', Checkbox).value = False
                app.screen.query_one('#options-apply', Button).press()
                await pilot.pause()
                await app.workers.wait_for_complete()
                assert choices == [{'enabled': False}]
    asyncio.run(scenario())
