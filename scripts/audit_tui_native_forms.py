#!/usr/bin/env python3
"""Drive each launchable adapter's native flags through its actual TUI dialog.

No jobs are launched. Live process execution has a separate authorized audit.
"""
import asyncio
import json
import tempfile
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from audit_live_flags import FLAGS, assets, comma_values, plan
from textual.widgets import Button, Static, TextArea

from warden.adapters.registry import ADAPTERS
from warden.environment import configure_path
from warden.tui import WardenApp
from warden.tui_dialogs import OptionsDialog
from warden.workspaces import WorkspaceManager


async def main():
    configure_path()
    rows, mutations = [], []

    async def unavailable(_socket, data):
        if data.get('cmd') == 'run':
            mutations.append(data)
        raise FileNotFoundError('no daemon is used by the form-only audit')

    with tempfile.TemporaryDirectory(prefix='warden-all-forms-') as temporary:
        root = Path(temporary)
        assets(root)
        app = WardenApp(root / 'unused.sock', workspace_manager=WorkspaceManager(root / 'workspaces'))
        with patch('warden.tui.request', side_effect=unavailable):
            async with app.run_test(size=(140, 48)) as pilot:
                for name in sorted(ADAPTERS):
                    reason = getattr(getattr(ADAPTERS[name], 'spec', None), 'blocked_reason', '')
                    if reason:
                        rows.append({'tool': name, 'state': 'intentionally-blocked', 'reason': reason})
                        continue
                    FLAGS[name] = comma_values(name, FLAGS[name])
                    _target, options = plan(name, root, 90)
                    raw = options.pop('native_args')
                    app.selected_options[name] = options
                    app._configure_tool(name)
                    await pilot.pause()
                    app.screen.query_one('#option-native_args', TextArea).load_text(raw)
                    app.screen.query_one('#options-apply', Button).press()
                    await pilot.pause()
                    await app.workers.wait_for_complete()
                    await pilot.pause()
                    if isinstance(app.screen, OptionsDialog):
                        error = str(app.screen.query_one('#options-error', Static).render())
                        rows.append({'tool': name, 'state': 'failed', 'native_input': raw, 'reason': error})
                        app.screen.dismiss(None)
                        await pilot.pause()
                    else:
                        assert name in app.selected
                        rows.append({'tool': name, 'state': 'accepted', 'native_input': raw,
                                     'effective_options': app.selected_options[name]})
                    print(name + ': ' + rows[-1]['state'], flush=True)
                assert not mutations, 'Applying options must never auto-launch any tool'
    result = {'passed': all(row['state'] != 'failed' for row in rows),
              'counts': dict(Counter(row['state'] for row in rows)), 'tools_reviewed': len(rows),
              'run_requests_sent': len(mutations), 'rows': rows}
    Path('reports/all-tui-native-forms.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'rows'}), flush=True)
    raise SystemExit(0 if result['passed'] else 1)


if __name__ == '__main__':
    asyncio.run(main())
