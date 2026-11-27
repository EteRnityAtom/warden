#!/usr/bin/env python3
"""Disposable loopback UI fixture; never connects to a public target."""

import argparse
import asyncio
import json
import os
import signal
import sys
import tempfile
from pathlib import Path

from warden.adapters.registry import reload_custom
from warden.custom_tools import save
from warden.daemon import serve
from warden.presets import PresetStore
from warden.web import Dashboard
from warden.workspaces import WorkspaceManager


async def main(duration):
    with tempfile.TemporaryDirectory(prefix='wui-') as temporary:
        root = Path(temporary)
        os.environ['XDG_DATA_HOME'] = str(root / 'data')
        os.environ.pop('WARDEN_CUSTOM_TOOLS', None)
        os.environ.pop('WARDEN_TUI_PROFILES', None)
        script = root / 'fixture.py'
        script.write_text('import sys,time\nprint(sys.argv[1],flush=True)\ntime.sleep(.2)\n')
        save({'name': 'browser-fixture', 'executable': sys.executable, 'args': [str(script), '{target}'],
              'input': {'kind': 'url'}, 'output': {'format': 'lines', 'kind': 'endpoint'},
              'options': {'count': {'flag': '--count', 'type': 'int', 'minimum': 1, 'maximum': 20}}})
        reload_custom()
        manager = WorkspaceManager(root / 'workspaces')
        presets = PresetStore(root / 'presets')
        presets.save('browser-fixture', {'version': 1, 'target': 'http://127.0.0.1/', 'nodes': [
            {'id': 'local', 'tool': 'browser-fixture', 'input': 'target'}]})
        socket = root / 'fixture.sock'
        service = asyncio.create_task(serve(socket, None, True, 3, 5, native_mode=True, enforce_scope=False))
        dashboard = None
        stopped = asyncio.Event()
        for signum in (signal.SIGINT, signal.SIGTERM):
            asyncio.get_running_loop().add_signal_handler(signum, stopped.set)
        try:
            for _ in range(200):
                if socket.exists():
                    break
                await asyncio.sleep(.02)
            dashboard = Dashboard(socket, workspace_manager=manager, profiles={'fixture': socket}, preset_store=presets).start()
            print(json.dumps({'url': dashboard.url, 'pid': os.getpid(), 'temporary_root': str(root),
                              'fixture_tool': 'browser-fixture', 'public_requests': 0}), flush=True)
            try:
                await asyncio.wait_for(stopped.wait(), duration)
            except TimeoutError:
                pass
        finally:
            if dashboard:
                for name in list(manager.records()):
                    await asyncio.to_thread(dashboard.call, manager.stop(name, discard=True))
                dashboard.stop()
            service.cancel()
            await asyncio.gather(service, return_exceptions=True)
            print(json.dumps({'cleaned': True, 'public_requests': 0}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--duration', type=int, default=600)
    asyncio.run(main(parser.parse_args().duration))
