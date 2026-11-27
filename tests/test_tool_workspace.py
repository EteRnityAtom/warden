import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from warden.core import Controller, Scope


class ToolWorkspaceTests(unittest.IsolatedAsyncioTestCase):
    async def test_injection_tool_default_results_are_private_tmpfs_and_cleaned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "workspace.json"
            binary = root / "sqlmap"
            code = (f"#!{sys.executable}\nimport os,json,pathlib\n"
                    f"pathlib.Path({str(marker)!r}).write_text(json.dumps({{"
                    "'home':os.environ['HOME'],'data':os.environ['XDG_DATA_HOME'],"
                    "'cwd':os.getcwd(),'unbuffered':os.environ['PYTHONUNBUFFERED']}))\n"
                    "pathlib.Path(os.environ['HOME'],'tool-results.log').write_text('fixture result')\n")
            binary.write_text(code)
            binary.chmod(0o700)
            controller = Controller(Scope(["127.0.0.1"]), True)
            try:
                with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                    submitted = await controller.submit("sqlmap", "http://127.0.0.1:9/public?id=1", {"timeout": 10})
                    job = controller.jobs[submitted["id"]]
                    await asyncio.wait_for(job.task, 20)
                context = json.loads(marker.read_text())
                assert context['home'].startswith('/dev/shm/warden-tool-')
                assert context['home'] == context['data'] == context['cwd']
                assert context['unbuffered'] == '1'
                assert not Path(context['home']).exists()
                assert job.tool_workspace is None
            finally:
                await controller.close()
