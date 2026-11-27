import asyncio
import sys
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.cli import parser
from warden.core import Controller, Rejected, Scope
from warden.custom_tools import CustomAdapter, validate
from warden.daemon import request, serve


def spec(target="https://lab.invalid"):
    return {"version": 1, "name": "nightly", "target": target,
            "nodes": [{"id": "probe", "tool": "httpx", "input": "target"}]}


def test_pipeline_schedule_validates_and_stops_cleanly():
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True, native_mode=True)
        try:
            with pytest.raises(Rejected, match="interval"):
                await controller.pipeline_schedule(spec(), 0)
            with pytest.raises(Rejected, match="target"):
                await controller.pipeline_schedule(spec("https://outside.invalid"), 60)
            view = await controller.pipeline_schedule(spec(), 3600, "nightly")
            assert view["name"] == "nightly" and view["state"] == "running"
            assert view["node_count"] == 1 and view["last_run"] is None
            assert controller.pipeline_schedules()[0]["id"] == view["id"]
            stopped = await controller.pipeline_unschedule(view["id"])
            assert stopped["state"] == "stopped"
            with pytest.raises(Rejected, match="unknown"):
                await controller.pipeline_unschedule("missing")
        finally:
            await controller.close()
    asyncio.run(scenario())


def test_pipeline_schedule_executes_a_run_and_records_the_result(tmp_path):
    async def scenario():
        script = tmp_path / 'scheduled.py'
        script.write_text('import sys\nprint(sys.argv[1]+"/scheduled",flush=True)\n')
        tool = CustomAdapter(validate({'name': 'scheduled-fixture', 'executable': sys.executable,
            'args': [str(script), '{target}'], 'input': {'kind': 'url'},
            'output': {'format': 'lines', 'kind': 'endpoint'}}))
        with patch.dict(registry.ADAPTERS, {tool.name: tool}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                schedule = await controller.pipeline_schedule({
                    'version': 1, 'name': 'scheduled', 'target': 'http://127.0.0.1:9999',
                    'timeout': 20,
                    'nodes': [{'id': 'probe', 'tool': 'scheduled-fixture', 'input': 'target'}]}, 1)
                for _ in range(50):
                    current = controller.schedules[schedule['id']]
                    if current['last_state'] is not None:
                        break
                    await asyncio.sleep(.1)
                current = controller.schedules[schedule['id']]
                assert current['last_state'] == 'succeeded'
                assert current['last_run'] in controller.runs
                assert controller.candidates
                await controller.pipeline_unschedule(schedule['id'])
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_schedule_commands_are_available_from_the_cli_parser(tmp_path):
    assert parser().parse_args(['pipeline-schedule', str(tmp_path / 'p.yaml'),
                                '--interval', '60', '--name', 'nightly']).interval == 60
    assert parser().parse_args(['pipeline-schedules']).cmd == 'pipeline-schedules'
    assert parser().parse_args(['pipeline-unschedule', 'abc']).schedule == 'abc'
    assert parser().parse_args(['scope-import', str(tmp_path / 'program.json'),
                                '--output', str(tmp_path / 'scope.txt')]).output.name == 'scope.txt'


def test_schedule_ipc_commands_reach_the_controller(tmp_path):
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True, native_mode=True)
        socket_path = tmp_path / 'warden.sock'
        scope_path = tmp_path / 'scope.txt'
        scope_path.write_text('lab.invalid\n', encoding='utf-8')
        with patch('warden.daemon.Controller', return_value=controller):
            server = asyncio.create_task(serve(socket_path, scope_path, True, 2, 5))
            try:
                for _ in range(100):
                    if socket_path.exists():
                        break
                    await asyncio.sleep(.01)
                reply = await request(socket_path, {
                    'cmd': 'pipeline-schedule', 'spec': spec('http://lab.invalid'),
                    'interval': 3600, 'name': 'ipc-nightly'})
                assert reply['ok'] and reply['result']['name'] == 'ipc-nightly'
                schedules = await request(socket_path, {'cmd': 'pipeline-schedules'})
                assert schedules['ok'] and schedules['result'][0]['name'] == 'ipc-nightly'
                stopped = await request(socket_path, {
                    'cmd': 'pipeline-unschedule', 'schedule': reply['result']['id']})
                assert stopped['ok'] and stopped['result']['state'] == 'stopped'
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
                await controller.close()
    asyncio.run(scenario())


def test_pipeline_schedule_rejects_invalid_pipeline_before_storing():
    async def scenario():
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        try:
            broken = spec()
            broken["nodes"][0]["input"] = {"from": ["missing"]}
            with pytest.raises(Rejected, match="unknown node"):
                await controller.pipeline_schedule(broken, 3600)
            assert not controller.schedules
        finally:
            await controller.close()
    asyncio.run(scenario())
