import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from warden.core import Controller, Job, Scope


@pytest.mark.parametrize('action', ['stop', 'close'])
def test_stopping_watch_during_runner_await_does_not_swallow_cancellation(action):
    async def scenario():
        controller = Controller(Scope(['lab.invalid']), True)
        entered = asyncio.Event()
        job = Job('fixture', 'subfinder', 'lab.invalid', [])
        job.state = 'running'

        async def runner():
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                # This is the real runner's contract: record a killed job and
                # complete normally rather than propagating cancellation.
                job.state = 'killed'

        job.task = asyncio.create_task(runner())
        controller.jobs[job.id] = job
        monitor = {'id': 'watch', 'tool': 'subfinder', 'target': 'lab.invalid', 'options': {},
                   'interval': 86400, 'state': 'running', 'last_job': None, 'last_diff': None}
        controller.monitors['watch'] = monitor
        submit = AsyncMock(return_value={'id': job.id})
        with patch.object(controller, 'submit', submit):
            monitor['task'] = asyncio.create_task(controller._monitor_loop(monitor))
            await entered.wait()
            await asyncio.sleep(0)
            assert monitor['last_job'] == job.id
            try:
                operation = controller.monitor_stop('watch') if action == 'stop' else controller.close()
                await asyncio.wait_for(operation, 1)
                assert monitor['state'] == 'stopped'
                assert job.task.done() and job.state == 'killed'
                assert submit.await_count == 1
            finally:
                monitor['task'].cancel()
                job.task.cancel()
                await asyncio.gather(monitor['task'], job.task, return_exceptions=True)
    asyncio.run(scenario())
