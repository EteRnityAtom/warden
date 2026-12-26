import asyncio
import hashlib
import json
import os
import signal
from unittest.mock import patch

import psutil
import pytest

from warden.core import Controller, Rejected, Scope
from warden.harness import HarnessReader
from warden.ingest import normalize
from warden.workflows import harness_plan, import_workflow, inspect_workflow


def stopped(pid):
    try:
        return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True


async def wait_stopped(pid, deadline=10.0):
    """Poll until the child is gone or a zombie, not just for one wall second.

    Under a loaded suite the SIGKILL and the scheduler can take longer than the
    old 100x10ms window even though the reaping itself is immediate; the
    assertion still requires the child to stop, only the grace period is real.
    """
    waited = 0.0
    while waited < deadline:
        if stopped(pid):
            return True
        await asyncio.sleep(.05)
        waited += .05
    return stopped(pid)


def test_reviewed_workflow_binding_is_hash_locked_and_never_executes_source(tmp_path):
    source = tmp_path / 'workflow.json'
    source.write_text(json.dumps({'nodes': [{'id': 'remote-node', 'command': 'not executed'}]}))
    controller = Controller(Scope(['lab.test']), True)
    reviewed = inspect_workflow(str(source))
    binding = tmp_path / 'binding.json'
    binding.write_text(json.dumps({'version': 1, 'reviewed': True,
        'source_sha256': reviewed['source_sha256'], 'mappings': [
            {'source_node': 'remote-node', 'id': 'local', 'tool': 'httpx', 'input': 'target'}]}))
    with patch('asyncio.create_subprocess_exec', side_effect=AssertionError('import executed a command')):
        result = import_workflow(controller, str(source), str(binding), 'lab.test')
    assert result['pipeline']['nodes'][0]['tool'] == 'httpx'
    assert controller.jobs == {} and controller.runs == {}
    source.write_text(json.dumps({'nodes': [{'id': 'remote-node', 'command': 'changed'}]}))
    with pytest.raises(Rejected, match='changed since binding review'):
        import_workflow(controller, str(source), str(binding), 'lab.test')


def test_harness_plan_uses_only_selected_declared_tools(tmp_path):
    script = tmp_path / 'auto_recon_pipeline.sh'
    script.write_text('#!/bin/sh\n# subfinder katana nuclei\nexit 0\n')
    controller = Controller(Scope(['lab.test']), True)
    result = harness_plan(controller, tmp_path, script.name, 'lab.test', ['subfinder', 'katana'])
    assert {node['tool'] for node in result['pipeline']['nodes']} == {'subfinder', 'katana'}
    assert result['source_sha256'] and result['execution'] == 'not run'
    with pytest.raises(Rejected, match='not declared'):
        harness_plan(controller, tmp_path, script.name, 'lab.test', ['nmap'])


def test_harness_job_kill_terminates_its_real_process_group(tmp_path):
    async def scenario():
        marker = tmp_path / 'should-not-exist'
        (tmp_path / 'orchestration_harness.sh').write_text('#!/bin/sh\nsleep 30\ntouch "' + str(marker) + '"\n')
        controller = Controller(Scope(['127.0.0.1']), True)
        reader = HarnessReader(controller.scope, tmp_path)
        submitted = await reader.submit(controller, 'classes')
        job = controller.jobs[submitted['id']]
        for _ in range(100):
            if job.process:
                break
            await asyncio.sleep(.01)
        assert job.process is not None
        await controller.kill(job.id)
        assert job.state == 'killed'
        assert job.process.returncode is not None
        assert not marker.exists()
        await controller.close()

    asyncio.run(scenario())


def test_pacu_reviewed_export_is_candidate_only_scoped_and_redacts_credentials(tmp_path):
    payload = {'schema': 'warden.cloud-findings/v1', 'tool': 'pacu', 'findings': [
        {'check': 'iam-review', 'resource': 'arn:aws:iam::123456789012:user/example', 'severity': 'high',
         'evidence': {'SecretAccessKey': 'fixture-secret', 'description': 'review this permission'}}]}
    rows = normalize(payload)
    assert len(rows) == 1 and rows[0]['kind'] == 'finding_candidate'
    assert 'fixture-secret' not in rows[0]['raw']
    unredacted = json.dumps(payload['findings'][0], ensure_ascii=False, sort_keys=True)
    assert rows[0]['record_sha256'] == hashlib.sha256(rows[0]['raw'].encode()).hexdigest()
    assert rows[0]['record_sha256'] != hashlib.sha256(unredacted.encode()).hexdigest()
    report = tmp_path / 'report.json'
    report.write_text(json.dumps(payload))
    scope = tmp_path / 'resources.txt'
    scope.write_text('arn:aws:iam::123456789012:user/example\n')
    controller = Controller(Scope(['127.0.0.1']), True)
    assert controller.ingest(str(report), resource_scope=str(scope))['added'] == 1
    assert not controller.candidates[0]['verified']
    assert controller.coverage.records
    with pytest.raises(Rejected, match='reviewed'):
        normalize({'session': {'credentials': []}}, 'pacu')


def test_harness_reaps_children_after_the_leader_exits(tmp_path):
    async def scenario():
        pid_path = tmp_path / 'child.pid'
        (tmp_path / 'orchestration_harness.sh').write_text(
            '#!/bin/sh\nsleep 30 &\necho $! > "' + str(pid_path) + '"\nexit 0\n')
        controller = Controller(Scope(['127.0.0.1']), True)
        reader = HarnessReader(controller.scope, tmp_path)
        submitted = await reader.submit(controller, 'classes')
        job = controller.jobs[submitted['id']]
        try:
            for _ in range(100):
                if job.process and job.process.returncode is not None and pid_path.exists():
                    break
                await asyncio.sleep(.01)
            assert job.process.returncode == 0
            pid = int(pid_path.read_text())
            await controller.kill(job.id)
            assert await wait_stopped(pid)
            assert controller.running_jobs == 0
        finally:
            if job.process:
                try:
                    os.killpg(job.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            await controller.close()

    asyncio.run(scenario())


def test_normal_job_reaps_background_children_once(tmp_path, monkeypatch):
    async def scenario():
        pid_path = tmp_path / 'child.pid'
        launcher = tmp_path / 'subfinder'
        launcher.write_text('#!/bin/sh\nsleep 30 >/dev/null 2>&1 &\necho $! > "'
                            + str(pid_path) + '"\necho lab.test\n')
        launcher.chmod(0o700)
        monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
        controller = Controller(Scope(['lab.test']), True)
        submitted = await controller.submit('subfinder', 'lab.test', {'timeout': 10})
        job = controller.jobs[submitted['id']]
        try:
            await job.task
            assert job.state == 'succeeded', job.reason
            pid = int(pid_path.read_text())
            assert await wait_stopped(pid)
            assert job.reaped_process is job.process
            with patch('warden.core.os.killpg', side_effect=AssertionError('signalled an old group')):
                await controller.close()
        finally:
            try:
                os.killpg(job.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await controller.close()

    asyncio.run(scenario())
