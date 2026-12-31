import asyncio
import json
import sqlite3
import sys
import threading
import time
from unittest.mock import patch

import pytest

from warden.core import (Controller, GAU_PROVIDER_TIMEOUT, Job, Rejected, Scope,
                         WAYMORE_PROVIDER_TIMEOUT, scan_wordlist)
from warden.pipelines import (bounded_gather, bounded_job_options, execute, stage_width,
                              target_priority, url_params, validate)
from warden.planning import prepare


def test_bounded_stages_prioritize_the_seed_host_over_alphabetical_subdomains():
    values = ["https://oig.example.org/", "https://science.example.org/",
              "https://www.example.org/", "https://example.org/"]
    ordered = sorted(values, key=lambda value: target_priority(value, "https://www.example.org/"))
    assert ordered[0] == "https://www.example.org/"
    assert ordered[1] == "https://example.org/"
    assert set(ordered[2:]) == {"https://oig.example.org/", "https://science.example.org/"}


def test_gau_default_keeps_every_provider_in_a_bounded_fanout_and_honors_overrides():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    options, command = controller._prepare("gau", "lab.test", {})
    assert options["providers"] == "wayback,commoncrawl,otx,urlscan"
    assert command[0] == sys.executable
    assert "warden.gau_bridge" in command
    assert command[command.index("--providers") + 1] == "wayback,commoncrawl,otx,urlscan"
    assert command[command.index("--concurrency") + 1] == "4"
    assert command[command.index("--provider-timeout") + 1] == str(GAU_PROVIDER_TIMEOUT)
    base = json.loads(command[command.index("--base-json") + 1])
    assert "--threads" in base and base[base.index("--threads") + 1] == "100"
    assert base[base.index("--timeout") + 1] == "20"
    assert base[base.index("--retries") + 1] == "0"

    options, command = controller._prepare("gau", "lab.test", {"providers": "wayback"})
    assert options["providers"] == "wayback"
    assert command[0] == sys.executable
    assert "warden.gau_bridge" in command
    assert command[command.index("--providers") + 1] == "wayback"
    assert command[command.index("--concurrency") + 1] == "1"

    # Unlimited workflow stages still give every provider lane a hard cap.
    _options, command = controller._prepare("gau", "lab.test",
                                            {"timeout": 0, "stall_timeout": 0})
    assert int(command[command.index("--provider-timeout") + 1]) == GAU_PROVIDER_TIMEOUT


def test_waymore_default_uses_bounded_per_provider_lanes_for_unlimited_stages():
    from warden import waymore_bridge

    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    # The host build may be an older Waymore without --stream; this contract
    # covers the reviewed modern CLI, while the legacy path has its own tests.
    with patch.object(waymore_bridge, "waymore_capabilities",
                      waymore_bridge._modern_capabilities):
        _options, command = controller._prepare("waymore", "lab.test",
                                                {"timeout": 0, "stall_timeout": 0})
    assert command[0] == sys.executable
    assert "warden.waymore_bridge" in command
    providers = ("wayback", "commoncrawl", "otx", "urlscan",
                 "virustotal", "intelx", "ghostarchive")
    assert command[command.index("--providers") + 1] == ",".join(providers)
    assert command[command.index("--provider-timeout") + 1] == str(WAYMORE_PROVIDER_TIMEOUT)
    base = json.loads(command[command.index("--command-json") + 1])
    assert "--providers" not in base
    assert "--stream" in base
    assert base[base.index("-t") + 1] == "30"
    assert base[base.index("-r") + 1] == "1"
    assert base[base.index("-wrlr") + 1] == "0"
    assert base[base.index("-urlr") + 1] == "0"
    assert base[base.index("-lr") + 1] == "2"
    assert base[base.index("-mode") + 1] == "U"


def test_gau_fanout_passes_a_proxy_to_every_provider_lane():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    _options, command = controller._prepare("gau", "lab.test",
                                           {"proxy": "http://127.0.0.1:8080"})
    base = json.loads(command[command.index("--base-json") + 1])
    assert base[base.index("--proxy") + 1] == "http://127.0.0.1:8080"
    # The bridge adds the target per lane; a second copy in the base would
    # give gau two positional arguments.
    assert "lab.test" not in base


def test_gau_fanout_rejects_empty_providers_and_malformed_threads():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    with pytest.raises(Rejected, match="at least one provider"):
        controller._prepare("gau", "lab.test", {"providers": ", ,"})
    with pytest.raises(Rejected, match="threads"):
        controller._prepare("gau", "lab.test", {"threads": "bad"})
    with pytest.raises(Rejected, match="threads"):
        controller._prepare("gau", "lab.test", {"threads": 0})


def test_gau_fanout_deduplicates_providers_before_sizing_lanes():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    _options, command = controller._prepare(
        "gau", "lab.test", {"providers": "wayback, wayback, otx,wayback", "threads": 3}
    )
    assert command[command.index("--providers") + 1] == "wayback,otx"
    assert command[command.index("--concurrency") + 1] == "2"


def test_selected_pipeline_routes_scoped_outputs_and_returns_only_parameter_urls(tmp_path):
    async def scenario():
        controller = Controller(Scope(['lab.test', '*.lab.test']), True)
        launched = []

        async def submit(tool, target, options, **kwargs):
            assert controller.scope.allows(target)
            launched.append((tool, target))
            job = Job(str(len(launched)), tool, target, [], options=dict(options))
            controller.jobs[job.id] = job

            async def emit():
                if tool == 'subfinder':
                    controller._candidate(job, 'a.lab.test')
                    controller._candidate(job, 'outside.test')
                elif tool == 'katana':
                    for path in ('/plain', '/search?q=1'):
                        controller._candidate(job, json.dumps({'request': {'endpoint': target + path}}))
                job.state = 'succeeded'

            job.task = asyncio.create_task(emit())
            return job.view()

        # submit() is replaced by a fake runner, so do not require the host's
        # PATH to contain subfinder and katana for this routing test.
        with (
            patch.object(controller, 'submit', side_effect=submit),
            patch('warden.pipelines.missing_executable', return_value=''),
        ):
            result = await controller.run_recipe('url-params', 'lab.test', {}, 100,
                                                 ['subfinder', 'katana'])
            await controller.runs[result['id']]['task']
        assert controller.runs[result['id']]['state'] == 'succeeded'
        assert {tool for tool, _target in launched} == {'subfinder', 'katana'}
        assert len(launched) == 3
        rows = controller.candidates_view(params_only=True, run=result['id'])
        assert rows['total'] == 2
        assert all('?q=1' in row['value'] for row in rows['rows'])
        destination = tmp_path / 'urls.ndjson'
        await controller.export_async(str(destination), 'ndjson', params_only=True, run=result['id'])
        assert len(destination.read_text().splitlines()) == 2
        assert controller.dropped == 1
        await controller.close()

    asyncio.run(scenario())


def test_pipeline_limits_have_no_job_budget_and_drop_the_legacy_field():
    controller = Controller(Scope(['lab.test']), True)
    spec = validate(controller, {'version': 1, 'target': 'lab.test', 'nodes': [
        {'id': 'probe', 'tool': 'httpx'}]})
    assert spec['max_targets'] == 0 and 'max_jobs' not in spec and spec['timeout'] == 0
    explicit = validate(controller, {'version': 1, 'target': 'lab.test', 'max_targets': 0,
                                     'max_jobs': 0, 'timeout': 0,
                                     'nodes': [{'id': 'probe', 'tool': 'httpx'}]})
    assert (explicit['max_targets'] == 0 and 'max_jobs' not in explicit
            and explicit['timeout'] == 0)
    legacy = validate(controller, {'version': 1, 'target': 'lab.test', 'max_jobs': 1,
                                   'nodes': [{'id': 'probe', 'tool': 'httpx'}]})
    assert 'max_jobs' not in legacy
    with pytest.raises(Rejected, match='max_jobs'):
        validate(controller, {'version': 1, 'target': 'lab.test', 'max_jobs': -1,
                              'nodes': [{'id': 'probe', 'tool': 'httpx'}]})
    # No pipeline deadline leaves the per-tool job timeout untouched.
    assert bounded_job_options({'timeout': 30}, None) == {'timeout': 30}


def test_pipeline_without_a_budget_keeps_every_stage_input():
    async def scenario():
        class FakeController:
            def __init__(self):
                self.scope = Scope(['lab.test'])
                self.jobs, self.candidates, self.checkpoints = {}, [], None
                self.submitted = []

            def event(self, *args, **kwargs):
                pass

            def _checkpoint_inputs(self, run_id, node_id, values):
                return {value: f'{node_id}-{index}' for index, value in enumerate(values)}

            async def _checkpoint_inputs_async(self, run_id, node_id, values, *, kind='endpoint'):
                return self._checkpoint_inputs(run_id, node_id, values)

            def _checkpoint_node_state(self, *args, **kwargs):
                pass

            def _checkpoint_node_finished(self, *args, **kwargs):
                pass

            async def _checkpoint_node_finished_async(self, *args, **kwargs):
                pass

            def _checkpoint_finish_run(self, *args, **kwargs):
                pass

            def _finish_run_probe_coverage(self, jobs):
                pass

            async def kill(self, job_id):
                pass

            async def submit(self, tool, target, options, **kwargs):
                self.submitted.append((tool, target))
                job = Job(f'j{len(self.submitted)}', tool, target, [], options=dict(options))
                self.jobs[job.id] = job
                if tool == 'katana':
                    job.outputs.update(('endpoint', f'https://lab.test/{index}')
                                       for index in range(120))
                job.state = 'succeeded'
                job.task = asyncio.create_task(asyncio.sleep(0))
                return job.view()

        controller = FakeController()
        spec = {'version': 1, 'target': 'lab.test', 'max_targets': 0,
                'timeout': 3600, 'params_only': False, 'name': 'unlimited',
                'nodes': [
                    {'id': 'seed', 'tool': 'katana', 'input': 'target',
                     'output': 'endpoint', 'options': {}},
                    {'id': 'probe', 'tool': 'httpx',
                     'input': {'from': ['seed'], 'kind': 'endpoint'},
                     'output': 'endpoint', 'options': {}},
                ], '_deadline_at': None}
        run = {'id': 'run', 'kind': 'pipeline', 'recipe': 'unlimited', 'target': 'lab.test',
               'state': 'running', 'started': time.time(), 'ended': None, 'params_only': False,
               'job_ids': [], 'max_hosts': 0,
               'summary': {'submitted': 0, 'truncated': 0, 'held': 0, 'params_only': False},
               'nodes': {node['id']: {'tool': node['tool'], 'state': 'queued', 'jobs': [],
                                      'reason': '', 'dependencies': [], 'started': None,
                                      'ended': None} for node in spec['nodes']}}
        await execute(controller, run, spec)
        assert run['state'] == 'succeeded'
        assert len([tool for tool, _target in controller.submitted if tool == 'httpx']) == 120


def test_uncapped_preparams_and_params_launch_past_the_old_4000_job_budget():
    async def scenario():
        class FakeController:
            parallel = 64

            def __init__(self):
                self.scope = Scope(['lab.test'])
                self.jobs, self.candidates, self.checkpoints = {}, [], None
                self.submitted = []

            def event(self, *args, **kwargs):
                pass

            def _checkpoint_inputs(self, run_id, node_id, values):
                return {value: f'{node_id}-{index}' for index, value in enumerate(values)}

            async def _checkpoint_inputs_async(self, run_id, node_id, values, *, kind='endpoint'):
                return self._checkpoint_inputs(run_id, node_id, values)

            def _checkpoint_node_state(self, *args, **kwargs):
                pass

            def _checkpoint_node_finished(self, *args, **kwargs):
                pass

            async def _checkpoint_node_finished_async(self, *args, **kwargs):
                pass

            def _checkpoint_finish_run(self, *args, **kwargs):
                pass

            def _finish_run_probe_coverage(self, jobs):
                pass

            async def kill(self, job_id):
                pass

            async def submit(self, tool, target, options, *, stdin_values=None, **kwargs):
                self.submitted.append((tool, target))
                job = Job(f'j{len(self.submitted)}', tool, target, [], options=dict(options))
                self.jobs[job.id] = job
                if tool == 'seed-fixture':
                    job.outputs.update(('endpoint', f'https://lab.test/item{index}?id={index}')
                                       for index in range(4100))
                elif stdin_values:
                    job.outputs.update(('endpoint', value) for value in stdin_values)
                else:
                    job.outputs.add(('endpoint', target))
                job.state = 'succeeded'
                job.task = asyncio.create_task(asyncio.sleep(0))
                return job.view()

        controller = FakeController()
        spec = {'version': 1, 'target': 'lab.test', 'max_targets': 0, 'max_jobs': 4000,
                'timeout': 3600, 'params_only': False, 'name': 'uncapped-params',
                'nodes': [
                    {'id': 'seed', 'tool': 'seed-fixture', 'input': 'target',
                     'output': 'endpoint', 'options': {}},
                    {'id': 'preparams', 'tool': 'httpx',
                     'input': {'from': ['seed'], 'kind': 'endpoint', 'transform': 'url'},
                     'output': 'endpoint', 'options': {'rank_params': True}},
                    {'id': 'params', 'tool': 'arjun',
                     'input': {'from': ['preparams', 'seed'], 'kind': 'endpoint',
                               'transform': 'url'},
                     'output': 'endpoint', 'options': {}},
                ], '_deadline_at': None}
        run = {'id': 'run', 'kind': 'pipeline', 'recipe': 'uncapped-params',
               'target': 'lab.test', 'state': 'running', 'started': time.time(),
               'ended': None, 'params_only': False, 'job_ids': [], 'max_hosts': 0,
               'summary': {'submitted': 0, 'truncated': 0, 'held': 0, 'params_only': False},
               'nodes': {node['id']: {'tool': node['tool'], 'state': 'queued', 'jobs': [],
                                      'reason': '', 'dependencies': [], 'started': None,
                                      'ended': None} for node in spec['nodes']}}
        await execute(controller, run, spec)
        assert run['state'] == 'succeeded'
        assert 'capped' not in run['summary']
        # HTTPX batches 100 URLs per job; arjun is still one job per URL.
        assert run['summary']['submitted'] == 1 + 41 + 4100
        for identity in ('preparams', 'params'):
            node = run['nodes'][identity]
            assert node['state'] == 'succeeded'
            assert node['input_count'] == 4100
            assert node['output_count'] == 4100
            assert 'job budget' not in node['reason']
        assert len(run['nodes']['preparams']['jobs']) == 41
        assert len(run['nodes']['params']['jobs']) == 4100
        assert sum(1 for tool, _target in controller.submitted if tool == 'httpx') == 41
        assert sum(1 for tool, _target in controller.submitted if tool == 'arjun') == 4100

    asyncio.run(scenario())


def test_pipeline_stage_bounds_concurrent_launches():
    async def scenario():
        class FakeController:
            parallel = 3

            def __init__(self):
                self.scope = Scope(['lab.test'])
                self.jobs, self.candidates, self.checkpoints = {}, [], None
                self.submitted, self.tasks_at_submit = [], []

            def event(self, *args, **kwargs):
                pass

            def _checkpoint_inputs(self, run_id, node_id, values):
                return {value: f'{node_id}-{index}' for index, value in enumerate(values)}

            async def _checkpoint_inputs_async(self, run_id, node_id, values, *, kind='endpoint'):
                return self._checkpoint_inputs(run_id, node_id, values)

            def _checkpoint_node_state(self, *args, **kwargs):
                pass

            def _checkpoint_node_finished(self, *args, **kwargs):
                pass

            async def _checkpoint_node_finished_async(self, *args, **kwargs):
                pass

            def _checkpoint_finish_run(self, *args, **kwargs):
                pass

            def _finish_run_probe_coverage(self, jobs):
                pass

            async def kill(self, job_id):
                pass

            async def submit(self, tool, target, options, **kwargs):
                self.tasks_at_submit.append(len(asyncio.all_tasks()))
                self.submitted.append((tool, target))
                job = Job(f'j{len(self.submitted)}', tool, target, [], options=dict(options))
                self.jobs[job.id] = job
                if tool == 'katana':
                    job.outputs.update(('endpoint', f'https://lab.test/{index}')
                                       for index in range(120))
                job.state = 'succeeded'
                job.task = asyncio.create_task(asyncio.sleep(0.01))
                return job.view()

        controller = FakeController()
        spec = {'version': 1, 'target': 'lab.test', 'max_targets': 0,
                'timeout': 3600, 'params_only': False, 'name': 'unlimited',
                'nodes': [
                    {'id': 'seed', 'tool': 'katana', 'input': 'target',
                     'output': 'endpoint', 'options': {}},
                    {'id': 'probe', 'tool': 'arjun',
                     'input': {'from': ['seed'], 'kind': 'endpoint'},
                     'output': 'endpoint', 'options': {}},
                ], '_deadline_at': None}
        run = {'id': 'run', 'kind': 'pipeline', 'recipe': 'unlimited', 'target': 'lab.test',
               'state': 'running', 'started': time.time(), 'ended': None, 'params_only': False,
               'job_ids': [], 'max_hosts': 0,
               'summary': {'submitted': 0, 'truncated': 0, 'held': 0, 'params_only': False},
               'nodes': {node['id']: {'tool': node['tool'], 'state': 'queued', 'jobs': [],
                                      'reason': '', 'dependencies': [], 'started': None,
                                      'ended': None} for node in spec['nodes']}}
        await execute(controller, run, spec)
        assert run['state'] == 'succeeded'
        assert len(controller.submitted) == 121
        # 120 stage inputs used to become 120 concurrent tasks; the stage now
        # feeds them through a worker pool sized by the parallel limit (3).
        assert max(controller.tasks_at_submit) <= 16

    asyncio.run(scenario())


def test_stage_width_follows_the_configured_parallel_limit():
    class Config:
        def __init__(self, parallel):
            self.parallel = parallel

    assert stage_width(Config(1)) == 1
    assert stage_width(Config(3)) == 3
    # No fixed ceiling: a workspace with 64 slots gets 64 stage launches.
    assert stage_width(Config(64)) == 64
    # 0 means unlimited, so the stage must not become one sequential worker.
    assert stage_width(Config(0)) == 0


def test_unlimited_stage_width_runs_every_launch_concurrently():
    async def scenario():
        started = []
        release = asyncio.Event()

        async def factory(value):
            started.append(value)
            await release.wait()
            return value

        task = asyncio.create_task(bounded_gather(factory, [1, 2, 3, 4], 0))
        for _ in range(100):
            if len(started) == 4:
                break
            await asyncio.sleep(0.01)
        assert sorted(started) == [1, 2, 3, 4]
        release.set()
        assert sorted(await task) == [1, 2, 3, 4]

    asyncio.run(scenario())


def test_pipeline_rejects_cycles_unknown_tools_and_implicit_selection():
    controller = Controller(Scope(['lab.test']), True)
    with pytest.raises(Rejected, match='explicitly selected'):
        url_params('lab.test', None)
    with pytest.raises(Rejected, match='cycle'):
        validate(controller, {'version': 1, 'target': 'lab.test', 'nodes': [
            {'id': 'a', 'tool': 'httpx', 'input': {'from': ['b']}},
            {'id': 'b', 'tool': 'katana', 'input': {'from': ['a']}},
        ]})
    with pytest.raises(Rejected, match='finite launchable'):
        validate(controller, {'version': 1, 'target': 'lab.test', 'nodes': [
            {'id': 'a', 'tool': 'smuggler'},
        ]})


def test_selected_validation_stages_are_auto_wired_to_parameter_urls():
    plan = url_params('https://lab.test', ['katana', 'dalfox', 'sqlmap'])
    xss = next(node for node in plan['nodes'] if node['id'] == 'dalfox')
    sqli = next(node for node in plan['nodes'] if node['id'] == 'sqlmap')
    assert xss['input'] == {'from': ['katana'], 'kind': 'endpoint', 'params_only': True}
    assert xss['output'] == 'finding_candidate' and 'max_targets' not in xss
    assert sqli['input'] == xss['input'] and sqli['output'] == 'finding_candidate'
    assert [node['id'] for node in plan['nodes']] == ['katana', 'dalfox', 'sqlmap']
    assert all('max_targets' not in node for node in plan['nodes'])
    assert url_params('https://lab.test', ['katana', 'dalfox'], max_targets=3)['nodes'][-1]['max_targets'] == 3


def test_parameter_recipe_sends_archive_tools_to_live_hosts_only():
    plan = url_params('https://lab.test',
                      ['subfinder', 'httpx', 'gau', 'waybackurls', 'urlfinder', 'katana'])
    nodes = {node['id']: node for node in plan['nodes']}
    for tool in ('gau', 'waybackurls', 'urlfinder'):
        assert nodes[tool]['input']['from'] == ['httpx'], tool
        assert nodes[tool]['input']['kind'] == 'endpoint', tool
        assert nodes[tool]['input']['transform'] == 'host', tool
    assert nodes['katana']['input'] == {'from': ['httpx'], 'kind': 'endpoint', 'transform': 'url'}


def test_parameter_recipe_retains_duplicate_content_urls_and_respects_explicit_override():
    from warden.adapters.native_args import expand
    from warden.core import command_for

    plan = url_params('https://lab.test', ['katana'])
    assert plan['nodes'][0]['options']['disable_unique_filter'] is True
    options = expand('katana', {'native_args': '-disable-unique-filter -d 2'})
    assert options['disable_unique_filter'] is True
    assert '-duf' in command_for('katana', 'https://lab.test', options, 5)
    override = url_params('https://lab.test', ['katana'], {'katana': {'disable_unique_filter': False}})
    assert override['nodes'][0]['options']['disable_unique_filter'] is False


def test_async_snapshot_does_not_block_and_is_a_consistent_copy(tmp_path):
    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True)
        job = Job('one', 'httpx', 'http://127.0.0.1/', [])
        controller.jobs[job.id] = job
        controller._candidate(job, json.dumps({'url': job.target}))
        original = Controller.save
        destination = tmp_path / 'state.sqlite'

        def slow_save(snapshot, *args):
            time.sleep(.15)
            return original(snapshot, *args)

        with patch.object(Controller, 'save', slow_save):
            writer = asyncio.create_task(controller.save_async(str(destination)))
            await asyncio.sleep(.03)
            assert not writer.done()
            controller.candidates[0]['verified'] = True
            controller.candidates[0]['proof'] = 'new proof after snapshot'
            result = await writer
        assert result['snapshot_at'] > 0
        with sqlite3.connect(destination) as database:
            assert database.execute('SELECT verified, proof FROM candidates').fetchone() == (0, None)
        assert controller.candidates[0]['verified'] is True
        await controller.close()

    asyncio.run(scenario())


def test_preview_uses_submit_validation_without_creating_a_job():
    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True)
        with patch('warden.planning.shutil.which', return_value=sys.executable), patch(
                'asyncio.create_subprocess_exec', side_effect=AssertionError('preview spawned a process')):
            plan = await prepare(controller, 'nmap', '127.0.0.1', {'ports': '80', 'attempt_timeout': 1})
        assert plan['valid'] and plan['plan'] and plan['protocol']['version'] == 2
        assert '80' in plan['argv']
        assert controller.jobs == {}
        denied = await prepare(controller, 'nmap', 'outside.test', {})
        assert not denied['valid']
        assert controller.jobs == {}
        await controller.close()

    asyncio.run(scenario())


def test_bbot_serialized_and_dictionary_data_share_an_identity_without_losing_descriptions():
    controller = Controller(Scope(['127.0.0.1']), True)
    payload = {'url': 'http://127.0.0.1/', 'description': 'x' * 200 + 'one'}
    job = Job('one', 'bbot', '127.0.0.1', [])
    controller._candidate(job, json.dumps({'type': 'FINDING', 'data_json': json.dumps(payload)}))
    controller._candidate(job, json.dumps({'type': 'FINDING', 'data': payload}))
    assert len(controller.candidates) == 1
    controller._candidate(job, json.dumps({'type': 'FINDING', 'data': {**payload, 'description': 'x' * 200 + 'two'}}))
    assert len(controller.candidates) == 2


def test_wordlist_cache_is_content_and_permission_specific(tmp_path):
    path = tmp_path / 'words.txt'
    path.write_text('public\nsearch\n')
    assert scan_wordlist(str(path)) == 2
    path.write_text('admin\n')
    assert scan_wordlist(str(path), allow_sensitive=True) == 1
    assert scan_wordlist(str(path)) == 1
    path.write_text('search\n')
    assert scan_wordlist(str(path)) == 1
    cancelled = threading.Event()
    cancelled.set()
    path.write_text('different\n')
    with pytest.raises(InterruptedError):
        scan_wordlist(str(path), cancelled=cancelled)


def test_cancelled_wordlist_check_stops_its_worker(tmp_path):
    async def scenario():
        started, stopped = threading.Event(), threading.Event()

        def slow_scan(_path, _approved, cancelled, _ignore_comments=False, _dirsearch_extensions=False, **_kwargs):
            started.set()
            if cancelled.wait(2):
                stopped.set()
                raise InterruptedError('cancelled')
            raise AssertionError('worker did not receive cancellation')

        with patch('warden.core.scan_wordlist', side_effect=slow_scan):
            task = asyncio.create_task(Controller._check_wordlist('ffuf', {'wordlist': str(tmp_path / 'words')}))
            assert await asyncio.to_thread(started.wait, 1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert await asyncio.to_thread(stopped.wait, 1)

    asyncio.run(scenario())


def test_attempt_budget_includes_prelaunch_work():
    async def scenario():
        controller = Controller(Scope(['127.0.0.1']), True)
        controller.backoff_base = .01
        late_steps = []

        async def slow_prepare(job, _timeout):
            await asyncio.sleep(1.15)
            late_steps.append(job.id)
            job.returncode = 0

        with patch.object(controller, '_run_once', side_effect=slow_prepare):
            submitted = await controller.submit('whatweb', 'http://127.0.0.1/',
                                                 {'timeout': 5, 'attempt_timeout': 1})
            job = controller.jobs[submitted['id']]
            await job.task
        assert late_steps == []
        assert job.state in {'failed', 'quarantined'}
        assert controller.running_jobs == controller.reserved_rate == 0
        await controller.close()

    asyncio.run(scenario())


@pytest.mark.parametrize('name', ['trickest', 'trickest-cli'])
def test_readiness_uses_real_trickest_executable_and_same_key_gate_for_both_names(name):
    from warden.planning import readiness

    with patch('warden.secrets._keyring', return_value=None):
        controller = Controller(Scope(['127.0.0.1']), True)
    with patch('warden.planning.shutil.which', side_effect=lambda binary: '/fixture/trickest-cli'
               if binary == 'trickest-cli' else None):
        result = readiness(controller, name)
        assert result['installed'] and result['binary'] == 'trickest-cli'
        assert not result['ready'] and result['missing_keys'] == ['TRICKEST_TOKEN']
        assert result['launch_command'] == 'run-trickest' and result['requires_reviewed_binding']


def test_readiness_rejects_a_python_httpx_binary(tmp_path):
    from warden.planning import readiness

    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    cases = [
        ("Usage: httpx <URL> [OPTIONS]\n -m, --method METHOD\n -j, --json TEXT\n", False),
        ("httpx is a fast multi-purpose HTTP toolkit\n -u, -target string[]\n -silent\n"
         " -duc, -disable-update-check\n", True),
    ]
    for index, (help_text, expected_ready) in enumerate(cases):
        binary = tmp_path / f"httpx-{index}"
        binary.write_text("#!/bin/sh\ncat <<'EOF'\n" + help_text + "EOF\n")
        binary.chmod(0o755)
        with patch('warden.planning.shutil.which',
                   side_effect=lambda name, path=binary: str(path) if name == 'httpx' else None):
            result = readiness(controller, 'httpx')
        assert result['installed'] is True
        assert result['ready'] == expected_ready
        if not expected_ready:
            assert any('ProjectDiscovery httpx' in reason for reason in result['reasons'])


def test_readiness_requires_a_trickest_binding_even_in_native_mode():
    from warden.planning import readiness

    with patch('warden.secrets._keyring', return_value=None):
        controller = Controller(Scope(['127.0.0.1']), True, native_mode=True)
    with patch('warden.planning.shutil.which', return_value='/fixture/trickest-cli'):
        result = readiness(controller, 'trickest')
    # Native mode used to hide both gaps, so the card said ready while
    # run-trickest refused every launch.
    assert result['ready'] is False
    assert result['missing_keys'] == ['TRICKEST_TOKEN']
    assert result['required_options'] == ['binding']
    assert any(reason.startswith('runtime input required: binding') for reason in result['reasons'])


def test_a_missing_trickest_token_rejects_the_launch_the_card_calls_unready():
    from warden.planning import readiness

    controller = Controller(Scope(['127.0.0.1']), True)  # metered, not native
    with patch('warden.planning.shutil.which', return_value='/fixture/trickest-cli'), \
         patch('warden.core.shutil.which', return_value='/fixture/trickest-cli'), \
         patch.object(controller.secrets, 'get', return_value=None):
        card = readiness(controller, 'trickest')
        # The card and the launcher must agree in the mode a daemon normally
        # runs: the missing token is the reason the launch is refused.
        with pytest.raises(Rejected, match='TRICKEST_TOKEN'):
            asyncio.run(controller.launch_trickest('/fixture/binding.yaml',
                                                   ['127.0.0.1'], True, 'client-42'))
    assert card['ready'] is False
    assert card['missing_keys'] == ['TRICKEST_TOKEN']
    assert card['required_options'] == ['binding']
    assert any('TRICKEST_TOKEN' in reason for reason in card['reasons'])


def test_readiness_roster_includes_source_scanners_and_separate_integrations():
    from warden.planning import readiness, readiness_tools

    roster = set(readiness_tools())
    assert {'gitleaks', 'trufflehog', 'bbot', 'trickest-cli'} <= roster
    assert 'trickest' not in roster
    controller = Controller(Scope(['127.0.0.1']), True)
    with patch('warden.planning.shutil.which', return_value='/fixture/bbot'):
        result = readiness(controller, 'bbot')
    assert result['installed'] and result['ready']
    assert result['launch_command'] == 'launch-bbot'
