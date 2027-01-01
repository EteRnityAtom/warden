import asyncio
import json
import sys
import time
from unittest.mock import AsyncMock, patch

import pytest

from warden.adapters import registry
from warden.config.inputs import read_document
from warden.core import Controller, Job, Scope
from warden.custom_tools import CustomAdapter, validate
from warden.pipeline_inspect import preview, progress
from warden.planning import schema_id
from warden.tui import WardenApp


def adapter(tmp_path, name, *, fail=False, sleep=False, silent=False):
    script = tmp_path / (name + '.py')
    printed = '' if silent else 'print(sys.argv[1]+"/' + name + '",flush=True)\n'
    script.write_text('import sys,time\n' + printed +
        ('time.sleep(30)\n' if sleep else '') + ('raise SystemExit(2)\n' if fail else ''))
    return CustomAdapter(validate({'name': name, 'executable': sys.executable, 'args': [str(script), '{target}'],
        'input': {'kind': 'url'}, 'output': {'format': 'lines', 'kind': 'endpoint'}}))


def spec(seed='seed-fixture', child='child-fixture', behavior='continue'):
    return {'version': 1, 'target': 'http://127.0.0.1:9999', 'nodes': [
        {'id': 'discover', 'tool': seed, 'input': 'target'},
        {'id': 'inspect', 'tool': child, 'input': {'from': ['discover'], 'kind': 'endpoint', 'transform': 'url'},
         'on_upstream_failure': behavior}], 'timeout': 20}


def test_preview_preflights_all_nodes_and_never_starts_a_process(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture'), adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            schema_id.cache_clear()
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                with patch('asyncio.create_subprocess_exec', side_effect=AssertionError('preview started a process')):
                    result = await preview(controller, spec())
                assert result['valid'] and not result['execution_performed']
                assert result['layers'] == [['discover'], ['inspect']]
                assert result['nodes'][1]['dynamic_input']
                assert result['nodes'][1]['example_plan']['argv'][0] == sys.executable
                assert not controller.jobs and not controller.runs and not controller.candidates
                bad = spec()
                bad['nodes'][1]['input']['from'] = ['missing-node']
                assert not (await preview(controller, bad))['valid']
            finally:
                await controller.close()
                schema_id.cache_clear()
    asyncio.run(scenario())


def test_preview_applies_strict_rotation_and_rewires_skipped_stages():
    async def scenario():
        controller = Controller(Scope(["lab.test"], enforce=True), True, native_mode=True)
        calls = []

        async def fake_prepare(_controller, tool, target, options):
            calls.append((tool, options))
            return {"valid": True, "tool": tool, "target": target, "options": options}

        strict = {"version": 1, "target": "https://lab.test/", "rotate_ip": True,
                  "timeout": 20, "nodes": [
                      {"id": "dns", "tool": "dnsx", "input": "target", "options": {}},
                      {"id": "probe", "tool": "httpx",
                       "input": {"from": ["dns"], "kind": "asset"}, "options": {"rate": 5}},
                  ]}
        try:
            with patch("warden.planning.prepare", side_effect=fake_prepare):
                result = await preview(controller, strict)
            assert result["valid"] is True, result
            rows = {row["id"]: row for row in result["nodes"]}
            assert rows["dns"]["skipped"] is True
            assert "mubeng" in rows["dns"]["example_plan"]["skip_reason"]
            assert rows["probe"]["skipped"] is False
            assert rows["probe"]["dependencies"] == []
            assert [tool for tool, _options in calls] == ["httpx"]
            assert calls[0][1]["rotate_ip"] is True
            assert result["warnings"][0]["node"] == "dns"
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_preview_with_zero_workflow_timeout_has_no_timeout():
    async def scenario():
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        try:
            async def slow_ok(_controller, tool, target, _options):
                await asyncio.sleep(0.01)
                return {'valid': True, 'tool': tool, 'target': target}

            base = {'version': 1, 'target': 'example.com', 'timeout': 0, 'nodes': [
                {'id': 'one', 'tool': 'urlfinder', 'input': 'target'}]}
            seen = []
            original = asyncio.timeout

            def spy(delay):
                seen.append(delay)
                return original(delay)

            with patch('warden.planning.prepare', side_effect=slow_ok), \
                    patch('warden.pipeline_inspect.asyncio.timeout', side_effect=spy):
                unexpired = await preview(controller, base)
            assert unexpired['valid'] is True, unexpired
            assert seen == [None]
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_preview_accepts_a_skippable_unready_stage_but_rejects_a_required_one():
    async def scenario():
        controller = Controller(Scope([], enforce=False), True, native_mode=True)
        try:
            base = {"version": 1, "target": "example.com", "timeout": 20, "nodes": [
                {"id": "optional", "tool": "urlfinder", "input": "target",
                 "on_upstream_failure": "skip"},
            ]}
            failed = {"valid": False, "tool": "urlfinder", "target": "example.com",
                      "errors": ["urlfinder is not installed"]}
            ready = {"ready": False, "reasons": ["urlfinder is not installed"]}
            with patch("warden.planning.prepare", new=AsyncMock(return_value=failed)), \
                    patch("warden.planning.readiness", return_value=ready):
                skipped = await preview(controller, base)
                required = await preview(controller, {**base, "nodes": [
                    {**base["nodes"][0], "on_upstream_failure": "continue"}]})
                with patch("warden.planning.readiness",
                           return_value={"ready": True, "reasons": []}):
                    bad_options = await preview(controller, base)
            assert skipped["valid"] is True
            assert skipped["nodes"][0]["skipped"] is True
            assert skipped["nodes"][0]["example_plan"]["skip_reason"] == "urlfinder is not installed"
            assert skipped["warnings"][0]["node"] == "optional"
            assert required["valid"] is False
            assert required["errors"][0]["node"] == "optional"
            assert bad_options["valid"] is False
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


@pytest.mark.parametrize('behavior,expected_jobs', [('continue', 2), ('skip', 1)])
def test_observed_progress_and_explicit_upstream_failure_behavior(tmp_path, behavior, expected_jobs):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', fail=True), adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                result = await controller.run_pipeline(spec(behavior=behavior))
                run = controller.runs[result['id']]
                await run['task']
                report = progress(controller, run['id'])
                assert report['jobs_total'] == expected_jobs and report['state'] == 'partial'
                assert run['reason'], 'partial runs must carry the failing stage reason'
                assert report['reason'] == run['reason'], 'run-progress must include the run reason'
                assert report['stages_completed'] == report['stages_total'] == 2
                assert report['job_states']['failed'] == 1
                assert report['stages'][1]['state'] == ('skipped' if behavior == 'skip' else 'succeeded')
                assert report['stages'][0]['input_count'] == report['stages'][0]['output_count'] == 1
                assert report['stages'][0]['elapsed_seconds'] is not None
                assert report['candidates'] == expected_jobs
                assert report['stages'][1]['dependencies'] == ['discover']
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_progress_and_candidate_listing_explain_why_records_were_dropped():
    async def scenario():
        controller = Controller(Scope([], enforce=False), True)
        run_id = 'run-fixture'
        job = Job('job-fixture', 'amass', 'nasa.gov', ['amass'])
        job.state = 'succeeded'
        controller.jobs[job.id] = job
        controller._drop(job, 'out of scope', 'www.nasa.gov')
        controller._drop(job, 'out of scope', 'arc.nasa.gov')
        controller._drop(job, 'no candidate field',
                         '8.6.112.0/24 (Netblock) --> contains --> 8.6.112.0 (IPAddress)')
        job.scope_references = {'d1wlucd3hrtoa2.cloudfront.net'}
        controller._drop(job, 'out of scope', 'd1wlucd3hrtoa2.cloudfront.net')
        controller._drop(job, 'out of scope', 'd1wlucd3hrtoa2.cloudfront.net')
        controller._drop(job, 'out of scope', '131.9.166.129.in-addr.arpa')
        now = time.time()
        controller.runs[run_id] = {
            'id': run_id, 'kind': 'pipeline', 'recipe': 'amass-lab', 'target': 'nasa.gov',
            'state': 'succeeded', 'started': now, 'ended': now, 'job_ids': [job.id],
            'nodes': {'amass': {'tool': 'amass', 'state': 'succeeded', 'jobs': [job.id],
                                'started': now, 'ended': now, 'reason': ''}},
            'summary': {}}
        try:
            report = progress(controller, run_id)
            stage = report['stages'][0]
            split = {'external_reference': 2, 'out_of_scope': 2, 'reverse_dns': 1,
                     'not_a_host_record': 1}
            assert stage['dropped'] == 6
            assert stage['dropped_reasons'] == split
            assert report['dropped'] == 6
            assert report['dropped_reasons'] == split
            listing = controller.candidates_view(run=run_id)
            assert listing['dropped'] == 6
            assert listing['dropped_reasons'] == split
        finally:
            await controller.close()
    asyncio.run(scenario())


def test_pipeline_finalizer_skips_stop_when_osint_is_already_idle(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            calls = []

            async def fake_stop(*, keep_auto=False):
                calls.append(keep_auto)
                return {}

            try:
                with patch.object(controller.osint, 'stop', fake_stop), \
                        patch.object(controller.osint, 'feed_job', return_value=0):
                    controller.osint.state = 'idle'
                    controller.osint.queue.clear()
                    schema_id.cache_clear()
                    result = await controller.run_pipeline({
                        'version': 1, 'name': 'idle-finalizer',
                        'target': 'http://127.0.0.1:9999', 'timeout': 20,
                        'nodes': [{'id': 'discover', 'tool': 'seed-fixture',
                                   'input': 'target'}]})
                    await controller.runs[result['id']]['task']
                assert calls == []
                assert controller.osint.auto is True
            finally:
                await controller.close()
                schema_id.cache_clear()
    asyncio.run(scenario())


def test_amass_reference_separates_external_targets_from_hosts():
    from warden.adapters.recon import amass_ignored, amass_line, amass_reference

    assert amass_reference('api.urs.eosdis.nasa.gov (FQDN) --> cname_record --> '
                           'd1wlucd3hrtoa2.cloudfront.net (FQDN)') == 'd1wlucd3hrtoa2.cloudfront.net'
    assert amass_reference('ksc.nasa.gov (FQDN) --> a_record --> 131.182.80.206 (IPAddress)') == ''
    assert amass_reference('plain.host.nasa.gov') == ''
    context = '133296 (ASN) --> managed_by --> WEBWERKS-AS-IN (RIROrganization)'
    netblock = '103.102.234.0/24 (Netblock) --> contains --> 103.102.234.15 (IPAddress)'
    assert amass_ignored(context) and amass_ignored(netblock)
    assert amass_line(context) is None and amass_line(netblock) is None
    assert not amass_ignored('ksc.nasa.gov (FQDN) --> a_record --> 131.182.80.206 (IPAddress)')


def test_cancel_updates_waiting_and_running_stage_states_and_reaps_children(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', sleep=True), adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                result = await controller.run_pipeline(spec())
                for _ in range(100):
                    if controller.jobs and next(iter(controller.jobs.values())).process:
                        break
                    await asyncio.sleep(.02)
                await controller.stop_run(result['id'])
                report = progress(controller, result['id'])
                assert report['state'] == 'killed' and report['stages_completed'] == 2
                states = {row['id']: row['state'] for row in report['stages']}
                assert states == {'discover': 'killed', 'inspect': 'blocked'}
                blocked = next(row for row in report['stages'] if row['id'] == 'inspect')
                assert blocked['reason'].endswith('stage did not start')
                assert all(not job.view()['pid'] for job in controller.jobs.values())
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_deadline_marks_unstarted_stages_blocked_and_running_stages_killed(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', sleep=True), adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                specification = spec()
                specification['timeout'] = 2
                # Bypass the per-job cap to exercise the run-wide abort path
                # (for example a collector or a stage stuck in cleanup).
                with patch('warden.pipelines.bounded_job_options',
                           lambda options, deadline_at: dict(options)):
                    result = await controller.run_pipeline(specification)
                    run = controller.runs[result['id']]
                    await run['task']
                report = progress(controller, run['id'])
                assert report['state'] == 'failed' and 'deadline' in run['reason']
                states = {row['id']: row['state'] for row in report['stages']}
                assert states == {'discover': 'killed', 'inspect': 'blocked'}
                blocked = next(row for row in report['stages'] if row['id'] == 'inspect')
                assert blocked['reason'].endswith('stage did not start')
                assert blocked['input_count'] is None
                assert report['stage_states'] == {'killed': 1, 'blocked': 1}
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_pipeline_caps_a_hung_job_before_the_total_deadline(tmp_path):
    # A hung job is the one that says nothing: its silence is what the stall
    # watchdog reports, and a job with no output stays a failure at its budget.
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', sleep=True, silent=True)]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                specification = spec()
                specification['nodes'] = specification['nodes'][:1]
                specification['timeout'] = 4
                result = await controller.run_pipeline(specification)
                run = controller.runs[result['id']]
                await run['task']
                report = progress(controller, run['id'])
                assert run['state'] == 'partial'
                assert 'pipeline total deadline' not in run['reason']
                assert report['elapsed_seconds'] < specification['timeout']
                job = next(iter(controller.jobs.values()))
                assert job.state == 'failed' and 'timeout' in job.reason
                assert job.options['timeout'] < specification['timeout']
                assert report['job_states'] == {'failed': 1}
                assert report['stages'][0]['state'] == 'partial'
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_a_job_stopped_by_its_own_budget_is_a_shortened_scan_not_a_partial_run(tmp_path):
    """One dirsearch job streamed endpoints until its 900 s budget ran out, and
    that alone marked the dirs stage and the whole deep recon run partial."""
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', sleep=True)]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                specification = spec()
                specification['nodes'] = specification['nodes'][:1]
                specification['nodes'][0]['options'] = {'timeout': 2}
                specification['timeout'] = 30
                result = await controller.run_pipeline(specification)
                run = controller.runs[result['id']]
                await run['task']
                report = progress(controller, run['id'])
                job = next(iter(controller.jobs.values()))
                assert job.state == 'succeeded' and job.bounded_timeout
                assert 'configured budget' in job.reason
                assert report['job_states'] == {'succeeded': 1}
                stage = next(row for row in report['stages'] if row['id'] == 'discover')
                assert 'configured budget ran out' in stage['reason']
                assert run['state'] == 'succeeded'
            finally:
                await controller.close()
    asyncio.run(scenario())


def test_a_stalled_findings_only_scanner_is_a_negative_not_a_partial_run(tmp_path):
    """A silent arjun job is no parameters, not a broken run.

    The deep recon's params stage ran 289 jobs fine and 11 arjun jobs went
    quiet for the whole no-output window; failing those marked the stage and
    the run partial on a target that simply had nothing to find.
    """
    async def scenario():
        silent = tmp_path / 'arjun-silent.py'
        silent.write_text('import time\ntime.sleep(30)\n', encoding='utf-8')
        tool = CustomAdapter(validate({'name': 'arjun', 'executable': sys.executable,
            'args': [str(silent), '{target}'], 'input': {'kind': 'url'},
            'output': {'format': 'lines', 'kind': 'endpoint'}}))
        tools = [adapter(tmp_path, 'seed-fixture'), tool]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                specification = spec()
                specification['nodes'][1]['tool'] = 'arjun'
                specification['nodes'][1]['options'] = {'timeout': 10, 'stall_timeout': 1}
                result = await controller.run_pipeline(specification)
                run = controller.runs[result['id']]
                await run['task']
                report = progress(controller, run['id'])
                events = {event['kind'] for event in controller.events}
                job = next(item for item in controller.jobs.values() if item.tool == 'arjun')
            finally:
                await controller.close()
                schema_id.cache_clear()
        assert run['state'] == 'succeeded', run['reason']
        stage = report['stages'][1]
        assert stage['state'] == 'empty'
        # The stage reason repeats the job's own note, so it says which bound
        # the job reached instead of a generic "stalled or timed out".
        assert 'went quiet without a finding' in stage['reason']
        assert 'no parameter to report' in stage['reason']
        assert 'bounded_negative' in events and 'pipeline_stage_bounded_negative' in events
        # The stage reads the outcome from the job itself, not from its stderr.
        assert job.bounded_negative
        # One attempt: a completed negative is not retried at a doubled window.
        assert job.state == 'succeeded' and job.attempts == 1
    asyncio.run(scenario())


def test_empty_stage_reasons_name_clean_negative_tools_and_unlimited_dns_width():
    from warden.pipelines import UNBOUNDED_STAGE_SAFE_WIDTH, empty_stage_reason, stage_width

    assert "no archived URLs" in empty_stage_reason("waybackurls", 22)
    assert "no archived URLs" in empty_stage_reason("urlfinder", 22)
    assert ".git" in empty_stage_reason("githack", 27)
    assert "no open ports" in empty_stage_reason("naabu", 1)
    assert "ASN or CIDR" in empty_stage_reason("asnmap", 1)
    assert "GraphQL" in empty_stage_reason("graphw00f", 1)
    assert "no parameters" in empty_stage_reason("arjun", 9)
    assert "no WebSocket endpoint" in empty_stage_reason("ws-fuzz", 1)
    assert "no usable URLs" in empty_stage_reason("gospider", 3)
    assert "exited without usable output" in empty_stage_reason("unknown-tool", 2)

    class Config:
        parallel = 0

    assert stage_width(Config(), "dnsx") == UNBOUNDED_STAGE_SAFE_WIDTH["dnsx"]
    assert stage_width(Config(), "dnsx") < 10
    assert stage_width(Config(), "deep-crawler") == UNBOUNDED_STAGE_SAFE_WIDTH["deep-crawler"]
    assert 0 < stage_width(Config(), "deep-crawler") < 10
    assert stage_width(Config()) == 0
    assert stage_width(Config(), "subfinder") == 0


def test_empty_stages_record_their_reason_and_emit_one_event(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'seed-fixture', silent=True),
                 adapter(tmp_path, 'child-fixture')]
        captured = {}
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                original = controller._checkpoint_node_finished_async

                async def capture(run_id, node_id, state, outputs=(), **kwargs):
                    captured[node_id] = kwargs.get('reason', '')
                    return await original(run_id, node_id, state, outputs, **kwargs)

                controller._checkpoint_node_finished_async = capture
                schema_id.cache_clear()
                result = await controller.run_pipeline(spec())
                run = controller.runs[result['id']]
                await run['task']
                report = progress(controller, run['id'])
                empty_events = [event for event in controller.events
                                if event.get('kind') == 'pipeline_stage_empty']
                return report, run, empty_events, captured
            finally:
                await controller.close()
                schema_id.cache_clear()

    report, run, events, captured = asyncio.run(scenario())
    rows = {row['id']: row for row in report['stages']}
    assert rows['discover']['state'] == 'empty'
    assert 'exited without usable output' in rows['discover']['reason']
    assert rows['inspect']['state'] == 'empty'
    assert 'no inputs from upstream stage(s): discover=empty' == rows['inspect']['reason']
    assert captured['discover'] == rows['discover']['reason']
    assert captured['inspect'] == rows['inspect']['reason']
    assert {event['node'] for event in events} == {'discover', 'inspect'}
    assert all(event['reason'] for event in events)
    assert report['reason'] == run.get('reason', '')


def test_empty_alive_gate_does_not_fall_back_to_the_raw_seed(tmp_path):
    async def scenario():
        tools = [adapter(tmp_path, 'httpx', silent=True),
                 adapter(tmp_path, 'katana'), adapter(tmp_path, 'tlsx'),
                 adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            controller = Controller(Scope([], enforce=False), True, native_mode=True)
            try:
                schema_id.cache_clear()
                result = await controller.run_pipeline({
                    'version': 1, 'target': 'http://127.0.0.1:9999', 'timeout': 20,
                    'nodes': [
                        {'id': 'probe', 'tool': 'httpx', 'input': 'target'},
                        {'id': 'crawl', 'tool': 'katana',
                         'input': {'from': ['probe'], 'kind': 'endpoint', 'transform': 'url'}},
                        {'id': 'tls', 'tool': 'tlsx',
                         'input': {'from': ['probe'], 'kind': 'endpoint', 'transform': 'url'}},
                        {'id': 'middle', 'tool': 'child-fixture',
                         'input': {'from': ['probe'], 'kind': 'endpoint', 'transform': 'url'}},
                        {'id': 'verify', 'tool': 'httpx',
                         'input': {'from': ['middle'], 'kind': 'endpoint', 'transform': 'url'}},
                    ]})
                run = controller.runs[result['id']]
                await run['task']
                fallback_events = [event for event in controller.events
                                   if event.get('kind') == 'pipeline_seed_fallback']
                jobs_tools = [job.tool for job in controller.jobs.values()]
                return run, fallback_events, jobs_tools
            finally:
                await controller.close()
                schema_id.cache_clear()

    run, events, jobs_tools = asyncio.run(scenario())
    assert run['nodes']['probe']['state'] == 'empty'
    assert run['nodes']['crawl']['state'] == 'empty'
    assert run['nodes']['tls']['state'] == 'empty'
    assert run['nodes']['middle']['state'] == 'empty'
    assert run['nodes']['verify']['state'] == 'empty'
    assert run['nodes']['crawl']['input_count'] == 0
    assert run['nodes']['tls']['input_count'] == 0
    assert run['nodes']['verify']['input_count'] == 0
    assert events == []
    assert jobs_tools == ['httpx']


def test_yaml_workflow_parser_and_tui_cli_contract(tmp_path):
    path = tmp_path / 'pipeline.yaml'
    path.write_text('version: 1\ntarget: https://lab.invalid\nnodes:\n  - id: seed\n    tool: subfinder\n    input: target\n')
    value = read_document(path)
    assert value['nodes'][0]['tool'] == 'subfinder'
    assert WardenApp._parse_command('pipeline-preview "' + str(path) + '"')['spec'] == value
    assert WardenApp._parse_command('run-progress abc') == {'cmd': 'run-progress', 'run': 'abc'}
    for invalid in ('nodes: &shared [1, 2]\nalias: *shared\n', '!!python/object/apply:os.system [echo unsafe]', 'bad: .nan', 'bad: 2026-01-01'):
        path.write_text(invalid)
        with pytest.raises(ValueError):
            read_document(path)


def test_actual_cli_yaml_preview_run_and_progress_through_live_ipc(tmp_path):
    from warden.daemon import request, serve

    async def scenario():
        tmp_path.chmod(0o700)
        tools = [adapter(tmp_path, 'seed-fixture'), adapter(tmp_path, 'child-fixture')]
        with patch.dict(registry.ADAPTERS, {item.name: item for item in tools}):
            schema_id.cache_clear()
            socket = tmp_path / 'daemon.sock'
            pipeline = tmp_path / 'pipeline.yaml'
            import yaml

            pipeline.write_text(yaml.safe_dump(spec()))
            server = asyncio.create_task(serve(socket, None, True, 3, 5, native_mode=True, enforce_scope=False))

            async def cli(*arguments):
                process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'warden', '--socket', str(socket),
                    *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(process.communicate(), 30)
                assert process.returncode == 0, err.decode() + out.decode()
                result = json.loads(out)
                assert result['ok'], result
                return result['result']

            try:
                for _ in range(100):
                    if socket.exists():
                        break
                    await asyncio.sleep(.02)
                planned = await cli('pipeline-preview', str(pipeline))
                assert planned['valid'] and not planned['execution_performed']
                assert (await cli('status'))['jobs'] == 0
                pipeline.write_text('version: 1\ntarget: http://127.0.0.1:9999\nnodes: null\n')
                invalid = await cli('pipeline-preview', str(pipeline))
                assert not invalid['valid'] and not invalid['execution_performed']
                pipeline.write_text(yaml.safe_dump(spec()))
                run = await cli('run-pipeline', str(pipeline))
                for _ in range(400):
                    observed = await request(socket, {'cmd': 'run-get', 'run': run['id']})
                    if observed['result']['state'] != 'running':
                        break
                    await asyncio.sleep(.05)
                status = await cli('run-progress', run['id'])
                assert status['state'] == 'succeeded' and status['jobs_total'] == 2
                assert status['stages_completed'] == 2 and status['candidates'] == 2
            finally:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
                schema_id.cache_clear()
    asyncio.run(scenario())
