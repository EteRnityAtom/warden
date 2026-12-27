"""Regression tests for run reliability: DNS answers, HTTPX ports, retries,
output validation, pipeline isolation, host state and dead-candidate pruning.
"""

import asyncio
import os
import sys
from unittest.mock import patch

import pytest

from warden.core import Controller, Job, Scope, request_failure_line
from warden.errors import Rejected
from warden.pipeline_inspect import progress
from warden.store.candidates import CandidateStore


def script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def resolvers_file(tmp_path):
    path = tmp_path / "resolvers.txt"
    path.write_text("127.0.0.1\n", encoding="utf-8")
    return path


def fake_httpx(tmp_path, rules):
    """Create a fake httpx that reads -u or stdin and runs ``rules``."""
    return script(
        tmp_path, "httpx",
        "import json, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "urls = []\n"
        "if '-u' in args:\n"
        "    index = args.index('-u')\n"
        "    if index + 1 < len(args):\n"
        "        urls.append(args[index + 1])\n"
        "if not sys.stdin.isatty():\n"
        "    for line in sys.stdin.read().splitlines():\n"
        "        line = line.strip()\n"
        "        if line:\n"
        "            urls.append(line)\n"
        + rules
    )


def host(url):
    text = url.split("://", 1)[-1]
    return text.split("/", 1)[0].split(":", 1)[0].lower()


def path_env(tmp_path):
    return patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]})


def make_controller(tmp_path, *, store=None, auto_prune_dead=False, **kwargs):
    del tmp_path
    arguments = {"native_mode": True, "backoff_base": 0, "candidate_store": store,
                 "auto_prune_dead": auto_prune_dead}
    arguments.update(kwargs)
    return Controller(Scope([], enforce=False), True, **arguments)


def test_dnsx_negative_answers_are_clean_results_not_failures(tmp_path):
    resolver = resolvers_file(tmp_path)
    script(tmp_path, "dnsx", (
        "import json\n"
        "for name in ('a', 'b', 'c'):\n"
        "    print(json.dumps({'host': name + '.example.com', 'status_code': 'NXDOMAIN'}))\n"
        "for name in ('d', 'e'):\n"
        "    print(json.dumps({'host': name + '.example.com', 'status_code': 'NOERROR'}))\n"
    ))
    assert not request_failure_line(
        "dnsx", "[WRN] 569 domains failed to resolve (consider increasing -retry or reducing -threads)")
    assert request_failure_line("dnsx", "[WRN] Failed to resolve guess.example.com")

    async def scenario():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {"resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"])
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded"
    assert view["attempts"] == 1 and retries == []
    assert view["dnsx_answered"] == 5
    assert view["dnsx_nxdomain"] == 3
    assert view["dnsx_nodata"] == 2
    assert view["dnsx_failed"] == 0
    assert view["candidates"] == 0
    assert view["output_state"] == "empty"
    assert failures == {}


def test_dnsx_mixed_resolved_negative_and_resolver_error_is_partial_success(tmp_path):
    resolver = resolvers_file(tmp_path)
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "for i in range(10):\n"
        "    print(json.dumps({'host': f'n{i}.example.com', 'status_code': 'NXDOMAIN'}))\n"
        "for i in range(5):\n"
        "    print(json.dumps({'host': f'z{i}.example.com', 'status_code': 'NOERROR'}))\n"
        "print(json.dumps({'host': 'ok.example.com', 'status_code': 'NOERROR', "
        "'a': ['192.0.2.1']}))\n"
        "print(json.dumps({'host': 'bad.example.com', 'status_code': 'REFUSED'}))\n"
        "print('[WRN] 2 domains failed to resolve (consider increasing -retry or reducing -threads)', "
        "file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {"resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [
                event for event in ctrl.events
                if event.get("kind") in {"dnsx_partial_failures", "retry"}]
        finally:
            await ctrl.close()

    view, failures, events = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 1
    assert view["dnsx_answered"] == 16
    assert view["dnsx_nxdomain"] == 10 and view["dnsx_nodata"] == 5
    assert view["dnsx_failed"] == 1 and view["dropped_domains"] == 2
    assert view["request_failures"] == 1
    assert failures == {}
    partial = [event for event in events if event["kind"] == "dnsx_partial_failures"]
    assert len(partial) == 1 and partial[0]["resolved"] == 1
    assert not any(event["kind"] == "retry" for event in events)


def test_dnsx_summary_only_dropped_domains_is_network_failure_with_configured_retries(tmp_path):
    resolver = resolvers_file(tmp_path)

    async def scenario(max_attempts):
        script(tmp_path, "dnsx", (
            "import sys\n"
            "print('[WRN] 5 domains failed to resolve (consider increasing -retry or reducing -threads)', "
            "file=sys.stderr)\n"
        ))
        ctrl = make_controller(tmp_path, max_attempts=max_attempts)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {"resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"])
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario(2))
    assert view["state"] == "failed" and view["cause"] == "network"
    assert view["attempts"] == 2 and view["returncode"] == 1
    assert view["dropped_domains"] == 5
    assert failures.get(("dnsx", "example.com", "network")) == 1
    assert len(retries) == 1
    assert retries[0]["cause"] == "network" and retries[0]["attempt"] == 1
    assert retries[0]["max_attempts"] == 2

    view, failures, retries = asyncio.run(scenario(1))
    assert view["attempts"] == 1 and retries == []


def test_dnsx_temporary_resolver_failure_recovers_on_retry(tmp_path):
    resolver = resolvers_file(tmp_path)
    marker = tmp_path / "dnsx-marker"
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "from pathlib import Path\n"
        "marker = Path(" + repr(str(marker)) + ")\n"
        "if not marker.exists():\n"
        "    marker.write_text('1')\n"
        "    print('[WRN] 3 domains failed to resolve (consider increasing -retry or reducing -threads)', "
        "file=sys.stderr)\n"
        "else:\n"
        "    print(json.dumps({'host': 'recovered.example.com', 'status_code': 'NOERROR', "
        "'a': ['192.0.2.5']}))\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path, max_attempts=3)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {"resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [
                event for event in ctrl.events if event.get("kind") == "retry"]
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert view["candidates"] == 1
    assert failures == {}
    assert len(retries) == 1 and retries[0]["cause"] == "network"


def test_dnsx_high_volume_generated_negative_batch_is_one_clean_pass(tmp_path):
    resolver = resolvers_file(tmp_path)
    script(tmp_path, "dnsx", (
        "import json\n"
        "for i in range(250):\n"
        "    print(json.dumps({'host': f'guess{i}.example.com', 'status_code': 'NXDOMAIN'}))\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "dnsx", "example.com", {"resolvers": str(resolver)},
                    stdin_values=[f"guess{i}.example.com" for i in range(250)])
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures)
        finally:
            await ctrl.close()

    view, failures = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["dnsx_answered"] == 250 and view["dnsx_nxdomain"] == 250
    assert view["batch_size"] == 250 and failures == {}


def test_retry_limit_and_deterministic_causes(tmp_path):
    script(tmp_path, "subfinder", (
        "import os, sys\n"
        "from pathlib import Path\n"
        "marker = Path(os.environ['SUBFINDER_COUNT'])\n"
        "count = int(marker.read_text()) if marker.exists() else 0\n"
        "marker.write_text(str(count + 1))\n"
        "if os.environ.get('SUBFINDER_FAIL') == 'bad_input':\n"
        "    print('invalid input', file=sys.stderr)\n"
        "else:\n"
        "    print('429 rate limit', file=sys.stderr)\n"
        "sys.exit(1)\n"
    ))

    async def run(limit, fail_mode):
        count = tmp_path / f"count-{limit}-{fail_mode}"
        env = {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
               "SUBFINDER_COUNT": str(count), "SUBFINDER_FAIL": fail_mode}
        ctrl = make_controller(tmp_path, max_attempts=limit, backoff_base=0.0)
        try:
            with patch.dict(os.environ, env):
                submitted = await ctrl.submit("subfinder", "example.com", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"],
                    int(count.read_text()))
        finally:
            await ctrl.close()

    view, failures, retries, invocations = asyncio.run(run(2, "rate"))
    assert view["state"] == "failed" and view["attempts"] == 2
    assert invocations == 2 and len(retries) == 1
    assert retries[0]["attempt"] == 1 and retries[0]["max_attempts"] == 2
    assert failures.get(("subfinder", "example.com", "rate_limit")) == 1

    view, failures, retries, invocations = asyncio.run(run(1, "rate"))
    assert view["attempts"] == 1 and invocations == 1 and retries == []

    view, failures, retries, invocations = asyncio.run(run(3, "bad_input"))
    assert view["state"] == "failed" and view["cause"] == "bad_input"
    assert view["attempts"] == 1 and invocations == 1 and retries == []
    assert failures.get(("subfinder", "example.com", "bad_input")) == 1

    with pytest.raises(Rejected):
        make_controller(tmp_path, max_attempts=0)
    with pytest.raises(Rejected):
        make_controller(tmp_path, backoff_base=-1)


def test_httpx_optional_port_timeouts_do_not_fail_or_lose_responses(tmp_path):
    records = [
        ("http://a.example.com/", 200),
        ("https://b.example.com/", 301),
        ("http://c.example.com/", 302),
        ("https://d.example.com/", 401),
        ("http://e.example.com/", 403),
        ("https://f.example.com/", 404),
        ("http://g.example.com/", 429),
    ]
    codes = {host(url): code for url, code in records}
    targets = [url for url, _code in records] + ["https://dead.example.com/"]
    fake_httpx(tmp_path, (
        "codes = " + repr(codes) + "\n"
        "for url in urls:\n"
        "    name = url.split('://', 1)[1].split('/', 1)[0].lower()\n"
        "    if name == 'dead.example.com':\n"
        "        print(\"[DBG] Failed 'https://dead.example.com:8443/': Get \\\"x\\\": "
        "context deadline exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
        "        print(\"[DBG] Failed 'https://dead.example.com/': Get \\\"x\\\": cause=\\\"port closed "
        "or filtered\\\" port=dead.example.com:443 chain=\\\"connection refused\\\"\", file=sys.stderr)\n"
        "        continue\n"
        "    print(json.dumps({'url': url, 'status_code': codes[name], 'webserver': 'nginx'}))\n"
        "    print(\"[DBG] Failed '\" + url.rstrip('/') + \":8080/': Get \\\"x\\\": "
        "context deadline exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "httpx", targets[0],
                    {"gate_probe": True, "body_hash": True, "match_codes": "200-500", "rate": 10},
                    stdin_values=targets)
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures), list(ctrl.candidates),
                    [event for event in ctrl.events
                     if event.get("kind") in {"httpx_optional_port_failures",
                                              "httpx_partial_failures", "retry"}])
        finally:
            await ctrl.close()

    view, failures, candidates, events = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 7
    assert view["request_failures"] == 0
    assert view["failed_hosts"] == []
    assert view["optional_port_failures"] >= 7
    assert failures == {}
    assert not any(event["kind"] in {"httpx_partial_failures", "retry"} for event in events)
    optional = [event for event in events if event["kind"] == "httpx_optional_port_failures"]
    assert optional and optional[0]["ignored"] >= 7
    stored = {candidate["value"]: candidate for candidate in candidates}
    for url, code in records:
        assert url in stored
        assert stored[url]["evidence"]["record"]["status_code"] == code
    assert "https://dead.example.com/" not in stored


@pytest.mark.parametrize("records,stderr", [
    ([("http://example.com/", 200)],
     "[DBG] Failed 'https://example.com/': Get \"x\": cause=\"port closed or filtered\" "
     "port=example.com:443 chain=\"connection refused\"\n"),
    ([("https://example.com/", 200)],
     "[DBG] Failed 'http://example.com:8080/': Get \"x\": context deadline exceeded "
     "(Client.Timeout exceeded while awaiting headers)\n"),
    ([("http://example.com/", 200), ("https://example.com/", 301)],
     "[DBG] Failed 'https://example.com:4443/': Get \"x\": context deadline exceeded "
     "(Client.Timeout exceeded while awaiting headers)\n"),
])
def test_httpx_single_scheme_success_is_retained(tmp_path, records, stderr):
    fake_httpx(tmp_path, (
        "records = " + repr(records) + "\n"
        "for url, code in records:\n"
        "    print(json.dumps({'url': url, 'status_code': code}))\n"
        "print(" + repr(stderr) + ", end='', file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("httpx", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [c["value"] for c in ctrl.candidates]
        finally:
            await ctrl.close()

    view, failures, values = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert sorted(values) == sorted(url for url, _code in records)
    assert view["request_failures"] == 0 and view["failed_hosts"] == []
    assert failures == {}


def test_httpx_success_clears_stale_blocked_state_and_keeps_unverified_host(tmp_path):
    targets = ["http://a.example.com/", "https://b.example.com/", "https://c.example.com/"]
    fake_httpx(tmp_path, (
        "for url in urls:\n"
        "    name = url.split('://', 1)[1].split('/', 1)[0].lower()\n"
        "    if name == 'a.example.com':\n"
        "        print(json.dumps({'url': url, 'status_code': 200}))\n"
        "        print(\"[DBG] Failed 'http://a.example.com/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
        "    elif name == 'b.example.com':\n"
        "        print(\"[DBG] Failed 'https://b.example.com:8443/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
        "    else:\n"
        "        print(\"[DBG] Failed 'https://c.example.com/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path)
        ctrl.failures[("httpx", "a.example.com", "network")] = 2
        ctrl.failures[("httpx", "b.example.com", "network")] = 2
        ctrl.failures[("httpx", "c.example.com", "network")] = 2
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "httpx", targets[0], {"gate_probe": True}, stdin_values=targets)
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events
                     if event.get("kind") in {"httpx_partial_failures", "retry"}])
        finally:
            await ctrl.close()

    view, failures, events = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 1
    assert view["failed_hosts"] == ["c.example.com"]
    assert view["request_failures"] == 1
    assert ("httpx", "a.example.com", "network") not in failures
    assert ("httpx", "b.example.com", "network") not in failures
    assert failures[("httpx", "c.example.com", "network")] == 2
    partial = [event for event in events if event["kind"] == "httpx_partial_failures"]
    assert partial and partial[0]["failed_hosts"] == ["c.example.com"]


def test_httpx_primary_timeout_without_response_retries_and_blames_named_host(tmp_path):
    targets = ["http://a.example.com/", "http://b.example.com/"]
    fake_httpx(tmp_path, (
        "for url in urls:\n"
        "    if url.startswith('http://b.example.com'):\n"
        "        print(\"[DBG] Failed 'http://b.example.com/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path, max_attempts=3)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "httpx", targets[0], {"rate": 10}, stdin_values=targets)
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"],
                    [event for event in ctrl.events
                     if event.get("kind") == "batch_failure_unattributed"])
        finally:
            await ctrl.close()

    view, failures, retries, unattributed = asyncio.run(scenario())
    assert view["state"] == "failed" and view["cause"] == "network"
    assert view["attempts"] == 3 and view["returncode"] == 1
    assert view["request_failures"] == 1
    assert view["failed_hosts"] == ["b.example.com"]
    assert failures.get(("httpx", "b.example.com", "network")) == 1
    assert ("httpx", "a.example.com", "network") not in failures
    assert unattributed == []
    assert len(retries) == 2
    assert all(event["max_attempts"] == 3 for event in retries)


def test_httpx_operator_port_range_failure_counts_as_primary(tmp_path):
    fake_httpx(tmp_path, (
        "print(\"[DBG] Failed 'http://a.example.com:8001/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path, max_attempts=1)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "httpx", "http://a.example.com/",
                    {"gate_probe": True, "ports": "8000-8002", "rate": 10})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures)
        finally:
            await ctrl.close()

    view, failures = asyncio.run(scenario())
    assert view["state"] == "failed" and view["cause"] == "network"
    assert view["request_failures"] == 1
    assert view["failed_hosts"] == ["a.example.com"]
    assert failures.get(("httpx", "a.example.com", "network")) == 1


def test_httpx_connection_reset_retries_then_recovers(tmp_path):
    marker = tmp_path / "httpx-marker"
    fake_httpx(tmp_path, (
        "marker = Path(" + repr(str(marker)) + ")\n"
        "if not marker.exists():\n"
        "    marker.write_text('1')\n"
        "    url = urls[0] if urls else 'http://example.com/'\n"
        "    print(\"[DBG] Failed '\" + url + \"': Get \\\"x\\\": connection reset by peer\", "
        "file=sys.stderr)\n"
        "else:\n"
        "    print(json.dumps({'url': 'http://example.com/', 'status_code': 200}))\n"
    ))

    async def scenario():
        ctrl = make_controller(tmp_path, max_attempts=3)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("httpx", "http://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [
                event for event in ctrl.events if event.get("kind") == "retry"]
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert view["candidates"] == 1
    assert failures == {}
    assert len(retries) == 1 and retries[0]["cause"] == "network"


def test_httpx_clean_empty_and_malformed_output_are_classified(tmp_path):
    fake_httpx(tmp_path, (
        "print(\"[DBG] Failed 'https://dead.example.com/': Get \\\"x\\\": cause=\\\"port closed or "
        "filtered\\\" port=dead.example.com:443 chain=\\\"connection refused\\\"\", file=sys.stderr)\n"
    ))

    async def clean_empty():
        ctrl = make_controller(tmp_path)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("httpx", "https://dead.example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [
                event for event in ctrl.events
                if event.get("kind") in {"job_note", "retry"}]
        finally:
            await ctrl.close()

    view, failures, events = asyncio.run(clean_empty())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 0 and view["output_state"] == "empty"
    assert view["malformed_output"] is False
    assert failures == {}
    notes = [event for event in events if event["kind"] == "job_note"]
    assert notes and notes[0]["produced"] == "nothing"
    assert not any(event["kind"] == "retry" for event in events)

    script(tmp_path, "httpx", "print('this line is neither JSON nor a URL')\n")

    async def malformed():
        ctrl = make_controller(tmp_path, max_attempts=3)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("httpx", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), [
                event for event in ctrl.events if event.get("kind") == "retry"]
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(malformed())
    assert view["state"] == "failed" and view["cause"] == "output"
    assert view["attempts"] == 1 and retries == []
    assert view["malformed_output"] is True
    assert "malformed" in view["reason"]
    assert failures.get(("httpx", "example.com", "output")) == 1


def test_pipeline_failed_probe_blocks_dependents_but_not_independent_stage(tmp_path):
    script(tmp_path, "httpx", (
        "import sys\n"
        "print(\"[DBG] Failed 'https://bad.example.com/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))
    script(tmp_path, "subfinder", "print('found.example.com')\n")

    async def scenario():
        ctrl = make_controller(tmp_path, max_attempts=1)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "target": "bad.example.com", "timeout": 20,
                    "nodes": [
                        {"id": "probe", "tool": "httpx", "input": "target"},
                        {"id": "crawl", "tool": "httpx",
                         "input": {"from": ["probe"], "kind": "endpoint", "transform": "url"}},
                        {"id": "names", "tool": "subfinder", "input": "target"},
                    ],
                })
                run = ctrl.runs[result["id"]]
                await run["task"]
                report = progress(ctrl, run["id"])
                values = [candidate["value"] for candidate in ctrl.candidates]
                events = [event for event in ctrl.events
                          if event.get("kind") == "pipeline_stage_blocked"]
                return run, report, values, events
        finally:
            await ctrl.close()

    run, report, values, events = asyncio.run(scenario())
    rows = {row["id"]: row for row in report["stages"]}
    assert run["state"] == "partial" and report["state"] == "partial"
    assert rows["probe"]["state"] == "partial"
    assert rows["crawl"]["state"] == "blocked"
    assert "prerequisite stage(s) did not complete: probe=partial" in rows["crawl"]["reason"]
    assert rows["crawl"]["jobs"] == []
    assert rows["names"]["state"] == "succeeded"
    assert "found.example.com" in values
    assert events and events[0]["node"] == "crawl"
    assert "prerequisite stage(s) did not complete" in run["reason"]


def test_pipeline_partial_probe_runs_downstream_and_repeat_run_does_not_duplicate(tmp_path):
    resolver = resolvers_file(tmp_path)
    script(tmp_path, "dnsx", (
        "import json\n"
        "for name in ('good', 'dead', 'missing'):\n"
        "    status = 'NXDOMAIN' if name == 'missing' else 'NOERROR'\n"
        "    record = {'host': name + '.example.com', 'status_code': status}\n"
        "    if status == 'NOERROR':\n"
        "        record['a'] = ['192.0.2.10']\n"
        "    print(json.dumps(record))\n"
    ))
    fake_httpx(tmp_path, (
        "for url in urls:\n"
        "    name = url.split('://', 1)[1].split('/', 1)[0].lower()\n"
        "    if name.startswith('dead.'):\n"
        "        print(\"[DBG] Failed '\" + url + \"': Get \\\"x\\\": context deadline exceeded "
        "(Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
        "    else:\n"
        "        print(json.dumps({'url': url, 'status_code': 200}))\n"
        "        print(\"[DBG] Failed '\" + url.rstrip('/') + \":8080/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))
    store_path = tmp_path / "candidates.sqlite"
    store = CandidateStore(store_path)

    async def run_once(ctrl):
        spec = {
            "version": 1, "target": "example.com", "timeout": 30,
            "nodes": [
                {"id": "dns", "tool": "dnsx", "input": "target",
                 "options": {"resolvers": str(resolver)}},
                {"id": "probe", "tool": "httpx",
                 "input": {"from": ["dns"], "kind": "asset"},
                 "options": {"gate_probe": True, "body_hash": True,
                             "match_codes": "200-500", "rate": 10}},
                {"id": "verify", "tool": "httpx",
                 "input": {"from": ["probe"], "kind": "endpoint", "transform": "url"},
                 "options": {"match_codes": "200-500", "rate": 10}},
            ],
        }
        result = await ctrl.run_pipeline(spec)
        run = ctrl.runs[result["id"]]
        await run["task"]
        return run, progress(ctrl, run["id"])

    async def scenario():
        ctrl = make_controller(tmp_path, store=store)
        try:
            with path_env(tmp_path):
                first_run, first_report = await run_once(ctrl)
                first_values = sorted((c["kind"], c["value"]) for c in ctrl.candidates)
                first_count = len(ctrl.candidates)
                second_run, second_report = await run_once(ctrl)
                second_values = sorted((c["kind"], c["value"]) for c in ctrl.candidates)
                second_count = len(ctrl.candidates)
                probe_views = [job.view() for job in ctrl.jobs.values() if job.tool == "httpx"
                               and job.stdin_targets]
                return (first_run, first_report, second_run, second_report,
                        first_values, second_values, first_count, second_count,
                        probe_views)
        finally:
            await ctrl.close()

    (first_run, first_report, second_run, second_report, first_values, second_values,
     first_count, second_count, probe_views) = asyncio.run(scenario())
    rows = {row["id"]: row for row in first_report["stages"]}
    assert first_run["state"] == "succeeded"
    assert rows["dns"]["state"] == "succeeded"
    assert rows["probe"]["state"] == "succeeded"
    assert rows["verify"]["state"] == "succeeded"
    assert ("asset", "good.example.com") in first_values
    assert ("asset", "dead.example.com") in first_values
    assert ("asset", "missing.example.com") not in first_values
    assert ("endpoint", "https://good.example.com/") in first_values
    assert ("endpoint", "https://dead.example.com/") not in first_values
    assert first_count == 3
    assert second_run["state"] == "succeeded", (
        second_run.get("reason"),
        [(row["id"], row["state"], row.get("reason")) for row in second_report["stages"]])
    assert second_values == first_values and second_count == first_count
    assert probe_views[0]["failed_hosts"] == ["dead.example.com"]
    assert probe_views[0]["optional_port_failures"] >= 1
    assert probe_views[0]["request_failures"] == 1
    assert probe_views[1]["failed_hosts"] == ["dead.example.com"]

    reopened = CandidateStore(store_path)
    try:
        persisted = {(c["kind"], c["value"]) for c in reopened}
    finally:
        reopened.close()
    assert ("endpoint", "https://good.example.com/") in persisted
    assert ("endpoint", "https://dead.example.com/") not in persisted


def test_auto_prune_keeps_live_and_unverified_hosts_and_prunes_confirmed_dead(tmp_path):
    targets = ["https://good.example.com/", "https://refused.example.com/",
               "https://timeout.example.com/", "https://optional.example.com/"]
    fake_httpx(tmp_path, (
        "for url in urls:\n"
        "    name = url.split('://', 1)[1].split('/', 1)[0].lower()\n"
        "    if name in {'good.example.com', 'optional.example.com'}:\n"
        "        print(json.dumps({'url': url, 'status_code': 200}))\n"
        "        print(\"[DBG] Failed '\" + url.rstrip('/') + \":8080/': Get \\\"x\\\": context deadline "
        "exceeded (Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
        "    elif name == 'refused.example.com':\n"
        "        print(\"[DBG] Failed '\" + url + \"': Get \\\"x\\\": cause=\\\"port closed or filtered\\\" "
        "port=refused.example.com:443 chain=\\\"connection refused\\\"\", file=sys.stderr)\n"
        "    else:\n"
        "        print(\"[DBG] Failed '\" + url + \"': Get \\\"x\\\": context deadline exceeded "
        "(Client.Timeout exceeded while awaiting headers)\", file=sys.stderr)\n"
    ))
    store = CandidateStore(tmp_path / "candidates.sqlite")
    hosts = ["good.example.com", "refused.example.com", "timeout.example.com", "optional.example.com"]

    async def scenario():
        ctrl = make_controller(tmp_path, store=store, auto_prune_dead=True)
        try:
            seed = Job("seed", "waybackurls", "good.example.com", [])
            ctrl.jobs[seed.id] = seed
            for name in hosts:
                ctrl._candidate(seed, name)
                ctrl._candidate(seed, f"https://{name}/old")
            before = len(ctrl.candidates)
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "httpx", targets[0], {"gate_probe": True, "rate": 10},
                    stdin_values=targets)
                job = ctrl.jobs[submitted["id"]]
                await job.task
                for _ in range(300):
                    if ctrl._prune_task is None:
                        break
                    await asyncio.sleep(0.02)
            values = {candidate["value"] for candidate in ctrl.candidates}
            pruned_events = [event for event in ctrl.events
                             if event.get("kind") == "dead_candidates_pruned"]
            return (job.view(), before, values, pruned_events,
                    ctrl._last_auto_prune, store.get_meta("last_auto_prune"))
        finally:
            await ctrl.close()

    view, before, values, pruned_events, last, stored = asyncio.run(scenario())
    assert view["state"] == "succeeded"
    assert view["failed_hosts"] == ["timeout.example.com"]
    assert view["request_failures"] == 1
    assert view["optional_port_failures"] >= 2
    for name in ("good.example.com", "optional.example.com"):
        assert name in values and f"https://{name}/old" in values
    assert "refused.example.com" not in values
    assert "https://refused.example.com/old" not in values
    assert "timeout.example.com" in values
    assert "https://timeout.example.com/old" in values
    assert "https://good.example.com/" in values
    assert "https://optional.example.com/" in values
    assert before == 8
    assert last is not None and last["covered_hosts"] == 3
    assert last["live_hosts"] == 2 and last["removed"] == 2
    assert stored == last
    auto_events = [event for event in pruned_events if event.get("auto") is True]
    assert auto_events and auto_events[-1]["covered_hosts"] == 3
    assert auto_events[-1]["live_hosts"] == 2


def test_stage_wide_exception_is_isolated_and_sibling_stage_finishes(tmp_path):
    resolver = resolvers_file(tmp_path)
    script(tmp_path, "dnsx", "print('ok.example.com')\n")
    script(tmp_path, "subfinder", "print('found.example.com')\n")

    async def scenario():
        ctrl = make_controller(tmp_path)
        original = ctrl._checkpoint_inputs_async

        async def broken(run_id, node_id, values):
            if node_id == "broken":
                raise Rejected("forced stage-wide failure")
            return await original(run_id, node_id, values)

        ctrl._checkpoint_inputs_async = broken
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "target": "example.com", "timeout": 20,
                    "nodes": [
                        {"id": "broken", "tool": "dnsx", "input": "target",
                         "options": {"resolvers": str(resolver)}},
                        {"id": "other", "tool": "subfinder", "input": "target"},
                    ],
                })
                run = ctrl.runs[result["id"]]
                await run["task"]
                report = progress(ctrl, run["id"])
                events = [event for event in ctrl.events
                          if event.get("kind") == "pipeline_stage_failed"]
                return run, report, events, [c["value"] for c in ctrl.candidates]
        finally:
            await ctrl.close()

    run, report, events, values = asyncio.run(scenario())
    rows = {row["id"]: row for row in report["stages"]}
    assert run["state"] == "partial"
    assert rows["broken"]["state"] == "failed"
    assert "forced stage-wide failure" in rows["broken"]["reason"]
    assert rows["other"]["state"] == "succeeded"
    assert "found.example.com" in values
    assert events and events[0]["node"] == "broken"


def test_all_47_deep_recon_stages_run_when_prerequisites_exist(tmp_path):
    """The built-in Haddix recon graph must execute every stage, not stop at a failure."""
    import time

    from warden import pipelines
    from warden.workflow_archetypes import get_archetype

    archetype = get_archetype("haddix-deep-recon")
    pipeline = dict(archetype["pipeline"])
    pipeline["target"] = "https://lab.invalid/"
    assert len(pipeline["nodes"]) == 47
    output_kinds = {node["tool"]: node.get("output", "endpoint")
                    for node in pipeline["nodes"] if node["tool"] != "url-triage"}
    universal = ("https://lab.invalid/?id=1&q=2&template=3&cmd=4&file=5&url=6&xml=7"
                 "&foo=8")

    async def scenario():
        ctrl = make_controller(tmp_path)
        real_validate = pipelines.validate

        def validate_without_installed_tools(controller, specification, skip_tool_ids=None):
            return real_validate(controller, specification, skip_tool_ids=skip_tool_ids,
                                 check_tools=False)

        async def prepare(tool, target, options):
            return options, [tool], None

        async def ignore_wordlist(tool, options):
            return None

        async def fake_submit(tool, target, options, **kwargs):
            job = Job(f"job-{len(ctrl.jobs) + 1}", tool, target, [])
            job.task = asyncio.get_running_loop().create_future()
            job.task.set_result(None)
            job.state = "succeeded"
            job.returncode = 0
            job.ended = time.time()
            kind = output_kinds.get(tool, "endpoint")
            if kind == "asset":
                value = "lab.invalid"
            elif kind == "endpoint":
                job.outputs.update({
                    (kind, universal),
                    # A JavaScript URL feeds the javascript-transform stages
                    # (jslinks, jsbundles); the unknown-only parameter URL
                    # gives the generic triage bucket an input.
                    (kind, "https://lab.invalid/app.js?id=1"),
                    (kind, "https://lab.invalid/?foo=8"),
                })
                value = None
            elif kind == "service":
                value = "lab.invalid:443"
            else:
                value = "secret-token"
            if value is not None:
                job.outputs.add((kind, value))
            ctrl.jobs[job.id] = job
            return {"id": job.id}

        ctrl._prepare_target = prepare
        ctrl._check_wordlist = ignore_wordlist
        ctrl.submit = fake_submit
        original_validate = pipelines.validate
        original_missing = pipelines.missing_executable
        pipelines.validate = validate_without_installed_tools
        pipelines.missing_executable = lambda tool, command: ""
        try:
            result = await ctrl.run_pipeline(pipeline)
            run = ctrl.runs[result["id"]]
            await run["task"]
            report = progress(ctrl, run["id"])
            return run, report, len(ctrl.jobs)
        finally:
            pipelines.validate = original_validate
            pipelines.missing_executable = original_missing
            await ctrl.close()

    run, report, submitted = asyncio.run(scenario())
    rows = {row["id"]: row for row in report["stages"]}
    assert len(rows) == 47
    assert run["state"] == "succeeded", run.get("reason")
    for identity, row in rows.items():
        assert row["state"] == "succeeded", (identity, row["state"], row.get("reason"))
        if row["tool"] != "url-triage":
            assert row["jobs"], identity
    assert submitted == sum(len(row["jobs"]) for row in rows.values())
