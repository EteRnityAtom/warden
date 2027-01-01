"""Regression coverage for Warden 0.2.12 reliability repair.

These tests use fake binaries and loopback fixtures only. They reproduce the
run 06111b75acd5 failure classes without touching the production target.
"""

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from warden.adapters.attack import sslyze_argv, sslscan_argv, testssl_argv as build_testssl_argv
from warden.adapters.enum import secretfinder_ignored, x8_ignored
from warden.adapters.recon import (dns_name_line, hakrawler_ignored,
                                   waymore_ignored)
from warden.adapters.registry import get as adapter_for
from warden.core import Controller, Job, Rejected, Scope, command_for
from warden.findings import finding_confidence
from warden.health.remediate import CIRCUIT_THRESHOLD, circuit_open
from warden.health.taxonomy import classify, diagnose
from warden.meter import RequestMeter, SharedGovernor
from warden.planning import schema_id
from warden.pipeline_inspect import progress
from warden.store.candidates import CandidateStore


def script(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(f"#!{sys.executable}\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def path_env(tmp_path):
    return patch.dict(os.environ, {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]})


def resolvers_file(tmp_path):
    path = tmp_path / "resolvers.txt"
    path.write_text("127.0.0.1\n", encoding="utf-8")
    return path


def make_controller(*, store=None, **kwargs):
    arguments = {"native_mode": True, "backoff_base": 0,
                 "candidate_store": store}
    arguments.update(kwargs)
    return Controller(Scope([], enforce=False), True, **arguments)


def test_crawler_without_status_does_not_erase_probe_status_and_katana_status_is_stored(tmp_path):
    controller = make_controller()
    try:
        root_job = Job("root", "httpx", "http://example.test/", [])
        controller._candidate(
            root_job, json.dumps({"url": "http://example.test/", "status_code": 200,
                                  "content_length": 12}))
        root = next(candidate for candidate in controller.candidates
                    if candidate["value"] == "http://example.test/")
        assert root["evidence"]["record"]["status_code"] == 200

        crawler = Job("crawl", "katana", "http://example.test/", [])
        controller._candidate(
            crawler, '{"request":{"endpoint":"http://example.test/"},'
                     '"response":{"status_code":200}}')
        controller._candidate(
            crawler, '{"request":{"endpoint":"http://example.test/app.js"},'
                     '"response":{"status_code":404}}')
        assert root["evidence"]["record"]["status_code"] == 200

        # A plain crawler URL sighting carries no status and must leave the
        # stored probe status alone.
        hakrawler = Job("h", "hakrawler", "http://example.test/", [])
        controller._candidate(hakrawler, "http://example.test/")
        assert root["evidence"]["record"]["status_code"] == 200

        surface = controller.surface_view(endpoint_limit=100, parameter_limit=0)
        statuses = {row["url"]: row.get("status") for row in surface["endpoints"]}
        assert statuses["http://example.test/"] == 200
        assert statuses["http://example.test/app.js"] == 404
        assert surface["endpoints_active"] == 2

        # A later probe with a real non-live status clears the active status.
        probe = Job("p", "httpx", "http://example.test/", [])
        controller._candidate(
            probe, json.dumps({"url": "http://example.test/", "status_code": 503,
                               "a": ["192.0.2.1"]}))
        assert root["evidence"]["record"]["status_code"] == 0
    finally:
        asyncio.run(controller.close())


def test_probe_status_update_invalidates_cached_surface(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = make_controller(store=store)
    try:
        crawl = Job("crawl", "katana", "http://example.test/", [])
        controller._candidate(
            crawl, '{"request":{"endpoint":"http://example.test/app.js"}}')
        cached = controller.surface_snapshot(max_age=60)
        assert cached["endpoints_active"] == 0
        version = controller.candidates_version

        probe = Job("probe", "httpx", "http://example.test/app.js", [])
        controller._candidate(
            probe, json.dumps({"url": "http://example.test/app.js",
                               "status_code": 200}))
        assert controller.candidates_version > version
        updated = controller.surface_snapshot(max_age=60, refresh=True)
        assert updated["endpoints_active"] == 1
        assert updated["endpoints"][0]["url"] == "http://example.test/app.js"
        assert updated["endpoints"][0]["status"] == 200
    finally:
        asyncio.run(controller.close())


def test_waybackurls_blank_whitespace_valid_and_malformed_output(tmp_path):
    controller = make_controller()
    try:
        job = Job("wb", "waybackurls", "example.com", [])
        adapter = adapter_for("waybackurls")
        assert adapter.ignored_line("") is True
        assert adapter.ignored_line("   \t") is True
        assert adapter.parse_line("https://example.com/a?b=1") is not None
        assert adapter.parse_line("www.example.com") is not None
        for malformed in ("not a url", "http://", "http://bad host/",
                          "org..example.com"):
            assert adapter.parse_line(malformed) is None, malformed
        for line in ("", "   ", "https://example.com/a?b=1", "www.example.com",
                     "not a url", "http://", "http://bad host/",
                     "org..example.com"):
            controller._candidate(job, line)
        assert job.ignored == 2
        assert job.candidates == 2
        assert job.parse_failed == 4
    finally:
        asyncio.run(controller.close())

    # A clean exit with only whitespace lines is a valid empty negative.
    script(tmp_path, "waybackurls",
           "import sys\nsys.stdout.write('\\n   \\n')\n")
    async def scenario():
        ctrl = make_controller( max_attempts=1)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("waybackurls", "example.com", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view()
        finally:
            await ctrl.close()
    view = asyncio.run(scenario())
    assert view["state"] == "succeeded"
    assert view["parse_failed"] == 0
    assert view["candidates"] == 0
    assert view["lines_ignored"] >= 1
    assert view["malformed_output"] is False


def test_parser_ignores_known_noise_but_keeps_malformed_records_as_gaps(tmp_path):
    controller = make_controller()
    try:
        # Katana JSON error records are expected request outcomes, not parser gaps.
        katana = Job("k", "katana", "https://example.com", [])
        error_record = json.dumps({
            "request": {"method": "GET", "endpoint": "https://example.com/"},
            "error": "context deadline exceeded",
        })
        controller._candidate(katana, error_record)
        assert katana.ignored == 1 and katana.parse_failed == 0
        controller._candidate(katana, '{"request":')
        assert katana.parse_failed == 1 and katana.ignored == 1

        # hakrawler control schemes and banners are valid non-result output.
        hakrawler = Job("h", "hakrawler", "https://example.com", [])
        for line in ("tel:+12345", "mailto:a@example.com", "javascript:void(0)",
                     "JavaScript:void(0)", "data:text/plain,x", "ftp://example.com/a",
                     "[inf] Crawling https://example.com", "https://example.com/a"):
            controller._candidate(hakrawler, line)
        assert hakrawler.candidates == 1
        assert hakrawler.ignored == 7
        assert hakrawler.parse_failed == 0
        assert hakrawler_ignored("tel:+123") is True
        assert hakrawler_ignored("https://example.com/a") is False
        controller._candidate(hakrawler, "ht!tp://%zz")
        assert hakrawler.parse_failed == 1

        # SecretFinder URL/status rows and bare JS asset labels are narration;
        # malformed finding-shaped rows remain parser gaps.
        for line in ("[+] URL: https://example.com/app.js",
                     "[ + ] URL: file:///tmp/SmoothScroll.js",
                     "[ + ] Run this tool with python version 3.+",
                     "[ * ] Scanning https://example.com/app.js",
                     "Fetching: https://example.com/app.js",
                     "SmoothScroll", "SmoothScroll.js", "SmoothScroll()",
                     "\treturn", "return", "  return;"):
            assert secretfinder_ignored(line) is True, line
        for line in ("malformed", "malformed secret line", "api_key ->",
                     "AIzaSyA123456789012345678901234567890"):
            assert secretfinder_ignored(line) is False, line
        secret = Job("s", "secretfinder", "https://example.com/app.js", [])
        controller._candidate(secret, "[+] URL: https://example.com/app.js")
        controller._candidate(secret, "SmoothScroll")
        assert secret.ignored == 2 and secret.parse_failed == 0
        controller._candidate(secret, "api_key\t->\tsecret-value")
        assert secret.candidates == 1
        controller._candidate(secret, "malformed secret line")
        controller._candidate(secret, "api_key ->")
        assert secret.parse_failed == 2

        # X8 diagnostics use page/code/text arrows and reflection reason rows.
        for line in ("[error] request failed", "Error: timeout",
                     "warning: retry",
                     "id: page 155 -> 1547 (-1,1 +1,1)",
                     "debug: code 403 -> 200",
                     "id: code 403 -> 200 [saved to out.txt]",
                     "Response: page : code 200 -> 404",
                     "code 200 -> 404",
                     "q: code 200 -> 200 reflects",
                     "q: reflects 2 -> 3",
                     "q: changes reflections",
                     "body: text 120 -> 240",
                     "urls: https://example.com/", "methods: GET",
                     "wordlist len: 6453",
                     "http://example.com/?%s",
                     "\x00" * 48 + "GET https://example.com/?%s (200) [42] {0}"):
            assert x8_ignored(line) is True, line
        for line in ("https://example.com/?id=1",
                     "id: malformed banana 12", "not an x8 result"):
            assert x8_ignored(line) is False, line
        x8 = Job("x", "x8", "https://example.com/", [])
        for line in ("debug: code 403 -> 200", "q: reflects 2 -> 3",
                     "q: changes reflections",
                     "\x00" * 48 + "GET https://example.com/?%s (200) [42] {0}"):
            controller._candidate(x8, line)
        assert x8.ignored == 4 and x8.parse_failed == 0
        controller._candidate(x8, "id: malformed banana 12")
        assert x8.parse_failed == 1

        # Generator names are normalized and invalid labels are rejected.
        parsed = dns_name_line("Good.Example.COM.")
        assert parsed is not None and parsed.value == "good.example.com"
        assert dns_name_line("org..example.com") is None
        assert dns_name_line("bad name.example.com") is None
        assert dns_name_line("*.example.com") is None

        # Waymore status lines are informational; a broken URL stays a parse gap.
        waymore = Job("w", "waymore", "example.com", [])
        controller._candidate(waymore, "Wayback - [ 429 ] Rate limit reached")
        controller._candidate(waymore, "https://example.com/ok")
        controller._candidate(waymore, "https://bad host/")
        assert waymore.ignored == 1
        assert waymore.candidates == 1
        assert waymore.parse_failed == 1
        assert waymore_ignored("Wayback - [ ERR ] provider") is True
        assert waymore_ignored("https://example.com/ok") is False
    finally:
        asyncio.run(controller.close())


def test_dnsx_bounded_defaults_and_invalid_batch_names(tmp_path):
    controller = make_controller()
    try:
        options, command = controller._prepare(
            "dnsx", "example.com", {"resolvers": str(resolvers_file(tmp_path))})
        assert options["rate"] == 25 and options["threads"] == 5
        assert command[command.index("-rl") + 1] == "25"
        assert command[command.index("-t") + 1] == "5"
        # Older saved recipes with 100000/100 are clamped to safe ceilings.
        options, command = controller._prepare(
            "dnsx", "example.com",
            {"rate": 100_000, "threads": 100,
             "resolvers": str(resolvers_file(tmp_path))})
        assert options["rate"] == 200 and options["threads"] == 20
        assert command[command.index("-rl") + 1] == "200"
        assert command[command.index("-t") + 1] == "20"
        clamped = [event for event in controller.events
                   if event.get("kind") == "option_clamped"]
        assert len(clamped) == 2
        direct = command_for("dnsx", "example.com", {}, 100_000)
        assert direct[direct.index("-rl") + 1] == "25"
        assert direct[direct.index("-t") + 1] == "5"
    finally:
        asyncio.run(controller.close())

    async def invalid_batch():
        ctrl = make_controller( max_attempts=1)
        try:
            with pytest.raises(Rejected):
                await ctrl.submit("dnsx", "example.com", {},
                                  stdin_values=["org..example.com"])
        finally:
            await ctrl.close()
    asyncio.run(invalid_batch())


def test_dnsx_network_retry_reduces_rate_and_threads_with_saved_args(tmp_path):
    log = tmp_path / "dnsx-args.log"
    state = tmp_path / "dnsx-count"
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "from pathlib import Path\n"
        f"log = Path({str(log)!r}); marker = Path({str(state)!r})\n"
        "with log.open('a') as stream: stream.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "count = int(marker.read_text()) if marker.exists() else 0\n"
        "marker.write_text(str(count + 1))\n"
        "if count == 0:\n"
        "    print(json.dumps({'host': 'example.com', 'status_code': 'SERVFAIL'}), flush=True)\n"
        "else:\n"
        "    print(json.dumps({'host': 'example.com', 'status_code': 'NOERROR', "
        "'a': ['192.0.2.1']}), flush=True)\n"
    ))
    resolver = resolvers_file(tmp_path)

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "dnsx", "example.com",
                    {"rate": 80, "threads": 12, "resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures), dict(ctrl.adaptive),
                    [event for event in ctrl.events if event.get("kind") == "retry"])
        finally:
            await ctrl.close()

    view, failures, adaptive, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert view["candidates"] == 1
    assert failures == {}
    assert adaptive.get(("dnsx", "example.com")) == 40
    assert len(retries) == 1 and retries[0]["cause"] == "network"
    assert retries[0]["next_rate"] == 40 and retries[0]["next_threads"] == 6
    lines = log.read_text().splitlines()
    assert "-rl 80 -t 12" in lines[0]
    assert "-rl 40 -t 6" in lines[1]


def test_dnsx_dropped_only_failure_is_network_and_retries_throttled(tmp_path):
    state = tmp_path / "dnsx-dropped-count"
    script(tmp_path, "dnsx", (
        "import json\n"
        "from pathlib import Path\n"
        f"marker = Path({str(state)!r})\n"
        "count = int(marker.read_text()) if marker.exists() else 0\n"
        "marker.write_text(str(count + 1))\n"
        "if count == 0:\n"
        "    print('[WRN] 3 domains failed to resolve (consider increasing -retry or reducing -threads)', file=__import__('sys').stderr)\n"
        "else:\n"
        "    print(json.dumps({'host': 'example.com', 'status_code': 'NOERROR', "
        "'a': ['192.0.2.2']}))\n"
    ))
    resolver = resolvers_file(tmp_path)

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "dnsx", "example.com",
                    {"rate": 40, "threads": 8, "resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"])
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert failures == {}
    assert retries and retries[0]["cause"] == "network"
    assert retries[0]["next_rate"] == 20 and retries[0]["next_threads"] == 4


def test_dnsx_partial_results_are_preserved_without_retry(tmp_path):
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "print(json.dumps({'host': 'example.com', 'status_code': 'NOERROR', "
        "'a': ['192.0.2.1']}))\n"
        "print(json.dumps({'host': 'bad.example.com', 'status_code': 'SERVFAIL'}))\n"
        "print('[WRN] 3 domains failed to resolve (consider increasing -retry or reducing -threads)', file=sys.stderr)\n"
    ))
    resolver = resolvers_file(tmp_path)

    async def scenario():
        ctrl = make_controller( max_attempts=3)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit(
                    "dnsx", "example.com", {"resolvers": str(resolver)})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), [event["kind"] for event in ctrl.events])
        finally:
            await ctrl.close()

    view, kinds = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 1 and view["dropped_domains"] == 3
    assert "dnsx_partial_failures" in kinds
    assert "retry" not in kinds


def test_pipeline_dnsgen_invalid_names_are_filtered_before_dnsx(tmp_path):
    rejected = []
    script(tmp_path, "dnsgen", (
        "print('org..example.com')\n"
        "print('good.example.com')\n"
        "print('A..B.example.com')\n"
    ))
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "from pathlib import Path\n"
        f"seen = Path({str(tmp_path / 'dnsx-seen')!r})\n"
        "seen.write_text(sys.stdin.read())\n"
        "for line in seen.read_text().splitlines():\n"
        "    name = line.strip()\n"
        "    if name:\n"
        "        print(json.dumps({'host': name, 'status_code': 'NOERROR', 'a': ['192.0.2.1']}))\n"
    ))
    resolver = resolvers_file(tmp_path)

    async def scenario():
        ctrl = make_controller( max_attempts=1)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "name": "dnsgen-validation",
                    "target": "example.com", "timeout": 20,
                    "nodes": [
                        {"id": "permutations", "tool": "dnsgen",
                         "input": "target", "output": "asset"},
                        {"id": "dns", "tool": "dnsx",
                         "input": {"from": ["permutations"], "kind": "asset",
                                   "transform": "host"},
                         "output": "asset",
                         "options": {"resolvers": str(resolver)}},
                    ]})
                run = ctrl.runs[result["id"]]
                await run["task"]
                return run, dict(ctrl.jobs), {candidate["value"] for candidate in ctrl.candidates}
        finally:
            await ctrl.close()
            schema_id.cache_clear()

    run, jobs, stored = asyncio.run(scenario())
    assert run["state"] == "succeeded", run
    generated = next(job for job in jobs.values() if job.tool == "dnsgen")
    assert generated.parse_failed == 2
    assert generated.generated_count == 1
    dns_job = next(job for job in jobs.values() if job.tool == "dnsx")
    assert "good.example.com" in dns_job.stdin_data
    assert "org..example.com" not in dns_job.stdin_data
    assert "a..b.example.com" not in dns_job.stdin_data.lower()
    assert stored == {"good.example.com"}
    assert run["nodes"]["dns"]["state"] == "succeeded"
    assert run["nodes"]["dns"]["input_count"] == 1


def test_all_tls_scanners_reject_plain_http_and_use_tls_ports(monkeypatch):
    monkeypatch.setattr("warden.adapters.attack.testssl_openssl", lambda: "/usr/bin/openssl")
    monkeypatch.setattr("warden.adapters.attack.testssl_supports", lambda _flag: False)
    for builder in (sslscan_argv, build_testssl_argv, sslyze_argv):
        for target in ("http://example.com/", "https://example.com:80/", "ftp://example.com/",
                       "https://user:pass@example.com/", "not-a-url"):
            with pytest.raises(Rejected, match="HTTPS/TLS"):
                builder(target, {}, 10)
        command = builder("https://example.com/", {}, 10)
        assert command[-1] == "example.com:443"
        command = builder("https://example.com:8443/path", {}, 10)
        assert command[-1] == "example.com:8443"
        command = builder("https://[::1]:8443/", {}, 10)
        assert command[-1] == "[::1]:8443"
    from warden.pipelines import ORIGIN_STAGE_TOOLS, TLS_ONLY_STAGE_TOOLS

    assert {"sslscan", "testssl", "sslyze"} <= TLS_ONLY_STAGE_TOOLS
    assert {"testssl", "sslyze", "sslscan"} <= ORIGIN_STAGE_TOOLS


def test_sslscan_rejects_plain_http_and_pipeline_filters_http_endpoints(tmp_path):
    for target in ("http://example.com/", "https://example.com:80/"):
        with pytest.raises(Rejected, match="HTTPS/TLS"):
            sslscan_argv(target, {}, 10)
    command = sslscan_argv("https://example.com/", {}, 10)
    assert "--connect-timeout=5" in command and "--timeout=5" in command
    assert command[-1] == "example.com:443"

    script(tmp_path, "httpx", (
        "import json, sys\n"
        "print(json.dumps({'url': 'http://127.0.0.1/', 'status_code': 200}))\n"
        "print(json.dumps({'url': 'https://127.0.0.1/', 'status_code': 200}))\n"
    ))
    script(tmp_path, "sslscan", (
        "print('Testing SSL server 127.0.0.1 on port 443')\n"
        "print('TLSv1.3 enabled')\n"
    ))

    async def scenario(tls_only=False):
        if tls_only:
            script(tmp_path, "httpx", (
                "import json\n"
                "print(json.dumps({'url': 'http://127.0.0.1/a', 'status_code': 200}))\n"
                "print(json.dumps({'url': 'http://127.0.0.1/b', 'status_code': 200}))\n"
            ))
        ctrl = Controller(Scope(["127.0.0.1"]), True, native_mode=True,
                          backoff_base=0)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "name": "tls-filter",
                    "target": "https://127.0.0.1/", "timeout": 20,
                    "nodes": [
                        {"id": "probe", "tool": "httpx", "input": "target",
                         "output": "endpoint"},
                        {"id": "tls", "tool": "sslscan",
                         "input": {"from": ["probe"], "kind": "endpoint",
                                   "transform": "url"},
                         "output": "service", "on_upstream_failure": "skip"},
                    ]})
                run = ctrl.runs[result["id"]]
                await run["task"]
                return (run, [job.tool for job in ctrl.jobs.values()],
                        [event for event in ctrl.events
                         if event.get("kind") == "pipeline_tls_inputs_filtered"],
                        {candidate["value"] for candidate in ctrl.candidates})
        finally:
            await ctrl.close()
            schema_id.cache_clear()

    run, tools, filtered, stored = asyncio.run(scenario())
    assert run["state"] == "succeeded", run
    assert "sslscan" in tools
    assert filtered and filtered[0]["dropped"] == 1 and filtered[0]["kept"] == 1
    assert "127.0.0.1:443" in stored
    assert run["nodes"]["tls"]["state"] == "succeeded"

    run2, tools2, filtered2, stored2 = asyncio.run(scenario(tls_only=True))
    assert run2["state"] == "succeeded", run2
    assert "sslscan" not in tools2
    assert filtered2 and filtered2[0]["dropped"] == 2 and filtered2[0]["kept"] == 0
    assert run2["nodes"]["tls"]["state"] == "empty"
    assert "no HTTPS/TLS endpoints" in run2["nodes"]["tls"]["reason"]
    assert "127.0.0.1:443" not in stored2
    assert all(value.startswith(("http://", "https://")) for value in stored2)


def test_shared_http_meter_contracts_are_routable_without_duplicate_proxy_flags():
    from warden.adapters.registry import ADAPTERS
    from warden.core import Controller, Scope, TOOL_OPTIONS
    from warden.routing import route_for
    from warden.traffic import contract

    controller = Controller(Scope(["lab.test"]), True, native_mode=True, meter_http=True)
    proxy_url = "http://127.0.0.1:9"
    for tool in sorted(ADAPTERS):
        if contract(tool)["mode"] != "shared-http-meter":
            continue
        assert controller._metered(tool, {}) is True, tool
        spec = getattr(ADAPTERS[tool], "spec", None)
        native = ("proxy" in TOOL_OPTIONS.get(tool, set())
                  or (spec is not None and ("proxy" in spec.options
                                            or spec.proxy_flag is not None)))
        mode = route_for(tool, proxy_url, native, spec)
        assert mode != "direct", tool
    for tool, flag in (("nomore403", "--proxy"), ("httpx-waf", "-proxy")):
        _options, command = controller._prepare(
            tool, "https://lab.test/", {}, meter_proxy=proxy_url)
        assert command.count(flag) == 1, (tool, command)
        assert command[command.index(flag) + 1] == proxy_url


def test_katana_error_records_are_ignored_and_partial_crawl_succeeds(tmp_path):
    script(tmp_path, "katana", (
        "import json\n"
        "print(json.dumps({'request': {'method': 'GET', 'endpoint': 'https://example.com/'}, "
        "'error': 'context deadline exceeded'}))\n"
        "print(json.dumps({'request': {'method': 'GET', 'endpoint': 'https://example.com/a'}, "
        "'response': {'status_code': 200}}))\n"
    ))

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("katana", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(),
                    [event["kind"] for event in ctrl.events])
        finally:
            await ctrl.close()

    view, kinds = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 1
    assert view["parse_failed"] == 0
    assert view["lines_ignored"] >= 1
    assert view["request_failures"] >= 1
    assert "job_partial_failures" in kinds
    assert "retry" not in kinds

    # Many Katana error records must stay ignored, with legitimate crawl rows
    # preserved and malformed JSON counted separately.
    script(tmp_path, "katana", (
        "import json\n"
        "for i in range(50):\n"
        "    print(json.dumps({'request': {'method': 'GET', 'endpoint': f'https://example.com/{i}'}, "
        "'error': 'context deadline exceeded'}))\n"
        "print(json.dumps({'request': {'method': 'GET', 'endpoint': 'https://example.com/failed'}, "
        "'failed': True}))\n"
        "print(json.dumps({'request': {'method': 'GET', 'endpoint': 'https://example.com/ok'}, "
        "'response': {'status_code': 200}}))\n"
    ))

    async def many_errors():
        ctrl = make_controller( max_attempts=1)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("katana", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view()
        finally:
            await ctrl.close()

    view2 = asyncio.run(many_errors())
    assert view2["state"] == "succeeded"
    assert view2["candidates"] == 1
    assert view2["parse_failed"] == 0
    assert view2["lines_ignored"] >= 51
    assert view2["request_failures"] >= 50


def test_katana_default_bounds_and_network_retry_throttles(tmp_path):
    controller = make_controller()
    try:
        options, command = controller._prepare("katana", "https://example.com/", {})
        assert options["rate"] == 25 and options["threads"] == 10
        assert command[command.index("-rl") + 1] == "25"
        assert command[command.index("-c") + 1] == "10"
        assert command[command.index("-d") + 1] == "3"
        options, command = controller._prepare(
            "katana", "https://example.com/", {"depth": 0})
        assert command[command.index("-d") + 1] == "2147483647"
        options, command = controller._prepare(
            "katana", "https://example.com/",
            {"rate": 100_000, "threads": 100})
        assert options["rate"] == 150 and options["threads"] == 30
    finally:
        asyncio.run(controller.close())

    log = tmp_path / "katana-args.log"
    state = tmp_path / "katana-count"
    script(tmp_path, "katana", (
        "import json, sys\n"
        "from pathlib import Path\n"
        f"log = Path({str(log)!r}); marker = Path({str(state)!r})\n"
        "with log.open('a') as stream: stream.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "count = int(marker.read_text()) if marker.exists() else 0\n"
        "marker.write_text(str(count + 1))\n"
        "if count == 0:\n"
        "    print(json.dumps({'request': {'endpoint': 'https://example.com/'}, "
        "'error': 'connection reset by peer'}))\n"
        "else:\n"
        "    print(json.dumps({'request': {'endpoint': 'https://example.com/ok'}, "
        "'response': {'status_code': 200}}))\n"
    ))

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("katana", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events if event.get("kind") == "retry"])
        finally:
            await ctrl.close()

    view, failures, retries = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert failures == {}
    assert retries and retries[0]["cause"] == "network"
    assert retries[0]["next_rate"] == 12 and retries[0]["next_threads"] == 5
    commands = log.read_text().splitlines()
    assert "-rl 25 -c 10" in commands[0]
    assert "-rl 12 -c 5" in commands[1]


def test_wafw00f_preserves_csv_hit_with_timeout_and_fails_when_empty(tmp_path):
    script(tmp_path, "wafw00f", (
        "import sys\n"
        "print('url,detected,trigger_url,firewall,manufacturer')\n"
        "print('https://example.com/,True,https://example.com/,Cloudflare,Cloudflare, Inc.')\n"
        "print('connection timed out while probing optional endpoint', file=sys.stderr)\n"
    ))

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("wafw00f", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event["kind"] for event in ctrl.events])
        finally:
            await ctrl.close()

    view, failures, kinds = asyncio.run(scenario())
    assert view["state"] == "succeeded" and view["attempts"] == 1
    assert view["candidates"] == 1
    assert view["request_failures"] >= 1
    assert "job_partial_failures" in kinds
    assert failures == {}

    script(tmp_path, "wafw00f", (
        "import sys\n"
        "print('connection timed out while probing target', file=sys.stderr)\n"
        "raise SystemExit(0)\n"
    ))
    async def empty():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("wafw00f", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures)
        finally:
            await ctrl.close()

    view2, failures2 = asyncio.run(empty())
    assert view2["state"] == "failed" and view2["cause"] == "network"
    assert view2["candidates"] == 0
    assert failures2.get(("wafw00f", "example.com", "network")) == 1


def test_arjun_timeout_hint_is_network_not_rate_limit_and_uses_stable_retry(tmp_path):
    hint = "[!] Target might have a rate limit in place, try --stable switch"
    assert classify(0, [hint], "arjun") == "network"
    reason = diagnose(0, [hint], "arjun")
    assert "network failure" in reason
    assert "rate limited" not in reason.lower()
    real_limit = "[!] Target has a rate limit in place, try --stable switch"
    assert classify(0, [real_limit], "arjun") == "rate_limit"
    assert "rate limited" in diagnose(0, [real_limit], "arjun")
    assert classify(0, ["HTTP/1.1 429 Too Many Requests"], "arjun") == "rate_limit"
    assert classify(0, ["Server received a bad request. Try decreasing the chunk size"],
                   "arjun") == "bad_input"

    log = tmp_path / "arjun-args.log"
    state = tmp_path / "arjun-count"
    implementation = tmp_path / "fake_arjun_impl.py"
    implementation.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        f"log = Path({str(log)!r}); marker = Path({str(state)!r})\n"
        "with log.open('a') as stream: stream.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "count = int(marker.read_text()) if marker.exists() else 0\n"
        "marker.write_text(str(count + 1))\n"
        "if count == 0:\n"
        "    print('Target might have a rate limit in place, try --stable switch', file=sys.stderr)\n"
        "    raise SystemExit(1)\n"
        "print('[+] Parameters found: debug, token')\n",
        encoding="utf-8",
    )
    fake_arjun = tmp_path / "arjun"
    fake_arjun.write_text(
        f"#!/bin/sh\nexec {sys.executable} {implementation} \"$@\"\n", encoding="utf-8")
    fake_arjun.chmod(0o755)
    from warden.adapters import enum as enum_adapter
    previous_launch = enum_adapter._ARJUN_LAUNCH
    enum_adapter._ARJUN_LAUNCH = None

    async def scenario():
        ctrl = make_controller( max_attempts=2)
        try:
            with path_env(tmp_path):
                submitted = await ctrl.submit("arjun", "https://example.com/", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.view(), dict(ctrl.failures),
                    [event for event in ctrl.events
                     if event.get("kind") in {"retry", "circuit_open"}])
        finally:
            await ctrl.close()

    try:
        view, failures, events = asyncio.run(scenario())
    finally:
        enum_adapter._ARJUN_LAUNCH = previous_launch
    retries = [event for event in events if event["kind"] == "retry"]
    assert view["state"] == "succeeded" and view["attempts"] == 2
    assert view["candidates"] >= 1
    assert failures == {}
    assert not any(event["kind"] == "circuit_open" for event in events)
    assert retries and retries[0]["cause"] == "network"
    assert retries[0]["next_rate"] == 10 and retries[0]["next_threads"] == 1
    assert retries[0]["stable_mode"] is True
    commands = log.read_text().splitlines()
    assert "--stable" not in commands[0]
    assert "--stable" in commands[1]
    assert "-t 1" in commands[1]
    assert "--rate-limit 10" in commands[1]


def test_circuit_breaker_blocks_then_half_opens_and_clears_on_success(tmp_path):
    async def scenario():
        ctrl = make_controller( max_attempts=1)
        try:
            key = ("dnsx", "example.com", "network")
            ctrl.failures[key] = CIRCUIT_THRESHOLD
            ctrl.circuit_opened[key] = time.monotonic()
            with pytest.raises(Rejected, match="circuit is open"):
                await ctrl.submit("dnsx", "example.com", {})
            # After the cooldown the circuit is half-open: a probe is permitted.
            ctrl.circuit_opened[key] = time.monotonic() - ctrl.circuit_cooldown - 1
            assert circuit_open(ctrl.failures, "dnsx", "example.com",
                                opened=ctrl.circuit_opened,
                                cooldown=ctrl.circuit_cooldown) is False
            script(tmp_path, "dnsx", (
                "import json\n"
                "print(json.dumps({'host': 'example.com', 'status_code': 'NOERROR', "
                "'a': ['192.0.2.1']}))\n"
            ))
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return job.view(), dict(ctrl.failures), dict(ctrl.circuit_opened)
        finally:
            await ctrl.close()

    view, failures, opened = asyncio.run(scenario())
    assert view["state"] == "succeeded"
    assert failures == {} and opened == {}

    async def failing_half_open():
        ctrl = make_controller( max_attempts=1)
        try:
            key = ("dnsx", "example.com", "network")
            ctrl.failures[key] = CIRCUIT_THRESHOLD
            old = time.monotonic() - ctrl.circuit_cooldown - 1
            ctrl.circuit_opened[key] = old
            script(tmp_path, "dnsx", "import sys\nprint('SERVFAIL', file=sys.stderr)\nraise SystemExit(1)\n")
            with path_env(tmp_path):
                submitted = await ctrl.submit("dnsx", "example.com", {})
                job = ctrl.jobs[submitted["id"]]
                await job.task
            return (job.state, ctrl.failures.get(key),
                    ctrl.circuit_opened.get(key, 0) > old)
        finally:
            await ctrl.close()

    state, count, refreshed = asyncio.run(failing_half_open())
    assert state == "quarantined"
    assert count == CIRCUIT_THRESHOLD + 1
    assert refreshed is True


def test_waymore_provider_429_retry_and_isolation_and_visible_status(tmp_path):
    state = tmp_path / "waymore-counts"
    fake = tmp_path / "fake_waymore.py"
    fake.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "if '--help' in sys.argv:\n"
        "    print('usage: waymore [--providers {wayback,commoncrawl,urlscan}] [--stream]')\n"
        "    sys.exit(0)\n"
        "provider = sys.argv[sys.argv.index('--providers') + 1] if '--providers' in sys.argv else 'unknown'\n"
        f"path = Path({str(state)!r} + '-' + provider)\n"
        "count = int(path.read_text()) + 1 if path.exists() else 1\n"
        "path.write_text(str(count))\n"
        "if provider == 'wayback' and count == 1:\n"
        "    print('Wayback - [ 429 ] Rate limit reached', file=sys.stderr, flush=True)\n"
        "    sys.exit(0)\n"
        "if provider == 'wayback':\n"
        "    print('https://lab.test/wayback-retried', flush=True)\n"
        "    sys.exit(0)\n"
        "if provider == 'commoncrawl':\n"
        "    print('CommonCrawl - [ 502 ] Service unavailable', file=sys.stderr, flush=True)\n"
        "    sys.exit(0)\n"
        "print(f'https://lab.test/{provider}', flush=True)\n",
        encoding="utf-8",
    )
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(project / "src") + os.pathsep + env.get("PYTHONPATH", "")
    command = [
        sys.executable, "-m", "warden.waymore_bridge",
        "--target", "lab.test", "--providers", "wayback,commoncrawl,urlscan",
        "--concurrency", "3", "--provider-timeout", "5",
        "--provider-retries", "2", "--retry-backoff", "0",
        "--command-json", json.dumps([sys.executable, str(fake)]),
    ]
    result = subprocess.run(command, capture_output=True, text=True,
                            env=env, timeout=20, check=False)
    assert result.returncode == 0, result.stderr
    assert "https://lab.test/wayback-retried" in result.stdout
    assert "https://lab.test/urlscan" in result.stdout
    assert "commoncrawl" not in result.stdout
    assert "429" in result.stderr and "retry" in result.stderr
    assert "CommonCrawl - [ 502 ] Service unavailable" in result.stderr
    assert "commoncrawl: transient after attempt 3/3; no useful output" in result.stderr
    counts = {
        provider: int(Path(f"{state}-{provider}").read_text())
        for provider in ("wayback", "urlscan", "commoncrawl")
    }
    assert counts == {"wayback": 2, "urlscan": 1, "commoncrawl": 3}

    # Exit zero with only a 429 and no URLs is a provider failure, not a success.
    state2 = tmp_path / "waymore-all-fail.json"
    fake2 = tmp_path / "fake_waymore_fail.py"
    fake2.write_text(
        "import sys\n"
        "if '--help' in sys.argv:\n"
        "    print('usage: waymore [--providers {wayback}] [--stream]')\n"
        "    sys.exit(0)\n"
        "print('Wayback - [ 429 ] Rate limit reached', file=sys.stderr, flush=True)\n",
        encoding="utf-8",
    )
    command2 = [
        sys.executable, "-m", "warden.waymore_bridge",
        "--target", "lab.test", "--providers", "wayback",
        "--provider-timeout", "5", "--provider-retries", "1",
        "--retry-backoff", "0",
        "--command-json", json.dumps([sys.executable, str(fake2)]),
    ]
    result2 = subprocess.run(
        command2, capture_output=True, text=True, env=env, timeout=20, check=False)
    assert result2.returncode == 1
    assert "no provider succeeded" in result2.stderr


def test_meter_client_error_telemetry_accounting_and_port_omitted_host():
    async def scenario():
        hits = []
        events = []
        servers = []

        async def origin(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                hits.append(header)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()

        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        servers.append(server)
        origin_port = server.sockets[0].getsockname()[1]
        meter = RequestMeter(
            SharedGovernor(50, 50), Scope(["127.0.0.1/32"]), 20,
            lambda kind, **data: events.append((kind, dict(data))))
        meter_url = await meter.start()
        host, _, meter_port = meter_url.partition("://")[2].partition(":")
        try:
            # Bad Host is a client request error, not an admitted meter error.
            reader, writer = await asyncio.open_connection(host, int(meter_port))
            writer.write(f"GET http://127.0.0.1:{origin_port}/ HTTP/1.1\r\nHost: wrong.invalid\r\n\r\n".encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
            assert b"400 Rejected" in response
            assert hits == []
            assert meter.requests == 0
            assert not [data for kind, data in events if kind == "request_meter_error"]
            client_errors = [data for kind, data in events
                             if kind == "request_meter_client_error"]
            assert client_errors
            assert client_errors[-1]["category"] == "client_request"
            assert "Host differs" in client_errors[-1]["detail"]
            assert client_errors[-1]["requests"] == 0

            # An omitted port on a non-default destination port is tolerated
            # when the hostname still matches; tool clients commonly do this.
            reader, writer = await asyncio.open_connection(host, int(meter_port))
            writer.write(f"GET http://127.0.0.1:{origin_port}/ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
            await writer.drain()
            response = await asyncio.wait_for(reader.read(4096), 5)
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
            assert response.startswith(b"HTTP/1.1 200 ")
            assert response.endswith(b"ok")
            assert len(hits) == 1
            assert meter.requests == 1
            admitted = [data for kind, data in events if kind == "request_admitted"]
            assert admitted and admitted[-1]["requests"] == 1

            # A dead upstream is accounted as one admitted attempt and reported
            # with a sanitized detail and category.
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            dead_port = probe.getsockname()[1]
            probe.close()
            async with httpx.AsyncClient(proxy=meter_url, trust_env=False) as client:
                response = await client.get(f"http://127.0.0.1:{dead_port}/dead")
            assert response.status_code == 502
            errors = [data for kind, data in events if kind == "request_meter_error"]
            assert errors, events
            assert errors[-1]["stage"] == "upstream-request"
            assert errors[-1]["category"] == "upstream_unavailable"
            assert errors[-1]["requests"] == 2
            assert errors[-1]["detail"]
            assert meter.requests == 2
        finally:
            await meter.close()
            for item in servers:
                item.close()
                await item.wait_closed()

    asyncio.run(scenario())


def test_finding_verification_states_confidence_scope_and_db_consistency(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(["example.com", "*.example.com"]), True,
                            candidate_store=store)
    try:
        strong_record = {
            "template-id": "exposed-panel", "severity": "high",
            "request": "GET /app HTTP/1.1",
            "matched-at": "https://example.com/app",
        }
        strong_job, strong_parsed = _parsed_finding(
            "nuclei", "https://example.com/app", strong_record)
        controller._candidate(strong_job, "", strong_parsed)
        duplicate, duplicate_parsed = _parsed_finding(
            "dalfox", "https://example.com/app?utm_source=x", strong_record)
        controller._candidate(duplicate, "", duplicate_parsed)
        weak_job, weak_parsed = _parsed_finding(
            "secretfinder", "https://example.com/app.js",
            {"name": "generic_api_key"})
        controller._candidate(weak_job, "", weak_parsed)
        medium_job, medium_parsed = _parsed_finding(
            "nuclei", "https://example.com/other",
            {"template-id": "misconfiguration", "severity": "high"})
        controller._candidate(medium_job, "", medium_parsed)

        rows = list(controller.candidates)
        strong = next(row for row in rows if row["value"] == "https://example.com/app")
        weak = next(row for row in rows if row["value"] == "https://example.com/app.js")
        assert strong["verification_state"] == "unverified"
        assert strong["manual_verification_required"] is True
        assert strong["confidence"] in {"high", "medium"}
        assert strong["confidence_score"] > weak["confidence_score"]
        assert weak["confidence"] == "low"
        assert strong["tool"] == "nuclei" and duplicate.observations == 1
        assert finding_confidence(strong_record, {"record": strong_record},
                                  "nuclei")[0] in {"high", "medium"}

        groups = controller.finding_groups_view()
        by_value = {group["value"]: group for group in groups["groups"]}
        strong_group = by_value["https://example.com/app"]
        assert strong_group["candidates"] == 1 and strong_group["sightings"] == 2
        assert strong_group["verification_state"] == "unverified"
        assert strong_group["manual_review_required"] is True
        assert strong_group["confidence"] == strong["confidence"]
        assert strong_group["priority"] > 0
        # Same severity: higher confidence ranks before lower confidence.
        high_groups = [group for group in groups["groups"] if group["severity"] == "high"]
        assert high_groups[0]["confidence_score"] >= high_groups[-1]["confidence_score"]

        index = next(i for i, row in enumerate(rows) if row["value"] == "https://example.com/app")
        # Triage does not verify. Verification requires an in-scope proof.
        triaged = controller.candidate_triage(index, "accepted", "operator reviewed the panel")
        assert triaged["verified"] is False
        assert triaged["verification_state"] == "unverified"
        assert triaged["manual_verification_required"] is True
        with pytest.raises(Rejected, match="verification requires"):
            controller.candidate_verify(index, "no")
        original_scope = controller.scope
        controller.scope = Scope(["other.example"])
        with pytest.raises(Rejected, match="no longer in scope"):
            controller.candidate_verify(index, "proof from an owned lab fixture")
        controller.scope = original_scope
        verified = controller.candidate_verify(index, "reproduced on an owned lab fixture")
        assert verified["verified"] is True
        assert verified["verification_state"] == "verified"
        assert verified["manual_verification_required"] is False
        assert verified["verification"]["method"] == "operator_manual"
        assert verified["verification"]["scope_authorized"] is True
        assert verified["verification"]["recorded_at"] > 0
        assert verified["confidence"] == strong["confidence"]
        stored = controller.candidate_get(index)
        assert stored["verified"] is True
        assert stored["verification_state"] == "verified"
        assert stored["manual_verification_required"] is False
        assert stored["verification"]["proof"] == "reproduced on an owned lab fixture"
        assert stored["evidence"]["verification"]["state"] == "verified"
        durable = list(store.finding_rows())
        durable_strong = next(row for row in durable if row["value"] == "https://example.com/app")
        assert durable_strong["verification_state"] == "verified"
        assert durable_strong["verification"]["proof"] == "reproduced on an owned lab fixture"

        groups_after = controller.finding_groups_view()
        verified_group = next(group for group in groups_after["groups"]
                              if group["value"] == "https://example.com/app")
        assert verified_group["verification_state"] == "verified"
        assert verified_group["manual_review_required"] is False
        assert verified_group["verified"] == 1
        assert verified_group["priority"] >= strong_group["priority"] + 1
        assert any(event["kind"] == "candidate_verified" and
                   event.get("verification_state") == "verified"
                   for event in controller.events)
    finally:
        asyncio.run(controller.close())


def _parsed_finding(tool, value, record):
    from warden.adapters.base import ParsedLine
    job = Job(f"{tool}-job", tool, "https://example.com", [])
    return job, ParsedLine(value, record, "FINDING")


def test_pipeline_empty_stage_is_not_failure_and_failed_upstream_blocks(tmp_path):
    script(tmp_path, "httpx", "pass\n")
    script(tmp_path, "katana", "print('https://example.com/a')\n")

    async def scenario(empty=True):
        if not empty:
            script(tmp_path, "httpx", (
                "import sys\n"
                "print(\"[DBG] Failed 'https://example.com/': context deadline exceeded\", "
                "file=sys.stderr)\n"
                "raise SystemExit(1)\n"
            ))
        ctrl = make_controller( max_attempts=1)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "name": "stage-state",
                    "target": "https://example.com/", "timeout": 20,
                    "nodes": [
                        {"id": "probe", "tool": "httpx", "input": "target",
                         "output": "endpoint"},
                        {"id": "crawl", "tool": "katana",
                         "input": {"from": ["probe"], "kind": "endpoint",
                                   "transform": "url"},
                         "output": "endpoint"},
                    ]})
                run = ctrl.runs[result["id"]]
                await run["task"]
                return run, progress(ctrl, run["id"])
        finally:
            await ctrl.close()
            schema_id.cache_clear()

    run, report = asyncio.run(scenario(empty=True))
    rows = {row["id"]: row for row in report["stages"]}
    assert run["state"] == "succeeded", run
    assert rows["probe"]["state"] == "empty"
    assert rows["crawl"]["state"] == "empty"
    assert "no inputs from upstream" in rows["crawl"]["reason"]
    assert report["state"] == run["state"] == "succeeded"

    run2, report2 = asyncio.run(scenario(empty=False))
    rows2 = {row["id"]: row for row in report2["stages"]}
    assert run2["state"] == "partial" and report2["state"] == "partial"
    assert rows2["probe"]["state"] == "partial"
    assert rows2["crawl"]["state"] == "blocked"
    assert "prerequisite stage(s) did not complete" in rows2["crawl"]["reason"]
    assert rows2["crawl"]["jobs"] == []
    assert run2["nodes"]["crawl"]["state"] == rows2["crawl"]["state"]


def test_ui_assets_reference_verification_and_meter_telemetry_fields():
    script = (Path(__file__).resolve().parents[1] / "src" / "warden" / "data"
              / "web-console.js").read_text(encoding="utf-8")
    assert "verification_state" in script
    assert "manual_verification_required" in script
    assert "confidence: " in script
    assert "request_meter_client_error" in script
    assert "event.category" in script


def test_payload_transport_does_not_cap_ffuf_connection_pool(monkeypatch):
    from warden import payload_transport

    captured = {}

    class Pool:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setattr(payload_transport.httpcore, "AsyncConnectionPool", Pool)
    transport = payload_transport.PayloadTransport()
    assert isinstance(transport.pool, Pool)
    assert captured.get("max_connections") is None


def test_ffuf_wildcard_drop_has_its_own_category_and_advice():
    from warden.core import drop_category, drop_details

    reason = "FFUF wildcard response repeated"
    assert drop_category(reason) == "wildcard"
    job = Job("ffuf", "ffuf", "https://example.com/", [])
    job.drop_reasons[reason] = 54
    detail = drop_details([job])[0]
    assert detail["category"] == "wildcard"
    assert "wildcard" in detail["cause"].lower()
    assert "noise" in detail["remediation"].lower()


def test_sqlmap_batch_prompt_lines_are_ignored_noise():
    controller = make_controller()
    try:
        job = Job("sql", "sqlmap", "https://example.com/?q=test", [])
        for line in ("[1/1] URL:", "GET https://example.com/?q=test", "> Y"):
            controller._candidate(job, line)
        assert job.ignored == 3
        assert job.parse_failed == 0
        assert job.candidates == 0
    finally:
        asyncio.run(controller.close())


def test_js_analysis_blank_port_is_rejected_without_raising():
    from warden.js_analysis_bridge import _resolve_http

    assert _resolve_http("https://example.com/", "https://example.com:blank/app.js") is None
    assert _resolve_http("https://example.com/", "/static/app.js") == "https://example.com/static/app.js"


def test_dnsx_failed_batch_is_split_and_all_names_recovered(tmp_path):
    script(tmp_path, "dnsgen", (
        "for number in range(100):\n"
        "    print(f'n{number}.example.com')\n"
    ))
    script(tmp_path, "dnsx", (
        "import json, sys\n"
        "names = [line.strip() for line in sys.stdin if line.strip()]\n"
        "if len(names) > 50:\n"
        "    print(f'[WRN] {len(names)} domains failed to resolve '"
        "'(consider increasing -retry or reducing -threads)', file=sys.stderr)\n"
        "else:\n"
        "    for name in names:\n"
        "        print(json.dumps({'host': name, 'status_code': 'NOERROR',\n"
        "                          'a': ['192.0.2.1']}))\n"
    ))
    resolver = resolvers_file(tmp_path)

    async def scenario():
        ctrl = make_controller(max_attempts=1)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "name": "dnsx-split",
                    "target": "example.com", "timeout": 30,
                    "nodes": [
                        {"id": "permutations", "tool": "dnsgen",
                         "input": "target", "output": "asset"},
                        {"id": "dns", "tool": "dnsx",
                         "input": {"from": ["permutations"], "kind": "asset",
                                   "transform": "host"},
                         "output": "asset",
                         "options": {"batch_size": 100, "resolvers": str(resolver)}},
                    ]})
                run = ctrl.runs[result["id"]]
                await run["task"]
                return (run, [job.tool for job in ctrl.jobs.values()],
                        [event for event in ctrl.events if event.get("kind") == "dnsx_batch_split"],
                        {candidate["value"] for candidate in ctrl.candidates})
        finally:
            await ctrl.close()
            schema_id.cache_clear()

    run, tools, splits, stored = asyncio.run(scenario())
    assert run["state"] == "succeeded", run
    assert splits and splits[0]["inputs"] == 100 and splits[0]["parts"] == 2
    assert tools.count("dnsx") == 3  # one failed batch plus two 50-name retries
    assert len(stored) == 100
    assert run["nodes"]["dns"]["state"] == "succeeded"
    assert run["nodes"]["dns"]["output_count"] == 100


def test_stage_reason_keeps_all_partial_errors_past_old_1000_cut(tmp_path):
    script(tmp_path, "httpx", (
        "import json\n"
        "for number in range(1, 9):\n"
        "    print(json.dumps({'url': f'https://127.0.0.{number}/', 'status_code': 200}))\n"
    ))
    script(tmp_path, "sslscan", (
        "import sys\n"
        "target = sys.argv[-1]\n"
        "print(f'Could not open a connection to host {target} (103.102.234.15) '"
        "'on port 443 (connect: No route to host)', file=sys.stderr)\n"
        "raise SystemExit(1)\n"
    ))

    async def scenario():
        ctrl = make_controller(max_attempts=1)
        try:
            with path_env(tmp_path):
                result = await ctrl.run_pipeline({
                    "version": 1, "name": "sslscan-reason",
                    "target": "https://127.0.0.1/", "timeout": 30,
                    "nodes": [
                        {"id": "probe", "tool": "httpx", "input": "target",
                         "output": "endpoint"},
                        {"id": "tls", "tool": "sslscan",
                         "input": {"from": ["probe"], "kind": "endpoint",
                                   "transform": "url"},
                         "output": "service"},
                    ]})
                run = ctrl.runs[result["id"]]
                await run["task"]
                return run
        finally:
            await ctrl.close()
            schema_id.cache_clear()

    run = asyncio.run(scenario())
    assert run["state"] == "partial", run
    reason = run["nodes"]["tls"]["reason"]
    assert len(reason) > 1000
    for number in range(1, 9):
        assert f"127.0.0.{number}:443" in reason
    assert "127.0.0.8:443" in run["reason"]


def test_cpu_starved_waiter_reserves_slot_before_later_same_priority_jobs():
    async def scenario():
        ctrl = make_controller()
        ctrl.cpu_budget_units = 100  # non-probe ceiling is 90 units
        order = []
        holder_ready = asyncio.Event()
        release_holder = asyncio.Event()

        async def hold():
            async with ctrl.slot(0, "hold", cpu_units=85, tool="whatweb"):
                holder_ready.set()
                await release_holder.wait()

        async def waiter(name, tool, cpu_units):
            async with ctrl.slot(0, name, cpu_units=cpu_units, tool=tool):
                order.append(name)

        holder = asyncio.create_task(hold())
        try:
            await holder_ready.wait()
            deep = asyncio.create_task(
                waiter("deep", "deep-crawler", ctrl._job_cpu_units("deep-crawler")))
            for _ in range(100):
                if ctrl._slot_waiters:
                    break
                await asyncio.sleep(0.01)
            small = asyncio.create_task(waiter("small", "whatweb", 5))
            await asyncio.sleep(0.05)
            assert order == []
            release_holder.set()
            await holder
            await deep
            await small
            return order
        finally:
            release_holder.set()
            await ctrl.close()

    assert asyncio.run(scenario()) == ["deep", "small"]
