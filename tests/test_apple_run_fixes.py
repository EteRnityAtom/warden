"""Apple-run follow-ups: repair confirmation, retired job budget and naabu."""

import asyncio
import os
import sys
from unittest.mock import patch

import pytest

from warden.adapters import registry
from warden.core import Controller, Job, Rejected, Scope
from warden.custom_tools import CustomAdapter, validate as validate_custom
from warden.pipelines import (require_repair_confirmation, repair_stage_budgets,
                             stage_batch_size, validate as validate_pipeline)
from warden.planning import schema_id


def _custom(tmp_path, name, output):
    script = tmp_path / f"{name}.py"
    script.write_text(
        "import sys\n"
        "print(sys.argv[1], flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate_custom({
        "name": name,
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def _seed(tmp_path):
    script = tmp_path / "seed_fixture.py"
    script.write_text(
        "print('http://example.com/a\\nhttp://example.com/b\\n"
        "http://example.com/c\\nhttp://example.com/d', flush=True)\n",
        encoding="utf-8")
    return CustomAdapter(validate_custom({
        "name": "seed-fixture",
        "executable": sys.executable,
        "args": [str(script), "{target}"],
        "input": {"kind": "url"},
        "output": {"format": "lines", "kind": "endpoint"},
    }))


def test_attack_tool_repairs_need_explicit_confirmation(tmp_path):
    spec = {"version": 1, "target": "https://lab.test/", "max_targets": 0,
            "nodes": [{"id": "sqli", "tool": "sqlmap", "input": "target",
                       "output": "finding_candidate"}]}
    checked, repairs = repair_stage_budgets(spec)
    assert repairs == []
    assert "max_targets" not in checked["nodes"][0]
    # The confirmation gate still refuses a repair the operator did not approve.
    manual = [{"node": "sqli", "tool": "sqlmap", "max_targets": 5,
               "requires_confirmation": True}]
    with pytest.raises(Rejected, match="confirm_attack_repairs"):
        require_repair_confirmation(checked, manual)
    require_repair_confirmation({**checked, "confirm_attack_repairs": True}, manual)


def test_legacy_job_budget_does_not_leave_a_wide_stage_unstarted(tmp_path):
    async def scenario():
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
        tools = {"seed-fixture": _seed(tmp_path),
                 "wide-fixture": _custom(tmp_path, "wide_fixture", "http://example.com/w/"),
                 "late-fixture": _custom(tmp_path, "late_fixture", "http://example.com/l/")}
        try:
            with patch.dict(registry.ADAPTERS, tools):
                schema_id.cache_clear()
                run = await controller.run_pipeline({
                    "version": 1, "name": "reservation-fixture",
                    "target": "http://example.com/", "max_jobs": 2, "timeout": 20,
                    "nodes": [
                        {"id": "seed", "tool": "seed-fixture", "input": "target"},
                        {"id": "wide", "tool": "wide-fixture",
                         "input": {"from": ["seed"], "kind": "endpoint", "transform": "url"},
                         "max_targets": 10},
                        {"id": "late", "tool": "late-fixture",
                         "input": {"from": ["seed"], "kind": "endpoint", "transform": "url"},
                         "max_targets": 1},
                    ]})
                await controller.runs[run["id"]]["task"]
                state = controller.runs[run["id"]]
                assert "job_reservations" not in state
                assert state["state"] == "succeeded"
                assert state["nodes"]["late"]["state"] == "succeeded"
                assert len(state["nodes"]["late"]["jobs"]) == 1
                assert state["nodes"]["wide"]["state"] == "succeeded"
                assert len(state["nodes"]["wide"]["jobs"]) == 4
                assert "job budget" not in state["nodes"]["wide"]["reason"]
                assert {controller.jobs[job].tool for job in state["job_ids"]} == {
                    "seed-fixture", "wide-fixture", "late-fixture"}
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_pipeline_finalizer_drains_osint_without_disabling_auto_feed(tmp_path):
    async def scenario():
        controller = Controller(Scope(["example.com"]), True, native_mode=True)
        calls = []

        def fake_drain(*, keep_auto=False):
            calls.append(keep_auto)
            controller.osint.state = "stopped"
            return {"auto": controller.osint.auto}

        try:
            with patch.dict(registry.ADAPTERS, {"seed-fixture": _seed(tmp_path)}), \
                    patch.object(controller.osint, "feed_job", return_value=0), \
                    patch.object(controller.osint, "drain", fake_drain):
                controller.osint.state = "running"
                schema_id.cache_clear()
                run = await controller.run_pipeline({
                    "version": 1, "name": "finalizer-fixture",
                    "target": "http://example.com/", "timeout": 20,
                    "nodes": [{"id": "seed", "tool": "seed-fixture",
                               "input": "target"}]})
                await controller.runs[run["id"]]["task"]
            assert calls == [True]
            assert controller.osint.auto is True
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_expected_waf_header_and_secret_banner_are_ignored_not_parse_failed():
    controller = Controller(Scope(["127.0.0.1"]), True)
    waf = Job("waf", "wafw00f", "http://127.0.0.1:18093/", [])
    controller._candidate(waf, "url,trigger_url,detected,firewall,manufacturer")
    controller._candidate(waf, "http://127.0.0.1:18093/,,False,None,None")
    assert waf.ignored == 2 and waf.parse_failed == 0 and waf.dropped == 0
    secret = Job("secret", "secretfinder", "http://127.0.0.1:18093/app.js", [])
    controller._candidate(secret, "[ + ] URL: http://127.0.0.1:18093/app.js")
    assert secret.ignored == 1 and secret.parse_failed == 0 and secret.dropped == 0


def test_naabu_batch_accepts_a_rotated_dns_answer_for_a_requested_host():
    controller = Controller(Scope(["example.com", "*.example.com"]), True)
    job = Job("batch", "naabu", "a.example.com", [],
              resolved_ips=frozenset({"192.0.2.1"}),
              batch_resolutions={"a.example.com": frozenset({"192.0.2.1"}),
                                 "b.example.com": frozenset({"192.0.2.2"})})
    controller._candidate(job, '{"host":"a.example.com","ip":"198.51.100.7","port":443}')
    controller._candidate(job, '{"host":"other.example.com","ip":"198.51.100.7","port":443}')
    controller._candidate(job, '{"host":"a.example.com","ip":"not-an-ip","port":443}')
    assert [row["value"] for row in controller.candidates] == ["a.example.com:443"]
    assert job.dropped == 2 and job.parse_failed == 2


def test_expected_dns_wildcard_and_tool_banner_lines_are_ignored():
    controller = Controller(Scope(["coderabbit.ai", "*.coderabbit.ai"]), True)
    dns = Job("dns", "dnsx", "coderabbit.ai", [])
    controller._candidate(dns, '{"host":"missing.coderabbit.ai","status_code":"NXDOMAIN"}')
    assert dns.ignored == 1 and dns.parse_failed == 0
    asset = Job("asset", "assetfinder", "coderabbit.ai", [])
    controller._candidate(asset, "*.dev.coderabbit.ai")
    assert asset.ignored == 1 and asset.parse_failed == 0
    graph = Job("graph", "graphw00f", "https://app.coderabbit.ai", [])
    for line in ("{'User-Agent': 'graphw00f'}", "                +-------------------+",
                 "                |     graphw00f     |",
                 "[*] Checking https://app.coderabbit.ai",
                 "[x] Could not find GraphQL anywhere."):
        controller._candidate(graph, line)
    assert graph.ignored == 5 and graph.parse_failed == 0
    dirs = Job("dirs", "dirsearch", "https://app.coderabbit.ai", [])
    for line in ("  _|. _ _  _  _  _ _|_    v0.4.3", " (_||| _) (/_(_|| (_| )",
                 "Extensions: php, aspx", "Wordlist size: 419",
                 "Output File: /dev/shm/report.txt", "[22:45:16] Starting:",
                 "[11:19:40] Scanning:", "Skipped the target due to 429 status code",
                 "Too many request errors", "Prefixes: _,.",
                 "SSL error (unknown): The operation did not complete (read) (_ssl.c:2661)",
                 "Request timeout: http://app.coderabbit.ai/x",
                 "Task Completed", "[                    ]  0%        2/419",
                 "[####################] 100%      419/419         3/s       job:1/1  errors:0",
                 "[####        ] 62%  262/419  4/s  job:1/1  errors:0[####] 63%  263/419  4/s  job:1/1  errors:0",
                 "Cannot connect to: agent.coderabbit.ai"):
        controller._candidate(dirs, line)
    assert dirs.ignored == 17 and dirs.parse_failed == 0
    assert controller.candidates == []
    controller._candidate(dirs, "[11:19:41] 200 -     42 - https://app.coderabbit.ai/admin")
    assert dirs.ignored == 17 and dirs.parse_failed == 0
    assert [row["value"] for row in controller.candidates] == ["https://app.coderabbit.ai/admin"]
    controller.candidates.clear()
    arjun = Job("arjun", "arjun", "https://app.coderabbit.ai", [])
    for line in ("[!] Processing chunks: 4/6", "[-] Skipped https://app.coderabbit.ai/x.js",
                 "[*] Probing the target for stability",
                 "[*] Analysing HTTP response for anomalies",
                 "[+] Extracted 8 parameters from response for testing: a, b",
                 "[!] No parameters were discovered.",
                 "[!] URL doesn't seem to be a webpage. Skipping."):
        controller._candidate(arjun, line)
    assert arjun.ignored == 7 and arjun.parse_failed == 0
    for tool, lines in (("sqlmap", ("        ___", "       __H__", "|___|_  [.]_|_|_|__,|  _|",
                                    "[INFO] testing connection", "[WARNING] redirect",
                                    "\x1b[?1049h\x1b(B\x1b[?7h\x1b[?1049l",
                                    "[00:59:22] [INFO] testing connection to the target URL")),
                        ("sstimap", ("    ╔══════╦══════╦═══════╗ ▀█▀",
                                     "                             │                  | |",
                                     "It is the end user's responsibility to obey all applicable laws.",
                                     "Vulnerability confirmed")),
                        ("commix", (" /`___\\ / __`\\ /' __` __`\\",
                                    "[!] trying to connect",
                                    "Automated All-in-One OS Command Injection Exploitation Tool",
                                    "[00:59:04] [info] Testing connection to the target URL. "))):
        scanner = Job(tool, tool, "https://app.coderabbit.ai/?x=1", [])
        for line in lines:
            controller._candidate(scanner, line)
        if tool == "sstimap":
            # The hit marker itself is kept as a finding candidate.
            assert scanner.ignored == 3 and scanner.parse_failed == 0
            assert any(row["tool"] == "sstimap" for row in controller.candidates)
        else:
            assert scanner.ignored == len(lines) and scanner.parse_failed == 0


def test_sqlmap_http_retry_summary_lines_are_ignored_not_parse_failures():
    controller = Controller(Scope(["app.coderabbit.ai"]), True)
    job = Job("sqli", "sqlmap", "https://app.coderabbit.ai/api?x=1", [])
    lines = ("429 (Too Many Requests) - 6 times",
             "403 (Forbidden) - 9 times",
             "400 (Bad Request) - 1 times, 429 (Too Many Requests) - 18 times")
    for line in lines:
        controller._candidate(job, line)
    assert job.ignored == len(lines)
    assert job.parse_failed == 0 and job.dropped == 0


def test_url_with_a_space_in_the_query_is_normalised_not_dropped():
    controller = Controller(Scope(["coderabbit.ai", "*.coderabbit.ai"]), True)
    job = Job("urls", "urlfinder", "coderabbit.ai", [])
    controller._candidate(
        job, "https://coderabbit.ai/?utm_term=Web Developer&via=1stwebdesigner&dub_id=8WEPGqZdWTagpP9y")
    assert job.dropped == 0 and job.parse_failed == 0
    assert [row["value"] for row in controller.candidates] == [
        "https://coderabbit.ai/?utm_term=Web%20Developer&via=1stwebdesigner&dub_id=8WEPGqZdWTagpP9y"]


def test_linkfinder_resolves_relative_script_names_against_the_page():
    from warden.adapters.enum import linkfinder_line

    assert linkfinder_line("gtm.js", "https://app.coderabbit.ai").value == \
        "https://app.coderabbit.ai/gtm.js"
    assert linkfinder_line("lazy.action", "https://app.coderabbit.ai/").value == \
        "https://app.coderabbit.ai/lazy.action"
    assert linkfinder_line("sw_iframe.html?", "https://app.coderabbit.ai/").value == \
        "https://app.coderabbit.ai/sw_iframe.html?"
    assert linkfinder_line(
        "chunk-ABZYJK2D-CjfK1WTv.js?dpl=dpl_Fb8UAFLZ7xuKjJY4d8iuHa1z5toJ",
        "https://app.coderabbit.ai/").value == \
        "https://app.coderabbit.ai/chunk-ABZYJK2D-CjfK1WTv.js?dpl=dpl_Fb8UAFLZ7xuKjJY4d8iuHa1z5toJ"


def test_progress_lines_are_ignored_not_parse_failures(tmp_path):
    binary = tmp_path / "arjun"
    binary.write_text(
        "#!/bin/sh\n"
        "printf '[!] Processing chunks: 1/1\\n'\n"
        "printf '[+] Parameters found: debug\\n'\n",
        encoding="utf-8")
    binary.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(["app.coderabbit.ai"]), True, native_mode=True)
        try:
            with patch("warden.adapters.enum.arjun_launch", return_value=[str(binary)]):
                submitted = await controller.submit(
                    "arjun", "https://app.coderabbit.ai/?x=1", {})
                job = controller.jobs[submitted["id"]]
                await job.task
            assert job.state == "succeeded", job.reason
            assert job.ignored == 1 and job.parse_failed == 0
            assert any("debug=" in row["value"] for row in controller.candidates)
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_arjun_bad_request_abort_is_a_failed_scan_not_a_clean_empty(tmp_path):
    binary = tmp_path / "arjun"
    binary.write_text(
        "#!/bin/sh\n"
        "printf '[!] Server received a bad request. Try decreasing the chunk size with -c option\\n'\n"
        "printf '[-] Skipped https://app.coderabbit.ai/ due to errors\\n'\n"
        "exit 0\n", encoding="utf-8")
    binary.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(["app.coderabbit.ai"]), True, native_mode=True)
        try:
            with patch("warden.adapters.enum.arjun_launch", return_value=[str(binary)]):
                submitted = await controller.submit(
                    "arjun", "https://app.coderabbit.ai/", {})
                job = controller.jobs[submitted["id"]]
                await job.task
            assert job.state == "failed" and job.cause == "bad_input"
            assert job.request_failures == 1
            assert "invalid input" in job.reason
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_naabu_packet_rate_is_separate_and_reserves_one_slot():
    controller = Controller(Scope(["127.0.0.1"]), True, parallel=2, rate_cap=10)
    options, command = controller._prepare("naabu", "127.0.0.1", {})
    assert options["rate"] == 100_000
    assert command[command.index("-rate") + 1] == "100000"
    assert Controller._reservation("naabu", {"rate": 1000}) == 1
    options, command = controller._prepare("naabu", "127.0.0.1", {"packet_rate": 250})
    assert options["rate"] == 250
    assert command[command.index("-rate") + 1] == "250"
    top_options, top_command = controller._prepare("naabu", "127.0.0.1", {"top_ports": 1000})
    assert top_options["rate"] == 100_000
    assert top_command[top_command.index("-top-ports") + 1] == "1000"
    full_options, full_command = controller._prepare("naabu", "127.0.0.1", {"top_ports": 0})
    assert full_options["rate"] == 100_000
    assert full_command[full_command.index("-top-ports") + 1] == "full"
    _options, range_command = controller._prepare("naabu", "127.0.0.1", {"ports": "1-65535"})
    assert range_command[range_command.index("-p") + 1] == "1-65535"
    with pytest.raises(Rejected, match="ports or top_ports"):
        controller._prepare("naabu", "127.0.0.1", {"top_ports": 1000, "ports": "80"})
    assert stage_batch_size("naabu", {}) == 25
    spec = {"version": 1, "target": "127.0.0.1", "nodes": [
        {"id": "ports", "tool": "naabu", "input": "target", "output": "service",
         "options": {"batch_size": 2}}]}
    assert validate_pipeline(controller, spec)["nodes"][0]["options"]["batch_size"] == 2


def test_naabu_batch_uses_stdin_and_attributes_each_host(tmp_path):
    binary = tmp_path / "naabu"
    binary.write_text(
        "#!/bin/sh\n"
        "while IFS= read -r host; do\n"
        "  [ -n \"$host\" ] || continue\n"
        "  printf '{\"ip\":\"%s\",\"port\":18091,\"protocol\":\"tcp\"}\\n' \"$host\"\n"
        "done\n",
        encoding="utf-8")
    binary.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(["127.0.0.0/24"]), True, native_mode=True)
        try:
            with patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
                submitted = await controller.submit(
                    "naabu", "127.0.0.1", {"ports": "18091"},
                    stdin_values=["127.0.0.1", "127.0.0.2"])
                job = controller.jobs[submitted["id"]]
                await job.task
            assert job.state == "succeeded", job.reason
            assert job.stdin_data == "127.0.0.1\n127.0.0.2\n"
            assert "-host" not in job.command and "-no-stdin" not in job.command
            assert job.batch_resolutions["127.0.0.2"] == frozenset({"127.0.0.2"})
            values = {candidate["value"] for candidate in controller.candidates}
            assert values == {"127.0.0.1:18091", "127.0.0.2:18091"}
        finally:
            await controller.close()

    asyncio.run(scenario())
