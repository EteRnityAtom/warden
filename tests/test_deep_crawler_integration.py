import argparse
import asyncio
import json
import os
import subprocess
import sys

import pytest

from warden import deep_crawler_bridge as bridge
from warden.adapters import registry
from warden.core import Controller, Job, Rejected, Scope
from warden.pipelines import url_params, validate


def test_deep_crawler_is_a_bounded_http_adapter():
    adapter = registry.get("deep-crawler")
    assert adapter is not None
    assert adapter.http is True
    command = adapter.build_cmd("https://lab.test", {}, 5)
    assert "warden.deep_crawler_bridge" in command
    assert command[command.index("--rate-limit") + 1] == "1"
    assert "--max-urls" in command and command[command.index("--max-urls") + 1] == "2000"
    assert "--max-runtime" in command and command[command.index("--max-runtime") + 1] == "10"
    assert "--param-max-endpoints" in command
    assert command[command.index("--param-max-endpoints") + 1] == "25"
    assert "--method-probe" not in command
    active = adapter.build_cmd("https://lab.test", {"method_probe": True}, 5)
    assert "--method-probe" in active
    assert adapter.parse_line(
        '{"type":"PARAMETER","url":"https://lab.test/view?id=1","parameter":"id"}'
    ).value == "https://lab.test/view?id=1"
    proxied = adapter.build_cmd("https://lab.test", {"proxy": "http://127.0.0.1:8080"}, 5)
    assert proxied.count("--proxy") == 1
    assert proxied[proxied.index("--proxy") + 1] == "http://127.0.0.1:8080"


def test_deep_crawler_parameter_discovery_is_opt_in():
    adapter = registry.get("deep-crawler")
    assert "--no-params" in adapter.build_cmd("https://lab.test", {}, 5)
    opted_in = adapter.build_cmd("https://lab.test", {"params_discovery": True}, 5)
    assert "--no-params" not in opted_in


def test_deep_crawler_is_pinned_to_the_exact_host_for_an_exact_scope():
    exact = Controller(Scope(["lab.test"]), True, native_mode=True)
    _options, command = exact._prepare("deep-crawler", "https://lab.test/", {})
    assert "--no-subdomains" in command
    # A form/default that clears the option must not widen an exact scope.
    _options, command = exact._prepare("deep-crawler", "https://lab.test/",
                                       {"no_subdomains": False})
    assert "--no-subdomains" in command

    wildcard = Controller(Scope(["lab.test", "*.lab.test"]), True, native_mode=True)
    _options, command = wildcard._prepare("deep-crawler", "https://lab.test/", {})
    assert "--no-subdomains" not in command
    _options, command = wildcard._prepare("deep-crawler", "https://lab.test/",
                                          {"no_subdomains": True})
    assert "--no-subdomains" in command


def test_deep_crawler_defaults_to_one_request_per_second_in_native_mode():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    options, command = controller._prepare("deep-crawler", "https://lab.test/", {})
    assert options["rate"] == 1
    assert command[command.index("--rate-limit") + 1] == "1"
    # An explicit rate remains an operator choice within the native cap.
    _options, command = controller._prepare("deep-crawler", "https://lab.test/", {"rate": 3})
    assert command[command.index("--rate-limit") + 1] == "3"


def test_cli_omits_stall_timeout_so_the_controller_can_derive_it():
    from warden.cli import parser

    args = parser().parse_args(["run", "deep-crawler", "https://lab.test/"])
    assert args.stall_timeout is None
    explicit = parser().parse_args(["run", "deep-crawler", "https://lab.test/",
                                    "--stall-timeout", "900"])
    assert explicit.stall_timeout == 900


def test_deep_crawler_silent_bridge_gets_a_stall_budget_past_its_crawl_window():
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    options, _command = controller._prepare("deep-crawler", "https://lab.test/", {})
    assert options["stall_timeout"] >= 10 * 60 + 600
    options, _command = controller._prepare("deep-crawler", "https://lab.test/", {"max_runtime": 4})
    assert options["stall_timeout"] >= 4 * 60 + 600
    # An explicit operator value still wins.
    options, _command = controller._prepare("deep-crawler", "https://lab.test/",
                                            {"stall_timeout": 2400})
    assert options["stall_timeout"] == 2400


def _bridge_args(**overrides):
    values = dict(target="https://lab.test", max_urls=10, max_runtime=1,
                  param_max_endpoints=25, concurrency=1, rate_limit=1, timeout=5,
                  no_passive=True, no_params=True, no_subdomains=True, render_js=False,
                  method_probe=False, proxy=None)
    values.update(overrides)
    return argparse.Namespace(**values)


def test_bridge_finds_the_home_source_build_not_the_vendor_tree(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDEN_DEEP_CRAWLER", "")
    monkeypatch.setattr(bridge.shutil, "which", lambda _name: None)
    monkeypatch.setattr(bridge.Path, "home", classmethod(lambda cls: tmp_path))
    binary = tmp_path / "deep-crawler-go" / "deep_crawler"
    binary.parent.mkdir()
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)
    assert bridge.find_binary() == str(binary)


def test_readiness_finds_a_home_source_build_the_same_way_the_bridge_does(tmp_path, monkeypatch):
    """A reviewed local build at ~/deep-crawler-go must not be reported as "not installed":
    the bridge the job actually runs would find and launch it just fine."""
    from warden import planning
    from warden.core import Controller, Scope

    monkeypatch.setenv("WARDEN_DEEP_CRAWLER", "")
    monkeypatch.setattr(planning.shutil, "which", lambda _name: None)
    monkeypatch.setattr("warden.environment.installed_binary", lambda _name: None)
    monkeypatch.setattr(bridge.shutil, "which", lambda _name: None)
    monkeypatch.setattr(bridge.Path, "home", classmethod(lambda cls: tmp_path))
    binary = tmp_path / "deep-crawler-go" / "deep_crawler"
    binary.parent.mkdir()
    binary.write_text("#!/bin/sh\n", encoding="utf-8")
    binary.chmod(0o755)

    controller = Controller(Scope([], enforce=False), True, native_mode=True)
    result = planning.readiness(controller, "deep-crawler")
    assert result["installed"] is True
    assert result["path"] == str(binary)


def test_bridge_keeps_artifacts_written_before_a_native_timeout(tmp_path, monkeypatch):
    output = tmp_path / "out"
    domain = output / "lab.test"
    domain.mkdir(parents=True)
    (domain / "endpoints_1.txt").write_text("https://lab.test/a\n", encoding="utf-8")

    def timeout_run(*_args, **_kwargs):
        raise bridge.subprocess.TimeoutExpired(cmd="deep_crawler", timeout=1)

    monkeypatch.setattr(bridge.subprocess, "run", timeout_run)
    assert bridge._run(_bridge_args(), "/nonexistent/deep_crawler", output) == 0


def test_bridge_fails_only_when_a_native_timeout_wrote_no_artifacts(tmp_path, monkeypatch):
    def timeout_run(*_args, **_kwargs):
        raise bridge.subprocess.TimeoutExpired(cmd="deep_crawler", timeout=1)

    monkeypatch.setattr(bridge.subprocess, "run", timeout_run)
    assert bridge._run(_bridge_args(), "/nonexistent/deep_crawler", tmp_path / "empty") == 124


def test_deep_crawler_bridge_emits_endpoints_and_sorted_parameter_candidates(tmp_path):
    binary = tmp_path / "deep_crawler"
    binary.write_text(
        "#!/bin/sh\n"
        "out=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    --output|-o) out=\"$2\"; shift 2 ;;\n"
        "    --*) shift ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "mkdir -p \"$out/lab.test\"\n"
        "printf '# endpoints\\nhttps://lab.test/a\\nhttps://lab.test/search?q=1\\n' > \"$out/lab.test/endpoints_1.txt\"\n"
        "printf 'https://lab.test/a\\n' > \"$out/lab.test/all_urls_raw_1.txt\"\n"
        "printf 'https://lab.test/app.js\\n' > \"$out/lab.test/javascript_files_1.txt\"\n"
        "printf '%s' '{\"https://lab.test/view\":[\"id\",\"next\"],\"https://lab.test/search?q=1\":[\"q\",\"page\"]}' > \"$out/lab.test/params_matrix_1.json\"\n"
        "printf '%s' '[{\"type\":\"Google API Key\",\"value\":\"SUPERSECRET123\",\"severity\":\"high\",\"locations\":[{\"source\":\"js-regex\",\"url\":\"https://lab.test/app.js\"}]}]' > \"$out/lab.test/sensitive_findings_1.json\"\n"
    )
    binary.chmod(0o755)
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", "")}
    result = subprocess.run(
        [sys.executable, "-m", "warden.deep_crawler_bridge",
         "--target", "https://lab.test", "--max-urls", "10", "--max-runtime", "1"],
        text=True, capture_output=True, env=env, check=False,
    )
    assert result.returncode == 0, result.stderr
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    urls = {record["url"] for record in records}
    assert "https://lab.test/app.js" in urls
    assert "https://lab.test/a" in urls
    assert "https://lab.test/view?id=1" in urls
    assert "https://lab.test/view?next=1" in urls
    assert "https://lab.test/search?q=1&page=1" in urls
    endpoints = [record for record in records if record["type"] == "ENDPOINT"]
    assert "deep-crawler-go" == endpoints[0]["source"]


def test_generic_entropy_hits_are_not_emitted(tmp_path, capsys):
    path = tmp_path / "sensitive_findings_1.json"
    path.write_text(json.dumps([
        {"type": "Google API Key", "value": "x", "severity": "high",
         "locations": [{"url": "https://lab.test/app.js"}]},
        {"type": "high_entropy_string", "value": "y", "severity": "unknown",
         "locations": [{"url": "https://lab.test/page"}]},
    ]), encoding="utf-8")
    records = bridge.secret_findings(path)
    assert [record["name"] for record in records] == ["Google API Key"]
    assert "generic high-entropy" in capsys.readouterr().err


def test_deep_crawler_websocket_records_survive_warden_ingestion():
    lines = [
        json.dumps({"type": "ENDPOINT", "url": "https://lab.test/a",
                    "source": "deep-crawler-go"}),
        json.dumps({"type": "WEBSOCKET", "url": "wss://lab.test/socket",
                    "source": "deep-crawler-go"}),
        json.dumps({"type": "WEBSOCKET", "url": "ws://lab.test/events",
                    "source": "deep-crawler-go"}),
    ]
    controller = Controller(Scope(["lab.test"]), True)
    job = Job("deep-crawler-fixture", "deep-crawler", "https://lab.test", ["deep-crawler"])
    try:
        for line in lines:
            controller._candidate(job, line)
        assert job.dropped == 0 and job.candidates == 3
        assert {row["value"] for row in controller.candidates} == {
            "https://lab.test/a", "wss://lab.test/socket", "ws://lab.test/events"}
        assert {row["kind"] for row in controller.candidates} == {"endpoint"}
        assert "wss://lab.test/socket" in set(controller.endpoints)
        assert "ws://lab.test/events" in set(controller.endpoints)
        assert controller._candidate_store.surface_has("endpoints", "wss://lab.test/socket")
        assert controller._candidate_store.surface_has("endpoints", "ws://lab.test/events")
        surface = controller.surface_view()
        assert {row["url"] for row in surface["endpoints"]} == {
            "https://lab.test/a", "wss://lab.test/socket", "ws://lab.test/events"}
        assert surface["hosts"][0]["endpoints"] == 3
    finally:
        asyncio.run(controller.close())


def test_websocket_urls_strip_default_ports_in_normalization():
    assert (Controller._normalized_candidate_value("WSS://Lab.Test:443/socket")
            == "wss://lab.test/socket")
    assert (Controller._normalized_candidate_value("ws://lab.test:80/events")
            == "ws://lab.test/events")
    assert (Controller._normalized_candidate_value("wss://lab.test:8443/socket")
            == "wss://lab.test:8443/socket")
    assert (Controller._normalized_candidate_value("HTTPS://Lab.Test:443/a")
            == "https://lab.test/a")
    assert (Controller._normalized_candidate_value("http://lab.test:80/a")
            == "http://lab.test/a")


def test_deep_crawler_bridge_reports_findings_without_the_secret(tmp_path):
    binary = tmp_path / "deep_crawler"
    binary.write_text(
        "#!/bin/sh\n"
        "out=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    --output|-o) out=\"$2\"; shift 2 ;;\n"
        "    --*) shift ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "mkdir -p \"$out/lab.test\"\n"
        "printf 'https://lab.test/a\\n' > \"$out/lab.test/endpoints_1.txt\"\n"
        "printf '%s' '[{\"type\":\"Google API Key\",\"value\":\"SUPERSECRET123\",\"severity\":\"high\",\"locations\":[{\"source\":\"js-regex\",\"url\":\"https://lab.test/app.js\"}]}]' > \"$out/lab.test/sensitive_findings_1.json\"\n"
    )
    binary.chmod(0o755)
    env = {**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", "")}
    result = subprocess.run(
        [sys.executable, "-m", "warden.deep_crawler_bridge",
         "--target", "https://lab.test", "--max-urls", "10", "--max-runtime", "1"],
        text=True, capture_output=True, env=env, check=False,
    )
    assert result.returncode == 0, result.stderr
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    finding = next(record for record in records if record["type"] == "FINDING")
    assert finding["url"] == "https://lab.test/app.js"
    assert finding["name"] == "Google API Key"
    assert finding["severity"] == "high"
    assert finding["rule"].startswith("deep-crawler:Google API Key:")
    assert "SUPERSECRET123" not in result.stdout


@pytest.mark.parametrize("tool", ["dalfox", "sqlmap", "ghauri", "commix", "sstimap"])
def test_injection_adapters_refuse_a_url_without_a_query_parameter(tool):
    with pytest.raises(Rejected, match="query parameter"):
        registry.get(tool).build_cmd("https://lab.test/plain", {}, 5)
    assert "?id=1" in " ".join(registry.get(tool).build_cmd("https://lab.test/item?id=1", {}, 5))


def test_url_params_wires_deep_crawler_and_ssti_validation_to_parameter_urls():
    plan = url_params("https://lab.test", ["gau", "deep-crawler", "arjun", "sqlmap", "sstimap"])
    ids = [node["id"] for node in plan["nodes"]]
    assert ids == ["gau", "deep-crawler", "arjun", "sqlmap", "sstimap"]
    validation = [node for node in plan["nodes"] if node["tool"] in {"sqlmap", "sstimap"}]
    assert all(node["input"]["params_only"] is True for node in validation)
    assert all(node["input"]["kind"] == "endpoint" for node in validation)


def test_sstimap_parser_reports_only_an_identified_injection_point():
    adapter = registry.get("sstimap")
    target = "https://lab.test/view?id=1"
    assert adapter.parse_for_target("[-] Tested parameters appear to be not injectable.", target) is None
    hit = adapter.parse_for_target("SSTImap identified the following injection point:", target)
    assert hit is not None and hit.value == target and hit.event_type == "VULNERABILITY"


def test_hand_written_validation_nodes_are_forced_to_parameter_only():
    controller = type("Controller", (), {"authorized": True,
                                          "scope": type("Scope", (), {"allows": lambda self, value: True})(),
                                          "native_mode": False})()
    checked = validate(controller, {
        "version": 1, "target": "https://lab.test/",
        "nodes": [
            {"id": "crawl", "tool": "katana", "input": "target", "output": "endpoint"},
            {"id": "xss", "tool": "dalfox", "input": {"from": ["crawl"], "kind": "endpoint"},
             "output": "finding_candidate"},
        ],
    }, check_tools=False)
    assert checked["nodes"][1]["input"]["params_only"] is True
