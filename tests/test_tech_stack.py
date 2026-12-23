"""Technology fingerprints stay attached to the URL and host that produced them."""

import asyncio
import json
from unittest.mock import patch

from warden import tech
from warden.adapters import registry
from warden.core import Controller, Job, Scope, command_for
from warden.pipelines import url_params


def test_whatweb_parses_product_versions_and_drops_metadata():
    line = (
        "https://app.lab.invalid/login [200 OK] Country[US][US], "
        "HTTPServer[nginx/1.18.0], IP[192.0.2.1], PHP[8.2.1], "
        "X-Powered-By[PHP/8.2.1], jQuery[3.7.1], Bootstrap[5.3.2], "
        "Title[Sign in]"
    )
    parsed = registry.get("whatweb").parse_line(line)
    assert parsed.value == "https://app.lab.invalid/login"
    assert [(item["name"], item["version"]) for item in parsed.record["tech"]] == [
        ("nginx", "1.18.0"),
        ("PHP", "8.2.1"),
        ("jQuery", "3.7.1"),
        ("Bootstrap", "5.3.2"),
    ]


def test_httpx_default_probe_requests_technology_detection():
    command = command_for("httpx", "https://lab.invalid", {}, 5)
    assert "-td" in command
    assert "-v" in command and "-silent" not in command
    disabled = command_for("httpx", "https://lab.invalid", {"tech_detect": False}, 5)
    assert "-td" not in disabled
    enabled = command_for("httpx", "https://lab.invalid", {"tech_detect": True}, 5)
    assert enabled.count("-td") == 1


def test_saved_silent_httpx_prefix_keeps_verbose_diagnostics():
    async def scenario():
        controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
        try:
            _options, command = controller._prepare(
                "httpx", "https://lab.invalid", {"prefix_flags": "-silent -json -td -duc"})
            assert "-v" in command and "-silent" not in command
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_candidate_keeps_multiple_stack_items_from_one_page():
    controller = Controller(Scope(["*.lab.invalid"]), True)
    job = Job("j", "httpx", "https://app.lab.invalid/login", [])
    controller._candidate(job, json.dumps({
        "url": "https://app.lab.invalid/login",
        "tech": ["PHP:8.2.1", "jQuery:3.7.1", "Cloudflare"],
        "webserver": "nginx/1.18.0",
    }))
    candidate = controller.candidates[0]
    assert candidate["kind"] == "endpoint"
    assert [(item["name"], item["version"]) for item in candidate["tech"]] == [
        ("PHP", "8.2.1"), ("jQuery", "3.7.1"), ("Cloudflare", ""), ("nginx", "1.18.0")]
    assert candidate["evidence"]["tech"] == candidate["tech"]


def test_whatweb_candidate_keeps_its_fingerprints_in_evidence():
    controller = Controller(Scope(["*.lab.invalid"]), True)
    job = Job("w", "whatweb", "https://app.lab.invalid/login", [])
    controller._candidate(
        job,
        "https://app.lab.invalid/login [200 OK] HTTPServer[nginx/1.18.0], "
        "PHP[8.2.1], React[18.2.0], Title[Sign in]",
    )
    candidate = controller.candidates[0]
    assert candidate["value"] == "https://app.lab.invalid/login"
    assert [(item["name"], item["version"]) for item in candidate["tech"]] == [
        ("nginx", "1.18.0"), ("PHP", "8.2.1"), ("React", "18.2.0")]


def test_repeated_scan_keeps_new_stack_items_on_the_same_url():
    controller = Controller(Scope(["*.lab.invalid"]), True)
    job = Job("j", "httpx", "https://app.lab.invalid/login", [])
    controller._candidate(job, json.dumps({
        "url": "https://app.lab.invalid/login", "tech": ["PHP:8.2.1"]}))
    controller._candidate(job, json.dumps({
        "url": "https://app.lab.invalid/login", "tech": ["React:18.2.0"]}))
    assert len(controller.candidates) == 1
    assert [item["name"] for item in controller.candidates[0]["tech"]] == ["PHP", "React"]
    assert [item["name"] for item in controller.candidates[0]["evidence"]["tech"]] == ["PHP", "React"]


def test_url_params_can_add_a_per_page_whatweb_stage_without_a_default_cap():
    plan = url_params("https://lab.invalid", ["katana", "whatweb"])
    whatweb = next(node for node in plan["nodes"] if node["id"] == "whatweb")
    assert whatweb["input"] == {"from": ["katana"], "transform": "url"}
    assert whatweb["output"] == "endpoint" and "max_targets" not in whatweb
    capped = url_params("https://lab.invalid", ["katana", "whatweb"], max_targets=40)
    assert next(node for node in capped["nodes"] if node["id"] == "whatweb")["max_targets"] == 40
    only = url_params("https://lab.invalid", ["whatweb"])
    assert only["nodes"][0]["input"] == "target"


def test_technology_text_is_bounded_and_rejects_arbitrary_prose():
    assert tech.normalise_many(["React:18.2.0", "Next.js:14.2.3"]) == [
        {"name": "React", "version": "18.2.0", "source": ""},
        {"name": "Next.js", "version": "14.2.3", "source": ""},
    ]
    assert tech.normalise_many(["foo bar baz"]) == []
    assert len(tech.normalise_many([f"Product{i}:1.0" for i in range(100)])) == 100


def test_httpx_verbose_timeout_failure_is_detected_and_classified():
    from warden.core import request_failure_line
    from warden.health.taxonomy import classify, diagnose, signature

    line = ("[DBG] Failed 'https://lab.invalid/': context deadline exceeded "
            "(Client.Timeout exceeded while awaiting headers)")
    refused = ("[DBG] Failed 'http://127.0.0.1:9/': dial tcp 127.0.0.1:9: "
               "connect: connection refused (cause=\"port closed or filtered\")")
    named_refused = ("[DBG] Failed 'https://timeout.example/connection-reset': "
                     "dial tcp 192.0.2.1:443: connect: connection refused "
                     "(cause=\"port closed or filtered\")")
    assert request_failure_line("httpx", line)
    assert not request_failure_line("httpx", refused)
    assert not request_failure_line("httpx", named_refused)
    assert signature(named_refused.lower(), "httpx") == ""
    assert classify(0, [line], "httpx") == "network"
    reason = diagnose(0, [line], "httpx")
    assert "network failure" in reason and "context deadline exceeded" in reason


def test_httpx_timeout_exit_zero_is_not_a_clean_success(tmp_path):
    binary = tmp_path / "httpx"
    binary.write_text(
        "#!/bin/sh\n"
        "echo \"[DBG] Failed 'https://lab.invalid/': context deadline exceeded "
        "(Client.Timeout exceeded while awaiting headers)\" >&2\n"
        "exit 0\n")
    binary.chmod(0o700)

    async def scenario():
        from warden.health.taxonomy import classify, diagnose

        controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
        try:
            job = Job("httpx-timeout", "httpx", "https://lab.invalid/", [str(binary)],
                      options={"timeout": 5})
            with patch("warden.core.shutil.which", return_value=str(binary)):
                await controller._run_once(job, 5)
            assert job.returncode == 1 and job.request_failures >= 1
            assert job.candidates == 0
            assert classify(job.returncode, job.stderr, "httpx") == "network"
            assert "context deadline exceeded" in diagnose(job.returncode, job.stderr, "httpx")
            await controller._cleanup_job(job)
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_whatweb_notice_does_not_hide_the_error_that_failed_the_job(tmp_path):
    binary = tmp_path / "whatweb"
    binary.write_text(
        "#!/bin/sh\n"
        "echo '💡 Notice: With 100 threads, consider --no-cookies if scan performance is slow' >&2\n"
        "echo 'ERROR Opening: https://lab.invalid/ - execution expired' >&2\n"
        "exit 0\n")
    binary.chmod(0o700)

    async def scenario():
        from warden.health.taxonomy import classify, diagnose

        controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
        try:
            job = Job("whatweb-expired", "whatweb", "https://lab.invalid/", [str(binary)],
                      options={"timeout": 5})
            with patch("warden.core.shutil.which", return_value=str(binary)):
                await controller._run_once(job, 5)
            assert job.returncode == 1 and job.request_failures >= 1
            assert job.candidates == 0
            assert classify(job.returncode, job.stderr, "whatweb") == "network"
            reason = diagnose(job.returncode, job.stderr, "whatweb")
            assert "ERROR Opening: https://lab.invalid/" in reason
            assert "execution expired" in reason
            assert "Notice" not in reason
            await controller._cleanup_job(job)
        finally:
            await controller.close()

    asyncio.run(scenario())


def test_katana_timeout_json_record_is_not_saved_as_an_endpoint(tmp_path):
    binary = tmp_path / "katana"
    binary.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' '{\"request\":{\"method\":\"GET\","
        "\"endpoint\":\"https://lab.invalid/\"},\"error\":\"context deadline exceeded\"}'\n"
        "exit 0\n")
    binary.chmod(0o700)

    async def scenario():
        from warden.core import request_failure_line
        from warden.health.taxonomy import classify, diagnose

        adapter = registry.get("katana")
        line = json.dumps({"request": {"method": "GET", "endpoint": "https://lab.invalid/"},
                           "error": "context deadline exceeded"})
        assert adapter.parse_line(line) is None
        assert request_failure_line("katana", line)

        controller = Controller(Scope(["lab.invalid"]), True, native_mode=True)
        try:
            job = Job("katana-error", "katana", "https://lab.invalid/", [str(binary)],
                      options={"timeout": 5})
            with patch("warden.core.shutil.which", return_value=str(binary)):
                await controller._run_once(job, 5)
            assert job.candidates == 0 and job.returncode == 1
            assert job.request_failures >= 1
            assert classify(job.returncode, job.stderr, "katana") == "network"
            assert "context deadline exceeded" in diagnose(job.returncode, job.stderr, "katana")
            await controller._cleanup_job(job)
        finally:
            await controller.close()

    asyncio.run(scenario())
