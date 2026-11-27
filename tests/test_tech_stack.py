"""Technology fingerprints stay attached to the URL and host that produced them."""

import json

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
    disabled = command_for("httpx", "https://lab.invalid", {"tech_detect": False}, 5)
    assert "-td" not in disabled
    enabled = command_for("httpx", "https://lab.invalid", {"tech_detect": True}, 5)
    assert enabled.count("-td") == 1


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
    assert len(tech.normalise_many([f"Product{i}:1.0" for i in range(100)])) == tech.MAX_TECHNOLOGIES
