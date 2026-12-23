import asyncio
import json
from pathlib import Path

import pytest

from warden.config.inputs import read_document
from warden.core import Controller, Job, Rejected, Scope
from warden.pipelines import validate
from warden.triage import normalize, parameters, triage, valid_parameter_name


def test_normalize_is_stable_and_safe():
    assert (normalize("HTTPS://Lab.Test:443/a?b=2&a=1#frag")
            == "https://lab.test/a?a=1&b=2")
    assert (normalize("http://lab.test:8080//x?z=1&z=0")
            == "http://lab.test:8080//x?z=0&z=1")
    assert normalize("https://lab.test/a?utm_source=x&q=1", drop_tracking=True) == "https://lab.test/a?q=1"
    assert normalize("https://lab.test/a?first=1&amp;second=2") == "https://lab.test/a?first=1&second=2"
    assert parameters(normalize("https://lab.test/a?first=1&amp;second=2")) == ["first", "second"]
    assert normalize("https://user:pass@lab.test/") is None
    assert normalize("ftp://lab.test/") is None
    assert normalize("https:///missing-host") is None
    assert normalize("https://lab.test:99999/") is None


def test_buckets_drop_asset_transformer_and_static_endpoints():
    # The Next.js image optimizer carries query parameters that are resize
    # instructions, not inputs: one sstimap job against such a URL ran 3,600 s
    # before its wall-clock timeout. A static file with a cache-busting query
    # is the same waste, so bucket handoffs drop both.
    values = [
        "https://www.coderabbit.ai/_next/image?url=https%3A%2F%2Fcdn.test%2Fa.png&w=128&q=75",
        "https://www.coderabbit.ai/cdn-cgi/image/width=200/hero.png?v=1",
        "https://www.coderabbit.ai/logo.svg?cache=1",
        "https://www.coderabbit.ai/_ipx/w_640/photo.jpg?fit=cover",
        "https://www.coderabbit.ai/search?q=deploy&page=2",
    ]
    summary = triage(values, unique="param", params_only=True, bucket="all",
                     exclude_static=True)
    assert summary["urls"] == ["https://www.coderabbit.ai/search?page=2&q=deploy"]
    assert summary["static_count"] == 4
    assert summary["static_filtered"] == 4
    # Without the switch every optimizer URL still reaches the bucket, which is
    # how the preset behaved before it was set on the handoff nodes.
    loose = triage(values, unique="param", params_only=True, bucket="all")
    assert len(loose["urls"]) == 5
    assert loose["static_filtered"] == 0


def test_parameter_index_rejects_static_path_and_base64_noise():
    noisy = "https://lab.test/_static/?-eJyNjcEJgDAQBP-1it0CQhq1C"
    encoded = "https://lab.test/api?_eJyNjcEJgDAQBP1it0CQhq1C=1&real=ok"
    assert parameters(normalize(noisy)) == []
    assert parameters(normalize(encoded)) == ["real"]
    assert valid_parameter_name("query") and not valid_parameter_name("-eJyNjcEJgDAQBP1it0CQhq1C")
    assert not valid_parameter_name("_static/?-eJyNjcEJgDAQBP1it0CQhq1C")
    assert valid_parameter_name("context/language") and valid_parameter_name("ucp/version")
    assert not valid_parameter_name("/path/fragment")


def test_triage_groups_endpoints_and_parameter_signatures():
    values = [
        "https://lab.test/search?b=2&a=1#one",
        "https://LAB.test/search?a=1&b=2",
        "https://lab.test/search?b=2",
        "https://lab.test/plain",
        "not a url",
    ]
    by_url = triage(values)
    assert by_url["input"] == 5 and by_url["invalid"] == 1
    assert by_url["urls"] == [
        "https://lab.test/plain",
        "https://lab.test/search?a=1&b=2",
        "https://lab.test/search?b=2",
    ]
    assert by_url["collapsed"] == 1 and by_url["without_params"] == 1

    by_param = triage(values, unique="param", params_only=True)
    assert by_param["urls"] == [
        "https://lab.test/search?a=1&b=2",
        "https://lab.test/search?b=2",
    ]
    assert by_param["param_count"] == 2 and by_param["parameters"] == ["a", "b"]

    by_endpoint = triage(values, unique="endpoint")
    assert by_endpoint["urls"] == [
        "https://lab.test/plain",
        "https://lab.test/search?a=1&b=2",
    ]
    with pytest.raises(ValueError, match="unique"):
        triage(values, unique="nope")


def test_url_triage_node_hands_deduplicated_parameters_to_validation():
    async def scenario():
        controller = Controller(Scope(["lab.test", "*.lab.test"]), True)
        launched = []

        async def submit(tool, target, options, **kwargs):
            launched.append((tool, target))
            job = Job(str(len(launched)), tool, target, [], options=dict(options))
            controller.jobs[job.id] = job

            async def emit():
                if tool == "katana":
                    for url in (
                        "https://lab.test/search?b=2&a=1#frag",
                        "https://lab.test/search?a=1&b=2",
                        "https://lab.test/search?b=2",
                        "https://lab.test/plain",
                    ):
                        controller._candidate(job, json.dumps({"request": {"endpoint": url}}))
                job.state = "succeeded"

            job.task = asyncio.create_task(emit())
            return job.view()

        spec = {
            "version": 1, "target": "https://lab.test/",
            "confirm_attack_repairs": True,
            "nodes": [
                {"id": "crawl", "tool": "katana", "input": "target", "output": "endpoint"},
                {"id": "triage", "tool": "url-triage",
                 "input": {"from": ["crawl"], "kind": "endpoint"},
                 "options": {"unique": "param", "params_only": True}},
                {"id": "xss", "tool": "dalfox",
                 "input": {"from": ["triage"], "kind": "endpoint"},
                 "output": "finding_candidate"},
            ],
        }
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(controller, "submit", submit)
            result = await controller.run_pipeline(spec)
            await controller.runs[result["id"]]["task"]
        run = controller.runs[result["id"]]
        assert run["state"] == "succeeded"
        assert run["nodes"]["triage"]["state"] == "succeeded", run["nodes"]["triage"]
        # Query-order variants collapse to one candidate on ingestion, so the
        # crawl hands over three unique URLs, not four raw strings.
        assert run["nodes"]["triage"]["input_count"] == 3
        assert run["nodes"]["triage"]["output_count"] == 2
        assert [target for tool, target in launched if tool == "dalfox"] == [
            "https://lab.test/search?a=1&b=2",
            "https://lab.test/search?b=2",
        ]
        assert [tool for tool, _target in launched].count("dalfox") == 2
        await controller.close()

    asyncio.run(scenario())


def test_url_triage_stage_reports_kept_and_available_counts():
    # url-triage dedups before it bounds, so a capped stage still reports every
    # endpoint it read. The view carries both numbers: a live monitor tick read
    # 6,212 inputs, kept 100 of the 289 parameter URLs it had collapsed them
    # into, and looked uncapped while only the run summary said otherwise.
    async def scenario():
        controller = Controller(Scope(["lab.test", "*.lab.test"]), True)

        async def submit(tool, target, options, **kwargs):
            job = Job(str(len(controller.jobs) + 1), tool, target, [], options=dict(options))
            controller.jobs[job.id] = job

            async def emit():
                if tool == "katana":
                    for url in (
                        "https://lab.test/search?b=2&a=1",
                        "https://lab.test/item?id=42",
                        "https://lab.test/plain",
                    ):
                        controller._candidate(job, json.dumps({"request": {"endpoint": url}}))
                job.state = "succeeded"

            job.task = asyncio.create_task(emit())
            return job.view()

        spec = {
            "version": 1, "target": "https://lab.test/",
            "nodes": [
                {"id": "crawl", "tool": "katana", "input": "target", "output": "endpoint"},
                {"id": "triage", "tool": "url-triage",
                 "input": {"from": ["crawl"], "kind": "endpoint"},
                 "output": "endpoint", "max_targets": 1,
                 "options": {"unique": "param", "params_only": True}},
            ],
        }
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(controller, "submit", submit)
            result = await controller.run_pipeline(spec)
            await controller.runs[result["id"]]["task"]
        run = controller.runs[result["id"]]
        view = run["nodes"]["triage"]
        assert view["input_count"] == 3
        assert view["available_count"] == 2
        assert view["kept_count"] == 1
        assert view["output_count"] == 1
        assert run["summary"]["truncated_stages"]["triage"] == {
            "kept": 1, "dropped": 1, "available": 2}
        # A cap the preset chose bounds the fan-out by design; it must not turn
        # an otherwise clean run partial. Every reviewed deep recon run was
        # "partial" purely because its stages kept fewer inputs than they saw.
        assert run["state"] == "succeeded", run["reason"]
        await controller.close()

    asyncio.run(scenario())


def test_url_triage_validation_and_per_node_limits():
    controller = Controller(Scope(["lab.test"]), True)
    base = {"version": 1, "target": "https://lab.test/",
            "nodes": [{"id": "crawl", "tool": "katana", "input": "target", "output": "endpoint"}]}
    with pytest.raises(Rejected, match="upstream"):
        validate(controller, base | {"nodes": base["nodes"] + [
            {"id": "t", "tool": "url-triage", "input": "target"}]})
    with pytest.raises(Rejected, match="cannot transform"):
        validate(controller, base | {"nodes": base["nodes"] + [
            {"id": "t", "tool": "url-triage", "input": {"from": ["crawl"], "transform": "host"}}]})
    with pytest.raises(Rejected, match="options are"):
        validate(controller, base | {"nodes": base["nodes"] + [
            {"id": "t", "tool": "url-triage", "input": {"from": ["crawl"]},
             "options": {"native_args": "-x"}}]})
    checked = validate(controller, base | {"nodes": base["nodes"] + [
        {"id": "t", "tool": "url-triage", "input": {"from": ["crawl"]},
         "options": {"unique": "param"}, "max_targets": 3}]})
    assert checked["nodes"][1]["output"] == "endpoint"
    assert checked["nodes"][1]["max_targets"] == 3


def test_recon_validation_example_is_a_valid_unbounded_workflow():
    path = Path(__file__).parents[1] / "examples" / "pipelines" / "recon-validation.yaml"
    controller = Controller(Scope(["lab.example"]), True)
    spec = validate(controller, read_document(path), check_tools=False)
    assert [node["id"] for node in spec["nodes"]] == [
        "subdomains", "passive-urls", "crawl", "triage-endpoints", "params",
        "triage", "xss", "sqli"]
    endpoints_node = spec["nodes"][3]
    assert endpoints_node["options"] == {"unique": "endpoint"}
    assert spec["nodes"][4]["tool"] == "arjun"
    triage_node = spec["nodes"][5]
    assert triage_node["tool"] == "url-triage"
    assert triage_node["output"] == "endpoint"
    assert triage_node["options"] == {"unique": "param", "params_only": True}
    assert spec["max_targets"] == 0 and spec["timeout"] == 0
    assert all("max_targets" not in node for node in spec["nodes"])


def test_empty_passive_stage_falls_back_to_the_seed_for_http_stages():
    async def scenario():
        controller = Controller(Scope(["lab.test", "*.lab.test"]), True)
        launched = []

        async def submit(tool, target, options, **kwargs):
            launched.append((tool, target))
            job = Job(str(len(launched)), tool, target, [], options=dict(options))
            controller.jobs[job.id] = job

            async def finish():
                job.state = "succeeded"

            job.task = asyncio.create_task(finish())
            return job.view()

        spec = {
            "version": 1, "target": "https://lab.test/",
            "nodes": [
                {"id": "subdomains", "tool": "subfinder", "input": "target", "output": "asset"},
                {"id": "probe", "tool": "httpx",
                 "input": {"from": ["subdomains"], "kind": "asset"},
                 "output": "endpoint"},
            ],
        }
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(controller, "submit", submit)
            result = await controller.run_pipeline(spec)
            await controller.runs[result["id"]]["task"]
        run = controller.runs[result["id"]]
        assert run["nodes"]["probe"]["input_count"] == 1
        assert ("httpx", "https://lab.test/") in launched
        await controller.close()

    asyncio.run(scenario())
