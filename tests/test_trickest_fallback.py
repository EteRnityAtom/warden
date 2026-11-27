import asyncio
import os
from unittest.mock import patch

import pytest

from warden.core import Controller, Rejected, Scope
from warden.trickest_hosted import load_binding


def make_binding(tmp_path, fallback="subdomain-web"):
    path = tmp_path / "binding.yaml"
    path.write_text("workflow: reviewed\nspace: lab\nnon_recursive: true\n"
                    "target_input: input.domain\noutput_nodes: [report]\n"
                    f"local_fallback:\n  recipe: {fallback}\n  max_hosts: 2\n")
    return str(path)


def test_only_reviewed_read_only_fallback_recipe_is_allowed(tmp_path):
    with pytest.raises(Rejected, match="read-only"):
        load_binding(make_binding(tmp_path, "subdomain-nuclei"))


def test_hosted_rate_failure_runs_scoped_local_recipe_and_preserves_failure(tmp_path):
    scripts = {
        "trickest-cli": "echo 'HTTP status: 429' >&2\nexit 1",
        "subfinder": "echo example.com",
        "httpx": "echo '{\"url\":\"http://example.com/\"}'",
        "katana": "echo '{\"request\":{\"endpoint\":\"http://example.com/public\"}}'",
    }
    for name, code in scripts.items():
        path = tmp_path / name
        path.write_text("#!/bin/sh\n" + code + "\n")
        path.chmod(0o700)

    async def run():
        controller = Controller(Scope(["example.com", "*.example.com"]), True)
        controller.secrets.set("TRICKEST_TOKEN", "fixture-token")
        with patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
            result = await controller.launch_trickest(make_binding(tmp_path), ["example.com"],
                                                       True, "LAB-APPROVAL", 30)
            job = controller.jobs[result["id"]]
            await asyncio.wait_for(job.task, 20)
        assert job.state == "failed" and job.cause == "rate_limit"
        assert job.view()["fallback_state"] == "succeeded"
        assert len(job.view()["fallback_runs"]) == 1
        local = controller.runs[job.view()["fallback_runs"][0]]
        assert local["recipe"] == "subdomain-web" and local["state"] == "succeeded"
        assert all(controller.scope.allows(row["value"]) for row in controller.candidates)
        assert all(not row["verified"] for row in controller.candidates)
        assert "fixture-token" not in str(list(controller.events))
        await controller.close()
    asyncio.run(run())
