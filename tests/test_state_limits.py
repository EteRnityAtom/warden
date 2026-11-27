import unittest

import pytest

from warden.core import Controller, Job, Rejected, Scope


class SourceLimitTests(unittest.IsolatedAsyncioTestCase):
    async def test_full_job_history_rejects_before_copying_source(self):
        from unittest.mock import patch

        controller = Controller(Scope(["127.0.0.1"]), True)
        controller.state_limits["jobs"] = 1
        controller._insert_job(Job("existing", "httpx", "127.0.0.1", []))
        with pytest.raises(Rejected, match="capacity"):
            controller._insert_job(Job("new", "httpx", "127.0.0.1", []))
        with (patch("warden.source_jobs.snapshot_source", side_effect=AssertionError("must reject first")),
              pytest.raises(Rejected, match="history")):
            await controller.submit_source("gitleaks", "/not-copied", "/not-copied")
        assert list(controller.jobs) == ["existing"]
        await controller.close()

    async def test_missing_source_has_actionable_rejection(self):
        controller = Controller(Scope(["127.0.0.1"]), True)
        with pytest.raises(Rejected, match="cannot snapshot source: FileNotFoundError"):
            await controller.submit_source("gitleaks", "/missing-warden-source-fixture", "/tmp")
        assert not controller.jobs
        await controller.close()


def test_full_run_and_monitor_history_rejects():
    controller = Controller(Scope(["127.0.0.1"]), True)
    for kind in ("runs", "monitors"):
        controller.state_limits[kind] = 1
        getattr(controller, kind)["existing"] = {}
        with pytest.raises(Rejected, match="capacity"):
            controller._check_state_room(kind)
