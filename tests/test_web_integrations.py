"""End-to-end contract for the BBOT and Trickest handoffs behind Integrations.

Nothing is installed and no network traffic is generated: a fake ``bbot`` emits
the NDJSON the real binary emits, and a fake ``trickest-cli`` answers
``help``/``get``/``execute`` the way the real CLI does. Everything above the
binary -- the console action API, the daemon, argument building, NDJSON ingest,
scope filtering and the audit ledger -- is production code.

The web has no dedicated integration endpoints: Integrations posts the same
``launch-bbot``, ``attach-bbot``, ``trickest-inspect`` and ``run-trickest``
actions these tests drive, so a break here is a break in the page's buttons.
The two tests are independent so a BBOT failure cannot hide a Trickest one.
"""

import asyncio
import http.client
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

from warden.daemon import serve
from warden.web import Dashboard

BBOT_SCRIPT = """#!/bin/sh
if [ "$1" = "--help" ]; then exit 0; fi
cat <<'JSON'
{"type":"DNS_NAME","data":"api.example.com"}
{"type":"FINDING","data":{"url":"https://api.example.com/admin"}}
{"type":"DNS_NAME","data":"outside.example.net"}
JSON
"""

TRICKEST_SCRIPT = """#!/bin/sh
case "$1" in
  help)
    echo "workflow inputs: input.domain"; echo "outputs: report"; exit 0 ;;
  get)
    echo "input.domain (string, required)"; exit 0 ;;
  execute)
    outdir=""
    previous=""
    for argument in "$@"; do
      if [ "$previous" = "--output-dir" ]; then outdir="$argument"; fi
      previous="$argument"
    done
    if [ -z "$outdir" ]; then echo "missing --output-dir" >&2; exit 2; fi
    cat > "$outdir/results.txt" <<'OUT'
https://example.com/admin
api.example.com
outside.example.net
OUT
    exit 0 ;;
esac
exit 2
"""

BINDING = ("workflow: reviewed\nspace: lab\nnon_recursive: true\n"
           "target_input: input.domain\noutput_nodes: [report]\n")


def _binary(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body)
    path.chmod(0o700)


def _get(dashboard, path):
    connection = http.client.HTTPConnection("127.0.0.1", dashboard.port, timeout=30)
    connection.request("GET", path, headers={"X-Warden-Token": dashboard.token})
    response = connection.getresponse()
    body = response.read()
    connection.close()
    return response.status, body


def _post(dashboard, payload):
    connection = http.client.HTTPConnection("127.0.0.1", dashboard.port, timeout=60)
    connection.request("POST", "/api/action", body=json.dumps(payload).encode(),
                       headers={"Content-Type": "application/json",
                                "X-Warden-Token": dashboard.token})
    response = connection.getresponse()
    body = response.read()
    connection.close()
    return response.status, body


def _jobs(dashboard):
    status, body = _get(dashboard, "/api/jobs?limit=100")
    assert status == 200, body
    rows = json.loads(body)
    assert isinstance(rows, list)
    return rows


def _job(dashboard, job_id):
    return next(row for row in _jobs(dashboard) if row["id"] == job_id)


def _candidates(dashboard):
    status, body = _get(dashboard, "/api/candidates?limit=200")
    assert status == 200, body
    return json.loads(body)["rows"]


def _wait_job(dashboard, job_id, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = _job(dashboard, job_id)
        if row["state"] in {"succeeded", "failed", "killed"}:
            return row
        time.sleep(.2)
    raise AssertionError(f"job {job_id} did not finish: {_job(dashboard, job_id)}")


def _wait_candidates(dashboard, job_id, expected, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = _job(dashboard, job_id)
        if row["candidates"] >= expected:
            return row
        time.sleep(.1)
    raise AssertionError(f"job {job_id} never reached {expected} candidates: "
                         f"{_job(dashboard, job_id)}")


def _wait_accounted(dashboard, job_id, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        row = _job(dashboard, job_id)
        if row["lines_accounted"] >= 1:
            return row
        time.sleep(.1)
    raise AssertionError(f"job {job_id} never accounted for its output: "
                         f"{_job(dashboard, job_id)}")


@pytest.fixture
def console(tmp_path):
    """A started console whose PATH resolves the two stub integration binaries."""
    _binary(tmp_path, "bbot", BBOT_SCRIPT)
    _binary(tmp_path, "trickest-cli", TRICKEST_SCRIPT)
    scope = tmp_path / "scope.txt"
    # BBOT and Trickest both report child hosts, so the fixture scope has to
    # include them; the apex alone would drop every fixture result as
    # out-of-scope and the assertions would pass on an empty log.
    scope.write_text("example.com\n*.example.com\n")
    socket = tmp_path / "daemon.sock"
    dashboard = Dashboard(socket)
    dashboard.start()
    try:
        with patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
            yield scope, socket, dashboard, tmp_path
    finally:
        dashboard.stop()


@asynccontextmanager
async def _daemon(socket, scope):
    task = asyncio.create_task(serve(socket, scope, True, 2, 5))
    try:
        for _ in range(600):
            if socket.exists():
                break
            await asyncio.sleep(.02)
        else:
            raise AssertionError("daemon socket did not appear")
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def test_bbot_launch_and_attach_feed_scoped_candidates(console):
    scope, socket, dashboard, tmp_path = console

    async def scenario():
        async with _daemon(socket, scope):
            # Launch: the reviewed passive profile runs and its NDJSON is parsed.
            # Three output lines, two in scope, one dropped as out of scope.
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "launch-bbot", "target": "example.com"})
            assert status == 200, body
            job = await asyncio.to_thread(
                _wait_job, dashboard, json.loads(body)["result"]["id"])
            assert job["tool"] == "bbot" and job["state"] == "succeeded", job
            assert (job["candidates"], job["dropped"], job["lines"]) == (2, 1, 3), job
            rows = await asyncio.to_thread(_candidates, dashboard)
            kinds = {(row["kind"], row["value"]) for row in rows if row["tool"] == "bbot"}
            assert ("asset", "api.example.com") in kinds
            assert ("finding_candidate", "https://api.example.com/admin") in kinds
            assert all("outside.example.net" not in str(row["value"]) for row in rows)

            # The same button is still scope-gated before anything is queued.
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "launch-bbot", "target": "outside.example.net"})
            assert status == 400 and b"out of scope" in body.lower(), body

            # Attach: an externally produced NDJSON file is parsed read-only,
            # then the job is stopped from the page without touching the file.
            ndjson = tmp_path / "bbot-export.ndjson"
            ndjson.write_text('{"type":"DNS_NAME","data":"api.example.com"}\n')
            before = ndjson.read_text()
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "attach-bbot", "path": str(ndjson), "target": "example.com"})
            assert status == 200, body
            attached = json.loads(body)["result"]
            row = await asyncio.to_thread(_wait_accounted, dashboard, attached["id"])
            # The exported asset was already a candidate from the launch above,
            # so this sighting attaches as an observation instead of a second row.
            assert row["candidates"] == 0 and row["observations"] == 1, row
            assert row["lines_unaccounted"] == 0, row
            assert ndjson.read_text() == before
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "stop-job", "job": attached["id"]})
            assert status == 200, body
            assert json.loads(body)["result"]["state"] == "killed"

            # The page's own actions are what the activity drawer shows.
            status, body = await asyncio.to_thread(_get, dashboard, "/api/audit")
            assert status == 200, body
            recorded = {row["action"] for row in json.loads(body) if row["ok"]}
            assert {"launch-bbot", "attach-bbot"} <= recorded

    asyncio.run(scenario())


def test_trickest_inspect_and_reviewed_run_are_scoped(console):
    scope, socket, dashboard, tmp_path = console
    binding = tmp_path / "binding.yaml"
    binding.write_text(BINDING)

    async def scenario():
        async with _daemon(socket, scope):
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "key-set", "name": "TRICKEST_TOKEN", "value": "fixture-token"})
            assert status == 200, body

            # Inspect: the workflow contract is read without submitting seeds.
            jobs_before = len(await asyncio.to_thread(_jobs, dashboard))
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "trickest-inspect", "workflow": "reviewed", "space": "lab"})
            assert status == 200, body
            contract = json.loads(body)["result"]
            assert contract["reference"] == ["--workflow", "reviewed", "--space", "lab"]
            assert "input.domain" in contract["contract"]["help"]
            assert "input.domain" in contract["contract"]["get"]
            assert len(await asyncio.to_thread(_jobs, dashboard)) == jobs_before

            # Run: the reviewed binding executes and only in-scope output lands.
            status, body = await asyncio.to_thread(_post, dashboard, {
                "action": "run-trickest", "binding": str(binding),
                "seeds": ["example.com"], "cloud_approved": True,
                "client_signoff": "LAB-OPS-01", "timeout": 60})
            assert status == 200, body
            job = await asyncio.to_thread(
                _wait_job, dashboard, json.loads(body)["result"]["id"])
            assert job["tool"] == "trickest" and job["state"] == "succeeded", job
            assert (job["candidates"], job["dropped"]) == (2, 1), job
            rows = await asyncio.to_thread(_candidates, dashboard)
            values = {row["value"] for row in rows if row["tool"] == "trickest"}
            assert values == {"https://example.com/admin", "api.example.com"}
            assert "fixture-token" not in json.dumps(rows)

            # The activity drawer records the actions and never the session key.
            status, body = await asyncio.to_thread(_get, dashboard, "/api/audit")
            assert status == 200, body
            recorded = {row["action"] for row in json.loads(body) if row["ok"]}
            assert {"trickest-inspect", "run-trickest"} <= recorded
            assert "fixture-token" not in body.decode()

    asyncio.run(scenario())
