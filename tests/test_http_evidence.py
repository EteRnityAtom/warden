import asyncio
import base64
import gzip
import hashlib
import json
import sqlite3
from contextlib import closing

import httpx
import pytest

from warden.core import Controller, Job, Rejected, Scope
from warden.evidence import EvidenceStore
from warden.meter import RequestMeter, SharedGovernor


def capture(store, job="job", **updates):
    data = {"method": "POST", "url": "http://127.0.0.1/public?q=1",
            "request_headers": [(b"Host", b"127.0.0.1"), (b"Authorization", b"Bearer fixture-secret")],
            "request_body": b"q=hello", "status": 200, "response_headers": [(b"Set-Cookie", b"session=private")],
            "response_body": b"response", "response_size": 8,
            "response_sha256": hashlib.sha256(b"response").hexdigest()}
    data.update(updates)
    return store.add(job, **data)


def test_selected_evidence_preserves_method_body_and_manual_verification_boundary(tmp_path):
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("job", "nuclei", "http://127.0.0.1/public?q=1", [])
    controller.jobs[job.id] = job
    controller._candidate(job, '{"matched-at":"http://127.0.0.1/public?q=1"}')
    evidence = capture(controller.evidence)
    assert not controller.candidate_evidence(0, evidence["id"])["verified"]
    handoff = controller.candidate_handoff(0)
    assert handoff["request"].startswith("POST /public?q=1 HTTP/1.1")
    assert handoff["request"].endswith("q=hello")
    assert "fixture-secret" not in handoff["request"]
    assert "session=private" not in base64.b64decode(evidence["response_base64"]).decode()
    assert controller.candidates[0]["verified"] is False
    path = tmp_path / "capture.sqlite"
    controller.save(str(path))
    with closing(sqlite3.connect(path)) as db:
        stored = db.execute("SELECT data FROM http_evidence").fetchone()[0]
        assert json.loads(stored)["id"] == evidence["id"]
        assert db.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    other = capture(controller.evidence, job="other")
    with pytest.raises(Rejected, match="belong"):
        controller.candidate_evidence(0, other["id"])


def test_evidence_storage_is_bounded_and_selected_records_are_retained():
    store = EvidenceStore(lambda value: value, max_records=1)
    record = capture(store)
    store.select(record["id"], "job")
    assert capture(store) is None
    assert len(store.records) == 1 and store.dropped == 1
    assert store.bytes <= store.max_bytes


def test_evidence_selection_is_capped_so_live_capture_continues():
    store = EvidenceStore(lambda value: value, max_records=8)
    assert store.max_pinned == 2
    selected = []
    for index in range(3):
        record = capture(store, job=f'job{index}')
        store.select(record['id'], f'job{index}')
        selected.append(record['id'])
    assert store.pinned == set(selected[-2:])
    # The oldest pin was released, so capture is not blocked by a full pin set.
    assert capture(store, job='later') is not None
    assert len(store.records) == 4 and store.dropped == 0


def test_large_request_is_flagged_and_never_silently_replayed():
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("job", "nuclei", "http://127.0.0.1/public?q=1", [])
    controller._candidate(job, '{"matched-at":"http://127.0.0.1/public?q=1"}')
    evidence = capture(controller.evidence, request_body=b"x" * 20000)
    controller.candidate_evidence(0, evidence["id"])
    with pytest.raises(Rejected, match="truncated"):
        controller.candidate_handoff(0)


def test_evidence_pin_order_releases_the_least_recent_selection():
    store = EvidenceStore(lambda value: value, max_records=8)
    first = capture(store, job='job0')
    second = capture(store, job='job1')
    store.select(first['id'], 'job0')
    store.select(second['id'], 'job1')
    store.select(first['id'], 'job0')  # Re-selection refreshes the pin.
    third = capture(store, job='job2')
    store.select(third['id'], 'job2')
    assert store.pinned == {first['id'], third['id']}
    assert list(store._pin_order) == [first['id'], third['id']]
    store.unpin(first['id'])
    assert store.pinned == {third['id']} and list(store._pin_order) == [third['id']]


def test_encoded_credentials_are_withheld_instead_of_persisted_in_gzip():
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("job", "nuclei", "http://127.0.0.1/public?q=1", [])
    controller._candidate(job, '{"matched-at":"http://127.0.0.1/public?q=1"}')
    encoded = gzip.compress(b"fixture-sensitive-credential")
    record = capture(controller.evidence, request_headers=[(b"Content-Encoding", b"gzip")],
                     request_body=encoded, response_headers=[(b"Content-Encoding", b"gzip")],
                     response_body=encoded, response_size=len(encoded))
    assert record["request_body_withheld"] and record["response_body_withheld"]
    assert base64.b64decode(record["request_base64"]).split(b"\r\n\r\n", 1)[1] == b""
    assert base64.b64decode(record["response_base64"]).split(b"\r\n\r\n", 1)[1] == b""
    controller.candidate_evidence(0, record["id"])
    with pytest.raises(Rejected, match="withheld"):
        controller.candidate_handoff(0)


def test_candidate_pages_omit_large_evidence_bodies_while_detail_retains_them():
    controller = Controller(Scope(["127.0.0.1"]), True)
    job = Job("job", "nuclei", "http://127.0.0.1/public?q=1", [])
    controller._candidate(job, '{"matched-at":"http://127.0.0.1/public?q=1"}')
    evidence = capture(controller.evidence, response_body=b"x" * 16384, response_size=16384)
    controller.candidate_evidence(0, evidence["id"])
    page = controller.candidates_view()
    assert "response_base64" not in page["rows"][0]["evidence"]["http"]
    assert controller.candidate_get(0)["evidence"]["http"]["response_base64"]
    assert page["next_offset"] == 1 and page["has_more"] is False


def test_live_meter_captures_real_request_and_response_only_when_enabled():
    async def run():
        captured = []

        async def origin(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproof")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        meter = RequestMeter(SharedGovernor(10, 10), Scope(["127.0.0.1"]), 10,
                             lambda *_args, **_kwargs: None, capture=lambda **data: captured.append(data))
        proxy = await meter.start()
        try:
            async with httpx.AsyncClient(proxy=proxy, trust_env=False) as client:
                response = await client.get(f"http://127.0.0.1:{port}/public?q=hello")
            for _ in range(10):
                if captured:
                    break
                await asyncio.sleep(0.01)
            assert response.text == "proof" and len(captured) == 1
            assert captured[0]["method"] == "GET" and captured[0]["response_body"] == b"proof"
            assert captured[0]["response_sha256"] == hashlib.sha256(b"proof").hexdigest()
        finally:
            await meter.close()
            server.close()
            await server.wait_closed()
    asyncio.run(run())


def test_live_gzip_response_reaches_client_without_encoded_credentials_entering_evidence():
    async def run():
        secret = "private-fixture-credential"
        compressed = gzip.compress(secret.encode())
        store = EvidenceStore(lambda value: value.replace(secret, "[redacted]"))

        async def origin(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "
                         + str(len(compressed)).encode() + b"\r\nConnection: close\r\n\r\n" + compressed)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(origin, "127.0.0.1", 0)
        meter = RequestMeter(SharedGovernor(10, 10), Scope(["127.0.0.1"]), 10,
                             lambda *_args, **_kwargs: None,
                             capture=lambda **data: store.add("job", **data))
        try:
            proxy = await meter.start()
            async with httpx.AsyncClient(proxy=proxy, trust_env=False) as client:
                response = await client.get(f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/public")
            for _ in range(10):
                if store.records:
                    break
                await asyncio.sleep(0.01)
            record = next(iter(store.records.values()))
            assert response.text == secret
            assert record["response_body_withheld"]
            assert base64.b64decode(record["response_base64"]).split(b"\r\n\r\n", 1)[1] == b""
            assert record["response_body_sha256"] == hashlib.sha256(compressed).hexdigest()
        finally:
            await meter.close()
            server.close()
            await server.wait_closed()
    asyncio.run(run())
