import asyncio
import base64
import os
import stat
from collections import OrderedDict

import pytest

from warden.core import Controller, Rejected, Scope
from warden.daemon import request, serve
from warden.persistence import capture
from warden.store import candidates as candidates_module
from warden.store.candidates import CandidateSelection, CandidateStore, SurfaceSet


def _candidate(index, *, kind="endpoint", job="job-a", tool="katana"):
    return {"job": job, "tool": tool, "profile": "unauth", "kind": kind,
            "value": f"https://lab.invalid/{index}?q={index}", "raw": f"raw-{index}",
            "verified": False, "proof": None, "anomalies": [], "evidence": {}}


def test_disk_log_persists_and_keeps_a_bounded_window(tmp_path):
    path = tmp_path / "candidates.sqlite"
    store = CandidateStore(path, window=2)
    try:
        for index in range(5):
            key = (("katana", "unauth", "https://lab.invalid/3", "", "")
                   if index == 3 else None)
            store.append(_candidate(index), key=key,
                         normalized=f"https://lab.invalid/{index}")
        assert len(store) == 5
        assert [row["value"] for row in store] == [
            f"https://lab.invalid/{index}?q={index}" for index in range(5)]
        assert store[2]["value"].endswith("?q=2")
        assert [row["value"] for row in store[1:3]] == [
            "https://lab.invalid/1?q=1", "https://lab.invalid/2?q=2"]
        assert len(store._cache) == 2
        assert store.stats()["total"] == 5 and store.stats()["bytes"] > 0
    finally:
        store.close()

    reopened = CandidateStore(path, window=2)
    try:
        assert len(reopened) == 5
        found = reopened.find(("katana", "unauth", "https://lab.invalid/3", "", ""))
        assert found["value"].endswith("?q=3")
        for _ in range(5):
            reopened.find(("katana", "unauth", "https://lab.invalid/3", "", ""))
        assert len(reopened._rowids) <= reopened.window
        assert reopened.find(("missing",)) is None
        assert [row["value"] for row in reopened.for_jobs({"job-a"})] == [
            f"https://lab.invalid/{index}?q={index}" for index in range(5)]
    finally:
        reopened.close()


def test_delete_ids_chunks_large_lists_and_keeps_surviving_surfaces(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        for index in range(620):
            store.append(_candidate(index), normalized=f"https://lab.invalid/{index}")
        ids = [int(row[0]) for row in store._db.execute("SELECT id FROM candidates")]
        statements = []
        store._db.set_trace_callback(statements.append)
        try:
            result = store.delete_ids(ids[:600])
        finally:
            store._db.set_trace_callback(None)
        assert result["removed"] == 600 and result["kept"] == 20
        deletes = [sql for sql in statements if sql.startswith("DELETE FROM candidates WHERE id IN")]
        assert len(deletes) == 2
        assert all(sql.count("?") <= candidates_module.DELETE_CHUNK for sql in deletes)
        owner_queries = [sql for sql in statements
                         if "MIN(candidate_id) FROM surface_owners" in sql]
        assert owner_queries and len(owner_queries) <= 5
        assert all("GROUP BY" in sql for sql in owner_queries)
        assert not store.surface_has("endpoints", "https://lab.invalid/0")
        assert store.surface_has("endpoints", "https://lab.invalid/619")
        remaining_owner = store._db.execute(
            "SELECT candidate_id FROM surface_assets WHERE value='lab.invalid'").fetchone()[0]
        assert remaining_owner == 601
    finally:
        store.close()


def test_backfill_surface_owners_uses_batched_lookups(tmp_path):
    path = tmp_path / "candidates.sqlite"
    store = CandidateStore(path)
    try:
        for index in range(350):
            store.append(_candidate(index), normalized=f"https://lab.invalid/{index}")
    finally:
        store.close()
    reopened = CandidateStore(path)
    try:
        reopened._db.execute("DELETE FROM surface_owners")
        statements = []
        reopened._db.set_trace_callback(statements.append)
        try:
            reopened._backfill_surface_owners()
        finally:
            reopened._db.set_trace_callback(None)
        owners = int(reopened._db.execute("SELECT COUNT(*) FROM surface_owners").fetchone()[0])
        assert owners == 350 * 3
        assert reopened.surface_has("endpoints", "https://lab.invalid/0")
        assert not any(sql.startswith("SELECT 1 FROM surface_") for sql in statements)
        assert any(sql.startswith("INSERT OR IGNORE INTO surface_owners")
                   for sql in statements)
    finally:
        reopened.close()


def test_record_drop_tracks_count_and_prunes_oldest_rows(tmp_path, monkeypatch):
    monkeypatch.setattr(candidates_module, "MAX_DROPPED_RECORDS", 3)
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        statements = []
        store._db.set_trace_callback(statements.append)
        for index in range(5):
            store.record_drop("job", "tool", f"reason-{index}", "other", value=f"v{index}")
        store._db.set_trace_callback(None)
        rows = store.dropped_rows(limit=10)
        assert [row["reason"] for row in rows] == ["reason-4", "reason-3", "reason-2"]
        assert store._dropped_count == 3
        assert not any("SELECT COUNT(*) FROM dropped_records" in sql for sql in statements)
    finally:
        store.close()


def test_canonical_index_still_resolves_after_prune(tmp_path):
    """A surviving row keeps its console index when earlier rows are deleted."""
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        for index in range(3):
            store.append(_candidate(index, kind="asset" if index == 1 else "endpoint"))
        store.prune(lambda row: row["value"].endswith("?q=1"))
        controller = Controller(Scope(["lab.invalid"], enforce=False), True,
                                candidate_store=store)
        rows = list(controller._filtered_candidates())
        assert [index for index, _row in rows] == [0, 2]
        assert controller.candidate_get(2)["value"].endswith("?q=2")
        with pytest.raises(Rejected, match="unknown candidate index"):
            controller.candidate_get(1)
    finally:
        store.close()


def test_selection_and_snapshot_keep_canonical_indices(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite", window=2)
    try:
        for index in range(6):
            store.append(_candidate(index, kind="finding_candidate" if index % 2 else "endpoint"))
        selection = CandidateSelection(store, kind="finding_candidate")
        assert [index for index, _row in selection] == [1, 3, 5]
        assert [index for index, _row in selection[1:]] == [3, 5]
        snapshot = store.snapshot_view()
        store.append(_candidate(6))
        assert len(snapshot) == 6 and len(store) == 7
        assert [row["value"] for row in snapshot] == [
            f"https://lab.invalid/{index}?q={index}" for index in range(6)]
    finally:
        store.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_store_preserves_existing_parent_permissions(tmp_path):
    parent = tmp_path / "shared"
    parent.mkdir()
    parent.chmod(0o755)
    store = CandidateStore(parent / "candidates.sqlite")
    try:
        store.append(_candidate(0))
    finally:
        store.close()
    assert stat.S_IMODE(parent.stat().st_mode) == 0o755


def test_reopen_rekeys_legacy_reflected_ffuf_row_but_keeps_body_fuzz(tmp_path):
    path = tmp_path / "candidates.sqlite"
    url = "https://lab.invalid/admin/"
    store = CandidateStore(path)
    try:
        store.append({
            **_candidate(1, job="old-ffuf", tool="ffuf"), "value": url,
            "evidence": {"record": {"input": {
                "FUZZ": base64.b64encode(b"admin/").decode()}}}},
            key=("ffuf", "unauth", url, "old-cut", ""), normalized=url)
        body_url = "https://lab.invalid/"
        store.append({
            **_candidate(2, job="old-body", tool="ffuf"), "value": body_url,
            "evidence": {"record": {"input": {
                "FUZZ": base64.b64encode(b"one").decode()}}}},
            key=("ffuf", "unauth", body_url, "body-hash", ""), normalized=body_url)
    finally:
        store.close()
    reopened = CandidateStore(path)
    try:
        assert len(reopened) == 2
        assert reopened.find(("", "unauth", url, "", "")) is not None
        assert reopened.find(("ffuf", "unauth", url, "old-cut", "")) is None
        assert reopened.find(("ffuf", "unauth", body_url, "body-hash", "")) is not None
    finally:
        reopened.close()


def _append_wildcard_batch(store):
    for index in range(25):
        value = f"https://lab.invalid/wild-{index}"
        store.append({
            **_candidate(index, job="flood-job", tool="ffuf"), "value": value,
            "evidence": {"record": {"status": 403, "length": 4576,
                                   "words": 656, "lines": 90}}},
            key=("", "unauth", value, "", ""), normalized=value)
    real = "https://lab.invalid/real"
    store.append({
        **_candidate(99, job="real-job", tool="ffuf"), "value": real,
        "evidence": {"record": {"status": 200, "length": 120,
                               "words": 10, "lines": 2}}},
        key=("", "unauth", real, "", ""), normalized=real)
    return real


def test_fresh_workspace_is_never_pruned(tmp_path):
    path = tmp_path / "candidates.sqlite"
    store = CandidateStore(path)
    try:
        assert _append_wildcard_batch(store) == "https://lab.invalid/real"
        assert len(store) == 26
    finally:
        store.close()
    reopened = CandidateStore(path)
    try:
        assert len(reopened) == 26
        assert reopened.get_meta("legacy_ffuf_wildcards_pruned")["fresh"] is True
    finally:
        reopened.close()


def test_unmarked_legacy_store_prunes_wildcard_leftovers(tmp_path):
    path = tmp_path / "candidates.sqlite"
    store = CandidateStore(path)
    try:
        real = _append_wildcard_batch(store)
        store.delete_meta("legacy_ffuf_wildcards_pruned")
        assert len(store) == 26
    finally:
        store.close()
    reopened = CandidateStore(path)
    try:
        assert len(reopened) == 1
        assert reopened[0]["value"] == real
        assert not reopened.surface_has("endpoints", "https://lab.invalid/wild-0")
        assert reopened.surface_has("endpoints", real)
        assert reopened.get_meta("legacy_ffuf_wildcards_pruned")["removed"] == 25
        assert list(reopened.for_jobs({"flood-job"})) == []
    finally:
        reopened.close()


def test_reopen_dedups_legacy_duplicate_groups_and_keeps_body_fuzz(tmp_path):
    path = tmp_path / "candidates.sqlite"
    store = CandidateStore(path)
    try:
        url = "https://lab.invalid/admin/"
        spider = {**_candidate(1, job="spider-job", tool="gospider"), "value": url}
        fuzz = {**_candidate(2, job="ffuf-job", tool="ffuf"), "value": url,
                "evidence": {"record": {"input": {
                    "FUZZ": base64.b64encode(b"admin").decode()}}}}
        store.append(spider, key=("", "unauth", url, "", ""), normalized=url)
        store.append(fuzz, key=("ffuf", "unauth", url, "old-input-hash", ""), normalized=url)
        body_url = "https://lab.invalid/"
        store.append({**_candidate(3, job="spider-job", tool="gospider"), "value": body_url},
                     key=("", "unauth", body_url, "", ""), normalized=body_url)
        for index, word in enumerate((b"one", b"two"), start=4):
            store.append({
                **_candidate(index, job="ffuf-body", tool="ffuf"), "value": body_url,
                "evidence": {"record": {"input": {
                    "FUZZ": base64.b64encode(word).decode()}}}},
                key=("ffuf", "unauth", body_url, f"body-{index}", ""), normalized=body_url)
        assert len(store) == 5
    finally:
        store.close()
    reopened = CandidateStore(path)
    try:
        assert len(reopened) == 4
        assert reopened.find(("", "unauth", url, "", "")) is not None
        assert reopened.find(("ffuf", "unauth", url, "old-input-hash", "")) is None
        assert any(row.get("job") == "ffuf-body" for row in reopened.for_jobs({"ffuf-body"}))
        assert len(list(reopened.for_jobs({"ffuf-job"}))) == 1
        assert reopened.for_jobs({"ffuf-job"}).__next__()["value"] == url
    finally:
        reopened.close()


def test_live_socket_guard_does_not_delete_candidate_log(tmp_path):
    async def scenario():
        scope = tmp_path / "scope.txt"
        scope.write_text("lab.invalid\n")
        socket = tmp_path / "run" / "warden.sock"
        first = asyncio.create_task(serve(socket, scope, True, 1, 1))
        try:
            for _ in range(200):
                if socket.exists():
                    break
                await asyncio.sleep(0.01)
            if not socket.exists():
                first.result()
            database = socket.parent / "candidates.sqlite"
            assert database.is_file()
            before = (database.stat().st_ino, database.stat().st_size)
            with pytest.raises(Exception, match="daemon already running"):
                await serve(socket, scope, True, 1, 1)
            assert (database.stat().st_ino, database.stat().st_size) == before
            reply = await request(socket, {"cmd": "status"})
            assert reply["ok"]
        finally:
            first.cancel()
            await asyncio.gather(first, return_exceptions=True)
    asyncio.run(scenario())


def test_surface_snapshot_pins_candidate_cutoff(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        store.append(_candidate(0), normalized="https://lab.invalid/0")
        live = SurfaceSet(store, "endpoints")
        pinned = live.snapshot(store._max_id)
        self_before = set(live)
        assert self_before == {"https://lab.invalid/0"}
        store.append(_candidate(1), normalized="https://lab.invalid/1")
        assert set(live) == {"https://lab.invalid/0", "https://lab.invalid/1"}
        assert set(pinned) == self_before
        assert "https://lab.invalid/0" in pinned
        assert "https://lab.invalid/1" not in pinned
    finally:
        store.close()


def test_persistence_capture_pins_surface_snapshot(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    controller = Controller(Scope(["lab.invalid"]), True, candidate_store=store)
    try:
        controller.candidates.append(_candidate(0), normalized="https://lab.invalid/0")
        snapshot = capture(controller)
        controller.candidates.append(_candidate(1), normalized="https://lab.invalid/1")
        assert set(controller.endpoints) == {"https://lab.invalid/0", "https://lab.invalid/1"}
        assert set(snapshot.endpoints) == {"https://lab.invalid/0"}
        assert "https://lab.invalid/1" not in snapshot.endpoints
    finally:
        store.close()


def test_persist_writes_operator_mutations(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        candidate = _candidate(0, kind="finding_candidate")
        candidate["finding_id"] = "finding-1"
        store.append(candidate)
        assert store.find_finding("finding-1") is candidate
        candidate["verified"] = True
        candidate["proof"] = "manual proof"
        assert store.persist(candidate) is True
    finally:
        store.close()
    reopened = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        restored = reopened[0]
        assert restored["verified"] is True and restored["proof"] == "manual proof"
        assert reopened.find_finding("finding-1")["verified"] is True
    finally:
        reopened.close()


def test_persist_keeps_the_insert_normalized_value_and_endpoint_surface(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        candidate = _candidate(0)
        normalized = "https://lab.invalid/normalized-endpoint"
        store.append(candidate, normalized=normalized)
        candidate["verified"] = True
        candidate["proof"] = "manual proof"
        assert store.persist(candidate) is True
        row = store._db.execute("SELECT norm FROM candidates WHERE id=1").fetchone()
        assert row[0] == normalized
        endpoints = {entry[0] for entry in
                     store._db.execute("SELECT value FROM surface_endpoints")}
        assert endpoints == {normalized}
    finally:
        store.close()


class _LockProbe:
    """Record whether code enters the store lock while it runs."""

    def __init__(self, inner):
        self.inner = inner
        self.depth = 0

    def __enter__(self):
        self.inner.acquire()
        self.depth += 1
        return self

    def __exit__(self, *exc):
        self.depth -= 1
        self.inner.release()
        return False


def test_find_finding_updates_the_cache_while_holding_the_lock(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        candidate = _candidate(0, kind="finding_candidate")
        candidate["finding_id"] = "finding-lock"
        store.append(candidate)
        store._cache.clear()
        probe = _LockProbe(store._lock)
        store._lock = probe
        depths = []
        remember = store._remember

        def observed_remember(rowid, value, payload=None):
            depths.append(probe.depth)
            return remember(rowid, value, payload)

        store._remember = observed_remember
        found = store.find_finding("finding-lock")
        assert found is not None and found["finding_id"] == "finding-lock"
        assert depths and all(depth > 0 for depth in depths)
    finally:
        store.close()


def test_replace_clears_the_cache_while_holding_the_lock(tmp_path):
    store = CandidateStore(tmp_path / "candidates.sqlite")
    try:
        probe = _LockProbe(store._lock)
        store._lock = probe
        clear_depths = []

        class TrackingCache(OrderedDict):
            def clear(self):
                clear_depths.append(probe.depth)
                super().clear()

        store._cache = TrackingCache()
        store.append(_candidate(0))
        store.replace([])
        assert len(store) == 0
        assert clear_depths and all(depth > 0 for depth in clear_depths)
    finally:
        store.close()
