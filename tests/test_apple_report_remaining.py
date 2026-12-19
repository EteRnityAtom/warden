"""Remaining Apple-report items: kind limits, generator handoff, endpoint times."""

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import patch

from warden.adapters.base import ParsedLine
from warden.capacity import candidate_kind_limits
from warden.core import Controller, Job, Scope
from warden.planning import schema_id


def test_candidate_kind_limits_sum_to_the_global_cap():
    limits = candidate_kind_limits(50_000)
    assert sum(limits.values()) == 50_000
    assert limits == {"asset": 25_000, "endpoint": 17_500,
                      "service": 3_750, "finding_candidate": 3_750}
    assert sum(candidate_kind_limits(5).values()) == 5
    assert candidate_kind_limits(None) is None
    assert candidate_kind_limits(0) is None


def test_full_store_prunes_low_value_kinds_in_order_before_dropping_new_rows():
    controller = Controller(Scope(["example.com", "*.example.com"]), True,
                            max_candidates=5)
    assets = Job("assets", "subfinder", "example.com", [])
    for index in range(5):
        controller._candidate(assets, f"a{index}.example.com")
    assert len(controller.candidates) == 5
    assert all(candidate["kind"] == "asset" for candidate in controller.candidates)

    endpoint = Job("endpoint", "httpx", "https://example.com/", [])
    controller._candidate(
        endpoint, "https://example.com/a",
        ParsedLine("https://example.com/a", {"status_code": 200}, "ENDPOINT"))
    assert len(controller.candidates) == 5
    values = {candidate["value"] for candidate in controller.candidates}
    assert "https://example.com/a" in values
    assert "a0.example.com" not in values  # oldest asset is pruned first
    assert controller.candidate_evictions == 1
    evicted = [event for event in controller.events if event["kind"] == "candidate_evicted"]
    assert evicted[-1]["victim_kind"] == "asset" and evicted[-1]["replaced_by"] == "endpoint"

    finding = Job("finding", "nuclei", "https://example.com/", [])
    controller._candidate(
        finding, json.dumps({"template-id": "xss"}),
        ParsedLine("https://example.com/f?q=1",
                   {"template-id": "xss", "severity": "medium"}, "FINDING"))
    values = {candidate["value"] for candidate in controller.candidates}
    assert any(candidate["kind"] == "finding_candidate"
               for candidate in controller.candidates)
    assert "a1.example.com" not in values  # next oldest asset makes room
    assert controller.candidate_evictions == 2
    assert len(controller.candidates) == 5

    # The asset quota is full, so another low-value asset is dropped instead of
    # evicting the endpoint or finding.
    controller._candidate(assets, "a9.example.com")
    assert assets.dropped == 1
    assert assets.drop_reasons == {"candidate buffer full": 1}
    assert len(controller.candidates) == 5
    assert "a9.example.com" not in {
        candidate["value"] for candidate in controller.candidates}


def test_eviction_preserves_survivor_indexes_without_scanning_every_candidate():
    controller = Controller(Scope(["example.com", "*.example.com"]), True,
                            max_candidates=5)
    store = controller._candidate_store
    assets = Job("assets", "subfinder", "example.com", [])
    for index in range(5):
        controller._candidate(assets, f"a{index}.example.com")
    survivor = controller._candidate_key("subfinder", "unauth", "a1.example.com")
    evicted = controller._candidate_key("subfinder", "unauth", "a0.example.com")
    assert survivor in controller.candidate_index and evicted in controller.candidate_index

    statements = []
    store._db.set_trace_callback(statements.append)
    try:
        endpoint = Job("endpoint", "httpx", "https://example.com/", [])
        controller._candidate(
            endpoint, "https://example.com/a",
            ParsedLine("https://example.com/a", {"status_code": 200}, "ENDPOINT"))
    finally:
        store._db.set_trace_callback(None)
    assert controller.candidate_evictions == 1
    assert survivor in controller.candidate_index
    assert evicted not in controller.candidate_index
    assert not any(sql.startswith("SELECT id,payload,norm FROM candidates")
                   for sql in statements)

    # Re-observing a survivor uses its cached index entry and adds no new row.
    assets2 = Job("assets2", "subfinder", "example.com", [])
    controller._candidate(assets2, "a1.example.com")
    assert len(controller.candidates) == 5
    assert sum(1 for candidate in controller.candidates
               if candidate["value"] == "a1.example.com") == 1


def test_eviction_keeps_surface_rows_used_by_remaining_candidates():
    controller = Controller(Scope(["example.com", "*.example.com"]), True,
                            max_candidates=5)
    store = controller._candidate_store
    assets = Job("assets", "subfinder", "example.com", [])
    for value in ("shared.example.com", "a1.example.com", "a2.example.com",
                  "a3.example.com", "a4.example.com"):
        controller._candidate(assets, value)
    assert store.surface_has("assets", "shared.example.com")

    endpoint = Job("endpoint", "httpx", "https://example.com/", [])
    controller._candidate(
        endpoint, "https://shared.example.com/page?q=1",
        ParsedLine("https://shared.example.com/page?q=1",
                   {"status_code": 200}, "ENDPOINT"))
    # The oldest asset row was evicted, but its host is still used by the
    # remaining endpoint candidate, so the shared surface rows must survive.
    assert controller.candidate_evictions == 1
    assert all(candidate["value"] != "shared.example.com"
               for candidate in controller.candidates)
    assert store.surface_has("assets", "shared.example.com")
    assert store.surface_has("endpoints", "https://shared.example.com/page?q=1")
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1", "q"))

    # The next eviction removes an asset whose host has no remaining user.
    endpoint2 = Job("endpoint2", "httpx", "https://example.com/", [])
    controller._candidate(
        endpoint2, "https://example.com/next",
        ParsedLine("https://example.com/next", {"status_code": 200}, "ENDPOINT"))
    assert not store.surface_has("assets", "a1.example.com")
    assert store.surface_has("assets", "shared.example.com")


def test_prune_keeps_surface_rows_used_by_remaining_candidates():
    controller = Controller(Scope(["example.com", "*.example.com"]), True)
    store = controller._candidate_store
    store.append({
        "job": "dead", "tool": "httpx", "profile": "unauth", "kind": "endpoint",
        "value": "https://shared.example.com/page?q=1", "raw": "",
        "verified": False, "proof": None, "anomalies": [], "evidence": {},
    }, normalized="https://shared.example.com/page?q=1")
    store.append({
        "job": "live", "tool": "katana", "profile": "unauth", "kind": "endpoint",
        "value": "https://shared.example.com/page?q=1", "raw": "",
        "verified": False, "proof": None, "anomalies": [], "evidence": {},
    }, normalized="https://shared.example.com/page?q=1")
    store.append({
        "job": "dead", "tool": "naabu", "profile": "unauth", "kind": "service",
        "value": "dead.example.com:443", "raw": "",
        "verified": False, "proof": None, "anomalies": [], "evidence": {},
    }, normalized="dead.example.com:443")
    assert store.surface_has("assets", "shared.example.com")
    assert store.surface_has("endpoints", "https://shared.example.com/page?q=1")
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1", "q"))
    assert store.surface_has("assets", "dead.example.com")
    assert store.surface_has("services", "dead.example.com:443")

    result = store.prune(lambda row: row.get("job") == "dead")
    assert result["removed"] == 2 and result["kept"] == 1
    assert len(store) == 1
    assert store.surface_has("assets", "shared.example.com")
    assert store.surface_has("endpoints", "https://shared.example.com/page?q=1")
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1", "q"))
    assert not store.surface_has("assets", "dead.example.com")
    assert not store.surface_has("services", "dead.example.com:443")


def test_prune_reconciles_several_surface_keys_in_one_survivor_pass():
    controller = Controller(Scope(["example.com", "*.example.com"]), True)
    store = controller._candidate_store

    def add(job, tool, kind, value):
        store.append({
            "job": job, "tool": tool, "profile": "unauth", "kind": kind,
            "value": value, "raw": "", "verified": False, "proof": None,
            "anomalies": [], "evidence": {},
        }, normalized=value)

    add("dead", "httpx", "endpoint", "https://shared.example.com/page?q=1&r=2")
    add("live", "katana", "endpoint", "https://shared.example.com/page?q=1&r=2")
    add("dead", "naabu", "service", "shared.example.com:443")
    add("live", "naabu2", "service", "shared.example.com:443")
    add("dead", "subfinder", "asset", "asset-only.example.com")
    add("live", "httpx2", "endpoint", "https://asset-only.example.com/path?s=3")
    add("dead", "naabu", "service", "unused.example.com:443")
    add("dead", "httpx", "endpoint", "https://unused.example.com/dead?t=4&u=5")

    statements = []
    store._db.set_trace_callback(statements.append)
    try:
        result = store.prune(lambda row: row.get("job") == "dead")
    finally:
        store._db.set_trace_callback(None)
    assert result["removed"] == 5 and result["kept"] == 3
    assert len(store) == 3
    assert not any(sql.startswith("SELECT id,payload,norm FROM candidates")
                   for sql in statements)

    survivor_ids = {int(row[0]) for row in store._db.execute(
        "SELECT id FROM candidates")}
    for table, value in (
            ("surface_assets", "shared.example.com"),
            ("surface_assets", "asset-only.example.com"),
            ("surface_services", "shared.example.com:443"),
            ("surface_endpoints", "https://shared.example.com/page?q=1&r=2")):
        row = store._db.execute(
            f"SELECT candidate_id FROM {table} WHERE value=?", (value,)).fetchone()
        assert row is not None and int(row[0]) in survivor_ids
    for value, name in (
            ("https://shared.example.com/page?q=1&r=2", "q"),
            ("https://shared.example.com/page?q=1&r=2", "r"),
            ("https://asset-only.example.com/path?s=3", "s")):
        row = store._db.execute(
            "SELECT candidate_id FROM surface_parameters"
            " WHERE value=? AND name=?", (value, name)).fetchone()
        assert row is not None and int(row[0]) in survivor_ids
    assert store.surface_has("assets", "shared.example.com")
    assert store.surface_has("assets", "asset-only.example.com")
    assert store.surface_has("services", "shared.example.com:443")
    assert store.surface_has("endpoints", "https://shared.example.com/page?q=1&r=2")
    assert store.surface_has("endpoints", "https://asset-only.example.com/path?s=3")
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1&r=2", "q"))
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1&r=2", "r"))
    assert store.surface_has("parameters", ("https://asset-only.example.com/path?s=3", "s"))
    assert not store.surface_has("assets", "unused.example.com")
    assert not store.surface_has("services", "unused.example.com:443")
    assert not store.surface_has("endpoints", "https://unused.example.com/dead")
    assert not store.surface_has("parameters", ("https://unused.example.com/dead", "t"))
    assert not store.surface_has("parameters", ("https://unused.example.com/dead", "u"))


def test_delete_ids_reconciles_surface_keys_in_one_survivor_pass():
    controller = Controller(Scope(["example.com", "*.example.com"]), True)
    store = controller._candidate_store

    def add(job, tool, kind, value):
        store.append({
            "job": job, "tool": tool, "profile": "unauth", "kind": kind,
            "value": value, "raw": "", "verified": False, "proof": None,
            "anomalies": [], "evidence": {},
        }, normalized=value)

    add("dead", "httpx", "endpoint", "https://shared.example.com/page?q=1&r=2")
    add("live", "katana", "endpoint", "https://shared.example.com/page?q=1&r=2")
    add("dead", "naabu", "service", "dead.example.com:443")
    add("dead", "httpx", "endpoint", "https://unused.example.com/gone?t=4&u=5")
    dead_ids = [int(row[0]) for row in store._db.execute(
        "SELECT id FROM candidates WHERE job='dead' ORDER BY id")]
    statements = []
    store._db.set_trace_callback(statements.append)
    try:
        result = store.delete_ids(dead_ids)
    finally:
        store._db.set_trace_callback(None)
    assert result["removed"] == 3 and result["kept"] == 1
    assert not any(sql.startswith("SELECT id,payload,norm FROM candidates")
                   for sql in statements)
    assert store.surface_has("assets", "shared.example.com")
    assert store.surface_has("endpoints", "https://shared.example.com/page?q=1&r=2")
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1&r=2", "q"))
    assert store.surface_has("parameters", ("https://shared.example.com/page?q=1&r=2", "r"))
    assert not store.surface_has("assets", "dead.example.com")
    assert not store.surface_has("services", "dead.example.com:443")
    assert not store.surface_has("assets", "unused.example.com")
    assert not store.surface_has("endpoints", "https://unused.example.com/gone?t=4&u=5")
    assert not store.surface_has("parameters", ("https://unused.example.com/gone?t=4&u=5", "t"))


def test_generated_names_are_handed_off_and_stored_only_after_resolution(tmp_path):
    alterx = tmp_path / "alterx"
    alterx.write_text(
        "#!/bin/sh\n"
        "echo api.example.com\n"
        "echo ghost.example.com\n",
        encoding="utf-8")
    alterx.chmod(0o700)
    dnsx = tmp_path / "dnsx"
    dnsx.write_text(
        "#!/bin/sh\n"
        "while IFS= read -r host; do\n"
        "  [ \"$host\" = \"api.example.com\" ] || continue\n"
        "  printf '{\"host\":\"api.example.com\",\"status_code\":\"NOERROR\","
        "\"a\":[\"192.0.2.1\"]}\\n'\n"
        "done\n",
        encoding="utf-8")
    dnsx.chmod(0o700)

    async def scenario():
        controller = Controller(Scope(["example.com", "*.example.com"]), True,
                                native_mode=True)
        try:
            with patch.dict(os.environ,
                            {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}):
                run = await controller.run_pipeline({
                    "version": 1, "name": "alterx-handoff",
                    "target": "example.com", "timeout": 20,
                    "nodes": [
                        {"id": "permutations", "tool": "alterx",
                         "input": "target", "output": "asset",
                         "options": {"result_limit": 100}},
                        {"id": "dns", "tool": "dnsx",
                         "input": {"from": ["permutations"], "kind": "asset",
                                   "transform": "host"},
                         "output": "asset"},
                    ]})
                await controller.runs[run["id"]]["task"]
            state = controller.runs[run["id"]]
            assert state["state"] == "succeeded", state["nodes"]
            generated = next(job for job in controller.jobs.values()
                             if job.tool == "alterx")
            assert generated.generated is True and generated.generated_count == 2
            assert generated.candidates == 0
            assert generated.outputs == {("asset", "api.example.com"),
                                         ("asset", "ghost.example.com")}
            assert state["nodes"]["permutations"]["output_count"] == 2
            stored = {candidate["value"] for candidate in controller.candidates}
            assert stored == {"api.example.com"}
        finally:
            await controller.close()
            schema_id.cache_clear()

    asyncio.run(scenario())


def test_endpoint_rows_carry_first_and_last_seen_for_live_filtering():
    controller = Controller(Scope(["example.com"]), True)
    first = Job("j1", "httpx", "https://example.com/", [])
    first.started, first.ended = 100.0, 200.0
    second = Job("j2", "katana", "https://example.com/", [])
    second.started, second.ended = 250.0, 300.0
    controller.jobs[first.id] = first
    controller.jobs[second.id] = second
    controller.candidates = [
        {"job": "j1", "tool": "httpx", "kind": "endpoint",
         "value": "https://example.com/a", "raw": '{"status_code": 200}',
         "evidence": {"record": {"status_code": 200}}, "observations": []},
        {"job": "j2", "tool": "katana", "kind": "endpoint",
         "value": "https://example.com/a", "raw": "",
         "observations": [{"job": "j2", "tool": "katana", "time": 275.0}]},
    ]
    result = controller.surface_view()
    row = next(item for item in result["endpoints"]
               if item["url"] == "https://example.com/a")
    assert row["status"] == 200
    assert row["first_seen"] == 100.0
    assert row["last_seen"] == 300.0

    console = (Path(__file__).resolve().parents[1]
               / "src/warden/data/web-console.js").read_text(encoding="utf-8")
    assert 'function activeEndpoint(endpoint)' in console
    assert 'status >= 200 && status <= 500' in console
    assert 'Never substitute another host' in console
    assert "['First seen', timeValue(endpoint.first_seen)]" in console
    assert "['Last seen', timeValue(endpoint.last_seen)]" in console
