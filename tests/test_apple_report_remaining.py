"""Candidate eviction and surface reconciliation regression tests."""

from warden.adapters.base import ParsedLine
from warden.core import Controller, Job, Scope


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
