"""Regression coverage for the P0 web-layer surface merge fix.

Before this fix, an OSINT-crawled or archive-backfilled host that did not
match the operator's active search was still folded into the subdomain list
and counted in ``subdomains_total``/``subdomains_live``, while the console's
own client-side re-filter correctly hid it -- producing the observed
"N of M matching subdomain(s)" mismatch (a row count that disagrees with the
reported total). These tests assert the row count and every count field
describe exactly the same filtered set after a merge.
"""
import json
import sqlite3

from warden.web import Handler


def _handler():
    return Handler.__new__(Handler)


def _base_surface(**overrides):
    surface = {
        "subdomains": [
            {"host": "api.nasa.gov", "domain": "nasa.gov", "live": True, "status": 200,
             "assets": 0, "services": 0, "endpoints": 1, "findings": 0,
             "parameters": [], "technologies": [], "asn": [], "waf": [], "priority": 0},
        ],
        "subdomains_total": 1,
        "subdomains_matched": 1,
        "subdomains_truncated": False,
        "subdomains_live": 1,
        "subdomain_status_counts": {"2": 1},
    }
    surface.update(overrides)
    return surface


def test_osint_merge_skips_a_host_outside_the_active_search():
    handler = _handler()
    handler._osint_hosts = lambda: {"other.example.com": 200}
    surface = handler._merge_osint_hosts(_base_surface(), search="nasa", limit=1000)
    assert [row["host"] for row in surface["subdomains"]] == ["api.nasa.gov"]
    assert surface["subdomains_total"] == 1
    assert surface["subdomains_matched"] == 1


def test_osint_merge_adds_a_matching_host_and_keeps_counts_consistent():
    handler = _handler()
    handler._osint_hosts = lambda: {"www.nasa.gov": 200, "other.example.com": 404}
    surface = handler._merge_osint_hosts(_base_surface(), search="nasa", limit=1000)
    hosts = {row["host"] for row in surface["subdomains"]}
    assert hosts == {"api.nasa.gov", "www.nasa.gov"}
    # The invariant this fix enforces: matched count and total always equal
    # the number of rows actually returned, never "N of M" disagreeing.
    assert surface["subdomains_matched"] == len(surface["subdomains"]) == 2
    assert surface["subdomains_total"] == 2


def test_osint_merge_with_no_search_keeps_prior_unconditional_behaviour():
    handler = _handler()
    handler._osint_hosts = lambda: {"other.example.com": 204}
    surface = handler._merge_osint_hosts(_base_surface(), search="", limit=1000)
    hosts = {row["host"] for row in surface["subdomains"]}
    assert hosts == {"api.nasa.gov", "other.example.com"}
    assert surface["subdomains_matched"] == len(surface["subdomains"]) == 2


def test_archive_backfill_skips_a_host_outside_the_active_search(tmp_path):
    archive = tmp_path / "results.sqlite"
    connection = sqlite3.connect(archive)
    connection.execute("CREATE TABLE candidates(kind TEXT, raw TEXT)")
    connection.execute(
        "INSERT INTO candidates(kind, raw) VALUES('endpoint', ?)",
        (json.dumps({"host": "other.example.com", "status_code": 200}),))
    connection.execute(
        "INSERT INTO candidates(kind, raw) VALUES('endpoint', ?)",
        (json.dumps({"host": "beta.nasa.gov", "status_code": 301}),))
    connection.commit()
    connection.close()

    handler = _handler()
    handler._fetch = lambda payload, timeout=90: {
        "ok": True, "result": {"results_db": {"path": str(archive)}}}
    surface = handler._archive_surface_statuses(
        _base_surface(subdomain_status_counts={}), search="nasa", limit=1000)
    hosts = {row["host"] for row in surface["subdomains"]}
    assert "beta.nasa.gov" in hosts
    assert "other.example.com" not in hosts
    assert surface["subdomains_matched"] == len(surface["subdomains"])
    assert surface["subdomains_total"] == len(surface["subdomains"])


def test_surface_statuses_threads_search_and_limit_through_both_merge_steps():
    handler = _handler()
    handler._fetch = lambda payload, timeout=90: {"ok": True, "result": {}}
    handler._osint_hosts = lambda: {"other.example.com": 200}
    surface = handler._surface_statuses(_base_surface(), search="nasa", limit=1000)
    assert [row["host"] for row in surface["subdomains"]] == ["api.nasa.gov"]


def test_truncated_view_keeps_the_daemon_matched_total_after_osint_merge():
    """A truncated page holds only `limit` rows, but its matched total counts
    the rows the daemon cut. Replacing that total with the returned row count
    is what produced the console's "N of M matching" mismatch."""
    handler = _handler()
    handler._osint_hosts = lambda: {"www.nasa.gov": 200}
    surface = _base_surface(subdomains_total=2000, subdomains_matched=1200,
                           subdomains_truncated=True, subdomains_live=800,
                           subdomain_status_counts={"2": 800})
    merged = handler._merge_osint_hosts(surface, search="nasa", limit=1000)
    assert "www.nasa.gov" in {row["host"] for row in merged["subdomains"]}
    assert merged["subdomains_matched"] == 1200   # not the 2 returned rows
    assert merged["subdomains_total"] == 2000
    assert merged["subdomains_live"] == 800
    assert merged["subdomain_status_counts"] == {"2": 800}


def test_truncated_view_keeps_counts_when_the_archive_backfill_is_supplied(tmp_path):
    archive = tmp_path / "results.sqlite"
    connection = sqlite3.connect(archive)
    connection.execute("CREATE TABLE candidates(kind TEXT, raw TEXT)")
    connection.execute(
        "INSERT INTO candidates(kind, raw) VALUES('endpoint', ?)",
        (json.dumps({"host": "beta.nasa.gov", "status_code": 301}),))
    connection.commit()
    connection.close()

    handler = _handler()
    handler._fetch = lambda payload, timeout=90: {
        "ok": True, "result": {"results_db": {"path": str(archive)}}}
    surface = _base_surface(subdomain_status_counts={}, subdomains_total=2000,
                           subdomains_matched=900, subdomains_truncated=True,
                           subdomains_live=0)
    result = handler._archive_surface_statuses(surface, search="nasa", limit=1000)
    assert "beta.nasa.gov" in {row["host"] for row in result["subdomains"]}
    assert result["subdomains_matched"] == 900
    assert result["subdomains_total"] == 2000
    # A truncated view's live/status totals describe the whole inventory, so a
    # backfilled page row must not rewrite them.
    assert result["subdomains_live"] == 0
    assert result["subdomain_status_counts"] == {}


def test_host_matches_search_uses_technology_names_like_the_daemon():
    predicate = Handler._host_matches_search
    assert predicate("api.other.example", "other.example", "raretech",
                     [{"name": "RareTech", "version": "9.9"}]) is True
    assert predicate("api.other.example", "other.example", "raretech",
                     [{"name": "nginx", "version": "1.24"}]) is False
    assert predicate("api.other.example", "other.example", "") is True


def test_archive_backfill_matches_a_host_by_technology_name(tmp_path):
    """The daemon searches technology names, so the merge must too."""
    archive = tmp_path / "results.sqlite"
    connection = sqlite3.connect(archive)
    connection.execute("CREATE TABLE candidates(kind TEXT, raw TEXT)")
    for host in ("gamma.nasa.gov", "delta.nasa.gov"):
        connection.execute(
            "INSERT INTO candidates(kind, raw) VALUES('endpoint', ?)",
            (json.dumps({"host": host, "status_code": 200}),))
    connection.commit()
    connection.close()

    handler = _handler()
    handler._fetch = lambda payload, timeout=90: {
        "ok": True, "result": {"results_db": {"path": str(archive)}}}
    surface = _base_surface(subdomain_status_counts={}, technologies=[
        {"host": "gamma.nasa.gov", "url": "https://gamma.nasa.gov/", "status": 200,
         "name": "RareTech", "version": "9.9"},
    ])
    result = handler._archive_surface_statuses(surface, search="raretech", limit=1000)
    hosts = {row["host"]: row for row in result["subdomains"]}
    assert "gamma.nasa.gov" in hosts
    # The daemon would not have returned delta for this search either.
    assert "delta.nasa.gov" not in hosts
    assert [item["name"] for item in hosts["gamma.nasa.gov"]["technologies"]] == ["RareTech"]
