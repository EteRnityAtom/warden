from warden.params_inputs import is_eligible, ranks_as_route, select
from warden.pipelines import observed_statuses


def test_static_assets_and_escaped_paths_are_not_arjun_inputs():
    # These are the exact inputs a live params stage spent its budget on.
    values = [
        "https://lab.test/pricing",
        "https://lab.test/blog",
        "https://lab.test/favicon.ico",
        "https://lab.test/favicon-16x16.png?v=4",
        "https://lab.test/manifest.webmanifest",
        "https://lab.test/static/app.css",
        "https://lab.test/bundle.js.map",
        "https://lab.test/C:%5CUsers%5Cadmin",
        "https://lab.test/api/schema.json",
        "https://lab.test/sitemap.xml",
    ]
    ordered, summary = select(values)
    assert "https://lab.test/pricing" in ordered
    assert "https://lab.test/blog" in ordered
    # A JSON/XML document is an API surface, not a static asset.
    assert "https://lab.test/api/schema.json" in ordered
    assert "https://lab.test/sitemap.xml" in ordered
    assert not any("favicon" in value or "webmanifest" in value for value in ordered)
    assert summary["static_asset"] == 5
    assert summary["escaped"] == 1
    assert summary["eligible"] == 4
    assert is_eligible("https://lab.test/pricing") is True
    assert is_eligible("https://lab.test/favicon.ico") is False


def test_redirect_only_http_is_dropped_when_the_https_twin_exists():
    ordered, summary = select(["http://lab.test/", "https://lab.test/",
                               "http://only-http.lab.test/status"])
    assert ordered == ["https://lab.test/", "http://only-http.lab.test/status"]
    assert summary["redirect_only"] == 1


def test_urls_seen_to_answer_4xx_are_not_arjun_inputs():
    # arjun exits with an upstream AttributeError on a base URL that answers an
    # error, so those slots can never discover a parameter.
    values = ["https://lab.test/", "https://gone.lab.test/",
              "https://lab.test/api/v1/dev", "https://unknown.lab.test/route"]
    statuses = {"https://lab.test/": 200, "https://gone.lab.test/": 404,
                "https://lab.test/api/v1/dev": 403}
    ordered, summary = select(values, statuses=statuses)
    assert ordered == ["https://lab.test/", "https://unknown.lab.test/route"]
    assert summary["unanswered"] == 2
    assert summary["eligible"] == 2


def test_a_4xx_status_stored_with_the_default_port_still_drops_the_input():
    # The status probe runs httpx with -ports, so Warden stores the status under
    # ``http://lab.test:80/gone`` while the params input is normalised to
    # ``http://lab.test/gone``. One live run kept all 668 inputs for this reason.
    values = ["http://lab.test/gone", "http://lab.test/live",
              "https://lab.test/dead"]
    statuses = {"http://lab.test:80/gone": 404,
                "http://lab.test:80/live": 200,
                "https://lab.test:443/dead": 503}
    ordered, summary = select(values, statuses=statuses)
    assert ordered == ["http://lab.test/live"]
    assert summary["unanswered"] == 2
    assert summary["eligible"] == 1


def test_a_non_standard_port_is_still_judged_by_its_status():
    # The params stages now probe their inputs, so a port is no longer an
    # inference: the URL is kept or dropped by the status it answered.
    values = ["https://lab.test:8443/", "https://dead.lab.test:8443/"]
    ordered, _summary = select(values, statuses={"https://lab.test:8443/": 200,
                                                   "https://dead.lab.test:8443/": 502})
    assert ordered == ["https://lab.test:8443/"]


def test_one_slot_per_route_not_per_port():
    # A live run spent three of one host's four slots on the same
    # ``/api/surveys/`` route at 80, 8080 and 8443 and never reached the API
    # routes behind it that carry parameters.
    values = [
        "https://lab.test/api/surveys/?token=abc",
        "http://lab.test:8080/api/surveys/?token=abc",
        "https://lab.test:8443/api/surveys/?token=abc",
        "https://lab.test/api/v1/dev",
        "https://lab.test/api/v1/rest",
        "https://lab.test/api/v3/docs",
    ]
    ordered, summary = select(values)
    assert ordered == ["https://lab.test/api/surveys/?token=abc",
                       "https://lab.test/api/v1/dev",
                       "https://lab.test/api/v1/rest",
                       "https://lab.test/api/v3/docs"]
    assert summary["duplicate_route"] == 2
    assert summary["eligible"] == 4


def test_the_same_path_with_a_different_query_is_a_different_route():
    ordered, summary = select(["https://lab.test/search?q=a",
                               "https://lab.test/search?q=b"])
    assert len(ordered) == 2
    assert summary["duplicate_route"] == 0


def test_a_cache_buster_does_not_outrank_a_real_route():
    # A live run gave one host's slot to a PostHog beacon
    # ``/api/surveys/?_=...&token=phc_...`` ahead of ``/api/v1/dev``, which is
    # where the parameter was actually found.
    values = [
        "https://lab.test/api/surveys/?_=1782400141594&token=phc_abc&ver=1.393.5",
        "https://lab.test/flags/?_=1782400141130&compression=base64&v=2",
        "https://lab.test/api/v1/dev",
        "https://lab.test/api/v1/rest",
    ]
    ordered, _summary = select(values)
    assert ordered.index("https://lab.test/api/v1/dev") < ordered.index(
        "https://lab.test/api/surveys/?_=1782400141594&token=phc_abc&ver=1.393.5")
    # A query that names a real parameter still ranks first, as it did before.
    ordered, _summary = select(["https://lab.test/pricing?plan=pro",
                                "https://lab.test/api/v1/dev"])
    assert ordered[0] == "https://lab.test/pricing?plan=pro"
    # A campaign id is not evidence of a parameter either.
    assert ranks_as_route("utm_source=newsletter&id=7") is False
    assert ranks_as_route("plan=pro") is True
    assert ranks_as_route("") is False


def test_an_unknown_status_keeps_the_url():
    ordered, summary = select(["https://lab.test/x"], statuses={"https://other.test/": 500})
    assert ordered == ["https://lab.test/x"]
    assert summary["unanswered"] == 0


def test_observed_statuses_reads_only_this_runs_jobs():
    class _Job:
        def __init__(self, statuses):
            self.observed_status = statuses

    class _Controller:
        jobs = {"a": _Job({"https://lab.test/": 404}), "b": _Job({"https://lab.test/dev": 200})}

    statuses = observed_statuses(_Controller(), {"job_ids": ["a", "b", "missing"]})
    assert statuses == {"https://lab.test/": 404, "https://lab.test/dev": 200}
    assert observed_statuses(_Controller(), {}) == {}


def test_answerable_routes_rank_before_the_spa_root():
    # arjun learns from a route that answers per parameter and finds nothing on
    # a static application root, so the query-bearing and deep routes go first.
    ordered, _summary = select([
        "https://lab.test/",
        "https://lab.test/pricing",
        "https://lab.test/blog?page=2",
        "https://lab.test/docs/api/reference",
    ])
    assert ordered[0] == "https://lab.test/blog?page=2"
    assert ordered.index("https://lab.test/docs/api/reference") < ordered.index("https://lab.test/")


def test_budget_spreads_across_hosts_instead_of_the_apex():
    values = [f"https://lab.test/page-{index}" for index in range(600)]
    values += [f"https://app.lab.test/route-{index}" for index in range(100)]
    values += [f"https://api.lab.test/v1/resource-{index}" for index in range(100)]
    values += [f"https://docs.lab.test/guide-{index}" for index in range(100)]
    ordered, summary = select(values, limit=300)
    assert summary["hosts"] == 4
    hosts: dict[str, int] = {}
    for value in ordered[:300]:
        host = value.split("/")[2]
        hosts[host] = hosts.get(host, 0) + 1
    assert set(hosts) == {"lab.test", "app.lab.test", "api.lab.test", "docs.lab.test"}
    # The apex cannot take the whole budget, and every host gets a slice.
    assert max(hosts.values()) <= 75
    assert min(hosts.values()) >= 4
    # The first slots are one URL per host, not three apex pages.
    assert [value.split("/")[2] for value in ordered[:4]] == [
        "lab.test", "api.lab.test", "app.lab.test", "docs.lab.test"]


def test_a_short_host_does_not_leave_the_budget_unspent():
    values = [f"https://lab.test/page-{index}" for index in range(50)]
    values.append("https://api.lab.test/health")
    ordered, _summary = select(values, limit=10)
    assert len([value for value in ordered[:10] if value.startswith("https://lab.test/")]) >= 4
    assert "https://api.lab.test/health" in ordered[:10]
