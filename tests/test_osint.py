import asyncio
import time
from urllib.parse import urlsplit

from warden.core import Scope
from warden.osint import BRIDGE_FEED_TOOLS, OsintCrawler, extract, page_key


def test_extract_finds_contacts_addresses_socials_documents_and_buckets():
    html = """
    <html><body>
      <a href="mailto:security@lab.invalid">mail</a>
      <p>Call +1 202 555 0143 or write to john.doe@lab.invalid.</p>
      <p>1600 Amphitheatre Parkway, Mountain View</p>
      <a href="https://www.linkedin.com/in/jane-doe">LinkedIn</a>
      <a href="https://lab.invalid/report.pdf">Report</a>
      <a href="https://lab-assets.s3.amazonaws.com/bucket">Bucket</a>
      <img src="/logo@2x.png">
    </body></html>
    """
    rows = extract(html, "https://lab.invalid/")
    found = {(row["kind"], row["value"]) for row in rows}
    assert ("email", "security@lab.invalid") in found
    assert ("email", "john.doe@lab.invalid") in found
    assert any(kind == "phone" and "202" in value for kind, value in found)
    assert any(kind == "address" and "1600 Amphitheatre Parkway" in value
               for kind, value in found)
    assert any(kind == "social" and "linkedin.com/in/jane-doe" in value
               for kind, value in found)
    assert any(kind == "document" and value.endswith("report.pdf") for kind, value in found)
    assert any(kind == "bucket" and "lab-assets.s3.amazonaws.com" in value
               for kind, value in found)
    assert all("logo@2x.png" not in value for _kind, value in found)


def test_extract_rejects_time_and_quantity_phrases_as_addresses():
    html = """
    <p>NASA is 240 million years old in this analogy.</p>
    <p>The checksum had 24 zeros and 4 people reviewed it.</p>
    <p>2 hours after the collision took place.</p>
    <p>1 no matter which way the observatory is pointed.</p>
    <p>15 p.m. E ST Registration Link: https://example.invalid/launch</p>
    <p>40 Space Place in a Snap</p>
    <p>9393 Katherine Rohloff Press Secretary for Dr. Nicola Fox</p>
    <p>Our office is 1600 Amphitheatre Parkway, Mountain View.</p>
    """
    rows = extract(html, "https://lab.invalid/")
    addresses = [row["value"] for row in rows if row["kind"] == "address"]
    assert addresses == ["1600 Amphitheatre Parkway, Mountain View"]


def test_extract_deduplicates_values_per_page():
    rows = extract("<p>a@lab.invalid a@lab.invalid</p>", "https://lab.invalid/")
    assert [(row["kind"], row["value"]) for row in rows] == [("email", "a@lab.invalid")]


def test_crawler_follows_only_in_scope_same_site_pages():
    pages = {
        "https://lab.invalid/": (
            '<a href="/team">team</a><a href="https://evil.invalid/">outside</a>'
            '<a href="/logout">logout</a><p>ops@lab.invalid</p>'
        ),
        "https://lab.invalid/team": (
            '<p>Call +1 202 555 0143</p>'
            '<a href="https://lab.invalid/report.pdf">pdf</a>'
            '<p>Desk: 1600 Amphitheatre Parkway, Mountain View</p>'
        ),
    }
    fetched = []

    async def fetch(url):
        fetched.append(url)
        body = pages.get(url)
        return (200, "text/html", body) if body is not None else (404, "text/html", "")

    async def scenario():
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, workers=1)
        assert not crawler.add_target("https://evil.invalid/")
        assert not crawler.add_target("https://lab.invalid/logout")
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        for _ in range(500):
            if not crawler.queue and crawler.stats["pages"] >= 2:
                break
            await asyncio.sleep(0.01)
        view = crawler.view()
        filtered = crawler.view(kind="email")
        stopped = await crawler.stop()
        return view, filtered, stopped

    view, filtered, stopped = asyncio.run(scenario())
    assert "https://lab.invalid/" in fetched and "https://lab.invalid/team" in fetched
    assert all("evil.invalid" not in url and "/logout" not in url for url in fetched)
    assert view["records_total"] == 4
    assert view["host_rows"] == [{"host": "lab.invalid", "status": 200, "pages": 2}]
    assert view["totals"] == {"email": 1, "phone": 1, "address": 1,
                              "social": 0, "document": 1, "bucket": 0}
    assert [row["kind"] for row in filtered["records"]] == ["email"]
    assert filtered["records"][0]["sources"][0]["url"] == "https://lab.invalid/"
    assert stopped["state"] == "stopped" and stopped["auto"] is False


def test_view_filters_before_sampling_and_aggregates_top_hosts():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)
    for index in range(30):
        crawler._store({"kind": "document", "value": f"https://lab.invalid/d{index}.pdf"},
                       "https://lab.invalid/docs")
    for index in range(3):
        crawler._store({"kind": "email", "value": f"user{index}@lab.invalid"},
                       "https://lab.invalid/team")

    sample = crawler.view(limit=5)
    assert sample["matched"] == 33 and sample["truncated"] is True
    assert [row["kind"] for row in sample["records"]] == ["document"] * 5

    emails = crawler.view(kind="email", limit=5)
    assert emails["matched"] == 3 and emails["truncated"] is False
    assert [row["kind"] for row in emails["records"]] == ["email"] * 3
    assert crawler.view(kind="email", limit=1)["truncated"] is True

    hosts = crawler.view()["top_hosts"]
    assert hosts[0]["host"] == "lab.invalid" and hosts[0]["count"] == 33
    assert hosts[0]["kinds"] == ["document", "email"]


def test_crawler_admits_before_fetching_and_shares_the_request_gate():
    admitted = []

    async def admit(host):
        admitted.append(host)
        return True

    async def fetch(_url):
        return 200, "text/html", "<p>ops@lab.invalid</p>"

    async def scenario():
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, admit=admit, workers=1)
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        for _ in range(200):
            if crawler.stats["pages"] >= 1:
                break
            await asyncio.sleep(0.01)
        view = await crawler.stop()
        return view

    view = asyncio.run(scenario())
    assert admitted == ["lab.invalid"]
    assert view["records_total"] == 1


def test_stop_keeps_auto_feed_and_restart_gets_a_fresh_run_timer():
    async def fetch(_url):
        return 200, "text/html", "<p>ops@lab.invalid</p>"

    class Job:
        target = "https://lab.invalid/next"
        observed = set()
        id = "job-next"

    async def scenario():
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, workers=1)
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        for _ in range(200):
            if crawler.stats["pages"] >= 1:
                break
            await asyncio.sleep(0.01)
        await crawler.stop(keep_auto=True)
        assert crawler.auto is True and crawler.state == "stopped"

        # An old timestamp must not carry into the next auto-fed run.
        crawler.stats["started_at"] = time.time() - 120
        assert crawler.feed_job(Job(), include_observed=False) == 1
        started_at = crawler.stats["started_at"]
        for _ in range(200):
            if crawler.stats["pages"] >= 2:
                break
            await asyncio.sleep(0.01)
        view = await crawler.stop()
        return view, started_at

    view, started_at = asyncio.run(scenario())
    assert view["pages"] >= 2
    assert started_at > time.time() - 5


def test_crawler_defaults_are_unlimited_and_feed_all_observed_values():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: (404, "text/html", ""))
    assert crawler.max_pages == 0 and crawler.per_host_pages == 0
    assert crawler.max_hosts == 0 and crawler.max_seconds == 0
    limits = crawler.view()["limits"]
    assert limits["max_pages"] == limits["per_host_pages"] == 0
    assert limits["max_hosts"] == limits["max_seconds"] == limits["max_records"] == 0

    class Job:
        target = "https://lab.invalid/"
        observed = {f"https://lab.invalid/page-{index}" for index in range(5105)}
        id = "job-unlimited"

    async def scenario():
        added = crawler.feed_job(Job())
        await crawler.stop()
        return added

    assert asyncio.run(scenario()) == 5106


def test_clear_resets_the_run_timer():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)
    crawler.stats["started_at"] = 123.0
    crawler.clear()
    assert crawler.stats["started_at"] is None


def test_feed_job_can_queue_only_the_target_at_recon_start():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)

    class Job:
        target = "https://lab.invalid/"
        observed = {"https://lab.invalid/team", "https://evil.invalid/x"}
        id = "job-fixture"

    async def scenario():
        crawler.start()
        assert crawler.feed_job(Job(), include_observed=False) == 1
        assert list(crawler.queue) == ["https://lab.invalid/"]
        await crawler.stop()

    asyncio.run(scenario())


def test_crawler_feed_only_when_automatic_mode_is_enabled():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)

    class Job:
        target = "https://lab.invalid/"
        observed = {"https://lab.invalid/team", "https://evil.invalid/x"}
        id = "job-fixture"

    async def scenario():
        await crawler.stop()
        assert crawler.feed_job(Job()) == 0
        crawler.start()
        assert crawler.feed_job(Job()) >= 1
        await crawler.stop()

    asyncio.run(scenario())


def test_feed_job_skips_strict_rotation_jobs_so_the_crawler_makes_no_direct_requests():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)

    class Job:
        target = "https://lab.invalid/"
        observed = {"https://lab.invalid/team"}
        id = "job-rotated"
        options = {"rotate_ip": True}

    class DirectJob(Job):
        options = {}

    async def scenario():
        crawler.start()
        assert crawler.feed_job(Job()) == 0
        assert list(crawler.queue) == []
        assert crawler.feed_job(DirectJob()) == 2
        await crawler.stop()

    asyncio.run(scenario())


def test_feed_job_skips_bridge_jobs_so_bridge_meters_stay_isolated():
    crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=lambda _url: None)
    assert BRIDGE_FEED_TOOLS == {"js-analyze", "framework-playbooks", "git-dumper",
                                 "githack", "deep-crawler", "ws-fuzz"}

    for tool in sorted(BRIDGE_FEED_TOOLS):
        class Job:
            target = "https://lab.invalid/"
            observed = {"https://lab.invalid/team"}
            id = "job-" + tool

        Job.tool = tool
        assert crawler.feed_job(Job()) == 0, tool
    assert not crawler.queue and crawler.stats["queued_total"] == 0
    assert crawler.state == "idle"

    class ReconJob:
        tool = "httpx"
        target = "https://lab.invalid/"
        observed = {"https://lab.invalid/team"}
        id = "job-httpx"

    assert crawler.feed_job(ReconJob()) == 2
    assert "https://lab.invalid/" in crawler.queue


def test_repeated_path_loops_are_not_queued_or_followed():
    assert page_key("https://lab.invalid/team") is not None
    assert page_key("https://lab.invalid/work/work/job/login.php") is None
    assert page_key("https://lab.invalid/a/b/a/b/c") is None
    crawler = OsintCrawler(Scope(["lab.invalid", "*.lab.invalid"]), fetch=lambda _url: None)
    assert not crawler.add_target("https://mail.lab.invalid/work/work/job/login.php")
    assert crawler.add_target("https://mail.lab.invalid/work/job/login.php")
    assert len(crawler.queue) == 1


def test_max_pages_stops_workers_instead_of_sleeping_forever():
    async def fetch(_url):
        return 200, "text/html", "<p>ok</p>"

    async def scenario():
        events = []
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, workers=1,
                               max_pages=1,
                               event=lambda kind, **data: events.append((kind, data)))
        for path in ("/", "/two", "/three"):
            assert crawler.add_target("https://lab.invalid" + path)
        crawler.start()
        for _ in range(200):
            if crawler.state == "stopped":
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0)
        return crawler.view(), events

    view, events = asyncio.run(scenario())
    assert view["state"] == "stopped" and view["pages"] == 1
    assert view["auto"] is False and view["queued"] == 2
    assert any(kind == "osint_limit" and data.get("reason") == "page limit reached"
               for kind, data in events)


def test_drain_finishes_queued_pages_before_stopping_and_keeps_auto():
    pages = {
        "/": '<a href="/two">two</a>',
        "/two": '<a href="/three">three</a>',
        "/three": "done",
    }
    fetched = []

    async def fetch(url):
        fetched.append(url)
        from urllib.parse import urlsplit

        return 200, "text/html", pages.get(urlsplit(url).path, "ok")

    async def scenario():
        events = []
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, workers=1,
                               event=lambda kind, **data: events.append((kind, data)))
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        crawler.drain(keep_auto=True)
        for _ in range(500):
            if crawler.state == "stopped":
                break
            await asyncio.sleep(0.01)
        await asyncio.sleep(0)
        return crawler.view(), fetched, events

    view, fetched, events = asyncio.run(scenario())
    assert view["state"] == "stopped" and view["auto"] is True
    assert view["pages"] == 3 and view["queued"] == 0
    assert any(url.endswith("/") or url.endswith("/two") or url.endswith("/three")
               for url in fetched)
    assert any(url.endswith("/two") for url in fetched)
    assert any(url.endswith("/three") for url in fetched)
    assert any(kind == "osint_stopped" and data.get("reason") == "queue drained"
               for kind, data in events)


def test_crawler_becomes_idle_after_queue_drains_and_restarts_cleanly():
    async def fetch(url):
        path = urlsplit(url).path
        body = '<a href="/next">next</a><p>ops@lab.invalid</p>' if path == "/" else "done"
        return 200, "text/html", body

    async def scenario():
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=fetch, workers=2)
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        for _ in range(300):
            if crawler.state == "idle":
                break
            await asyncio.sleep(0.01)
        first = crawler.view()
        assert first["state"] == "idle" and first["queued"] == 0
        assert first["running"] is False
        assert crawler.add_target("https://lab.invalid/after")
        crawler.start()
        for _ in range(300):
            if crawler.state == "idle" and crawler.stats["pages"] >= 2:
                break
            await asyncio.sleep(0.01)
        second = crawler.view()
        await crawler.stop()
        return first, second

    first, second = asyncio.run(scenario())
    assert first["pages"] >= 2
    assert second["state"] == "idle" and second["pages"] >= 2


def test_crawler_has_finite_timeout_even_when_zero_is_passed():
    async def slow_fetch(_url):
        await asyncio.sleep(10)
        return 200, "text/html", "never"

    async def scenario():
        crawler = OsintCrawler(Scope(["lab.invalid"]), fetch=slow_fetch,
                               workers=1, request_timeout=0)
        assert crawler.request_timeout == 15.0
        crawler.request_timeout = 0.05
        assert crawler.add_target("https://lab.invalid/")
        crawler.start()
        for _ in range(300):
            if crawler.state == "idle":
                break
            await asyncio.sleep(0.01)
        view = await crawler.stop()
        return view

    view = asyncio.run(scenario())
    assert view["state"] == "stopped"
    assert view["errors"] >= 1 and view["pages"] == 0
