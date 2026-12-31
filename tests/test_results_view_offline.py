"""Offline viewer, exporters, sidecars and explicit prune checks (no daemon)."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import hashlib
import http.client
import io
import json
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from browser_support import browser_available

from warden import cli
from warden import results_view
from warden.core import Controller, Job, Scope
from warden.store.model import SCHEMA, TOOL_COVERAGE_SCHEMA


def _make_archive(path: Path) -> Path:
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA + TOOL_COVERAGE_SCHEMA + ";")
    connection.execute("INSERT INTO targets VALUES('lab.test')")
    connection.execute("INSERT INTO targets VALUES('*.lab.test')")
    jobs = [
        ("job1", "httpx", "https://lab.test", "unauth", "succeeded", 1700000000.0,
         1700000010.0, 1700000010.0, 0, 10, 3, 2, 1, 0, 0.5, "", "", ""),
        ("job2", "js-analyze", "https://lab.test/", "unauth", "failed", 1700000020.0,
         1700000030.0, 1700000030.0, 1, 5, 1, 0, 1, 0, 0.2, "failed", "tool_error", "retry"),
    ]
    connection.executemany(
        "INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", jobs)
    connection.execute(
        "INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?)",
        ("run1", "succeeded", 1700000000.0, 1700000040.0, "deep-recon-2026",
         "https://lab.test", 5, json.dumps({"done": 2}),
         json.dumps({"probe": {"job": "job1"}, "triage": {"jobs": ["job2"]}})))
    candidates = [
        ("job1", "httpx", "unauth", "asset", "lab.test", "lab.test", "[]", 0, None, "{}"),
        ("job1", "ffuf", "unauth", "endpoint", "https://lab.test/api/users?id=1",
         "https://lab.test/api/users?id=1", json.dumps(["SSWLR"]), 0, None, "{}"),
        ("job1", "nuclei", "unauth", "finding_candidate", "https://lab.test/.env",
         "https://lab.test/.env", "[]", 1, "HTTP 200", "{}"),
        ("job2", "js-analyze", "unauth", "endpoint", "https://lab.test/static/app.js",
         "https://lab.test/static/app.js", "[]", 0, None, "{}"),
    ]
    connection.executemany("INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?,?,?)", candidates)
    connection.executemany("INSERT INTO endpoints VALUES(?)", [
        ("https://lab.test/api/users?id=1",), ("https://lab.test/static/app.js",)])
    connection.executemany("INSERT INTO assets VALUES(?)", [("lab.test",), ("www.lab.test",)])
    connection.commit()
    connection.close()
    return path


def _make_js_report(root: Path) -> Path:
    report_dir = root / "js-analysis" / "lab.test" / "abc123"
    artifacts = report_dir / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "app.js").write_text("var raw=true;\n", encoding="utf-8")
    (artifacts / "app.beautified.js").write_text("function beautiful() { return true; }\n",
                                                 encoding="utf-8")
    (artifacts / "source.js").write_text("// source map original\nexport const source = 1;\n",
                                         encoding="utf-8")
    report = {
        "schema": 1, "tool": "js-analyze", "generated_at": "2026-12-19T10:00:00Z",
        "target": "https://lab.test/", "capture": {"mode": "browser"},
        "counts": {"assets": 3, "endpoints": 1, "secrets_known_regex": 1,
                   "secrets_high_entropy": 0, "routes": 1},
        "frameworks": [{"name": "Next.js", "evidence": ["__NEXT_DATA__"]}],
        "libraries": [], "endpoints": [{"url": "https://lab.test/api/v1"}],
        "secrets": [{"kind": "aws_access_key_id"}],
        "assets": [
            {"url": "https://lab.test/app.js", "kind": "script",
             "stored_as": "artifacts/app.js", "beautified_as": "artifacts/app.beautified.js"},
            {"url": "https://lab.test/app.js", "kind": "sourcemap_source",
             "original_source": "src/app.js", "stored_as": "artifacts/source.js"},
        ],
    }
    (report_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    other_dir = root / "js-analysis" / "other.test" / "zzz"
    other_dir.mkdir(parents=True)
    (other_dir / "report.json").write_text(json.dumps({
        "target": "https://other.test/", "assets": [], "endpoints": [], "secrets": [],
        "counts": {}}, indent=2), encoding="utf-8")
    return root


def test_offline_sidecars_exports_and_read_only_access(tmp_path):
    archive = _make_archive(tmp_path / "warden-test.sqlite")
    root = _make_js_report(tmp_path / "root")
    before = hashlib.sha256(archive.read_bytes()).hexdigest()

    result = results_view.write_archive_sidecars(archive, data_root=root)
    manifest_path = archive.with_name("warden-test.manifest.json")
    report_path = archive.with_name("warden-test.report.html")
    assert Path(result["manifest"]) == manifest_path and Path(result["report"]) == report_path
    assert manifest_path.is_file() and report_path.is_file()
    assert (tmp_path / "manifest.json").is_file() and (tmp_path / "report.html").is_file()
    manifest = json.loads(manifest_path.read_text())
    assert manifest["readonly"] is True and manifest["archive"]["file"] == archive.name
    assert manifest["counts"]["jobs"] == 2 and manifest["counts"]["candidates"] == 4
    assert manifest["counts"]["findings"] == 1
    assert [row["target"] for row in manifest["js_reports"]] == ["https://lab.test/"]
    static_html = report_path.read_text()
    assert "Warden offline results viewer" in static_html
    assert "window.__WARDEN_STATIC_DATA__" in static_html
    assert "app.beautified.js" in static_html and "source map original" in static_html
    for label in ("Jobs", "Candidates", "Endpoints", "Findings", "Runs", "JS reports"):
        assert label in static_html

    # Read-only connection refuses writes and the file is untouched.
    with results_view.open_archive_ro(archive) as connection:
        with pytest.raises(sqlite3.Error):
            connection.execute("INSERT INTO targets VALUES('evil.test')")
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == before

    # Export parity on every requested format and filtered slice.
    outputs = {}
    for fmt in ("html", "markdown", "csv", "sarif", "ndjson"):
        destination = tmp_path / f"out.{fmt}"
        info = results_view.export_archive(archive, destination, fmt)
        assert info["candidates"] == 4 and destination.is_file()
        outputs[fmt] = destination
    rows = [json.loads(line) for line in outputs["ndjson"].read_text().splitlines()]
    assert len(rows) == 4 and {row["kind"] for row in rows} == {
        "asset", "endpoint", "finding_candidate"}
    assert rows[0]["verified"] is False and rows[2]["verified"] is True
    with outputs["csv"].open() as handle:
        csv_rows = list(csv.DictReader(handle))
    assert len(csv_rows) == 4 and csv_rows[0]["verified"] == "false"
    markdown = outputs["markdown"].read_text()
    assert "Warden candidate export" in markdown and "lab.test/.env" in markdown
    sarif = json.loads(outputs["sarif"].read_text())
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 4
    assert all(row["level"] == "note" for row in sarif["runs"][0]["results"])
    html_export = outputs["html"].read_text()
    assert html_export.startswith("<!doctype html>") and "<script" not in html_export
    assert "manual verification" in html_export

    filtered = results_view.export_archive(
        archive, tmp_path / "params.ndjson", "ndjson", params_only=True, job="job1")
    assert filtered["candidates"] == 1
    assert json.loads((tmp_path / "params.ndjson").read_text())["value"] == (
        "https://lab.test/api/users?id=1")
    by_run = results_view.export_archive(
        archive, tmp_path / "run.ndjson", "ndjson", run="run1")
    assert by_run["candidates"] == 4
    with pytest.raises(ValueError, match="already exists"):
        results_view.export_archive(archive, tmp_path / "run.ndjson", "ndjson")
    with pytest.raises(ValueError, match="unknown candidate job"):
        results_view.export_archive(archive, tmp_path / "bad.ndjson", "ndjson", job="missing")
    assert not (tmp_path / "bad.ndjson").exists()


def test_offline_exports_match_live_controller_filtered_exports(tmp_path):
    controller = Controller(Scope(["lab.test"]), True, native_mode=True)
    for identity in ("job1", "job2"):
        controller.jobs[identity] = Job(identity, "katana", "https://lab.test", [])
    values = [
        ("job1", "asset", "lab.test"),
        ("job1", "endpoint", "https://lab.test/plain"),
        ("job1", "endpoint", "https://lab.test/search?q=one"),
        ("job1", "finding_candidate", "https://lab.test/hit?q=one"),
        ("job2", "endpoint", "https://lab.test/other?q=two"),
    ]
    for job_id, kind, value in values:
        controller.candidates.append({
            "job": job_id, "tool": "katana", "profile": "unauth", "kind": kind,
            "value": value, "raw": value, "verified": kind == "finding_candidate",
            "evidence": {}, "anomalies": []})
    archive = tmp_path / "snapshot.sqlite"
    try:
        controller.save(str(archive))
        for fmt in ("ndjson", "csv", "markdown", "sarif", "html"):
            live = tmp_path / f"live.{fmt}"
            offline = tmp_path / f"offline.{fmt}"
            live_result = controller.export(str(live), fmt, params_only=True, job="job1")
            offline_result = results_view.export_archive(
                archive, offline, fmt, params_only=True, job="job1")
            assert live_result["candidates"] == offline_result["candidates"] == 2
            if fmt == "ndjson":
                live_rows = [json.loads(line) for line in live.read_text().splitlines()]
                offline_rows = [json.loads(line) for line in offline.read_text().splitlines()]
                assert live_rows == offline_rows
            elif fmt == "csv":
                with live.open() as left, offline.open() as right:
                    assert list(csv.DictReader(left)) == list(csv.DictReader(right))
            elif fmt == "markdown":
                assert live.read_text() == offline.read_text()
            elif fmt == "sarif":
                live_doc = json.loads(live.read_text())
                offline_doc = json.loads(offline.read_text())
                assert live_doc["runs"][0]["results"] == offline_doc["runs"][0]["results"]
            elif fmt == "html":
                assert "/plain" not in offline.read_text()
                assert "/search?q=one" in offline.read_text()
                assert "/hit?q=one" in offline.read_text()
    finally:
        asyncio.run(controller.close())


def test_offline_server_serves_full_screen_and_artifacts_read_only(tmp_path):
    archive = _make_archive(tmp_path / "warden-server.sqlite")
    root = _make_js_report(tmp_path / "root")
    before = hashlib.sha256(archive.read_bytes()).hexdigest()
    viewer = results_view.OfflineViewer(archive, data_root=root)
    url = viewer.start()
    base = url.split("/?token=")[0]
    token = viewer.token
    thread = threading.Thread(target=viewer.httpd.serve_forever, daemon=True)
    thread.start()

    def get(path, use_token=True):
        separator = "&" if "?" in path else "?"
        full = base + path + ((separator + "token=" + token) if use_token else "")
        with urllib.request.urlopen(full, timeout=5) as response:
            return response.status, response.read().decode("utf-8")

    try:
        with pytest.raises(urllib.error.HTTPError) as error:
            get("/api/offline/summary", use_token=False)
        assert error.value.code == 403

        def raw_host_status(host, method="GET"):
            connection = http.client.HTTPConnection("127.0.0.1", viewer.port, timeout=5)
            try:
                connection.putrequest(method, "/api/offline/summary?token=" + token,
                                      skip_host=True)
                connection.putheader("Host", host)
                if method != "GET":
                    connection.putheader("Content-Length", "0")
                connection.endheaders()
                response = connection.getresponse()
                body = response.read()
                return response.status, body
            finally:
                connection.close()

        # Strict Host allowlisting accepts loopback and rejects unlisted names,
        # rewritten ports and malformed Host headers before authentication.
        status, _ = raw_host_status("attacker.invalid")
        assert status == 403
        status, _ = raw_host_status("127.0.0.1:1")
        assert status == 403
        status, _ = raw_host_status(f"127.0.0.1:{viewer.port}")
        assert status == 200
        status, _ = raw_host_status("127.0.0.1")
        assert status == 200
        status, body = raw_host_status(f"127.0.0.1:{viewer.port}", method="POST")
        assert status == 405 and b"read-only" in body
        status, _ = raw_host_status(f"localhost:{viewer.port}")
        assert status == 200
        status, _ = raw_host_status(f"[::1]:{viewer.port}")
        assert status == 200
        status, body = raw_host_status("user@127.0.0.1")
        assert status == 403 and b"invalid Host" in body
        status, body = raw_host_status("attacker.invalid", method="POST")
        assert status == 403 and b"invalid Host" in body

        status, page = get("/")
        assert status == 200 and "JS reports" in page and "Candidates" in page
        assert token in page
        _, summary = get("/api/offline/summary")
        summary = json.loads(summary)
        assert summary["readonly"] is True
        assert summary["counts"]["jobs"] == 2 and summary["counts"]["candidates"] == 4
        assert [row["id"] for row in summary["js_reports"]] == [
            "js-analysis/lab.test/abc123/report.json"]
        for table in ("jobs", "candidates", "endpoints", "findings", "runs"):
            _, body = get(f"/api/offline/rows?table={table}&limit=50")
            assert "rows" in json.loads(body)
        _, body = get("/api/offline/rows?table=jobs&state=failed")
        assert [row["id"] for row in json.loads(body)["rows"]] == ["job2"]
        _, body = get("/api/offline/rows?table=candidates&q=users")
        assert len(json.loads(body)["rows"]) == 1
        _, body = get("/api/offline/rows?table=findings")
        assert json.loads(body)["rows"][0]["value"] == "https://lab.test/.env"
        report_id = "js-analysis/lab.test/abc123/report.json"
        _, body = get("/api/offline/js-report?id=" + urllib.parse.quote(report_id))
        detail = json.loads(body)
        assert detail["report"]["counts"]["assets"] == 3
        assert any(row["path"] == "artifacts/app.beautified.js" for row in detail["files"])
        _, artifact = get("/api/offline/artifact?id=" + urllib.parse.quote(report_id)
                          + "&file=artifacts/app.beautified.js")
        assert "function beautiful" in json.loads(artifact)["content"]
        _, artifact = get("/api/offline/artifact?id=" + urllib.parse.quote(report_id)
                          + "&file=artifacts/source.js")
        assert "source map original" in json.loads(artifact)["content"]
        with pytest.raises(urllib.error.HTTPError) as error:
            get("/api/offline/artifact?id=" + urllib.parse.quote(report_id)
                + "&file=../secret.txt")
        assert error.value.code == 400
        request = urllib.request.Request(base + "/api/offline/rows?table=jobs&token=" + token,
                                         data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=5)
        assert error.value.code == 405
    finally:
        viewer.httpd.shutdown()
        viewer.close()
        thread.join(timeout=3)

    assert hashlib.sha256(archive.read_bytes()).hexdigest() == before


def test_prune_is_explicit_dry_run_safe_and_keeps_current(tmp_path):
    root = tmp_path / "results"
    root.mkdir()
    archives = []
    for index in range(4):
        archive = _make_archive(root / f"warden-{index}.sqlite")
        archive.with_name(f"{archive.stem}.manifest.json").write_text("{}")
        archive.with_name(f"{archive.stem}.report.html").write_text("<html></html>")
        archives.append(archive)
    current = _make_archive(root / "current.sqlite")
    for index, archive in enumerate(archives + [current]):
        stamp = 1700000000 + index * 100
        os_utime = (stamp, stamp)
        import os

        os.utime(archive, os_utime)
    dry = results_view.prune_archives(root, keep=2, dry_run=True)
    assert dry["dry_run"] is True and dry["freed_bytes"] > 0
    assert all((root / row).exists() for row in dry["deleted"])
    real = results_view.prune_archives(root, keep=2, dry_run=False)
    assert sorted(real["kept"]) == ["current.sqlite", "warden-3.sqlite"]
    assert sorted(path.name for path in root.glob("*.sqlite")) == [
        "current.sqlite", "warden-3.sqlite"]
    assert not (root / "warden-0.manifest.json").exists()
    assert not (root / "warden-1.report.html").exists()
    with pytest.raises(ValueError):
        results_view.prune_archives(root, keep=0)


def test_cli_offline_export_report_and_web_offline_parser(tmp_path, monkeypatch):
    archive = _make_archive(tmp_path / "cli.sqlite")
    output = tmp_path / "cli.ndjson"
    monkeypatch.setattr(sys, "argv", [
        "warden", "results", "export", "--archive", str(archive),
        "--format", "ndjson", "--output", str(output)])
    cli.main()
    assert output.is_file() and len(output.read_text().splitlines()) == 4

    args = cli.parser().parse_args(["web", "--offline", "--archive", str(archive),
                                    "--port", "0"])
    assert args.offline is True and args.archive == str(archive)
    args = cli.parser().parse_args(["results", "view", "--archive", str(archive)])
    assert args.results_cmd == "view" and args.host == "127.0.0.1"
    args = cli.parser().parse_args(["results", "prune", "--keep", "3", "--dry-run"])
    assert args.keep == 3 and args.dry_run is True


@pytest.mark.skipif(not browser_available(), reason="Playwright and Chromium are required")
def test_offline_viewer_and_static_report_in_headless_browser(tmp_path):
    archive = _make_archive(tmp_path / "browser.sqlite")
    root = _make_js_report(tmp_path / "root")
    viewer = results_view.OfflineViewer(archive, data_root=root)
    url = viewer.start()
    thread = threading.Thread(target=viewer.httpd.serve_forever, daemon=True)
    thread.start()
    sidecars = results_view.write_archive_sidecars(archive, data_root=root)
    static_report = Path(sidecars["report"])
    from playwright.sync_api import sync_playwright

    errors: list[str] = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))

            def wait_until(predicate, message, timeout=8):
                deadline = time.time() + timeout
                while time.time() < deadline:
                    if predicate():
                        return
                    page.wait_for_timeout(100)
                raise AssertionError(message)

            page.goto(url, wait_until="networkidle")
            page.wait_for_selector("#cards .card")
            assert "browser.sqlite" in page.locator("#archiveMeta").inner_text()
            wait_until(lambda: page.locator("#tableWrap tbody tr").count() == 2,
                       "jobs table did not load two rows")
            assert "job1" in page.locator("#tableWrap").inner_text()
            page.click('#tabs button[data-tab="candidates"]')
            wait_until(lambda: page.locator("#tableWrap tbody tr").count() == 4,
                       "candidates table did not load four rows")
            assert "lab.test/.env" in page.locator("#tableWrap").inner_text()
            page.fill("#q", "users")
            page.click("#searchBtn")
            wait_until(lambda: page.locator("#tableWrap tbody tr").count() == 1,
                       "candidate search did not filter to one row")
            assert "api/users" in page.locator("#tableWrap").inner_text()
            page.click('#tabs button[data-tab="jsreports"]')
            page.wait_for_selector("#jsWrap:not(.hidden)")
            page.wait_for_selector("#jsFiles button")
            assert "lab.test" in page.locator("#jsSummary").inner_text()
            page.click('#jsFiles button[data-file="artifacts/app.beautified.js"]')
            wait_until(lambda: "function beautiful" in (
                page.locator("#jsContent").text_content() or ""),
                "beautified JS artifact did not render")
            assert page.locator("#status").inner_text() == ""
            assert errors == []

            page.goto(static_report.as_uri(), wait_until="networkidle")
            page.wait_for_selector("#cards .card")
            wait_until(lambda: page.locator("#tableWrap tbody tr").count() == 2,
                       "static jobs table did not load two rows")
            page.click('#tabs button[data-tab="candidates"]')
            wait_until(lambda: page.locator("#tableWrap tbody tr").count() == 4,
                       "static candidates table did not load four rows")
            assert "lab.test/.env" in page.locator("#tableWrap").inner_text()
            page.click('#tabs button[data-tab="jsreports"]')
            page.wait_for_selector("#jsFiles button")
            page.click('#jsFiles button[data-file="artifacts/app.beautified.js"]')
            wait_until(lambda: "function beautiful" in (
                page.locator("#jsContent").text_content() or ""),
                "static JS artifact did not render")
            assert errors == []
            browser.close()
    finally:
        viewer.httpd.shutdown()
        viewer.close()
        thread.join(timeout=3)


def test_offline_viewer_auth_file_is_private_and_removed(tmp_path, monkeypatch, capsys):
    archive = _make_archive(tmp_path / "private.sqlite")
    viewer = results_view.OfflineViewer(archive)
    auth_file = tmp_path / "web.url"
    assert viewer.auth_file == auth_file
    url = viewer.start()
    try:
        assert auth_file.read_text().strip() == url == viewer.url
        assert viewer.token in url and url.startswith(viewer.base_url)
        assert auth_file.stat().st_mode & 0o777 == 0o600
    finally:
        viewer.close()
    assert not auth_file.exists()

    class FakeServer:
        def serve_forever(self):
            pass

        def server_close(self):
            pass

    auth = tmp_path / "view.url"
    opened = []

    class FakeViewer:
        def __init__(self, *_args, **_kwargs):
            self.base_url = "http://127.0.0.1:1234/"
            self.url = "http://127.0.0.1:1234/?token=SECRET"
            self.auth_file = auth
            self.httpd = FakeServer()

        def start(self):
            return self.url

        def close(self):
            pass

    monkeypatch.setattr(results_view, "OfflineViewer", FakeViewer)
    monkeypatch.setattr(results_view.webbrowser, "open", lambda url: opened.append(url))
    results_view.serve_archive(archive, open_browser=True, auth_file=auth)
    captured = capsys.readouterr()
    assert captured.out.strip() == "http://127.0.0.1:1234/"
    assert "SECRET" not in captured.out and "SECRET" not in captured.err
    assert str(auth) in captured.err
    assert opened == ["http://127.0.0.1:1234/?token=SECRET"]
