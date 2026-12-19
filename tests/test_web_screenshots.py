"""Screenshot groups API and browser gallery checks with real PNG files."""

from __future__ import annotations

import asyncio
import http.client
import importlib.util
import json
import threading
import time
import urllib.parse
from unittest.mock import patch

import pytest

from warden import environment, screenshots
from warden.core import Controller, Scope
from warden.daemon import serve
from warden.web import Dashboard

JOB_A, FILE_A = "aaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb.png"
JOB_B, FILE_B = "cccccccccccc", "dddddddddddddddddddd.png"
JOB_C, FILE_C = "eeeeeeeeeeee", "ffffffffffffffffffff.png"


def _screenshot_fixture(tmp_path, monkeypatch):
    root = tmp_path / "data"
    monkeypatch.setattr(environment, "data_root", lambda: root)
    red = bytes((255, 0, 0))
    blue = bytes((0, 0, 255))
    files = {
        f"{JOB_A}/{FILE_A}": screenshots.encode_png_rgb(2, 2, red * 4),
        f"{JOB_B}/{FILE_B}": screenshots.encode_png_rgb(2, 2, blue * 4),
        f"{JOB_C}/{FILE_C}": screenshots.encode_png_rgb(2, 2, red * 4),
    }
    for relative, data in files.items():
        path = root / "screenshots" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    rows = [
        {"job": JOB_A, "tool": "httpx", "profile": "unauth", "kind": "endpoint",
         "value": "https://lab.test/?a=1", "raw": "https://lab.test/?a=1",
         "anomalies": [], "verified": False, "proof": None, "evidence": {},
         "screenshot": f"{JOB_A}/{FILE_A}"},
        {"job": JOB_B, "tool": "httpx", "profile": "unauth", "kind": "endpoint",
         "value": "https://lab.test/?b=2", "raw": "https://lab.test/?b=2",
         "anomalies": [], "verified": False, "proof": None, "evidence": {},
         "screenshot": f"{JOB_B}/{FILE_B}"},
        {"job": JOB_C, "tool": "httpx", "profile": "unauth", "kind": "endpoint",
         "value": "https://lab.test/other", "raw": "https://lab.test/other",
         "anomalies": [], "verified": False, "proof": None, "evidence": {},
         "screenshot": f"{JOB_C}/{FILE_C}"},
    ]
    return root, rows, files


def _http_get(dashboard, path, *, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", dashboard.port, timeout=15)
    headers = {"X-Warden-Token": token} if token else {}
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    body = response.read()
    response_headers = {key: value for key, value in response.getheaders()}
    connection.close()
    return response.status, response_headers, body


def test_api_screenshots_groups_real_screenshot_files(tmp_path, monkeypatch):
    _root, rows, files = _screenshot_fixture(tmp_path, monkeypatch)
    dashboard = Dashboard(tmp_path / "missing.sock")
    calls = []

    def fake_fetch(payload, timeout=90, **kwargs):
        calls.append(payload)
        assert payload["cmd"] == "candidates" and payload["kind"] == "endpoint"
        return {"ok": True, "result": {"rows": rows, "total": len(rows),
                                       "offset": 0, "limit": 200, "has_more": False}}

    dashboard.fetch = fake_fetch
    dashboard.start()
    try:
        status, _headers, body = _http_get(dashboard, "/api/screenshots",
                                           token=dashboard.token)
        assert status == 200, body
        data = json.loads(body)
        assert data["group_count"] == 2 and data["capture_count"] == 3
        assert data["changed_groups"] == 1
        main = next(group for group in data["groups"]
                    if group["page"] == "https://lab.test/")
        assert main["unique_images"] == 2 and main["latest_changed"] is True
        assert len(main["captures"]) == 2
        assert main["latest"]["screenshot"] == f"{JOB_B}/{FILE_B}"
        assert main["latest"]["available"] is True
        assert main["diff"]["comparable"] is True
        assert main["diff"]["changed_pixels"] == 4
        assert main["diff"]["bbox"] == [0, 0, 1, 1]
        other = next(group for group in data["groups"]
                     if group["page"] == "https://lab.test/other")
        assert other["unique_images"] == 1 and other["latest_changed"] is False
        assert "diff" not in other
        assert calls == [{"cmd": "candidates", "offset": 0, "limit": 200,
                          "kind": "endpoint"}]

        status, headers, image = _http_get(
            dashboard, "/api/screenshot?path=" + urllib.parse.quote(f"{JOB_A}/{FILE_A}"),
            token=dashboard.token)
        assert status == 200, image
        assert headers.get("Content-Type") == "image/png"
        assert image == files[f"{JOB_A}/{FILE_A}"]
        status, _headers, denied = _http_get(dashboard, "/api/screenshots")
        assert status == 401 and b"token" in denied
    finally:
        dashboard.stop()


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None,
                    reason="Playwright is not installed")
def test_screenshot_groups_gallery_in_headless_browser(tmp_path, monkeypatch):
    _root, rows, _files = _screenshot_fixture(tmp_path, monkeypatch)
    controller = Controller(Scope(["lab.test"]), True)
    for row in rows:
        controller.candidates.append(dict(row))
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.test\n")
    socket = tmp_path / "daemon.sock"
    loop = asyncio.new_event_loop()
    holder = {}

    def run_daemon():
        asyncio.set_event_loop(loop)
        async def runner():
            with patch("warden.daemon.Controller", return_value=controller):
                task = asyncio.create_task(serve(socket, scope, True, 2, 5))
                holder["task"] = task
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        loop.run_until_complete(runner())

    thread = threading.Thread(target=run_daemon, daemon=True)
    thread.start()
    for _ in range(400):
        if socket.exists():
            break
        time.sleep(0.02)
    assert socket.exists(), "daemon socket did not start"
    dashboard = Dashboard(socket)
    dashboard.start()
    from playwright.sync_api import sync_playwright

    errors: list[str] = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            page.on("pageerror", lambda error: errors.append(str(error)))

            def wait_until(predicate, message, timeout=10):
                deadline = time.time() + timeout
                while time.time() < deadline:
                    if predicate():
                        return
                    page.wait_for_timeout(100)
                raise AssertionError(message)

            page.goto(dashboard.url, wait_until="networkidle")
            page.click('button[data-nav="screenshots"]')
            wait_until(lambda: page.locator("#gallery figure").count() == 2,
                       "screenshot gallery did not render two groups")
            wait_until(lambda: "page group(s)" in page.locator("#gallery-note").inner_text(),
                       "grouped gallery note did not render")
            note = page.locator("#gallery-note").inner_text()
            assert "2 page group(s)" in note
            assert "3 capture(s)" in note
            assert "1 changed" in note
            captions = page.locator("#gallery figcaption").all_text_contents()
            assert any("https://lab.test/ " in caption and "2 capture(s)" in caption
                       and "CHANGED" in caption for caption in captions), captions
            assert any("https://lab.test/other" in caption and "1 capture(s)" in caption
                       and "CHANGED" not in caption for caption in captions), captions
            images = page.locator("#gallery img")
            assert images.count() == 2
            for index in range(images.count()):
                source = images.nth(index).get_attribute("src")
                assert source
                parsed = urllib.parse.urlsplit(source)
                assert parsed.path == "/api/screenshot"
                assert parsed.query.startswith("path=")
                target = (source if source.startswith("http") else
                          f"http://127.0.0.1:{dashboard.port}{source}")
                response = page.context.request.get(target)
                assert response.status == 200, source
                assert response.body().startswith(screenshots.PNG_SIGNATURE)
            assert errors == []
            browser.close()
    finally:
        dashboard.stop()
        loop.call_soon_threadsafe(holder["task"].cancel)
        thread.join(timeout=5)
        loop.close()
        asyncio.run(controller.close())
