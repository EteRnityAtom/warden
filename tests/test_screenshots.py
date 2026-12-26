"""Dependency-free screenshot visual diffing, grouping and monitor metadata."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import struct
import sys
import zlib
from pathlib import Path
from unittest.mock import patch

import pytest

from warden import cli, screenshots
from warden.core import Controller, Job, Scope


def test_png_roundtrip_pixel_diff_bbox_and_digest_fallback(tmp_path):
    red, blue = bytes((255, 0, 0)), bytes((0, 0, 255))
    first = screenshots.encode_png_rgb(2, 2, red * 4)
    second = screenshots.encode_png_rgb(2, 2, red + blue + red * 2)
    decoded = screenshots.decode_png(first)
    assert (decoded["width"], decoded["height"], decoded["rgb"]) == (2, 2, red * 4)
    a, b = tmp_path / "a.png", tmp_path / "b.png"
    a.write_bytes(first)
    b.write_bytes(second)
    identical = screenshots.compare_images(a, a)
    assert identical["identical"] is True and identical["method"] == "sha256"
    assert identical["changed_ratio"] == 0.0 and identical["diff_png"] is None
    changed = screenshots.compare_images(a, b, threshold=12)
    assert changed["comparable"] is True and changed["method"] == "png-pixel"
    assert changed["changed_pixels"] == 1 and changed["total_pixels"] == 4
    assert changed["changed_ratio"] == 0.25 and changed["bbox"] == [1, 0, 1, 0]
    assert changed["diff_png"].startswith(screenshots.PNG_SIGNATURE)
    assert "diff_png" not in screenshots.public_comparison(changed)
    subtle = screenshots.compare_images(a, b, threshold=765)
    assert subtle["changed_pixels"] == 0 and subtle["bbox"] is None
    jpeg = tmp_path / "a.jpg"
    jpeg.write_bytes(b"\xff\xd8\xff\xe0not-a-png")
    fallback = screenshots.compare_images(jpeg, b)
    assert fallback["identical"] is False and fallback["comparable"] is False
    assert fallback["method"] == "sha256" and "PNG" in fallback["note"]
    with pytest.raises(screenshots.ImageError):
        screenshots.decode_png(b"not-png")


def test_decode_png_rejects_decompressed_stream_longer_than_dimensions():
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    oversized = (screenshots.PNG_SIGNATURE
                 + screenshots._chunk(b"IHDR", header)
                 + screenshots._chunk(b"IDAT", zlib.compress(b"\x00" * 100_000))
                 + screenshots._chunk(b"IEND", b""))
    with pytest.raises(screenshots.ImageError, match="exceeds its dimensions"):
        screenshots.decode_png(oversized)


def test_screenshot_groups_and_cli_diff_groups(tmp_path, monkeypatch, capsys):
    image = screenshots.encode_png_rgb(1, 1, b"\x10\x20\x30")
    other = screenshots.encode_png_rgb(1, 1, b"\x40\x50\x60")
    root = tmp_path / "screenshots"
    for relative, data in (("job-a/page.png", image), ("job-b/same.png", image),
                           ("job-b/other.png", other)):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    groups = screenshots.group_screenshot_files(root)
    assert groups["capture_count"] == 3 and groups["group_count"] == 2
    assert groups["duplicate_groups"] == 1
    assert next(group for group in groups["groups"] if group["count"] == 2)["jobs"] == [
        "job-a", "job-b"]
    rows = [
        {"job": "job-a", "tool": "httpx", "value": "https://lab.test/?a=1",
         "screenshot": "job-a/page.png", "screenshot_sha256": "ignored"},
        {"job": "job-b", "tool": "httpx", "value": "https://lab.test/?b=2",
         "screenshot": "job-b/same.png"},
        {"job": "job-a", "tool": "httpx", "value": "https://lab.test/other",
         "screenshot": "job-a/page.png"},
        {"job": "job-b", "tool": "httpx", "value": "https://lab.test/other",
         "screenshot": "job-b/other.png"},
    ]
    live = screenshots.group_screenshot_rows(rows, root)
    assert live["capture_count"] == 4 and live["group_count"] == 2
    page = next(group for group in live["groups"] if group["page"] == "https://lab.test/")
    assert page["urls"] == ["https://lab.test/?a=1", "https://lab.test/?b=2"]
    assert page["unique_images"] == 1 and page["latest_changed"] is False
    second_page = next(group for group in live["groups"]
                       if group["page"] == "https://lab.test/other")
    assert second_page["unique_images"] == 2 and second_page["latest_changed"] is True
    assert second_page["diff"]["changed_pixels"] == 1
    assert screenshots.screenshot_digest("job-a/page.png", root) == (
        screenshots.screenshot_digest("job-b/same.png", root))
    assert screenshots.screenshot_digest("../outside.png", root) == ""

    monkeypatch.setattr(sys, "argv", ["warden", "screenshots", "groups",
                                      "--root", str(root), "--json"])
    cli.main()
    parsed_groups = json.loads(capsys.readouterr().out)
    assert parsed_groups["capture_count"] == 3
    diff_output = tmp_path / "diff.png"
    monkeypatch.setattr(sys, "argv", [
        "warden", "screenshots", "diff", str(root / "job-a/page.png"),
        str(root / "job-b/other.png"), "--output", str(diff_output), "--json"])
    cli.main()
    diff = json.loads(capsys.readouterr().out)
    assert diff["comparable"] is True and diff["changed_pixels"] == 1
    assert diff_output.read_bytes().startswith(screenshots.PNG_SIGNATURE)


def test_monitor_metadata_includes_and_detects_screenshot_digest():
    controller = Controller(Scope(["lab.test"]), True)
    job = Job("job", "httpx", "https://lab.test", [])
    job.observed.add("https://lab.test/app.js")
    controller.candidates = [{
        "job": "job", "value": "https://lab.test/app.js",
        "screenshot": "job/page.png", "screenshot_sha256": "a" * 64,
        "body_hash": "b" * 64,
    }]
    metadata = controller._monitor_metadata(job)
    assert metadata["https://lab.test/app.js"] == {
        "body_hash": "b" * 64, "screenshot_sha256": "a" * 64}
    previous = {"https://lab.test/app.js": {"body_hash": "b" * 64,
                                             "screenshot_sha256": "c" * 64}}
    assert controller._metadata_changes(metadata, previous) == ["https://lab.test/app.js"]
    controller.candidates[0].pop("body_hash")
    only_screenshot = controller._monitor_metadata(job)
    assert only_screenshot["https://lab.test/app.js"] == {"screenshot_sha256": "a" * 64}


def test_monitor_emits_a_screenshot_change_alert(tmp_path):
    data = tmp_path / "data"
    first_png = screenshots.encode_png_rgb(2, 1, b"\xff\x00\x00" * 2)
    second_png = screenshots.encode_png_rgb(2, 1, b"\x00\x00\xff" * 2)
    binary = tmp_path / "httpx"
    marker = tmp_path / "runs"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import base64, json, os, sys\n"
        f"marker = {str(marker)!r}\n"
        f"first = {base64.b64encode(first_png).decode()!r}\n"
        f"second = {base64.b64encode(second_png).decode()!r}\n"
        "run = os.path.exists(marker)\n"
        "open(marker, 'a').write('run\\n')\n"
        "open('shot.png', 'wb').write(base64.b64decode(second if run else first))\n"
        "print(json.dumps({'url': 'https://lab.test/app.js',"
        " 'status_code': 200, 'screenshot_path': 'shot.png'}))\n"
    )
    binary.chmod(0o755)

    async def scenario():
        controller = Controller(Scope(["lab.test"]), True, native_mode=True)
        monitor = await controller.monitor_start(
            "httpx", "https://lab.test/app.js", {"rate": 1, "screenshot": True},
            interval=1)
        try:
            for _ in range(80):
                if any(event["kind"] == "monitor_diff" for event in controller.events):
                    break
                await asyncio.sleep(0.1)
            changed = next(event for event in controller.events
                           if event["kind"] == "monitor_diff")
            assert changed["changed_count"] == 1
            assert changed["changed"] == ["https://lab.test/app.js"]
            assert changed["screenshot_changed_count"] == 1
            assert changed["screenshot_changed"] == ["https://lab.test/app.js"]
            assert controller.monitors[monitor["id"]]["last_diff"]["screenshots"] == 1
        finally:
            await controller.monitor_stop(monitor["id"])
            await controller.close()

    with patch.dict(os.environ, {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"]}), \
            patch("warden.environment.data_root", return_value=data):
        asyncio.run(scenario())
    assert list((data / "screenshots").glob("*/*.png"))
