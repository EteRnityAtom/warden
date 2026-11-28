"""A half-finished screenshot run must not leave a half-updated image set.

``scripts/docs_screenshots.py`` writes the README images, and a reader cannot
tell a stale page from a fresh one: yesterday's mission control next to today's
jobs page looks like a single consistent set. The captures therefore stage
beside the output and are moved into place only after every page succeeded.

These tests drive that staging object directly. Running the real script needs
firefox, ImageMagick and three minutes of scans against a loopback fixture, so
the parts checked here are the ones that decide what happens to ``docs/images``:
nothing is replaced before ``commit``, and a discarded staging directory leaves
the published set byte-for-byte as it was.
"""

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
IMAGES = PROJECT / "docs" / "images"


def screenshots_module():
    scripts = str(PROJECT / "scripts")
    sys.path.append(scripts)
    try:
        import docs_screenshots
    finally:
        sys.path.remove(scripts)
    return docs_screenshots


def published(directory):
    """Name to bytes for every file the run may publish."""
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


def test_staged_captures_do_not_touch_the_output_until_commit(tmp_path):
    module = screenshots_module()
    out = tmp_path / "images"
    out.mkdir()
    (out / "tui.png").write_bytes(b"previous tui")
    before = published(out)

    images = module.StagedImages(out)
    images.stage("tui.png").write_bytes(b"new tui")

    assert published(out) == before, "a staged capture reached the output directory"
    assert images.directory.parent == out.parent, (
        "staging must share the output filesystem"
    )
    assert (images.directory / "tui.png").read_bytes() == b"new tui"
    images.discard()


def test_an_abandoned_run_leaves_the_previous_set_intact(tmp_path):
    module = screenshots_module()
    out = tmp_path / "images"
    out.mkdir()
    for name in ("web-console.png", "web-jobs.png", "tui.png"):
        (out / name).write_bytes(f"previous {name}".encode())
    before = published(out)

    images = module.StagedImages(out)
    images.stage("web-console.png").write_bytes(b"fresh console")
    images.stage("web-jobs.png").write_bytes(b"fresh jobs")
    staging = images.directory
    images.discard()  # what the finally block does when a later page fails

    assert published(out) == before
    assert not staging.exists(), "staging directory outlived the discarded run"


def test_commit_publishes_every_capture_at_once(tmp_path):
    module = screenshots_module()
    out = tmp_path / "images"
    out.mkdir()
    (out / "web-console.png").write_bytes(b"previous console")
    (out / "tui.png").write_bytes(b"previous tui")

    images = module.StagedImages(out)
    images.stage("web-console.png").write_bytes(b"fresh console")
    images.stage("tui.png").write_bytes(b"fresh tui")
    written = images.commit()
    images.discard()

    assert sorted(path.name for path in written) == ["tui.png", "web-console.png"]
    assert published(out) == {
        "web-console.png": b"fresh console",
        "tui.png": b"fresh tui",
    }
    assert not images.directory.exists()


def test_commit_moves_only_what_the_run_captured(tmp_path):
    module = screenshots_module()
    out = tmp_path / "images"
    out.mkdir()
    (out / "web-runs.png").write_bytes(b"previous runs")

    images = module.StagedImages(out)
    images.stage("web-runs.png").write_bytes(b"fresh runs")
    images.commit()
    images.discard()

    assert published(out) == {"web-runs.png": b"fresh runs"}


def test_every_image_the_script_captures_exists_in_the_repository():
    module = screenshots_module()
    expected = {name for _, name, _ in module.IMAGES} | {"tui.png"}

    missing = sorted(name for name in expected if not (IMAGES / name).is_file())
    assert not missing, f"README images are missing from docs/images: {missing}"
    assert sorted(published(IMAGES)) == sorted(expected), (
        "docs/images holds files the script does not capture, or is missing some"
    )
