"""A half-finished screenshot run must not leave a half-updated image set.

``scripts/docs_screenshots.py`` writes the README images, and a reader cannot
tell a stale page from a fresh one: yesterday's mission control next to today's
jobs page looks like a single consistent set. The captures therefore stage
beside the output, and the staging object itself publishes them when its block
finishes cleanly and throws them away when it raises, so the guarantee does not
depend on the order of statements in ``main``.

These tests drive that object directly. Running the real script needs firefox,
ImageMagick and three minutes of scans against a loopback fixture, so what is
checked here is the part that decides what happens to ``docs/images``.
"""

import sys
from pathlib import Path

import pytest

PROJECT = Path(__file__).resolve().parents[1]
IMAGES = PROJECT / "docs" / "images"


@pytest.fixture(scope="module")
def module():
    scripts = str(PROJECT / "scripts")
    sys.path.append(scripts)
    try:
        import docs_screenshots
    finally:
        sys.path.remove(scripts)
    return docs_screenshots


@pytest.fixture
def out(tmp_path):
    """The published set as it stands before a run."""
    directory = tmp_path / "images"
    directory.mkdir()
    (directory / "tui.png").write_bytes(b"previous tui")
    return directory


def published(directory):
    """Name to bytes for everything currently in a published set."""
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


def test_staged_captures_do_not_touch_the_output_until_the_block_exits(module, out):
    before = published(out)

    with module.StagedImages(out) as images:
        images.stage("tui.png").write_bytes(b"new tui")

        assert published(out) == before, "a staged capture reached the output directory"
        assert images.directory.parent == out.parent, (
            "staging must be on the output filesystem"
        )


def test_a_clean_block_publishes_every_capture_and_leaves_other_files_alone(
    module, out
):
    (out / "web-runs.png").write_bytes(b"hands off")

    with module.StagedImages(out) as images:
        images.stage("web-console.png").write_bytes(b"fresh console")
        images.stage("tui.png").write_bytes(b"fresh tui")

    assert published(out) == {
        "web-console.png": b"fresh console",
        "tui.png": b"fresh tui",
        "web-runs.png": b"hands off",
    }
    assert sorted(path.name for path in images.published) == [
        "tui.png",
        "web-console.png",
    ]
    assert not images.directory.exists(), "staging directory outlived a committed run"


def test_a_raising_run_publishes_nothing(module, out):
    (out / "web-console.png").write_bytes(b"previous console")
    (out / "web-jobs.png").write_bytes(b"previous jobs")
    before = published(out)

    images = module.StagedImages(out)
    with pytest.raises(RuntimeError, match="capture failed"), images:
        images.stage("web-console.png").write_bytes(b"fresh console")
        images.stage("web-jobs.png").write_bytes(b"fresh jobs")
        raise RuntimeError("capture failed")

    assert published(out) == before, "a failed run published part of its set"
    assert images.published == []
    assert not images.directory.exists(), "staging directory outlived a failed run"


def test_every_image_the_script_captures_exists_in_the_repository(module):
    # The tour still is cut from demo/warden-tour.mp4, not captured through
    # Firefox, so it is named by its own constant.
    expected = {name for _, name, _ in module.IMAGES} | {"tui.png", module.TOUR_STILL}

    assert sorted(published(IMAGES)) == sorted(expected), (
        "docs/images holds files the script does not capture, or is missing some"
    )
