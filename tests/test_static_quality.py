from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_source_tree_has_no_pyflakes_findings():
    pytest.importorskip("pyflakes")
    source = ROOT / "src"
    if not source.is_dir():
        pytest.skip("source tree is not available in this installation")

    result = subprocess.run(
        [sys.executable, "-m", "pyflakes", "src"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, (
        "pyflakes found source issues:\n"
        f"{result.stdout}{result.stderr}"
    )
