"""Browser-test capability probe shared by the Playwright test modules.

Missing Playwright or Chromium skips browser tests during local runs. CI sets
WARDEN_REQUIRE_BROWSER=1 after installing both, so a broken browser setup fails
collection instead of silently reducing coverage.
"""

from __future__ import annotations

from functools import lru_cache
import os


@lru_cache(maxsize=1)
def _probe() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        return False, str(exc)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(args=["--no-sandbox"])
            browser.close()
        return True, ""
    except Exception as exc:  # noqa: BLE001 - any launch failure means no browser here
        return False, str(exc)


def browser_available() -> bool:
    available, error = _probe()
    if not available and os.environ.get("WARDEN_REQUIRE_BROWSER") == "1":
        raise RuntimeError(
            "Playwright and Chromium are required when WARDEN_REQUIRE_BROWSER=1: " + error)
    return available
