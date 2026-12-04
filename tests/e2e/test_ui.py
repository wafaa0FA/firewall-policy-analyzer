"""Browser test (gated by FWPOL_E2E=1): load the example, read findings, run a what-if check, check mobile layout."""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PORT = 8920
pytestmark = pytest.mark.skipif(os.environ.get("FWPOL_E2E") != "1", reason="set FWPOL_E2E=1 to run the browser test")


@pytest.fixture(scope="module")
def server():
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "fwpolicy.app:create_app", "--factory",
                             "--host", "127.0.0.1", "--port", str(PORT)], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/health", timeout=0.5)
                break
            except OSError:
                time.sleep(0.2)
        yield f"http://127.0.0.1:{PORT}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_example_findings_whatif_and_layout(server):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(server)
        page.wait_for_load_state("networkidle")
        page.click("#sample")
        page.wait_for_selector("#rules tr:nth-child(12)")
        assert "critical: 1" in page.text_content("#counts").lower()
        assert page.locator("#findings tr").count() == 11
        page.click("#check")
        page.wait_for_selector("#result:has-text('ALLOW by R01')")
        page.fill("#src", "198.51.100.7")
        page.fill("#dst", "10.20.0.10")
        page.click("#check")
        page.wait_for_selector("#result:has-text('DENY by R03')")
        page.screenshot(path=str(ROOT / "screenshots" / "overview.png"), full_page=True)
        page.set_viewport_size({"width": 375, "height": 800})
        assert not page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
        browser.close()
        assert errors == []
