"""Screenshots of the story app with the internet blocked (proves it runs offline).

Start the app first:
    ~/capstone-venv/bin/streamlit run story/Home.py --server.headless true --server.port 8598
then:
    ~/capstone-venv/bin/python story/capture.py [port] [out folder]

Every request that is not to localhost is blocked and listed; the run fails if there were any,
or if the animation's picture (D3 draws SVG circles) never appears.
"""
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

PORT = sys.argv[1] if len(sys.argv) > 1 else "8598"
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "outputs/story_screens/s1")
BASE = f"http://localhost:{PORT}"
OUT.mkdir(parents=True, exist_ok=True)
blocked = []


def guard(route):
    url = route.request.url
    if url.startswith(("http://localhost", "http://127.0.0.1", "ws://localhost", "data:", "blob:", "about:")):
        route.continue_()
    else:
        blocked.append(url)
        route.abort()


def settle(page):
    page.wait_for_selector("h1", timeout=30000)
    page.wait_for_function("!document.querySelector('[data-testid=\"stStatusWidget\"]')", timeout=30000)
    time.sleep(0.8)


with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    page = browser.new_page(viewport={"width": 1440, "height": 900})
    page.route("**/*", guard)

    page.goto(BASE)
    settle(page)
    page.screenshot(path=OUT / "01_chapter1_meet_willowmere.png", full_page=True)
    page.get_by_role("button", name="Building the graph →").click()
    settle(page)
    assert "Building the graph" in page.inner_text("h1"), "Next button did not open chapter 2"
    page.screenshot(path=OUT / "02_chapter2_after_next.png", full_page=True)
    page.get_by_role("button", name="← Meet Willowmere").click()
    settle(page)
    assert "Meet Willowmere" in page.inner_text("h1"), "Back button did not open chapter 1"
    page.goto(f"{BASE}/6_one_weak_point")
    settle(page)
    page.screenshot(path=OUT / "03_chapter6_from_sidebar_link.png", full_page=True)

    page.goto(f"{BASE}/component_check")
    page.wait_for_selector("iframe")
    start = time.time()
    frame = page.frame_locator("iframe").first
    frame.locator("svg circle").first.wait_for(state="attached", timeout=15000)
    n_circles = frame.locator("svg circle").count()
    for at, name in [(2.0, "a_departments_and_systems"), (5.0, "b_connections_drawn"),
                     (7.4, "c_pulse_to_emergency"), (11.0, "d_ripple_from_login_system"),
                     (15.0, "e_resized_and_moved")]:
        time.sleep(max(0, at - (time.time() - start)))
        page.locator("iframe").first.screenshot(path=OUT / f"04{name}.png")
    page.screenshot(path=OUT / "05_component_check_page.png", full_page=True)
    browser.close()

print(f"SVG circles drawn: {n_circles}")
print(f"Blocked outside requests: {len(blocked)}" + "".join(f"\n  {u}" for u in blocked))
print(f"Screenshots in {OUT}")
sys.exit(1 if blocked or n_circles == 0 else 0)
