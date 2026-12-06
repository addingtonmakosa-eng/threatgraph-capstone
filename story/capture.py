"""Screenshots, screen recordings and a readability check of the story app, with the internet blocked.

Start the app first:
    ~/capstone-venv/bin/streamlit run story/Home.py --server.headless true --server.port 8598
then:
    ~/capstone-venv/bin/python story/capture.py [port] [out folder] [chapter numbers, e.g. 1,2]

For each animated chapter:
- plays the animation to the end and checks, in the real browser, that no two labels overlap, no label
  covers another dot, and nothing is cut off at the edge (at two screen sizes: 1440x900 and 1280x800);
- takes screenshots during and after the animation, and the whole page;
- records the animation as a short video (.webm) in outputs/story_videos/.
Every request that is not to localhost is blocked and listed; the run fails if there were any.
"""
import shutil
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

PORT = sys.argv[1] if len(sys.argv) > 1 else "8598"
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "outputs/story_screens/s2")
ONLY = {int(x) for x in sys.argv[3].split(",")} if len(sys.argv) > 3 else {1, 2}
VIDEOS = Path("outputs/story_videos")
BASE = f"http://localhost:{PORT}"
CHAPTERS = {1: ("", "meet_willowmere", [2.0, 4.5]),          # chapter 1 is the start page
            2: ("building-the-graph", "building_the_graph", [2.5, 7.0])}
SIZES = [(1440, 900), (1280, 800)]
OUT.mkdir(parents=True, exist_ok=True)
VIDEOS.mkdir(parents=True, exist_ok=True)
blocked = []

# Runs inside the animation's frame once it has finished (dimmed dots and connections count too): every label's box against every other label,
# every dot it doesn't belong to, and the picture's edges. Returns a list of problems.
READABILITY_JS = """() => {
  const svg = document.querySelector('#graph'), frame = svg.getBoundingClientRect();
  const nodes = [...svg.querySelectorAll('g > g')].filter(g => +getComputedStyle(g).opacity > 0.01);
  const boxes = nodes.map(g => ({ id: g.__data__.id, label: g.querySelector('text.label').getBoundingClientRect(),
                                 dot: g.querySelector('circle').getBoundingClientRect() }));
  const hit = (a, b, m = 2) => a.left < b.right - m && b.left < a.right - m && a.top < b.bottom - m && b.top < a.bottom - m;
  const problems = [];
  boxes.forEach((a, i) => {
    if (a.label.width === 0) return;
    if (a.label.left < frame.left || a.label.right > frame.right || a.label.top < frame.top || a.label.bottom > frame.bottom)
      problems.push(`label cut off: ${a.id}`);
    boxes.forEach((b, j) => {
      if (j > i && b.label.width > 0 && hit(a.label, b.label)) problems.push(`labels overlap: ${a.id} / ${b.id}`);
      if (j !== i && hit(a.label, b.dot, 4)) problems.push(`label covers a dot: ${a.id} over ${b.id}`);
    });
  });
  // no connection may run through any label, not even its own dot's label
  const inside = (pt, r) => pt.x > r.left + 2 && pt.x < r.right - 2 && pt.y > r.top + 2 && pt.y < r.bottom - 2;
  const m = svg.getScreenCTM();
  svg.querySelectorAll('path').forEach(path => {
    const d = path.__data__; if (!d || +getComputedStyle(path).opacity < 0.01) return;
    const len = path.getTotalLength();
    boxes.forEach(b => {
      if (b.label.width === 0) return;
      for (let k = 0; k <= 40; k++) {
        const q = path.getPointAtLength(len * k / 40).matrixTransform(m);
        if (inside(q, b.label)) { problems.push(`connection ${d.source}-${d.target} runs through label ${b.id}`); break; }
      }
    });
  });
  // the counters, legend and caption must not cover dots or labels either
  ['#top', '#note'].forEach(sel => {
    const el = document.querySelector(sel); if (!el) return;
    [...el.querySelectorAll('div, span')].concat(sel === '#note' ? [el] : []).forEach(part => {
      const r = part.getBoundingClientRect(); if (!r.width || !part.textContent.trim()) return;
      boxes.forEach(b => { if (hit(r, b.label) || hit(r, b.dot)) problems.push(`${sel} covers ${b.id}`); });
    });
  });
  return [...new Set(problems)];
}"""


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
    time.sleep(0.5)


def animation(page):
    page.wait_for_selector("iframe", timeout=30000)
    frame = page.frames[-1]
    frame.wait_for_selector("svg circle", state="attached", timeout=15000)
    return page.frame_locator("iframe").first, frame


def wait_done(frame, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if frame.evaluate("() => window.tgDone === true"):
            return
        time.sleep(0.2)
    raise TimeoutError("animation did not finish")


ok = True
with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    for n in sorted(ONLY):
        slug, name, moments = CHAPTERS[n]
        # 1. readability at two screen sizes, plus screenshots at the larger one
        for w, h in SIZES:
            page = browser.new_page(viewport={"width": w, "height": h})
            page.route("**/*", guard)
            page.goto(f"{BASE}/{slug}")
            settle(page)
            _, frame = animation(page)
            start = time.time()
            if (w, h) == SIZES[0]:
                for k, at in enumerate(moments):
                    time.sleep(max(0, at - (time.time() - start)))
                    page.locator("iframe").first.screenshot(path=OUT / f"ch{n}_{chr(97 + k)}_during.png")
            wait_done(frame)
            problems = frame.evaluate(READABILITY_JS)
            ok &= not problems
            print(f"{'OK ' if not problems else 'BAD'} chapter {n} at {w}x{h}: "
                  + ("labels clear, nothing cut off" if not problems else "; ".join(problems)))
            if (w, h) == SIZES[0]:
                page.locator("iframe").first.screenshot(path=OUT / f"ch{n}_{chr(97 + len(moments))}_end.png")
                page.set_viewport_size({"width": w, "height": 2000})   # Streamlit scrolls inside the page,
                time.sleep(1.0)                                         # so grow the window to see it all
                page.screenshot(path=OUT / f"ch{n}_page.png", full_page=True)
                if n == 1:   # the Next tooltip and the footnote
                    page.get_by_role("button", name="Next →").hover()
                    time.sleep(1.0)
                    page.screenshot(path=OUT / "ch1_next_tooltip.png")
            page.close()

        # 2. screen recording of the animation (picture only: the page is scrolled to it)
        rec_dir = OUT / "_rec"
        ctx = browser.new_context(viewport={"width": 1280, "height": 760}, record_video_dir=str(rec_dir),
                                  record_video_size={"width": 1280, "height": 760})
        page = ctx.new_page()
        page.route("**/*", guard)
        page.goto(f"{BASE}/{slug}")
        settle(page)
        _, frame = animation(page)
        page.locator("iframe").first.scroll_into_view_if_needed()
        frame.evaluate("() => document.getElementById('replay').click()")   # start from the beginning on screen
        wait_done(frame)
        time.sleep(1.0)
        video = page.video
        ctx.close()
        target = VIDEOS / f"ch{n}_{name}.webm"
        shutil.move(video.path(), target)
        shutil.rmtree(rec_dir, ignore_errors=True)
        print(f"    recorded {target}")
    browser.close()

print(f"Blocked outside requests: {len(blocked)}" + "".join(f"\n  {u}" for u in blocked))
print(f"Screenshots in {OUT}")
sys.exit(0 if ok and not blocked else 1)
