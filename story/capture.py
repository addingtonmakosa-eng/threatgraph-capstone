"""Screenshots, screen recordings and a readability check of the story app, with the internet blocked.

Start the app first:
    ~/capstone-venv/bin/streamlit run story/Home.py --server.headless true --server.port 8598
then:
    ~/capstone-venv/bin/python story/capture.py [port] [out folder] [chapter numbers, e.g. 3,6] [hospital database]
(chapter numbers "all" = every chapter; hospital default: Willowmere's `hospital`)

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
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "outputs/story_screens/latest")
VIDEOS = Path("outputs/story_videos")
BASE = f"http://localhost:{PORT}"
# chapter: (address, name, moments for "during" screenshots, variants: None, or a radio option or button
# to click first)
CHAPTERS = {1: ("", "meet_willowmere", [2.0, 4.5], [None]),          # chapter 1 is the start page
            2: ("building-the-graph", "building_the_graph", [2.5, 7.0], [None]),
            3: ("how-an-attack-travels", "how_an_attack_travels", [2.5, 5.6], [None, "Already inside"]),   # per hospital below
            4: ("what-matters-most", "what_matters_most", [2.8, 5.0], [None]),
            5: ("gangs-that-behave-alike", "gangs_that_behave_alike", [1.6, 3.6], [None]),
            6: ("one-weak-point", "one_weak_point", [1.5, 4.6], [None]),
            7: ("what-to-fix-first", "what_to_fix_first", [3.4, 7.8], [None, "Switch on all"]),
            8: ("staying-ahead", "staying_ahead", [2.6, 5.6], [None])}
SIZES = [(1440, 900), (1280, 800)]
ONLY = {int(x) for x in sys.argv[3].split(",")} if len(sys.argv) > 3 and sys.argv[3] != "all" else set(CHAPTERS)
HOSPITAL = sys.argv[4] if len(sys.argv) > 4 else "hospital"
if HOSPITAL != "hospital":   # other hospitals: chapter 3's second route is an outside party's access
    CHAPTERS[3] = (CHAPTERS[3][0], CHAPTERS[3][1], CHAPTERS[3][2], [None, "Through an outside party's access"])
    CHAPTERS[1] = (CHAPTERS[1][0], "meet_the_hospital", CHAPTERS[1][2], CHAPTERS[1][3])
TAG = "" if HOSPITAL == "hospital" else HOSPITAL.removeprefix("hospital-") + "_"
OUT.mkdir(parents=True, exist_ok=True)
VIDEOS.mkdir(parents=True, exist_ok=True)
blocked = []

# Runs inside the animation's frame once it has finished (dimmed dots and connections count too): every label's box against every other label,
# every dot it doesn't belong to, and the picture's edges; names inside dots must fit. Returns a list of problems.
READABILITY_JS = """() => {
  const svg = document.querySelector('#graph'), frame = svg.getBoundingClientRect();
  const nodes = [...svg.querySelectorAll('g > g')].filter(g => +getComputedStyle(g).opacity > 0.01);
  const none = { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 };
  const boxes = nodes.map(g => ({ id: g.__data__.id, label: g.querySelector('text.label').getBoundingClientRect(),
                                 dot: g.__data__.text ? none : g.querySelector('circle').getBoundingClientRect(),
                                 inside: g.__data__.labelPos === 'center' && !g.__data__.text,
                                 lines: [...g.querySelectorAll('text.label tspan')].map(t => t.getBoundingClientRect()) }));
  const hit = (a, b, m = 2) => a.left < b.right - m && b.left < a.right - m && a.top < b.bottom - m && b.top < a.bottom - m;
  const problems = [];
  boxes.forEach((a, i) => {
    if (a.label.width === 0) return;
    if (a.label.left < frame.left || a.label.right > frame.right || a.label.top < frame.top || a.label.bottom > frame.bottom)
      problems.push(`label cut off: ${a.id}`);
    // a name written inside its dot (white text) must fit inside the dot, or part of it turns invisible
    // (each line is compared with the circle's width at that line's height, where a circle is narrower)
    if (a.inside) {
      const r = a.dot.width / 2, cy = a.dot.top + r;
      a.lines.forEach(t => {
        const dy = Math.max(Math.abs(t.top + 2 - cy), Math.abs(t.bottom - 3 - cy));
        const room = dy >= r ? 0 : 2 * Math.sqrt(r * r - dy * dy);
        if (t.width > room - 4) problems.push(`label spills out of its dot (or touches its edge): ${a.id}`);
      });
    }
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

# Runs many times while the animation plays: every name written inside a dot must fit the circle line by line
# (dots still growing in are skipped: they are fading in at that moment). Returns the ids that spilled.
INSIDE_FIT_JS = """() => {
  const bad = [];
  document.querySelectorAll('#graph g > g').forEach(g => {
    const d = g.__data__; if (!d || d.text || d.labelPos !== 'center') return;
    const c = g.querySelector('circle');
    if (+c.getAttribute('r') < d.r - 0.5 || +getComputedStyle(g).opacity < 0.99) return;
    const box = c.getBoundingClientRect(), r = box.width / 2, cy = box.top + r;
    g.querySelectorAll('text.label tspan').forEach(t => {
      const b = t.getBoundingClientRect();
      const dy = Math.max(Math.abs(b.top + 2 - cy), Math.abs(b.bottom - 3 - cy));
      const room = dy >= r ? 0 : 2 * Math.sqrt(r * r - dy * dy);
      if (b.width > room - 4) bad.push(d.id);
    });
  });
  return [...new Set(bad)];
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


def frames(page):
    """Every animation on the page, in order, once each has drawn its dots."""
    page.wait_for_selector("iframe", timeout=30000)
    out = []
    for k in range(page.locator("iframe").count()):
        f = page.locator("iframe").nth(k).element_handle().content_frame()
        f.wait_for_selector("svg circle", state="attached", timeout=15000)
        out.append(f)
    return out


def open_chapter(page, slug, variant):
    page.goto(f"{BASE}/{slug}?hospital={HOSPITAL}")
    settle(page)
    if variant:
        page.get_by_text(variant, exact=False).first.click()
        time.sleep(0.5)
        settle(page)
    return frames(page)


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
        slug, name, moments, variants = CHAPTERS[n]
        for variant in variants:
            short = {"Switch on all": "all_on", "Through an outside party's access": "outside_access"}.get(variant, variant)
            tag = f"{TAG}ch{n}" + (f"_{short.lower().replace(' ', '_')}" if variant else "")
            # 1. readability at two screen sizes, plus screenshots at the larger one
            for w, h in SIZES:
                page = browser.new_page(viewport={"width": w, "height": h})
                page.route("**/*", guard)
                fs = open_chapter(page, slug, variant)
                start = time.time()
                if (w, h) == SIZES[0]:
                    for k, at in enumerate(moments):
                        time.sleep(max(0, at - (time.time() - start)))
                        page.locator("iframe").first.screenshot(path=OUT / f"{tag}_{chr(97 + k)}_during.png")
                for k, f in enumerate(fs):
                    # names inside dots, sampled every 0.3 s while the animation plays (not only at the end)
                    spilled, samples = set(), 0
                    if (w, h) == SIZES[0]:    # the screenshots used up the start: play it again from the top
                        wait_done(f)
                        f.evaluate("() => document.getElementById('replay').click()")
                    while not f.evaluate("() => window.tgDone === true"):
                        spilled |= set(f.evaluate(INSIDE_FIT_JS))
                        samples += 1
                        time.sleep(0.3)
                    ok &= not spilled
                    print(f"{'OK ' if not spilled else 'BAD'} {tag} picture {k + 1} at {w}x{h} during the animation "
                          f"({samples} samples): " + ("names inside dots fit" if not spilled
                                                      else "spills: " + ", ".join(sorted(spilled))))
                    wait_done(f)
                    problems = f.evaluate(READABILITY_JS)
                    ok &= not problems
                    print(f"{'OK ' if not problems else 'BAD'} {tag} picture {k + 1} at {w}x{h}: "
                          + ("labels clear, nothing cut off" if not problems else "; ".join(problems)))
                    if (w, h) == SIZES[0]:
                        page.locator("iframe").nth(k).screenshot(path=OUT / f"{tag}_end{'' if k == 0 else k + 1}.png")
                if (w, h) == SIZES[0]:
                    page.set_viewport_size({"width": w, "height": 2400})   # Streamlit scrolls inside the page,
                    time.sleep(1.0)                                         # so grow the window to see it all
                    page.screenshot(path=OUT / f"{tag}_page.png", full_page=True)
                page.close()

            # 2. screen recording of each animation (the page is scrolled to it, then Replay is pressed)
            for k in range(len(fs)):
                rec_dir = OUT / "_rec"
                ctx = browser.new_context(viewport={"width": 1280, "height": 760}, record_video_dir=str(rec_dir),
                                          record_video_size={"width": 1280, "height": 760})
                page = ctx.new_page()
                page.route("**/*", guard)
                f = open_chapter(page, slug, variant)[k]
                page.locator("iframe").nth(k).scroll_into_view_if_needed()
                f.evaluate("() => document.getElementById('replay').click()")
                wait_done(f)
                time.sleep(1.0)
                video = page.video
                ctx.close()
                target = VIDEOS / f"{tag}_{name}{'' if k == 0 else f'_part{k + 1}'}.webm"
                shutil.move(video.path(), target)
                shutil.rmtree(rec_dir, ignore_errors=True)
                print(f"    recorded {target}")
    browser.close()

print(f"Blocked outside requests: {len(blocked)}" + "".join(f"\n  {u}" for u in blocked))
print(f"Screenshots in {OUT}")
sys.exit(0 if ok and not blocked else 1)
