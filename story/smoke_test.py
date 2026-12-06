"""Smoke test for the story app. No browser needed (story/capture.py does the in-browser, offline check).

Run:  ~/capstone-venv/bin/python story/smoke_test.py

Checks
1. The router opens chapter 1, and its Next button opens chapter 2 (Back returns).
2. Every chapter loads without an error, has one title, Back / Next buttons where they belong, and
   opens in under 2 s the second time.
3. Plain language: no codes (technique IDs, CVEs, control IDs...) anywhere on a main screen; codes are
   allowed only inside "How the graph found this". The name is Willowmere; the "fictional hospital" line
   appears once, on chapter 1 only, and the old yellow banner is gone.
4. The graph-animation component: the page it builds is self-contained (no script, style or font loaded
   from elsewhere), D3 is inlined and matches the checksum in story/vendor/README.md, and a description
   with an unknown dot is rejected.
5. Safety: the story app never reads NEO4J_DATABASE and contains no database writes.
"""
import hashlib
import re
import sys
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

STORY = Path(__file__).resolve().parent
sys.path.insert(0, str(STORY))
import common as c  # noqa: E402
import graph_anim as ga  # noqa: E402

MAX_SECONDS = 2.0
TEXT_KINDS = ["title", "markdown", "caption", "info", "warning", "success", "error", "metric", "button"]


def texts(node):
    """Every visible text in an AppTest element tree."""
    out = []
    for kind in TEXT_KINDS:
        for el in getattr(node, kind, []):
            out.append(str(getattr(el, "label", "") or "") + " " + str(getattr(el, "value", "") or ""))
    return out


def main_texts(at):
    """Visible text outside the 'How the graph found this' sections."""
    inside = set()
    for ex in at.expander:
        inside.update(texts(ex))
    return [t for t in texts(at.main) if t not in inside]


def report(ok, what, detail=""):
    print(f"{'OK ' if ok else 'BAD'} {what}" + (f"\n      {detail}" if detail and not ok else ""))
    return ok


def main():
    ok = True

    # 1. router and Back / Next
    at = AppTest.from_file(str(STORY / "Home.py"), default_timeout=60).run()
    first = not at.exception and at.title and at.title[0].value == "Meet Willowmere"
    ok &= report(first, "router opens chapter 1", [e.value for e in at.exception])
    at.button(key="next").click().run()
    nxt = not at.exception and at.title[0].value == "Building the graph"
    at.button(key="back").click().run()
    back = not at.exception and at.title[0].value == "Meet Willowmere"
    ok &= report(nxt and back, "Next opens chapter 2, Back returns to chapter 1")

    # 2-3. every chapter
    fictional = []
    for n, (path, title, _) in enumerate(c.CHAPTERS, start=1):
        at.switch_page(path).run()
        errors = [e.value for e in at.exception]
        t0 = time.perf_counter()
        at.switch_page(path).run()
        again = time.perf_counter() - t0
        keys = {b.key for b in at.button}
        nav = ("back" in keys) == (n > 1) and ("next" in keys) == (n < len(c.CHAPTERS))
        loads = not errors and len(at.title) == 1 and at.title[0].value == title and nav and again < MAX_SECONDS
        ok &= report(loads, f"chapter {n} ({title}) loads, nav buttons, {again:.2f} s", errors or f"nav={nav}")

        main = main_texts(at)
        codes = sorted({code for t in main for code in c.find_codes(t)})
        ok &= report(not codes, f"chapter {n}: no codes on the main screen", codes)
        if n == 1:   # the detector itself must catch codes, or the check above proves nothing
            sample = c.find_codes("T1486 CVE-2024-55591 C19a SYS-AD M1030 NJ-CH-250 in 2024, 38.5%")
            ok &= report(len(sample) == 6, "the code detector finds codes (and ignores years and numbers)", sample)
        everything = " ".join(texts(at))
        if "fictional" in everything.lower():
            fictional.append(n)
        old_name = "NJ-CH-250" in everything or "Fictional hospital" in everything or len(at.warning) > 0
        ok &= report(not old_name, f"chapter {n}: no old name or banner")
    ok &= report(fictional == [1], "the 'fictional hospital' line appears on chapter 1 only", fictional)
    at.switch_page(c.CHAPTERS[0][0]).run()
    once = sum(t.count(c.FICTIONAL_LINE) for t in texts(at)) == 1
    ok &= report(once, "…and exactly once there")

    # 4. the graph-animation component
    at.switch_page("chapters/component_check.py").run()
    ok &= report(not at.exception, "component check page runs on the hospital data",
                 [e.value for e in at.exception])
    spec = ga.compile_spec([{"id": "a"}, {"id": "b"}], [["a", "b"]],
                           [{"t": 0, "do": "show", "nodes": ["a", "b"]}, {"t": 1, "do": "draw", "links": [["a", "b"]]},
                            {"t": 2, "do": "ripple", "from": "a", "color": "#c00"},
                            {"t": 3, "do": "pulse", "path": ["a", "b"], "color": "#c00"}], {})
    page = ga.build_html(spec, 400)
    outside = re.findall(r"<script[^>]+src=|<link[^>]+href=|@import|url\(\s*['\"]?https?:", page, re.I)
    ok &= report(not outside, "component page loads nothing from elsewhere", outside)
    vendored = (STORY / "vendor" / "d3" / "d3.min.js").read_bytes()
    sha = hashlib.sha256(vendored).hexdigest()
    readme = (STORY / "vendor" / "README.md").read_text()
    ok &= report(sha in readme and vendored.decode()[:60] in page and "v7.9.2" in page,
                 "D3 7.9.2 is inlined and matches the checksum in vendor/README.md")
    ripple_ok = [s["do"] for s in spec["steps"]].count("color") == 2   # start dot, then one hop
    ok &= report(ripple_ok, "a ripple compiles into one recolor per hop")
    try:
        ga.compile_spec([{"id": "a"}], [], [{"t": 0, "do": "show", "nodes": ["zzz"]}], {})
        rejected = False
    except AssertionError:
        rejected = True
    ok &= report(rejected, "a step naming an unknown dot is rejected")

    # 5. safety
    source = "\n".join(p.read_text() for p in STORY.rglob("*.py") if p.name != "smoke_test.py")
    writes = re.findall(r"\b(MERGE|CREATE|DELETE|DETACH|REMOVE|SET\s+\w+\.|execute_write|write_transaction)\b", source)
    # the default-database setting is reached through db.database() or the environment; the story app uses neither
    env = re.findall(r"environ[^\n]*NEO4J_DATABASE|getenv\([^)]*NEO4J_DATABASE|db\.database\(|database_=", source)
    ok &= report(not env and not writes and "hq.run(" in source,
                 "story app: hospital database only (queries via src/queries/hospital.py), no writes", env + writes)

    print("\nAll story checks passed." if ok else "\nSome story checks FAILED.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
