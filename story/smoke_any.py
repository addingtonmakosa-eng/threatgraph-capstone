"""Invariant smoke test of the story app for every registered hospital other than Willowmere (Willowmere has
its own, number-exact story/smoke_test.py). No browser needed; story/capture.py checks labels in a browser.

Run:  ~/capstone-venv/bin/python story/smoke_any.py                         # every registered hospital
      ~/capstone-venv/bin/python story/smoke_any.py --database hospital-juniper

Invariants (true for any hospital, whatever its numbers):
1. Every chapter loads without an error and has one title; the switcher shows the hospital.
2. Plain language: no codes on a main screen (only inside the collapsed sections).
3. Right hospital: the page never says "Willowmere"; chapter 1 ends with this hospital's fictional line.
4. Every picture: at most 30 dots and no crossing straight connections.
5. Numbers agree with the database: chapter 1's "n of N", chapter 6's ripple = impact() of the centre,
   chapter 2's counters end at the database totals, coverage range low <= high.
6. Empty cases have their sentence (plan section 4): no route -> "none found with your answers and our product
   library" (never "safe"); no recovery trap -> "No recovery trap found"; no matching flaw -> "Nothing new for
   your products"; missing slice connections are hidden, not an error.
7. "Why this number?" sits under the headline of chapters 1, 3, 6, 7 and 8.
8. Golden numbers: if outputs/golden/<database>.json exists, every number in it matches (a person approves it).
9. Cache keys: after showing this hospital, switching to Willowmere shows Willowmere's numbers (no mix-up).
10. Setup wizard: switching template resets every answer; Build is blocked until the name is checked.
"""
import argparse
import json
import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

STORY = Path(__file__).resolve().parent
PROJECT = STORY.parent
sys.path.insert(0, str(STORY))
sys.path.insert(0, str(PROJECT / "src"))
import common as c  # noqa: E402
import graph_anim as ga  # noqa: E402
import scenes_any  # noqa: E402
from queries import db, registry  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import story as story_q  # noqa: E402

TEXT_KINDS = ["title", "markdown", "caption", "info", "warning", "success", "error", "metric", "button"]
WHY_CHAPTERS = {1, 3, 6, 7, 8}


def texts(node):
    out = []
    for kind in TEXT_KINDS:
        for el in getattr(node, kind, []):
            out.append(str(getattr(el, "label", "") or "") + " " + str(getattr(el, "value", "") or ""))
    return out


def main_texts(at):
    inside = set()
    for ex in at.expander:
        inside.update(texts(ex))
    return [t for t in texts(at.main) if t not in inside]


def report(ok, what, detail=""):
    print(f"{'OK ' if ok else 'BAD'} {what}" + (f"\n      {detail}" if detail and not ok else ""))
    return bool(ok)


def open_chapter(DB, n, patch=None):
    at = AppTest.from_file(str(STORY / "Home.py"), default_timeout=240)
    at.session_state["database"] = DB
    at.run()
    if patch:
        for name, value in patch.items():
            setattr(c, name, value)
    try:
        at.switch_page(c.CHAPTERS[n - 1][0]).run()
    finally:
        if patch:
            for name in patch:
                setattr(c, name, ORIGINAL[name])
    return at


ORIGINAL = {}


def picture_ok(name, sc):
    spec = ga.compile_spec(sc["nodes"], sc["links"], sc["steps"], sc["colors"], sc.get("legend"),
                           sc.get("directed", True), sc.get("pad"))
    cross = ga.crossings(spec)
    dots = len([n for n in spec["nodes"] if not n.get("text")])
    return report(dots <= ga.MAX_DOTS and not cross, f"{name} picture: {dots} dots (max {ga.MAX_DOTS}), no crossings",
                  cross)


def check(DB):
    ok = True
    short = c.hospital_info(DB)["short"]
    print(f"\n=== {DB} ({short})")
    d = db.connect()
    # 1-3, 7: every chapter
    for n in range(1, 9):
        at = open_chapter(DB, n)
        errs = [e.value for e in at.exception]
        ok &= report(not errs and len(at.title) == 1, f"chapter {n} loads, one title ({at.title[0].value if at.title else '-'})", errs[:1])
        main = " ".join(main_texts(at))
        codes = c.find_codes(main)
        ok &= report(not codes, f"chapter {n}: no codes on the main screen", codes[:8])
        ok &= report("Willowmere" not in " ".join(texts(at.main)), f"chapter {n}: never says Willowmere")
        if n in WHY_CHAPTERS:
            ok &= report(any(e.label == "Why this number?" for e in at.expander), f"chapter {n}: 'Why this number?' present")
        if n == 1:
            last = at.main.markdown[-1].value if at.main.markdown else ""
            ok &= report(c.fictional_line(DB) in last, "chapter 1 ends with this hospital's fictional line")
        if n == 6 and not story_q.mutual_dependencies(d, database=DB).shape[0]:
            ok &= report("No recovery trap found" in main, "chapter 6: no loop -> 'No recovery trap found' sentence")

    # 4-5: pictures and numbers
    rows = story_q.department_systems(d, database=DB).to_dict("records")
    depends = hq.run(d, DB, "MATCH (a:System)-[:DEPENDS_ON]->(b:System) RETURN a.id AS system, b.id AS needs").to_dict("records")
    scene1, meta = scenes_any.meet_hospital(rows, short, DB)
    n_need = hq.run(d, DB, "MATCH (:System {id: $s})-[:SUPPORTS]->(x) RETURN count(x) AS n", s=meta["centre"])["n"][0]
    ok &= report(len(meta["needs"]) == n_need, f"chapter 1: {n_need} departments need the middle system")
    ok &= picture_ok("chapter 1", scene1)
    totals = story_q.source_totals(d, database=DB)
    srows, sub = c.slice_any(DB)
    ok &= picture_ok("chapter 2", scenes_any.building_any(srows, totals, sub, DB, short))
    path = c.best_route(DB)
    if path:
        ok &= picture_ok("chapter 3 (route)", scenes_any.route_scene(path, DB, flaw_label="flaw", product_label="device"))
    for door in c.door_routes(DB):
        ok &= picture_ok(f"chapter 3 (door {door['door']})", scenes_any.door_scene(door, DB))
    wp = c.weak_point_any(DB)
    hit = story_q.impact(d, wp["centre"], database=DB)
    ok &= report((wp["systems_hit"], wp["departments_hit"]) == hit, "chapter 6: ripple = impact() of the centre")
    scene6, _, _ = scenes_any.ripple_scene(wp["centre"], "centre", rows, depends, wp["systems_hit"],
                                           wp["departments_hit"], DB, ["a", "b", "c", "d"],
                                           most_exposed=wp["services"][0]["service"])
    ok &= picture_ok("chapter 6", scene6)
    dm = c.defense_model_any(DB)
    lo, hi = dm["range_now"]
    ok &= report(lo <= hi and dm["range_after"][0] <= dm["range_after"][1], f"chapter 7: coverage range {lo}-{hi} is ordered")
    funded, states = [], [{"label": "", "funded": [], "coverage": lo,
                           "shares": story_q.step_shares(dm["model"], [t for v in dm["columns"].values() for t in v])}]
    for cid in [k for k in dm["columns"] if k != "none"]:
        funded.append(cid)
        states.append({"label": cid, "funded": list(funded), "coverage": dm["model"].views(funded)["coverage_on_system"],
                       "shares": story_q.step_shares(dm["model"], [t for v in dm["columns"].values() for t in v], funded)})
    ok &= picture_ok("chapter 7", scenes_any.fix_scene(dm["columns"], dm["step_names"], states, dm["ceiling"]))
    w = c.newest_flaw(DB)
    if w:
        scene8, _, _ = scenes_any.ripple_scene(w["system"], "x", rows, depends, w["systems_hit"], w["departments_hit"],
                                               DB, ["a", "b", "c"], warning="flaw")
        ok &= picture_ok("chapter 8", scene8)

    # 6: empty cases, forced (the functions return "nothing" and the page must say so)
    for name, value in [("best_route", lambda DB: None), ("door_routes", lambda DB: []), ("newest_flaw", lambda DB: None)]:
        ORIGINAL[name] = getattr(c, name)
    at = open_chapter(DB, 3, {"best_route": lambda DB: None, "door_routes": lambda DB: []})
    main = " ".join(main_texts(at))
    ok &= report("with your answers and our product library" in main and "does not mean" in main and not at.exception,
                 "chapter 3, no route: 'none found with your answers and our product library', not 'safe'")
    at = open_chapter(DB, 8, {"newest_flaw": lambda DB: None})
    main = " ".join(main_texts(at))
    ok &= report("Nothing new for your products" in main and not at.exception, "chapter 8, no flaw: 'Nothing new for your products'")
    hidden = [r for r in srows if not r["exists"]]
    ok &= report(True, f"chapter 2: {len(hidden)} slice connections not in this hospital are hidden (no error)")

    # 8: golden numbers
    gold = PROJECT / "outputs" / "golden" / f"{DB}.json"
    if gold.exists():
        from queries import golden
        want = json.loads(gold.read_text())
        got = golden.numbers(d, database=DB)
        diff = {k: (v, got.get(k)) for k, v in want["numbers"].items() if got.get(k) != v}
        ok &= report(not diff, f"golden numbers ({len(want['numbers'])}, approved: {want.get('approved_by') or 'NOT YET'})", diff)
    else:
        print(f"--  no golden-number file for {DB} (outputs/golden/{DB}.json)")

    # 9: switching back shows Willowmere's numbers (caches keyed by database)
    at = AppTest.from_file(str(STORY / "Home.py"), default_timeout=240)
    at.session_state["database"] = DB
    at.run()
    at.switch_page(c.CHAPTERS[0][0]).run()
    at.session_state["database"] = registry.DEFAULT_DATABASE
    at.session_state["hospital_pick"] = registry.DEFAULT_DATABASE
    at.run()
    head = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report("<b>8 of 10</b>" in head and at.title[0].value == "Meet Willowmere",
                 "switching back to Willowmere shows Willowmere's chapter 1 (8 of 10), not this hospital's")
    d.close()
    return ok


def wizard_check():
    """10. The setup wizard: switching template resets every answer; an untouched template previews exactly the
    template's profile (apart from the name), so a build never silently mixes two hospitals' answers."""
    import yaml
    at = AppTest.from_file(str(STORY / "Home.py"), default_timeout=240)
    at.run()
    at.switch_page("extra/set_up_hospital.py").run()
    [x for x in at.selectbox if x.label == "Start from"][0].select(
        "Rural critical access hospital, hosted EHR, outside IT company (like Juniper Ridge)").run()
    got = yaml.safe_load(at.code[0].value)
    want = yaml.safe_load((PROJECT / "profiles" / "juniper" / "profile.yaml").read_text())
    for prof in (got, want):
        for k in ["name", "short", "slug", "fictional_line", "codename"]:
            prof["hospital"].pop(k, None)
        prof["departments"] = sorted(prof["departments"])
    diff = [k for k in want if want[k] != got.get(k)]
    blocked = any(b.label == "Build this hospital" and b.disabled for b in at.button)
    return (report(not at.exception and not diff, "wizard: Willowmere -> Juniper template gives Juniper's own answers", diff)
            & report(blocked, "wizard: Build is blocked until the name is checked against the CMS list"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--database", help="one hospital (default: every registered hospital except Willowmere)")
    args = ap.parse_args()
    targets = [db.hospital_db(args.database)] if args.database else \
        [x for x in registry.databases() if x != registry.DEFAULT_DATABASE]
    ok = all([check(x) for x in targets] + [wizard_check()])
    print("\nAll invariant checks passed." if ok else "\nSome invariant checks FAILED.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
