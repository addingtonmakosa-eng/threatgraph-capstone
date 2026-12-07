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
6. Navigation labels are short ("← Back", "Next →") with the chapter name as a tooltip; the
   fictional-hospital line is chapter 1's last element (a footnote), not under the title.
7. Readability rule for every animated picture: at most 30 dots and no crossing straight connections
   (story/capture.py checks labels in a real browser).
8. Chapter 1 and 2 numbers match the database and the notebooks: the number of departments needing the
   patient records system; the dot and connection counters end at the hospital database's totals (the
   same query as src/hospital/check_isolation.py), and the MITRE ATT&CK part equals the graded notebook's
   1,842 dots and 21,838 connections; every connection in chapter 2's slice exists in the graph.
9. Chapter 3 follows the worked examples of Hospital_Layer.ipynb (src/queries/paths.py EXAMPLES, every hop
   found in the graph): the Fortinet route has 4 defenses fully in place that count on paper, the inside
   route none; the route toggle switches picture and headline.
10. Chapter 6 matches the notebook's dependency analysis: the login system's failure reaches the same
   systems and departments as hospital.dependencies() (13 and 10), the mutual dependency is login system
   <-> virtualization hosts, and Pharmacy ranks first and is top 3 under every one of 1,000 weightings.
   The picture note says it shows one route per department while the counter counts all 13 systems.
11. Chapter 4 uses the graded notebook's PageRank numbers (section 5.3): encrypting files #35 -> #1,
   deleting backups #58 -> #3, stopping services #66 -> #4; the dots end in Personalized PageRank order.
12. Chapter 5 uses the graded notebook's families (sections 5.1-5.2): 138 groups in 4 Louvain families of
   53 / 31 / 30 / 24; the 4 ransomware gangs share the money-crime family, Storm-1811 and Scattered Spider
   sit elsewhere; about 25 dots, and only the ransomware gangs and the two case-study groups are named.
13. Safety of the story queries: src/queries/story.py runs GDS only in stream / mutate mode (in memory)
   and never writes to the database; every projection it makes is dropped again.
"""
import hashlib
from collections import Counter
import re
import sys
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

STORY = Path(__file__).resolve().parent
sys.path.insert(0, str(STORY))
import common as c  # noqa: E402
import graph_anim as ga  # noqa: E402
import scenes  # noqa: E402

sys.path.insert(0, str(STORY.parent / "src"))
sys.path.insert(0, str(STORY.parent / "src" / "hospital"))
import check_isolation as iso  # noqa: E402
from queries import db  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import story as story_q  # noqa: E402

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

    # 6. navigation labels and the footnote
    at.switch_page(c.CHAPTERS[1][0]).run()
    buttons = {b.key: b for b in at.button}
    labels_ok = (buttons["back"].label == "← Back" and buttons["next"].label == "Next →"
                 and "How an attack travels" in (buttons["next"].help or "")
                 and "Meet Willowmere" in (buttons["back"].help or ""))
    ok &= report(labels_ok, "Back / Next: short labels, chapter name in the tooltip")
    at.switch_page(c.CHAPTERS[0][0]).run()
    last = at.main.markdown[-1].value if at.main.markdown else ""
    under_title = any(c.FICTIONAL_LINE in m.value for m in at.main.markdown[:4])
    ok &= report(c.FICTIONAL_LINE in last and "tg-footnote" in last and not under_title,
                 "chapter 1: the fictional-hospital line is the footnote at the bottom")

    # 7-8. pictures: readability rule and numbers
    d = db.connect()
    rows = story_q.department_systems(d).to_dict("records")
    totals = story_q.source_totals(d)
    depends = hq.run(d, "MATCH (a:System)-[:DEPENDS_ON]->(b:System) RETURN a.id AS system, b.id AS needs")
    depends = depends.to_dict("records")
    paths_ = {k: story_q.attack_path(d, k) for k in ["fortinet", "clfs"]}
    systems_hit, departments_hit = story_q.impact(d, "SYS-AD")
    cycles = story_q.mutual_dependencies(d)
    _, services, top3 = story_q.exposure_ranking(d)
    graphs_before = set(hq.run(d, "CALL gds.graph.list() YIELD graphName RETURN graphName").get("graphName", []))
    rank = story_q.technique_rankings(d).to_dict("index")
    members, sim_links = story_q.group_families(d)
    sim_links = len(sim_links)
    members = members.to_dict("records")
    graphs_after = set(hq.run(d, "CALL gds.graph.list() YIELD graphName RETURN graphName").get("graphName", []))
    pictures = {"chapter 1": scenes.meet_willowmere(rows),
                "chapter 2": scenes.building_the_graph(story_q.slice_graph(d).to_dict("records"), totals),
                "chapter 3 (internet)": scenes.attack_travels(paths_["fortinet"], "fortinet"),
                "chapter 3 (inside)": scenes.attack_travels(paths_["clfs"], "clfs"),
                "chapter 6 (ripple)": scenes.one_weak_point(rows, depends, systems_hit, departments_hit,
                                                            services.index[0]),
                "chapter 6 (trap)": scenes.recovery_trap(depends, tuple(cycles.iloc[0][["a", "b"]])),
                "chapter 4": scenes.what_matters_most(rank),
                "chapter 5": scenes.gangs_alike(members)}
    for name, sc in pictures.items():
        spec = ga.compile_spec(sc["nodes"], sc["links"], sc["steps"], sc["colors"], sc.get("legend"),
                               sc.get("directed", True), sc.get("pad"))
        cross = ga.crossings(spec)
        dots = len([n for n in spec["nodes"] if not n.get("text")])
        ok &= report(dots <= ga.MAX_DOTS and not cross,
                     f"{name} picture: {dots} dots (max {ga.MAX_DOTS}), {len(spec['links'])} "
                     f"connections, no crossings, {spec['length']:.0f} s", cross)
    try:
        ga.compile_spec([{"id": str(i)} for i in range(ga.MAX_DOTS + 1)], [], [], {})
        too_many = False
    except AssertionError:
        too_many = True
    ok &= report(too_many, f"a picture with more than {ga.MAX_DOTS} dots is rejected")

    direct = hq.run(d, "MATCH (:System {id: 'SYS-EHR'})-[:SUPPORTS]->(c:ClinicalService) RETURN count(c) AS n")["n"][0]
    n_dep = hq.run(d, "MATCH (c:ClinicalService) RETURN count(c) AS n")["n"][0]
    at.switch_page(c.CHAPTERS[0][0]).run()
    head = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report(f"<b>{direct} of {n_dep}</b>" in head and (direct, n_dep) == (8, 10),
                 f"chapter 1 headline: {direct} of {n_dep} departments need the patient records system")

    hosp = tuple(d.execute_query(iso.COUNTS, database_="hospital").records[0].values())
    counters = {s["label"]: s["to"] for s in pictures["chapter 2"]["steps"] if s["do"] == "counter"}  # last wins
    ok &= report((counters["dots"], counters["connections"]) == hosp == (totals["total_nodes"], totals["total_rels"]),
                 f"chapter 2 counters end at the hospital database's totals: {hosp[0]:,} dots, {hosp[1]:,} connections")
    attack = (totals["nodes"]["MITRE ATT&CK"], totals["rels"]["MITRE ATT&CK"])
    sums = (sum(totals["nodes"].values()) == hosp[0]
            and sum(totals["rels"].values()) + totals["joins"] == hosp[1])
    ok &= report(attack == iso.EXPECTED and sums,
                 f"chapter 2: MITRE ATT&CK part = graded notebook ({attack[0]:,} / {attack[1]:,}); "
                 f"sources + {totals['joins']:,} joins add up to the totals")
    at.switch_page(c.CHAPTERS[1][0]).run()
    head = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report(f"{totals['joins']:,}" in head, "chapter 2 headline shows the number of joining connections")

    # 9. chapter 3
    from queries import paths
    for key, want in [("fortinet", 4), ("clfs", 0)]:
        pa, ex = paths_[key], paths.EXAMPLES[key]
        full = [x["id"] for x in pa["defenses"] if x["status"] == "implemented"]
        route = [n["id"] for n in pictures[f"chapter 3 ({'internet' if key == 'fortinet' else 'inside'})"]["nodes"]][1:5]
        ok &= report(len(full) == want and route == [ex["entry"], ex["hub"], ex["system"], ex["service"]],
                     f"chapter 3 {key} route = notebook example ({' -> '.join(route)}); "
                     f"{len(full)} defenses fully in place count against it", full)
    at.switch_page(c.CHAPTERS[2][0]).run()
    head1 = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    at.radio(key="route").set_value("Already inside").run()
    head2 = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report(not at.exception and "<b>4</b> login defenses" in head1 and "on paper" in head1.lower()
                 and "<b>no</b> defense" in head2, "chapter 3 toggle: 'covered on paper' route, then the inside route")

    # 10. chapter 6 against the notebook's functions
    dep = hq.dependencies(d).set_index("id").loc["SYS-AD"]
    ok &= report(len(systems_hit) == dep["systems_depending"] == 13 and len(departments_hit) == dep["services_affected"] == 10,
                 f"chapter 6 ripple: login system down -> {len(systems_hit)} systems, {len(departments_hit)} departments "
                 "(same as hospital.dependencies())")
    pair = set(cycles.iloc[0][["a", "b"]]) if len(cycles) == 1 else set()
    ok &= report(pair == {"SYS-AD", "SYS-VIRT"}, "chapter 6 trap: login system <-> virtual servers is the only mutual dependency")
    ok &= report(services.index[0] == "SVC-PHARM" and top3["SVC-PHARM"] == 100,
                 f"chapter 6: Pharmacy ranks 1st (score {services['score'].iloc[0]}) and is top 3 in "
                 f"{top3['SVC-PHARM']:.0f}% of 1,000 weightings")
    at.switch_page(c.CHAPTERS[5][0]).run()
    head = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report(not at.exception and "<b>Pharmacy</b>" in head and "every one" in head,
                 "chapter 6 headline: Pharmacy is the most exposed department", [e.value for e in at.exception])
    at.switch_page(c.CHAPTERS[5][0]).run()
    notes = " ".join(m.value for m in at.main.markdown if "tg-note" in m.value)
    ok &= report("one route to each department" in notes and f"all {len(systems_hit)} systems" in notes,
                 "chapter 6 note: one route per department, the counter counts all 13 systems")

    # 11. chapter 4 against the graded notebook (cell outputs of section 5.3)
    want = {"T1486": (35, 1), "T1490": (58, 3), "T1489": (66, 4), "T1105": (1, 30), "T1083": (5, 2)}
    got = {i: (rank[i]["pagerank_rank"], rank[i]["ppr_rank"]) for i in want}
    ok &= report(got == want, "chapter 4 ranks = graded notebook (encrypting files #35 -> #1, deleting backups "
                 "#58 -> #3, stopping services #66 -> #4)", got)
    sc = pictures["chapter 4"]
    end = next(s for s in sc["steps"] if s["do"] == "move")["positions"]
    by_y = sorted(end, key=lambda i: end[i][1])
    ok &= report(by_y == sorted(scenes.STEPS, key=lambda i: rank[i]["ppr_rank"]) and len(by_y) == 15
                 and by_y[0] == "T1486", "chapter 4: 15 steps end in hospital order, encrypting files on top")
    at.switch_page(c.CHAPTERS[3][0]).run()
    head = " ".join(m.value for m in at.main.markdown if "tg-headline" in m.value)
    ok &= report(not at.exception and "#35" in head and "<b>#1</b>" in head, "chapter 4 headline: #35 -> #1",
                 [e.value for e in at.exception])

    # 12. chapter 5 against the graded notebook (cell outputs of sections 5.1-5.2)
    fam = {m["id"]: m["community"] for m in members}
    sizes = sorted(Counter(fam.values()).values(), reverse=True)
    ok &= report(len(members) == 138 and sizes == [53, 31, 30, 24] and sim_links == 1047,
                 f"chapter 5 families = graded notebook: {len(members)} groups, sizes {sizes}, {sim_links:,} links")
    gangs = {fam[g] for g in scenes.RANSOMWARE_GANGS}
    ok &= report(gangs == {"C"} and fam["G1046"] not in gangs and fam["G1015"] not in gangs,
                 f"chapter 5: ransomware gangs all in family C; Storm-1811 in {fam['G1046']}, "
                 f"Scattered Spider in {fam['G1015']}")
    sc = pictures["chapter 5"]
    named = {n["id"] for n in sc["nodes"] if n["label"] and not n.get("text")}
    n_dots = len([n for n in sc["nodes"] if not n.get("text")])
    placed = all(fam[n["id"]] == f for f in scenes.FAMILIES for n in sc["nodes"]
                 if not n.get("text") and n["id"] in {r["id"] for r in scenes.pick_groups(members)[f]})
    ok &= report(named == set(scenes.RANSOMWARE_GANGS) | set(scenes.CASE_STUDY_GROUPS) and 22 <= n_dots <= 28
                 and placed, f"chapter 5 picture: {n_dots} dots, only the 6 named groups labelled, each in its family")
    at.switch_page(c.CHAPTERS[4][0]).run()
    texts5 = " ".join(m.value for m in at.main.markdown)
    ok &= report(not at.exception and "same attack steps" in texts5, "chapter 5 explains 'alike' in one sentence",
                 [e.value for e in at.exception])
    d.close()

    # 13. the story queries: GDS in memory only, projections cleaned up
    q_src = (STORY.parent / "src" / "queries" / "story.py").read_text()
    q_writes = re.findall(r"\bgds\.[\w.]*\.write\b|\b(?:MERGE|CREATE|DELETE|DETACH|REMOVE|SET)\s", q_src)
    ok &= report(not q_writes and graphs_after == graphs_before,
                 "story queries: GDS stream / mutate only, no database writes, projections dropped", q_writes)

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
