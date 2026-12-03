"""Smoke test: every page loads without an error, in both roles. No browser needed.

Run:  ~/capstone-venv/bin/python app/smoke_test.py

Uses Streamlit's built-in AppTest, which runs the app script in-process exactly as `streamlit run`
would. Two kinds of check:
- the router (Home.py): banner and role switch are drawn, and the default page (Overview) loads;
- each page on its own (AppTest.switch_page runs the page file directly, without the router):
  no exception and a title.
The overview must also show the headline numbers from src/queries/hospital.py
(292 profile techniques, 38.5% per-system coverage).

Finally, the Exposure map's numbers are compared with the saved output of
notebooks/Hospital_Layer.ipynb: every system and service score and rank, the share of random
weightings in the top 3, and the KEV path counts by entry system.
"""
import json
import re
import sys
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parent
NOTEBOOK = APP.parent / "notebooks" / "Hospital_Layer.ipynb"
PAGES = {
    "Security officer": ["pages/overview.py", "pages/1_exposure_map.py", "pages/2_threat_watch.py",
                         "pages/3_incident_triage.py"],
    "Executive": ["pages/overview.py", "pages/4_scorecard.py", "pages/5_budget_planner.py"],
}


def main():
    ok = True
    for role, pages in PAGES.items():
        at = AppTest.from_file(str(APP / "Home.py"), default_timeout=60)
        at.session_state["role"] = role
        at.run()
        router_ok = (not at.exception and len(at.warning) == 1 and "Fictional hospital" in at.warning[0].value
                     and at.sidebar.radio[0].value == role)
        ok &= router_ok
        print(f"{'OK ' if router_ok else 'BAD'} {role:16} router: banner, role switch and default page"
              + "".join(f"\n      {e.value}" for e in at.exception))
        for page in pages:
            t0 = time.perf_counter()
            at.switch_page(page).run()
            took = time.perf_counter() - t0
            errors = [e.value for e in at.exception]
            fine = not errors and len(at.title) == 1
            ok &= fine
            print(f"{'OK ' if fine else 'BAD'} {role:16} {page:28} {took:5.2f} s  {at.title[0].value if at.title else ''}"
                  + "".join(f"\n      {e}" for e in errors))
            if page == "pages/overview.py":
                metrics = {m.label: m.value for m in at.metric}
                expect = {"Threat-profile techniques": "292",
                          "Covered where they run": "38.5%",
                          "Known-exploited flaws": "181 likely to apply"}
                good = all(metrics.get(k) == v for k, v in expect.items())
                ok &= good
                print(f"{'OK ' if good else 'BAD'}   headline numbers: "
                      + ", ".join(f"{k} = {metrics.get(k)}" for k in expect))
    ok &= numbers_match_notebook()
    print("\nAll pages load and match the notebook." if ok else "\nPROBLEMS FOUND - see above.")
    sys.exit(0 if ok else 1)


def notebook_text():
    nb = json.loads(NOTEBOOK.read_text())
    return "\n".join("".join(o.get("text") or o.get("data", {}).get("text/plain", ""))
                     for c in nb["cells"] if c["cell_type"] == "code" for o in c.get("outputs", []))


def numbers_match_notebook():
    """Compare the app's exposure numbers with what the notebook printed."""
    sys.path.insert(0, str(APP))
    import common as c   # outside a running app st.cache_data just runs the function (with a warning)

    text = notebook_text()
    ex = c.exposure_tables()
    ok = True
    for kind, scored, prefix in [("systems", ex["sys_scored"], "SYS"), ("services", ex["svc_scored"], "SVC")]:
        # score table rows look like: "SYS-AD   Active Directory / identity   161  132  0  13  5  0.797  1"
        nb = {m[0]: (float(m[1]), int(m[2]))
              for m in re.findall(rf"^({prefix}-\S+)\s.*?\s(\d\.\d{{3}})\s+(\d+)$", text, re.M)}
        app = {i: (float(r["score"]), int(r["rank"])) for i, r in scored.iterrows()}
        good = nb == app and len(nb) == len(scored)
        ok &= good
        print(f"{'OK ' if good else 'BAD'} {kind} scores and ranks match the notebook ({len(nb)} rows)"
              + ("" if good else f"\n      notebook {nb}\n      app      {app}"))
    for kind, share, name in [("systems", ex["sys_top3"], ex["sys_scored"]["name"]),
                              ("services", ex["svc_top3"], ex["svc_scored"]["name"])]:
        nb = {m[0].strip(): float(m[1]) for m in re.findall(r"^(\S.*?)\s{2,}(\d+\.\d)$", text, re.M)}
        app = {name[i]: v for i, v in share.items()}
        shown = {n: v for n, v in app.items() if n in nb}   # the notebook prints the top 8 systems
        good = len(shown) >= 8 and all(nb[n] == v for n, v in shown.items())
        ok &= good
        print(f"{'OK ' if good else 'BAD'} {kind}: share of random weightings in the top 3 matches "
              f"({len(shown)} rows shown in the notebook)")
    paths = c.kev_paths()
    by_entry = paths.groupby("entry").size().to_dict()
    nb_line = re.search(r"^by entry system: (.*)$", text, re.M).group(1)
    good = f"{len(paths)} (flaw, technique, hub) combinations" in text and str(by_entry) == nb_line
    ok &= good
    print(f"{'OK ' if good else 'BAD'} KEV paths: {len(paths)} in total, by entry {by_entry}")
    return ok


if __name__ == "__main__":
    main()
