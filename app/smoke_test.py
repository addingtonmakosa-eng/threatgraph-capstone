"""Smoke test: every page loads without an error, in both roles. No browser needed.

Run:  ~/capstone-venv/bin/python app/smoke_test.py

Uses Streamlit's built-in AppTest, which runs the app script in-process exactly as `streamlit run`
would. Two kinds of check:
- the router (Home.py): banner and role switch are drawn, and the default page (Overview) loads;
- each page on its own (AppTest.switch_page runs the page file directly, without the router):
  no exception and a title.
The overview must also show the headline numbers from src/queries/hospital.py
(292 profile techniques, 38.5% per-system coverage).
"""
import sys
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parent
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
                expect = {"Techniques in the healthcare threat profile": "292",
                          "Threats covered on the system where they run": "38.5%"}
                good = all(metrics.get(k) == v for k, v in expect.items())
                ok &= good
                print(f"{'OK ' if good else 'BAD'}   headline numbers: "
                      + ", ".join(f"{k} = {metrics.get(k)}" for k in expect))
    print("\nAll pages load." if ok else "\nPROBLEMS FOUND - see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
