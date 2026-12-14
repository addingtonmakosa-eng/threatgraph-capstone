"""Smoke test: every page loads without an error, in both roles. No browser needed.

Run:  ~/capstone-venv/bin/python app/smoke_test.py

Uses Streamlit's built-in AppTest, which runs the app script in-process exactly as `streamlit run`
would. Two kinds of check:
- the router (Home.py): banner and role switch are drawn, and the default page (Overview) loads;
- each page on its own (AppTest.switch_page runs the page file directly, without the router):
  no exception and a title, and opened a second time it loads in under 2 s.
The overview must also show the headline numbers from src/queries/hospital.py
(292 profile techniques, 38.5% per-system coverage).

Finally, the Exposure map's numbers are compared with the saved output of
notebooks/Hospital_Layer.ipynb: every system and service score and rank, the share of random
weightings in the top 3, the KEV path counts by entry system, and each system's own coverage
on the "Look at one system" card (selected one by one in the running page). The entry-door split
of KEV flaws and paths (from the internet / once inside / not classified) must add up to the totals.
The two documented route overrides (CVE-2024-55591, CVE-2020-12812) must be "internet" with source
"KEV description" and appear in the join report; every other route must come from CTID alone.

Incident triage: pressing "Load demo scenario" in the running page gives sensible results: Storm-1811
(known to deploy Black Basta) as the closest match, lateral movement and encryption among the likely
next steps (labelled "likely, not certain"), systems at risk, and first actions. The second scenario
(Akira, from CISA AA24-109A) must rank the Akira group 3rd behind Wizard Spider and Sandworm Team (114 and
135 known techniques), as the page's note says.

Scorecard: the KPIs on the page match docs/FINDINGS_SUMMARY.md (coverage 69.5 / 55.8 / 38.5%, 7 of 10
essential HHS goals met, Pharmacy most exposed, firewall + AD + virtualization as single points of failure),
and the stored baseline Snapshot matches the current graph.

Budget planner: a tight ($25k) and a full budget give different plans; more money never lowers coverage
and the curve flattens; with the default 1,000 staff hours, hours bind at $250k; C19b (medical-device NAC)
adds no ATT&CK coverage; costs match control_costs.csv; editing a cost in the page re-plans; the saved
'planned' Snapshot is drawn on the Scorecard. Refinements: at $250k, coverage rises from 500 to 1,000 to
2,000 staff hours while cash stays mostly unspent (the sensitivity table is on the page); contractor hours
use the GSA CALC+ rates stored in data/external/gsa_calc/summary.json, make cash the limit and don't lower
coverage (the page toggle shows the same figure); the ranking rule used is the better of the two; the page
says the planner is a greedy heuristic, not a guaranteed optimum.

Threat watch: 181 likely KEV flaws and 8 advisories; the update check classifies a synthetic newer
catalog correctly (no network); and the page falls back to the loaded data when CISA is unreachable.
"""
import argparse
import json
import re
import sys
import time
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parent
NOTEBOOK = APP.parent / "notebooks" / "Hospital_Layer.ipynb"
MAX_SECONDS = 2.0   # every page, after its first load (step 4.4)

# Which hospital database to test (plan D2: always named explicitly). Default: Willowmere's `hospital`.
# --reports: the folder with that build's join reports (default data/hospital/reports).
_ap = argparse.ArgumentParser(description="Smoke test for the full app (app/) against one hospital database.")
_ap.add_argument("--database", default="hospital")
_ap.add_argument("--reports", type=Path, default=APP.parent / "data" / "hospital" / "reports")
_args = _ap.parse_args()
DB, REPORTS = _args.database, _args.reports


def new_app(timeout=60):
    """A fresh AppTest of the router, showing the database under test (set before the first run)."""
    at = AppTest.from_file(str(APP / "Home.py"), default_timeout=timeout)
    at.session_state["database"] = DB
    return at
PAGES = {
    "Security officer": ["screens/overview.py", "screens/1_exposure_map.py", "screens/2_threat_watch.py",
                         "screens/3_incident_triage.py"],
    "Executive": ["screens/overview.py", "screens/4_scorecard.py", "screens/5_budget_planner.py"],
}


def main():
    ok = True
    for role, pages in PAGES.items():
        at = new_app()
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
            t0 = time.perf_counter()
            at.switch_page(page).run()      # again, after the first load (the demo target: under ~2 s)
            again = time.perf_counter() - t0
            fine = not errors and not at.exception and len(at.title) == 1 and again < MAX_SECONDS
            ok &= fine
            print(f"{'OK ' if fine else 'BAD'} {role:16} {page:28} {took:5.2f} s, again {again:4.2f} s  "
                  f"{at.title[0].value if at.title else ''}" + "".join(f"\n      {e}" for e in errors))
            if page == "screens/overview.py":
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
    ex = c.exposure_tables(DB)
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
    ok &= threat_watch_ok(c)
    ok &= coverage_cards_match(text)
    ok &= entry_doors_add_up(c)
    ok &= route_overrides_ok(c)
    ok &= triage_demo_ok(c)
    ok &= triage_akira_ok(c)
    ok &= scorecard_ok(c)
    ok &= planner_ok(c)
    paths = c.kev_paths(DB)
    by_entry = paths.groupby("entry").size().to_dict()
    nb_line = re.search(r"^by entry system: (.*)$", text, re.M).group(1)
    good = f"{len(paths)} (flaw, technique, hub) combinations" in text and str(by_entry) == nb_line
    ok &= good
    print(f"{'OK ' if good else 'BAD'} KEV paths: {len(paths)} in total, by entry {by_entry}")
    return ok


def threat_watch_ok(c):
    """Threat watch data, the offline update check and the 'CISA unreachable' fallback."""
    import copy
    from alerts import kev_feed

    items, adv = c.kev_items(DB), c.advisories_with_actions(DB)
    good = len(items) == 181 and len(adv) == 8 and items["date_added"].is_monotonic_decreasing
    print(f"{'OK ' if good else 'BAD'} threat watch: {len(items)} likely KEV flaws (newest first), {len(adv)} advisories")
    ok = good

    loaded = kev_feed.loaded_catalog()
    newer = copy.deepcopy(loaded)
    newer["catalogVersion"] = "TEST"
    newer["vulnerabilities"] += [
        {"cveID": "CVE-2099-0001", "vendorProject": "Fortinet", "product": "FortiOS", "vulnerabilityName": "test",
         "dateAdded": "2099-01-01", "dueDate": "2099-01-22", "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2099-0002", "vendorProject": "Fortinet", "product": "FortiNewThing", "vulnerabilityName": "test",
         "dateAdded": "2099-01-01", "dueDate": "2099-01-22", "knownRansomwareCampaignUse": "Unknown"},
        {"cveID": "CVE-2099-0003", "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "test",
         "dateAdded": "2099-01-01", "dueDate": "2099-01-22", "knownRansomwareCampaignUse": "Unknown"}]
    summary, table = kev_feed.new_since_loaded(newer, loaded)
    good = (summary["new_entries"] == 3 and summary["new_matching_us"] == 1 and summary["new_needing_review"] == 1
            and table.iloc[0]["product_id"] == "P-FGT")
    ok &= good
    print(f"{'OK ' if good else 'BAD'} update check (offline test): 3 new entries -> 1 matches our products, "
          "1 needs review, 1 other vendor ignored")

    at = new_app()
    at.run()
    at.session_state["kev_update"] = OSError("network unreachable")   # what a failed download leaves behind
    at.switch_page("screens/2_threat_watch.py").run()
    good = not at.exception and any("Couldn't reach CISA" in i.value for i in at.info)
    ok &= good
    print(f"{'OK ' if good else 'BAD'} threat watch falls back to the loaded data when CISA is unreachable")
    return ok


def coverage_cards_match(text):
    """Select every system on the Exposure map and compare its coverage card with the notebook's table."""
    # per-system coverage rows: "SYS-PHARM  Pharmacy ...  False  73  73  192  253  28.9  28.9  75.9  180"
    nb = {m[0]: m[1] for m in re.findall(
        r"^(SYS-\S+)\s.*?(?:True|False)\s+\d+\s+\d+\s+\d+\s+\d+\s+(\S+)\s+\S+\s+\S+\s+\d+$", text, re.M)}
    at = new_app()
    at.run()
    at.switch_page("screens/1_exposure_map.py").run()
    bad = {}
    for sid, expected in nb.items():
        at.selectbox(key="exposure_system").set_value(sid).run()
        shown = next(m.value for m in at.metric if m.label == "Coverage on this system")
        if shown != ("n/a" if expected == "NaN" else f"{expected}%") or at.exception:
            bad[sid] = (expected, shown)
    good = len(nb) == 16 and not bad
    print(f"{'OK ' if good else 'BAD'} each system's coverage card shows its own figure ({len(nb)} systems, "
          f"e.g. pharmacy {nb.get('SYS-PHARM')}%)" + (f"\n      {bad}" if bad else ""))
    return good


def entry_doors_add_up(c):
    """KEV flaws and paths split by route must add up to the unsplit totals."""
    doors, paths = c.entry_doors(DB), c.kev_paths(DB)
    kev_ok = (doors[["kev_internet", "kev_inside", "kev_unclassified"]].sum(axis=1) == doors["likely_kev"]).all()
    by_entry = paths.groupby("entry_id").size().reindex(doors.index).fillna(0).astype(int)
    paths_ok = (doors["paths_internet"] + doors["paths_inside"] == by_entry).all()
    good = bool(kev_ok and paths_ok)
    p = doors.loc["SYS-PORTAL"]
    print(f"{'OK ' if good else 'BAD'} entry doors: route split adds up (portal: {p['kev_internet']} from internet, "
          f"{p['kev_inside']} once inside, {p['kev_unclassified']} unclassified; paths "
          f"{p['paths_internet']} internet / {p['paths_inside']} inside)")
    return good


def triage_demo_ok(c):
    """The demo scenario, run through the real page: press the button, read what the page shows."""
    from queries import triage as tr
    at = new_app()
    at.run()
    at.switch_page("screens/3_incident_triage.py").run()
    empty_ok = not at.exception and any("Load demo scenario" in i.value for i in at.info)
    t0 = time.perf_counter()
    next(b for b in at.button if b.label == "Load demo scenario").click().run()
    took = time.perf_counter() - t0
    metrics = {m.label: m.value for m in at.metric}
    r = c.triage(DB, tuple(sorted(tr.DEMO_SCENARIO)))
    step_ids = set(r["steps"]["technique"])
    good = bool(empty_ok and not at.exception
                and at.multiselect[0].value == list(tr.DEMO_SCENARIO)
                and metrics.get("Closest match") == "Storm-1811" and r["top"].iloc[0]["deploys"] == ["Black Basta"]
                and r["stage"] == "discovery"
                and {"T1021.002", "T1486", "T1490"} <= step_ids
                and any("Likely, not certain" in w.value for w in at.warning)
                and len(r["risk"]) > 0 and len(r["actions"]) >= 4)
    print(f"{'OK ' if good else 'BAD'} triage demo ({took:.2f} s): closest match {metrics.get('Closest match')} "
          f"({r['top'].iloc[0]['matched']} of {len(tr.DEMO_SCENARIO)}), stage reached {r['stage']}, "
          f"{len(r['steps'])} likely next steps incl. SMB lateral movement and encryption, "
          f"{metrics.get('Life-critical systems at risk')} life-critical systems at risk, "
          f"{len(r['actions'])} first actions" + "".join(f"\n      {e.value}" for e in at.exception))
    return good


def triage_akira_ok(c):
    """The Akira scenario through the page; the numbers its on-page note quotes must still hold."""
    from queries import triage as tr
    at = new_app()
    at.run()
    at.switch_page("screens/3_incident_triage.py").run()
    next(b for b in at.button if b.label == "Load Akira scenario").click().run()
    akira = tr.DEMO_SCENARIOS["akira"]["techniques"]
    m = c.triage(DB, tuple(sorted(akira)))["matches"]
    jac = c.triage(DB, tuple(sorted(akira)), "jaccard")["matches"]
    first_two = m.head(2).set_index("name")["group_techniques"].to_dict()
    rank = lambda df: int(df.index[df["name"] == "Akira"][0]) + 1
    good = bool(not at.exception and at.multiselect[0].value == list(akira)
                and rank(m) == 3 and first_two == {"Wizard Spider": 114, "Sandworm Team": 135}
                and any("Akira-style" in md.value for md in at.markdown))
    print(f"{'OK ' if good else 'BAD'} triage Akira scenario: Akira group ranks {rank(m)} by steps matched "
          f"(above it: {first_two}), {rank(jac)} by Jaccard (first: {jac.iloc[0]['name']})"
          + "".join(f"\n      {e.value}" for e in at.exception))
    return good


def scorecard_ok(c):
    """Scorecard KPIs (as drawn on the page) vs FINDINGS_SUMMARY, and the baseline snapshot vs the graph."""
    from queries import hospital as hq
    from queries import scorecard as sc
    at = new_app()
    at.session_state["role"] = "Executive"
    at.run()
    at.switch_page("screens/4_scorecard.py").run()
    shown = {m.label: m.value for m in at.metric}
    expect = {"On paper: compliance": "69.5%", "Defenses we have": "55.8%", "Where it counts: on the system": "38.5%",
              "HHS essential goals met": "7 of 10", "Most exposed clinical service": "Pharmacy",
              "Single points of failure": "3"}
    k = c.scorecard(DB)
    spof = set(k["spof"]["id"]) == {"SYS-FW", "SYS-AD", "SYS-VIRT"}
    findings = (APP.parent / "docs" / "FINDINGS_SUMMARY.md").read_text()
    in_findings = all(x in findings for x in ["**69.5%**", "**55.8%**", "**38.5%**", "firewall, Active Directory and "
                                              "the virtualization hosts", "Pharmacy and Medication Administration"])
    d = c.driver()
    now = sc.snapshot_values(d, c.profile_techniques(DB), c.technique_pairs(DB), database=DB)
    base = k["snapshots"].set_index("id").loc["baseline"]
    snap_ok = all(base[f] == now[f] for f in sc.SNAPSHOT_FIELDS)
    good = bool(not at.exception and all(shown.get(l) == v for l, v in expect.items()) and spof and in_findings
                and snap_ok and k["goal_counts"]["enhanced"]["met"] == 0)
    print(f"{'OK ' if good else 'BAD'} scorecard: " + ", ".join(f"{l} = {shown.get(l)}" for l in expect)
          + f"; single points of failure {sorted(k['spof']['id'])}; baseline snapshot {base['date']} "
          f"{'matches' if snap_ok else 'DIFFERS FROM'} the graph" + "".join(f"\n      {e.value}" for e in at.exception))
    return good


def k_(v):
    return f"${v / 1000:,.0f}k"


def planner_ok(c):
    """Budget planner: sensible tight vs full plans, a flattening curve, the binding limit, page edits."""
    import numpy as np
    model, table = c.planner_model(DB), c.cost_table(DB)
    costs = c.pl.scenario_costs(table, "likely")
    tight = model.plan(costs, 25_000, 1_000)
    full = model.plan(costs, costs["cash"].sum(), costs["hours"].sum())
    default = model.plan(costs, 250_000, 1_000)
    different = set(tight["funded"]["control"]) < set(full["funded"]["control"])
    full_all = len(full["funded"]) == len(costs) and full["binding"] == "none"
    curve = model.curve(costs, np.arange(0, 450_001, 25_000), 3_500)["risk_covered"].to_numpy()
    steps = np.diff(curve)
    flattens = bool((steps >= 0).all() and steps[:4].sum() > 3 * steps[4:].sum())
    nac_zero = model.gain("C19b", model.baseline) == 0 and model.gain("C19a", model.baseline) > 0
    sums_ok = bool(table.set_index("control_id").loc["C20", ["cash_first_year_low", "cash_first_year_likely",
                                                              "cash_first_year_high"]].tolist() == [0, 7200, 172800])
    at = new_app(120)
    at.session_state["role"] = "Executive"
    at.run()
    at.switch_page("screens/5_budget_planner.py").run()
    page = {m.label: m.value for m in at.metric}
    page_ok = (not at.exception and page.get("Coverage on the system") == f"{default['after']['coverage_on_system']}%"
               and any("Staff hours ran out first" in m.value for m in at.markdown))
    # edit: make C19a free in cash and time -> it must be funded at the default budget
    at.session_state["planner_edits"] = {"likely": c.pl.pd.DataFrame({"cash": [0.0], "hours": [0.0]}, index=["C19a"])}
    at.run()
    edit_ok = not at.exception and any("C19a" in m.value for m in at.markdown if m.value.startswith("1."))
    at.session_state["planner_edits"] = {}
    at_planner = new_app(120)
    at_planner.session_state["role"] = "Executive"
    at_planner.run()
    at_planner.switch_page("screens/5_budget_planner.py").run()
    at.switch_page("screens/4_scorecard.py").run()
    snaps = c.scorecard(DB)["snapshots"]
    plan_bar = (not at.exception and "planned" in set(snaps["id"])
                and any("plan, not a measurement" in x.value for x in at.caption))
    # refinements: staff-hours sensitivity, contractor hours, ranking rule
    sens = {h: model.plan(costs, 250_000, h) for h in (500, 1_000, 2_000)}
    sens_ok = (sens[500]["after"]["risk_covered"] < sens[1_000]["after"]["risk_covered"]
               < sens[2_000]["after"]["risk_covered"]
               and all(sens[h]["cash_used"] < 100_000 and sens[h]["binding"] == "staff hours" for h in (500, 1_000)))
    summary = json.loads((APP.parent / "data" / "external" / "gsa_calc" / "summary.json").read_text())
    gsa = summary["queries"]["information security analyst"]
    rate_ok = (c.pl.CONTRACTOR_RATE == {"low": gsa["p25"], "likely": gsa["median"], "high": gsa["p75"]}
               and summary["downloaded"] == "2026-12-05")
    bought = model.plan(costs, 250_000, 1_000, contractor_rate=c.pl.CONTRACTOR_RATE["likely"])
    contractor_ok = (bought["contractor_hours"] > 0 and bought["binding"] == "cash"
                     and bought["after"]["risk_covered"] >= default["after"]["risk_covered"]
                     and abs(bought["contractor_cash"] - bought["contractor_hours"] * c.pl.CONTRACTOR_RATE["likely"]) < 1)
    rc = default["rank_compare"]
    rank_ok = (rc[default["rank"]]["risk_covered"] == max(v["risk_covered"] for v in rc.values())
               and bought["rank_compare"][bought["rank"]]["risk_covered"]
               == max(v["risk_covered"] for v in bought["rank_compare"].values()))
    sens_table = next((df.value for df in at_planner.dataframe if "Staff hours a year" in df.value.columns), None)
    page_refine = (sens_table is not None and len(sens_table) == 3
                   and any("not a guaranteed optimum" in m.value for m in at_planner.markdown))
    at_planner.toggle[0].set_value(True).run()
    shown_on = {m.label: m.value for m in at_planner.metric}
    toggle_ok = (not at_planner.exception
                 and shown_on.get("Coverage on the system") == f"{bought['after']['coverage_on_system']}%")
    refine_ok = sens_ok and rate_ok and contractor_ok and rank_ok and page_refine and toggle_ok
    print(f"{'OK ' if refine_ok else 'BAD'} planner refinements: at $250k, 500 / 1,000 / 2,000 h -> "
          + " / ".join(f"{sens[h]['after']['coverage_on_system']}% ({k_(sens[h]['cash_used'])})" for h in sens)
          + f"; contractor hours at ${c.pl.CONTRACTOR_RATE['likely']}/h (GSA CALC+ median): "
          f"{bought['after']['coverage_on_system']}% with {bought['contractor_hours']:,.0f} h bought, cash binds; "
          f"rule used: per {default['rank']} ("
          + ", ".join(f"{r} {v['risk_covered']}%" for r, v in rc.items()) + f"), with contractors per {bought['rank']}")
    good = bool(different and full_all and flattens and nac_zero and sums_ok and page_ok and edit_ok and plan_bar
                and default["binding"] == "staff hours" and refine_ok)
    print(f"{'OK ' if good else 'BAD'} budget planner: tight $25k funds {list(tight['funded']['control'])} "
          f"({tight['after']['risk_covered']}% risk), full funds all {len(full['funded'])} "
          f"({full['after']['risk_covered']}%); $250k / 1,000 h bound by {default['binding']}; curve flattens "
          f"({curve[0]}% -> {curve[4]}% by $100k -> {curve[-1]}%); C19b adds no coverage; edits re-plan; "
          f"planned bar on the Scorecard" + "".join(f"\n      {e.value}" for e in at.exception))
    return good


OVERRIDES = {"CVE-2024-55591", "CVE-2020-12812"}


def route_overrides_ok(c):
    """The documented exceptions are applied, labelled and reported; nothing else departs from CTID."""
    import csv
    routes = c.kev_routes(DB)
    o = routes.loc[sorted(OVERRIDES)]
    applied = bool((o["route"] == "internet").all() and (o["route_source"] == "KEV description").all())
    others = routes.drop(index=sorted(OVERRIDES))
    ctid_only = bool((others["route"] == others["ctid_route"]).all()
                     and others["route_source"].isin(["CTID"]).eq(others["route"] != "not classified").all())
    with open(REPORTS / "step2_4_join_report.csv", newline="") as f:
        report = {r["id"]: r["detail"] for r in csv.DictReader(f) if r["kind"] == "kev_route_override"}
    reported = set(report) == OVERRIDES and all("KEV description: \"" in d for d in report.values())
    labelled = bool(c.kev_items(DB).set_index("cve").loc[sorted(OVERRIDES), "route_detail"]
                    .eq("usable from the internet (KEV description)").all())
    vpn = c.entry_doors(DB).loc["SYS-VPN"]
    no_nan = not c.kev_items(DB)["route_detail"].str.contains("nan").any()   # "not classified (nan)" bug, Dec 5
    good = applied and ctid_only and reported and labelled and no_nan
    print(f"{'OK ' if good else 'BAD'} route overrides: {sorted(OVERRIDES)} -> internet (KEV description), "
          f"in join report; all other {len(others)} routes from CTID alone (VPN now {vpn['kev_internet']} from "
          f"internet, paths {vpn['paths_internet']} / {vpn['paths_inside']})")
    return good


if __name__ == "__main__":
    main()
