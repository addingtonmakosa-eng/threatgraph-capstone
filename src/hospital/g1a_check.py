"""Gate G1a (docs/MULTI_HOSPITAL_PLAN.md, section 6): is a database built by build_hospital.py from Willowmere's
CSVs identical to the hand-built `hospital` database? Read-only (every query runs in a read transaction).

    ~/capstone-venv/bin/python src/hospital/g1a_check.py --candidate hospital-g1test

Two parts:
1. Headline numbers, computed on BOTH databases with the same functions the notebook and apps use, and compared
   with the expected values written in the plan's G1a row (exact, no tolerance).
2. Full content comparison: every node (labels + all properties) and every relationship (both ends, type, all
   properties), as multisets. Only timestamps that a rebuild must change are ignored, and each one is listed:
   Metadata.loaded_at and Snapshot.date / taken_at. One known exception is skipped by name with its reason:
   dep_in_degree / dep_betweenness, written onto `hospital` by notebooks/Hospital_Layer.ipynb (see NOTEBOOK_WRITTEN).
Exit code 0 only if everything matches.
"""
import argparse
import json
import logging
import sys
from collections import Counter
from pathlib import Path

from neo4j import RoutingControl

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db, exposure, paths, planner as pl, profile, registry  # noqa: E402
from queries import costs as cost_data  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import scorecard as sc  # noqa: E402
from queries import story as story_q  # noqa: E402

logging.getLogger("neo4j").setLevel(logging.ERROR)

# The plan's G1a row (values as documented in docs/PROJECT_CONTEXT.md, Results)
EXPECTED = {
    "nodes (excl. Metadata)": 2370, "relationships": 30349,
    "coverage on paper (compliance) %": 69.5, "coverage defenses we have (mitigation) %": 55.8,
    "coverage on the system %": 38.5,
    "login system down: systems hit": 13, "login system down: departments hit": 10,
    "Active Directory exposure score": 0.80,
    "planner $250k / 1,000 h: on the system %": 51.7, "planner $250k / 1,000 h: cash used ($k)": 26,
    "KEV paths total": 82, "KEV paths from Patient portal": 80, "KEV paths from VPN / remote access": 2,
}
# Properties skipped in the content comparison, each with its reason (decided Dec 13, G1a option 1).
IGNORED = {"Metadata": {"loaded_at"}, "Snapshot": {"date", "taken_at"}}
IGNORED_REASON = "timestamps that must change on a rebuild"
# Known exception: GDS scores that notebooks/Hospital_Layer.ipynb writes back onto `hospital` (degree and betweenness
# on the "needs" projection, its single-points-of-failure section). They are notebook results, not hospital data:
# no loader or CSV creates them and no screen reads them, so a fresh build cannot (and need not) have them.
NOTEBOOK_WRITTEN = {"System": {"dep_in_degree", "dep_betweenness"},
                    "ClinicalService": {"dep_in_degree", "dep_betweenness"}}
NOTEBOOK_REASON = "GDS scores written by notebooks/Hospital_Layer.ipynb, not by any loader; no screen reads them"


def skipped(label):
    return IGNORED.get(label, set()) | NOTEBOOK_WRITTEN.get(label, set())


def headline(driver, database):
    """The G1a numbers for one database, with the shared functions (nothing recomputed here)."""
    ro = lambda q: driver.execute_query(q, database_=db.hospital_db(database), routing_=RoutingControl.READ,
                                        result_transformer_=lambda r: r.to_df())
    counts = ro("RETURN COUNT { MATCH (n) WHERE NOT n:Metadata } AS n, COUNT { MATCH ()-[r]->() } AS r").iloc[0]
    prof = sorted(hq.profile_techniques(driver, database=database))
    pairs = hq.technique_pairs(driver, prof, database=database)
    levels = sc.coverage_levels(driver, prof, pairs, database=database)
    systems_hit, departments_hit = story_q.impact(driver, "SYS-AD", database=database)
    table = hq.systems(driver, database=database)
    deps, reach = hq.dependencies(driver, database=database), hq.service_reach(driver, database=database)
    sys_f, _ = hq.build_factors(pairs, hq.kev_sets(hq.likely_kev(driver, database=database)), table, deps, reach)
    ad_score = float(exposure.score(sys_f).loc["SYS-AD", "score"])
    model = pl.build_model(driver, prof, profile.SEED_IDS, pairs, reach, database=database)
    controls = hq.run(driver, database, "MATCH (c:Control) RETURN c.id AS control_id, c.name AS name, c.status AS status")
    costs = pl.scenario_costs(cost_data.control_table(cost_data.components(registry.data_dir(database) / "control_costs.csv"),
                                                      controls), "likely")
    plan = model.plan(costs, 250_000, 1_000)
    kp = paths.kev_paths(driver, prof, database=database)
    by_entry = kp.groupby("entry")["cve"].size().to_dict() if "entry" in kp else {}
    return {
        "nodes (excl. Metadata)": int(counts["n"]), "relationships": int(counts["r"]),
        "coverage on paper (compliance) %": levels["compliance"],
        "coverage defenses we have (mitigation) %": levels["mitigation"],
        "coverage on the system %": levels["on_system"],
        "login system down: systems hit": len(systems_hit), "login system down: departments hit": len(departments_hit),
        "Active Directory exposure score": round(ad_score, 2),
        "planner $250k / 1,000 h: on the system %": plan["after"]["coverage_on_system"],
        "planner $250k / 1,000 h: cash used ($k)": round(plan["cash_used"] / 1000),
        "planner funds": ", ".join(plan["funded"]["control"]),
        "KEV paths total": len(kp),
        "KEV paths from Patient portal": by_entry.get("Patient portal", 0),
        "KEV paths from VPN / remote access": by_entry.get("VPN / remote access", 0),
    }


def content(driver, database):
    """Every node and relationship as comparable text (timestamps listed in IGNORED left out)."""
    ro = lambda q: driver.execute_query(q, database_=db.hospital_db(database), routing_=RoutingControl.READ).records
    def clean(labels, props):
        drop = set().union(*(skipped(l) for l in labels))
        return {k: (str(v) if not isinstance(v, (int, float, str, bool, list)) else v)
                for k, v in sorted(props.items()) if k not in drop}
    key = lambda labels, props: f"{':'.join(sorted(labels))}/{props.get('id', props.get('name'))}"
    nodes = Counter(json.dumps([sorted(r["l"]), clean(r["l"], r["p"])], sort_keys=True, default=str)
                    for r in ro("MATCH (n) RETURN labels(n) AS l, properties(n) AS p"))
    rels = Counter(json.dumps([key(r["la"], r["pa"]), r["t"], key(r["lb"], r["pb"]), clean([], r["p"])],
                              sort_keys=True, default=str)
                   for r in ro("MATCH (a)-[x]->(b) RETURN labels(a) AS la, properties(a) AS pa, type(x) AS t, "
                               "properties(x) AS p, labels(b) AS lb, properties(b) AS pb"))
    return nodes, rels


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reference", default="hospital")
    ap.add_argument("--candidate", required=True)
    args = ap.parse_args()
    driver = db.connect()

    ref, cand = headline(driver, args.reference), headline(driver, args.candidate)
    ok = True
    print(f"{'number':45} {'expected':>9} {args.reference:>16} {args.candidate:>16}")
    for k in list(EXPECTED) + ["planner funds"]:
        e = EXPECTED.get(k, "")
        good = ref.get(k) == cand.get(k) and (k not in EXPECTED or cand.get(k) == e)
        ok &= good
        print(f"{'OK ' if good else 'BAD'} {k:41} {str(e):>9} {str(ref.get(k)):>16} {str(cand.get(k)):>16}")

    (rn, rr), (cn, cr) = content(driver, args.reference), content(driver, args.candidate)
    for what, a, b in [("nodes", rn, cn), ("relationships", rr, cr)]:
        only_ref, only_cand = a - b, b - a
        same = not only_ref and not only_cand
        ok &= same
        print(f"{'OK ' if same else 'BAD'} content: {sum(a.values()):,} {what} compared, "
              f"{sum(only_ref.values())} only in {args.reference}, {sum(only_cand.values())} only in {args.candidate}")
        for x in list(only_ref)[:5]:
            print(f"      only in {args.reference}: {x[:220]}")
        for x in list(only_cand)[:5]:
            print(f"      only in {args.candidate}: {x[:220]}")
    print(f"    skipped ({IGNORED_REASON}): " + "; ".join(f"{l}.{', '.join(sorted(p))}" for l, p in IGNORED.items()))
    print(f"    skipped, known exception ({NOTEBOOK_REASON}): "
          + "; ".join(f"{l}.{', '.join(sorted(p))}" for l, p in NOTEBOOK_WRITTEN.items()))
    print("\nG1a PASSED." if ok else "\nG1a FAILED - see above.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
