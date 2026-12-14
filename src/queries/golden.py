"""Golden numbers: the headline numbers of one hospital's story, recomputed from its database.

A person reads them once and approves them (outputs/golden/<database>.json, "approved_by" filled in). After that,
story/smoke_any.py fails if any of them changes, so a code change can never silently move a hospital's story.

Write a proposal (not approved) with:
    ~/capstone-venv/bin/python src/queries/golden.py --database hospital-juniper
"""
import argparse
import datetime as dt
import json
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from queries import db  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import story as story_q  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "outputs" / "golden"


def numbers(driver, *, database):
    """Every number and pick the story shows as a headline, as plain JSON values."""
    database = db.hospital_db(database)
    out = {}
    n = lambda q: int(hq.run(driver, database, q)["n"][0])
    out["departments"] = n("MATCH (c:ClinicalService) RETURN count(c) AS n")
    out["systems"] = n("MATCH (s:System) RETURN count(s) AS n")
    out["nodes"] = n("MATCH (x) WHERE NOT x:Metadata RETURN count(x) AS n")   # as check_isolation counts
    out["relationships"] = n("MATCH ()-[r]->() RETURN count(r) AS n")
    route = story_q.best_route(driver, database=database)
    out["route"] = None if route is None else "/".join(str(route[k]) for k in
                                                       ["cve", "technique", "entry", "hub", "system", "service"])
    out["doors"] = sorted(story_q.door_routes(driver, database=database).get("door", []))
    centre, _ = story_q.weak_point_centre(driver, database=database)
    systems_hit, departments_hit = story_q.impact(driver, centre, database=database)
    out["weak_point"] = f"{centre}: {len(systems_hit)} systems, {len(departments_hit)} departments"
    flaw = story_q.newest_flaw(driver, database=database)
    out["newest_flaw"] = None if flaw is None else f"{flaw['cve']} on {flaw['system']}: " \
                                                   f"{len(flaw['systems_hit'])} systems, {len(flaw['departments_hit'])} departments"
    out["recovery_traps"] = int(len(story_q.mutual_dependencies(driver, database=database)))
    dm = story_q.defense_model_any(driver, database=database)
    out["compliance_pct"] = round(float(dm["levels"]["compliance"]), 1)
    out["mitigation_pct"] = round(float(dm["levels"]["mitigation"]), 1)
    out["coverage_now"] = list(dm["range_now"])
    out["coverage_after_plan"] = list(dm["range_after"])
    out["ceiling_pct"] = round(float(dm["ceiling"]), 1)
    out["plan"] = dm["plan"]["funded"]
    out["plan_cash"] = round(float(dm["plan"]["cash_used"]))
    out["verify_first"] = list(dm["plan"]["verify_first"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--database", required=True)
    args = ap.parse_args()
    d = db.connect()
    try:
        nums = numbers(d, database=args.database)
    finally:
        d.close()
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{args.database}.json"
    if path.exists() and json.loads(path.read_text()).get("approved_by"):
        print(f"{path} is already approved; not overwritten. Delete it to propose new numbers.")
        return 1
    path.write_text(json.dumps({"database": args.database, "proposed_on": dt.date.today().isoformat(),
                                "approved_by": None, "numbers": nums}, indent=2) + "\n")
    print(json.dumps(nums, indent=2))
    print(f"Proposed (NOT approved) -> {path}. A person checks each number, then sets approved_by.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
