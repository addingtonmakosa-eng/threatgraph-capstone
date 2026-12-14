"""Phase 4, step 4.1: store a coverage Snapshot in one hospital database (the scorecard's baseline).

    ~/capstone-venv/bin/python src/hospital/snapshot.py --database hospital            # store the baseline (once)
    ~/capstone-venv/bin/python src/hospital/snapshot.py --database hospital --replace  # overwrite it after a data change
    ~/capstone-venv/bin/python src/hospital/snapshot.py --database hospital --plan     # store the default plan
                                                          # ($250k cash, 1,000 staff hours, likely costs)
    --data DIR: the folder whose control_costs.csv the plan uses (default data/hospital).

A (:Snapshot) node records, on a date: the coverage figures (compliance view, mitigation view, on the system;
strict, lenient, ceiling), the HHS goals met, and the status of every control (controls_state, as JSON text).
The scorecard reads it to show coverage over time without inventing history: today there is only the
baseline. The budget planner adds a "planned" state (id 'planned', source_type 'simulated'); the app's
"Show this plan on the Scorecard" button replaces it.

Idempotent: MERGE on id 'baseline'. If a baseline already exists with different figures, nothing is changed
unless --replace is given, so the baseline can't drift silently. Provenance: source_type 'assumed' (the
figures are computed from the assumed hospital controls), source_ref = this script.
"""
import sys
from datetime import date, datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from hospital import cli  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import costs  # noqa: E402
from queries import planner as pl  # noqa: E402
from queries import profile  # noqa: E402
from queries import scorecard as sc  # noqa: E402

BASELINE_ID = "baseline"
DEFAULT_PLAN = {"cash_budget": 250_000, "hours_limit": 1_000, "case": "likely"}


def store_default_plan(database, data):
    driver = db.connect()
    prof = hq.profile_techniques(driver, database=database)
    model = pl.build_model(driver, prof, profile.SEED_IDS, hq.technique_pairs(driver, prof, database=database),
                           hq.service_reach(driver, database=database), database=database)
    plan_costs = pl.scenario_costs(costs.control_table(costs.components(data / "control_costs.csv")),
                                   DEFAULT_PLAN["case"])
    plan = model.plan(plan_costs, DEFAULT_PLAN["cash_budget"], DEFAULT_PLAN["hours_limit"])
    label = pl.save_plan(driver, plan, DEFAULT_PLAN["cash_budget"], DEFAULT_PLAN["hours_limit"], DEFAULT_PLAN["case"],
                         database=database)
    driver.close()
    print(f"Stored snapshot 'planned': {label}")
    print(f"  funds {list(plan['funded']['control'])}; limit that bound: {plan['binding']}; after: {plan['after']}")
    return 0


def main(database, replace=False):
    driver = db.connect()
    profile_ids = hq.profile_techniques(driver, database=database)
    values = sc.snapshot_values(driver, profile_ids, hq.technique_pairs(driver, profile_ids, database=database),
                                database=database)

    existing = sc.snapshots(driver, database=database)
    existing = existing[existing["id"] == BASELINE_ID]
    if not existing.empty:
        old = existing.iloc[0]
        changed = {f: (old[f], values[f]) for f in sc.SNAPSHOT_FIELDS if old[f] != values[f]}
        if not changed:
            print(f"Baseline already stored ({old['date']}) and matches the current graph. Nothing to do.")
            return 0
        if not replace:
            print(f"Baseline stored on {old['date']} differs from the current graph; not changed "
                  f"(use --replace to overwrite):")
            for f, (a, b) in changed.items():
                print(f"  {f}: {a} -> {b}")
            return 1

    driver.execute_query("CREATE CONSTRAINT snapshot_id IF NOT EXISTS FOR (s:Snapshot) REQUIRE s.id IS UNIQUE",
                         database_=db.hospital_db(database))
    driver.execute_query(
        """MERGE (s:Snapshot {id: $id})
           SET s += $values, s.kind = 'baseline', s.label = 'Baseline: controls as they are today',
               s.date = date($date), s.taken_at = $taken_at, s.source_type = 'assumed',
               s.source_ref = 'computed by src/hospital/snapshot.py from the hospital database (controls are assumed)'""",
        {"id": BASELINE_ID, "values": values, "date": date.today().isoformat(),
         "taken_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")}, database_=db.hospital_db(database))
    stored = sc.snapshots(driver, database=database)
    driver.close()
    print(f"Stored snapshot '{BASELINE_ID}' ({date.today()}):")
    for f in sc.SNAPSHOT_FIELDS:
        print(f"  {f}: {stored.iloc[0][f]}")
    return 0


if __name__ == "__main__":
    args = cli.parse("Store the scorecard's baseline snapshot (or, with --plan, the default plan) in one hospital "
                     "database.", flags=["--plan", "--replace"])
    print(f"Database: {args.database}")
    sys.exit(store_default_plan(args.database, args.data) if args.plan else main(args.database, replace=args.replace))
