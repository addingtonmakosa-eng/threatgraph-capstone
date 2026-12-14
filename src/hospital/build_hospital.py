"""Build one hospital database from a folder of CSVs (docs/MULTI_HOSPITAL_PLAN.md, section 3.4).

    ~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-g1test --data data/hospital
    ~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-g1test --drop   # remove it
    ~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-juniper --profile profiles/juniper

With --profile: first compile profiles/<slug>/profile.yaml into profiles/<slug>/compiled/ (compile_profile.py),
build from that folder, then run the health check and register the hospital in profiles/registry.yaml.

What it does, in order (the same steps and order as the README's manual build of `hospital`):
  1. drop and recreate the database (plan D7: a rebuild never keeps rows the new data no longer has)
  2. ATT&CK (shared knowledge)          src/load_neo4j.py data/processed --database X
  3. hospital layer                     src/hospital/load_hospital.py
  4. HHS goals, HICP, NIST, CTID        src/hospital/load_requirements.py
  5. CISA KEV flaws                     src/hospital/load_kev.py
  6. CISA #StopRansomware advisories    src/hospital/load_advisories.py
  7. scorecard baseline + default plan  src/hospital/snapshot.py, snapshot.py --plan
  8. isolation check                    src/hospital/check_isolation.py
Each step runs as its own process with the database, data folder and report folder passed explicitly, and the
build stops at the first step that fails. The full output goes to <reports>/build_log.txt.

Safety (plan D2, D7):
- the database must be 'hospital-<slug>' (checked by db.hospital_db). Willowmere's `hospital` is refused: it is
  hand-built and never rebuilt. 'neo4j' and 'system' are refused by the guard.
- load_neo4j.py is never called with --reset (the database is recreated empty instead).
- reports go to outputs/builds/<database>/ by default, never into Willowmere's data/hospital/reports/.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402

WILLOWMERE = "hospital"
PY = sys.executable


def target(name):
    """The database to build: a guarded hospital name, but never Willowmere's."""
    name = db.hospital_db(name)
    if name == WILLOWMERE or not name.startswith("hospital-"):
        raise argparse.ArgumentTypeError(f"Refusing {name!r}: the builder only builds 'hospital-<slug>' databases "
                                         "(Willowmere's 'hospital' is never rebuilt).")
    return name


def system_query(driver, cypher):
    """Database administration (create / drop) runs on Neo4j's `system` database. Names are backticked:
    a dash is only allowed inside backticks (plan D1, verified Dec 13)."""
    return driver.execute_query(cypher, database_="system")


def recreate(driver, name):
    system_query(driver, f"CREATE OR REPLACE DATABASE `{name}` WAIT")


def drop(driver, name):
    system_query(driver, f"DROP DATABASE `{name}` IF EXISTS WAIT")


def steps(name, data, reports):
    common = ["--database", name, "--data", str(data), "--reports", str(reports)]
    h = PROJECT / "src" / "hospital"
    return [
        ("ATT&CK (shared knowledge)", [PY, str(PROJECT / "src" / "load_neo4j.py"), str(PROJECT / "data" / "processed"),
                                       "--database", name]),
        ("hospital layer", [PY, str(h / "load_hospital.py"), *common]),
        ("HHS goals, HICP, NIST, CTID", [PY, str(h / "load_requirements.py"), *common]),
        ("CISA KEV flaws", [PY, str(h / "load_kev.py"), *common]),
        ("CISA advisories", [PY, str(h / "load_advisories.py"), *common]),
        ("scorecard baseline", [PY, str(h / "snapshot.py"), *common]),
        ("default plan snapshot", [PY, str(h / "snapshot.py"), *common, "--plan"]),
        ("isolation check", [PY, str(h / "check_isolation.py")]),
    ]


def profile_steps(name, profile_dir, reports):
    h = PROJECT / "src" / "hospital"
    return [("health check", [PY, str(h / "health_check.py"), "--database", name, "--out", str(reports / "health.md")])]


def main():
    ap = argparse.ArgumentParser(description="Build (or drop) one hospital database from a folder of CSVs.")
    ap.add_argument("--database", required=True, type=target, help="hospital-<slug> (required)")
    ap.add_argument("--data", type=Path, help="folder with the hospital CSVs (required unless --drop)")
    ap.add_argument("--reports", type=Path, help="report folder (default outputs/builds/<database>)")
    ap.add_argument("--profile", type=Path, help="profiles/<slug>: compile it, build from the result, register it")
    ap.add_argument("--drop", action="store_true", help="only drop the database")
    args = ap.parse_args()

    driver = db.connect()
    if args.drop:
        drop(driver, args.database)
        from queries import registry
        registry.unregister(args.database)   # the sidebar must never offer a hospital whose database is gone
        print(f"Dropped {args.database} and removed it from profiles/registry.yaml.")
        return 0
    if args.profile:
        from hospital.compile_profile import Compiler
        args.data = args.profile / "compiled"
        Compiler(args.profile).write(args.data)
        print(f"Compiled {args.profile} -> {args.data} (report: {args.data / 'compile_report.md'})")
    if args.data is None:
        ap.error("--data or --profile is required")
    data = args.data.resolve()
    reports = (args.reports or PROJECT / "outputs" / "builds" / args.database).resolve()
    if reports == (PROJECT / "data" / "hospital" / "reports").resolve():
        ap.error("refusing to write into Willowmere's report folder")
    reports.mkdir(parents=True, exist_ok=True)
    log = open(reports / "build_log.txt", "w")

    start = time.time()
    print(f"Building {args.database} from {data}\n  reports: {reports}")
    recreate(driver, args.database)
    driver.close()
    print(f"  {'1.':3} recreated {args.database} (empty)")
    def run_steps(todo, first):
        for i, (what, cmd) in enumerate(todo, start=first):
            t = time.time()
            result = subprocess.run(cmd, cwd=PROJECT, capture_output=True, text=True)
            log.write(f"\n===== {i}. {what}\n$ {' '.join(cmd[1:])}\n{result.stdout}{result.stderr}")
            status = "OK " if result.returncode == 0 else "FAILED"
            print(f"  {str(i) + '.':3} {what:30} {status} ({time.time() - t:.1f} s)")
            if result.returncode != 0:
                # The isolation check's last lines say which database failed; show the tail of the output.
                print("\n".join("      " + line for line in (result.stdout + result.stderr).strip().splitlines()[-15:]))
                print(f"\nBuild STOPPED at step {i}. Full output: {reports / 'build_log.txt'}")
                return False
        return True

    main_steps = steps(args.database, data, reports)
    if not run_steps(main_steps, 2):
        log.close()
        return 1
    if args.profile:
        # register only after a complete, isolation-checked build; the health check then finds the hospital's files
        import json
        from datetime import date
        from queries import registry
        info = json.loads((data / "hospital.json").read_text())
        registry.register(args.database, slug=info["slug"], name=info["name"], short=info.get("short", info["name"]),
                          fictional_line=info["fictional_line"], data=str(data.relative_to(PROJECT)),
                          built_by=f"compiled from {args.profile} on {date.today().isoformat()}")
        print(f"      registered {args.database} in profiles/registry.yaml")
        if not run_steps(profile_steps(args.database, args.profile, reports), 2 + len(main_steps)):
            log.close()
            return 1
    log.close()
    print(f"\nBuilt {args.database} in {time.time() - start:.0f} s. Full output: {reports / 'build_log.txt'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
