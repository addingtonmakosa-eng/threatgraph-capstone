"""ThreatGraph loader: load ETL CSVs into Neo4j and validate counts.

Usage:
    export NEO4J_URI=bolt://localhost:7687 NEO4J_USER=neo4j NEO4J_PASSWORD=...
    python src/load_neo4j.py data/processed            # load (idempotent, uses MERGE)
    python src/load_neo4j.py data/processed --reset    # wipe the database first (default `neo4j` only)
    python src/load_neo4j.py data/processed --database hospital-<slug>   # the shared ATT&CK part of a hospital db

The database is named explicitly with --database (default "neo4j", the graded database). NEO4J_DATABASE is
never read (docs/MULTI_HOSPITAL_PLAN.md, D2), and --reset is refused for hospital databases: the hospital
builder drops and recreates a database instead of wiping it.
"""
import csv
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

from neo4j import GraphDatabase

LABELS = ["Group", "Campaign", "Technique", "Tactic", "Software", "Mitigation"]
REL_TYPES = {"USES", "MITIGATES", "SUBTECHNIQUE_OF", "ATTRIBUTED_TO", "PART_OF"}
BATCH = 1000


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def batches(rows, n=BATCH):
    for i in range(0, len(rows), n):
        yield rows[i:i + n]


def load_env(path=Path(__file__).resolve().parent.parent / ".env"):
    """Read KEY=VALUE lines from the project .env into os.environ (without overriding)."""
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


def main(data_dir, reset=False, database="neo4j"):
    if database not in ("neo4j",) and not (database.startswith("hospital") and database != "system"):
        sys.exit(f"Refusing to load into {database!r}: use 'neo4j' or a 'hospital' / 'hospital-<slug>' database.")
    if reset and database != "neo4j":
        sys.exit("--reset is only allowed on the default 'neo4j' database (hospital databases are rebuilt by "
                 "src/hospital/build_hospital.py, which drops and recreates them).")
    load_env()
    if os.environ.get("NEO4J_PASSWORD", "") in ("", "PUT_YOUR_PASSWORD_HERE"):
        sys.exit("Set NEO4J_PASSWORD in the project .env file first.")
    data = Path(data_dir)
    summary = json.loads((data / "summary.json").read_text())
    uri = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
    auth = (os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"])
    db = database
    print(f"Database: {db}")

    with GraphDatabase.driver(uri, auth=auth) as driver:
        driver.verify_connectivity()
        run = lambda q, **p: driver.execute_query(q, p, database_=db)

        if reset:
            run("MATCH (n) CALL (n) { DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS")
            print("Database cleared.")

        # Uniqueness constraints on ATT&CK ID (also creates an index for fast lookups)
        for label in LABELS:
            run(f"CREATE CONSTRAINT {label.lower()}_id IF NOT EXISTS "
                f"FOR (n:{label}) REQUIRE n.id IS UNIQUE")

        # Nodes
        for label in LABELS:
            rows = read_csv(data / f"nodes_{label}.csv")
            for r in rows:
                if "is_subtechnique" in r:
                    r["is_subtechnique"] = r["is_subtechnique"] == "True"
                for k in ("platforms", "tactics", "aliases"):
                    if k in r:
                        r[k] = [x for x in r[k].split(";") if x]
            for b in batches(rows):
                run(f"UNWIND $rows AS r MERGE (n:{label} {{id: r.id}}) SET n += r", rows=b)
            print(f"Loaded {len(rows):5} {label} nodes")

        # Relationships, grouped by (start label, type, end label) so labels can be in the query
        groups = defaultdict(list)
        for r in read_csv(data / "rels.csv"):
            assert r["start_label"] in LABELS and r["end_label"] in LABELS and r["type"] in REL_TYPES
            groups[(r["start_label"], r["type"], r["end_label"])].append(
                {"s": r["start_id"], "e": r["end_id"]})
        for (sl, t, el), rows in sorted(groups.items()):
            for b in batches(rows):
                run(f"UNWIND $rows AS r MATCH (a:{sl} {{id: r.s}}) MATCH (b:{el} {{id: r.e}}) "
                    f"MERGE (a)-[:{t}]->(b)", rows=b)
            print(f"Loaded {len(rows):5} ({sl})-[:{t}]->({el})")

        # Metadata node recording the ATT&CK version used
        run("MERGE (m:Metadata {name: 'ThreatGraph'}) SET m.attack_version = $v, m.loaded_at = datetime()",
            v=summary["attack_version"])

        # Validate against the ETL summary
        print("\nValidation (expected vs. in Neo4j):")
        ok = True
        for label, expected in summary["node_counts"].items():
            got = run(f"MATCH (n:{label}) RETURN count(n) AS c").records[0]["c"]
            ok &= got == expected
            print(f"  {'OK ' if got == expected else 'BAD'} {label:28} {expected:6} {got:6}")
        for pattern, expected in summary["relationship_counts"].items():
            sl, rest = pattern[1:].split(")-[:", 1)
            t, el = rest.split("]->(")
            el = el.rstrip(")")
            got = run(f"MATCH (:{sl})-[r:{t}]->(:{el}) RETURN count(r) AS c").records[0]["c"]
            ok &= got == expected
            print(f"  {'OK ' if got == expected else 'BAD'} {pattern:45} {expected:6} {got:6}")
        print("\nAll counts match." if ok else "\nCOUNT MISMATCH - check the output above.")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    args = sys.argv[1:]
    database = args[args.index("--database") + 1] if "--database" in args else "neo4j"
    main(args[0], reset="--reset" in args, database=database)
