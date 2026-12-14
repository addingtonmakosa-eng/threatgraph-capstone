"""Phase 2 safety check: prove the graded Phase 1 work is untouched. Read-only.

Run after every Phase 2 step:
    ~/capstone-venv/bin/python src/hospital/check_isolation.py

Checks
1. notebooks/ThreatGraph_Analysis.ipynb is identical to the git tag `notebook-submitted` (and has no
   uncommitted changes).
2. Its saved output still reports 1,842 nodes and 21,838 relationships (EDA 1).
3. The default `neo4j` database holds exactly 1,842 nodes and 21,838 relationships.
4. Every hospital database (`hospital` = Willowmere, and each `hospital-<slug>`): its ATT&CK part is exactly
   1,842 / 21,838; totals are reported. Willowmere's `hospital` must still total 2,370 / 30,349 (it is
   never rebuilt).
5. Lists GDS projections still in memory (a warning, not a failure: the app may be running).

It deliberately does NOT re-run the graded notebook: running it would rewrite the
notebook file and re-write GDS scores into the default database.
"""
import json
import logging
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402

logging.getLogger("neo4j").setLevel(logging.ERROR)   # hide notices such as "label Metadata does not exist"

GRADED = PROJECT / "notebooks" / "ThreatGraph_Analysis.ipynb"
EXPECTED = (1842, 21838)
WILLOWMERE = ("hospital", (2370, 30349))
SUBMITTED_TAG = "notebook-submitted"
ATTACK_LABELS = ["Group", "Campaign", "Technique", "Tactic", "Software", "Mitigation"]

# COUNT {} subqueries always return one row, even for an empty database.
COUNTS = """
RETURN COUNT { MATCH (n) WHERE NOT n:Metadata } AS nodes, COUNT { MATCH ()-[r]->() } AS rels
"""
# ATT&CK-only counts: nodes with an ATT&CK label, relationships between two ATT&CK nodes
ATTACK_COUNTS = """
RETURN COUNT { MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) } AS nodes,
       COUNT { MATCH (a)-[r]->(b) WHERE any(l IN labels(a) WHERE l IN $labels)
                                    AND any(l IN labels(b) WHERE l IN $labels) } AS rels
"""


def main():
    ok = True

    # Compare the file on disk with the submitted version (tag), not just with the last commit.
    diff = subprocess.run(["git", "diff", "--quiet", SUBMITTED_TAG, "--", str(GRADED)], cwd=PROJECT)
    unchanged = diff.returncode == 0
    ok &= unchanged
    print(f"{'OK ' if unchanged else 'BAD'} graded notebook identical to tag '{SUBMITTED_TAG}'"
          + ("" if diff.returncode in (0, 1) else " (tag missing?)"))

    nb = json.loads(GRADED.read_text())
    outputs = "".join("".join(o.get("text", "")) for c in nb["cells"] if c["cell_type"] == "code"
                      for o in c.get("outputs", []) if o.get("output_type") == "stream")
    shows = "Total: 1,842 nodes, 21,838 relationships" in outputs
    ok &= shows
    print(f"{'OK ' if shows else 'BAD'} graded notebook output shows 1,842 / 21,838")

    driver = db.connect()
    default = tuple(driver.execute_query(COUNTS, database_="neo4j").records[0].values())
    ok &= default == EXPECTED
    print(f"{'OK ' if default == EXPECTED else 'BAD'} default database 'neo4j': {default[0]:,} nodes, {default[1]:,} relationships")

    names = [r["name"] for r in driver.execute_query(
        "SHOW DATABASES YIELD name, currentStatus WHERE currentStatus = 'online' RETURN DISTINCT name ORDER BY name",
        database_="system").records]
    hospitals = [n for n in names if n.startswith("hospital")]
    ok &= WILLOWMERE[0] in hospitals
    if WILLOWMERE[0] not in hospitals:
        print("BAD Willowmere's 'hospital' database is missing")
    for name in hospitals:
        database = db.hospital_db(name)
        total = tuple(driver.execute_query(COUNTS, database_=database).records[0].values())
        attack = tuple(driver.execute_query(ATTACK_COUNTS, {"labels": ATTACK_LABELS}, database_=database).records[0].values())
        ok &= attack == EXPECTED
        print(f"{'OK ' if attack == EXPECTED else 'BAD'} '{name}' ATT&CK part: {attack[0]:,} nodes, {attack[1]:,} relationships")
        line = (f"    '{name}' total: {total[0]:,} nodes, {total[1]:,} relationships "
                f"(hospital layer adds {total[0] - attack[0]:,} nodes, {total[1] - attack[1]:,} relationships)")
        if name == WILLOWMERE[0]:
            same = total == WILLOWMERE[1]
            ok &= same
            line = f"{'OK ' if same else 'BAD'} " + line.strip() + f"; expected {WILLOWMERE[1][0]:,} / {WILLOWMERE[1][1]:,}"
        print(line)

    graphs = [(r["graphName"], r["database"]) for r in driver.execute_query(
        "CALL gds.graph.list() YIELD graphName, database RETURN graphName, database", database_="neo4j").records]
    print("    GDS projections in memory: " + (", ".join(f"{g} ({d})" for g, d in graphs) if graphs else "none"))
    driver.close()

    print("\nAll isolation checks passed." if ok else "\nISOLATION CHECK FAILED - see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
