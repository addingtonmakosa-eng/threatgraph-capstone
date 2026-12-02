"""Phase 2 safety check: prove the graded Phase 1 work is untouched. Read-only.

Run after every Phase 2 step:
    ~/capstone-venv/bin/python src/hospital/check_isolation.py

Checks
1. notebooks/ThreatGraph_Analysis.ipynb has no changes since the last git commit.
2. Its saved output still reports 1,842 nodes and 21,838 relationships (EDA 1).
3. The default `neo4j` database still holds 1,842 nodes and 21,838 relationships.
4. Reports the `hospital` database counts (ATT&CK part and hospital-layer part).

It deliberately does NOT re-run the graded notebook: running it would rewrite the
notebook file and re-write GDS scores into the default database.
"""
import json
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402

GRADED = PROJECT / "notebooks" / "ThreatGraph_Analysis.ipynb"
EXPECTED = (1842, 21838)
ATTACK_LABELS = ["Group", "Campaign", "Technique", "Tactic", "Software", "Mitigation"]

COUNTS = """
MATCH (n) WHERE NOT n:Metadata WITH count(n) AS nodes
MATCH ()-[r]->() RETURN nodes, count(r) AS rels
"""
# ATT&CK-only counts: nodes with an ATT&CK label, relationships between two ATT&CK nodes
ATTACK_COUNTS = """
MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels) WITH count(n) AS nodes
MATCH (a)-[r]->(b) WHERE any(l IN labels(a) WHERE l IN $labels) AND any(l IN labels(b) WHERE l IN $labels)
RETURN nodes, count(r) AS rels
"""


def main():
    ok = True

    diff = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", str(GRADED)], cwd=PROJECT)
    unchanged = diff.returncode == 0
    ok &= unchanged
    print(f"{'OK ' if unchanged else 'BAD'} graded notebook file unchanged since last commit")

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

    total = tuple(driver.execute_query(COUNTS, database_="hospital").records[0].values())
    attack = tuple(driver.execute_query(ATTACK_COUNTS, {"labels": ATTACK_LABELS}, database_="hospital").records[0].values())
    ok &= attack == EXPECTED
    print(f"{'OK ' if attack == EXPECTED else 'BAD'} 'hospital' ATT&CK part: {attack[0]:,} nodes, {attack[1]:,} relationships")
    print(f"    'hospital' total: {total[0]:,} nodes, {total[1]:,} relationships "
          f"(hospital layer adds {total[0] - attack[0]:,} nodes, {total[1] - attack[1]:,} relationships)")
    driver.close()

    print("\nAll isolation checks passed." if ok else "\nISOLATION CHECK FAILED - see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
