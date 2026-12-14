"""Step 2.3 report: techniques per HHS goal, and the "NIST breadth" effect. Read-only.

Two ways to say a technique is "covered" by the hospital's goals:
  Compliance view:  goal -[:MAPS_TO]-> NIST control -[:PROTECTS_AGAINST]-> technique   (CTID mappings)
  Mitigation view:  goal <-[:IMPLEMENTS]- control -[:ALIGNS_WITH]-> mitigation -[:MITIGATES]-> technique
Decision 1 in docs/PHASE2_PLAN.md: coverage numbers use the mitigation view; the compliance view is shown
to demonstrate how broad NIST mappings overstate coverage.

Goal status comes from its controls: met (all implemented), missing (all missing), otherwise partial.
This report is system-agnostic; per-system coverage (strict / lenient) is step 2.6.

    ~/capstone-venv/bin/python src/hospital/report_compliance.py
Writes data/hospital/reports/step2_3_goals.csv and step2_3_breadth.csv.
"""
import sys
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db, profile  # noqa: E402
from hospital import cli  # noqa: E402

# Folders default to Willowmere's; main() points them at --data / --reports (src/hospital/cli.py).
OUT = PROJECT / "data" / "hospital" / "reports"

GOALS = """
MATCH (g:Requirement {kind: 'HHS_CPG'})
OPTIONAL MATCH (c:Control)-[:IMPLEMENTS]->(g)
WITH g, collect(c.status) AS statuses
RETURN g.id AS goal_id, g.tier AS tier, g.title AS title,
       CASE WHEN all(s IN statuses WHERE s = 'implemented') THEN 'met'
            WHEN all(s IN statuses WHERE s = 'missing') THEN 'missing' ELSE 'partial' END AS status,
       COUNT { (g)-[:MAPS_TO]->(:Requirement {kind: 'NIST'}) } AS nist_controls,
       COUNT { (g)-[:MAPS_TO]->(n:Requirement {kind: 'NIST'}) WHERE EXISTS { (n)-[:PROTECTS_AGAINST]->() } } AS nist_with_ctid_mapping
ORDER BY g.tier DESC, goal_id
"""
# Technique sets per goal through each chain (all statuses; the status filter is applied in Python)
VIA_NIST = """
MATCH (g:Requirement {kind: 'HHS_CPG'})-[:MAPS_TO]->(:Requirement {kind: 'NIST'})-[:PROTECTS_AGAINST]->(t:Technique)
RETURN g.id AS goal_id, collect(DISTINCT t.id) AS techniques
"""
VIA_MITIGATIONS = """
MATCH (g:Requirement {kind: 'HHS_CPG'})<-[:IMPLEMENTS]-(c:Control)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t:Technique)
RETURN g.id AS goal_id, c.status AS control_status, collect(DISTINCT t.id) AS techniques
"""
PROFILE = """
CALL () {
  MATCH (s:Software)-[:USES]->(t:Technique) WHERE s.id IN $software RETURN t
  UNION
  MATCH (g:Group)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t
  UNION
  MATCH (g:Group)-[:USES]->(:Software)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t
}
RETURN collect(DISTINCT t.id) AS ids
"""
ANY_MITIGATION = "MATCH (:Mitigation)-[:MITIGATES]->(t:Technique) RETURN collect(DISTINCT t.id) AS ids"


def main():
    global OUT
    args = cli.parse("Per-goal and NIST-breadth compliance tables for one hospital database.")
    OUT = args.reports
    driver = db.connect()
    q = lambda c, **p: driver.execute_query(c, p, database_=args.database, result_transformer_=lambda r: r.to_df())
    goals = q(GOALS)
    via_nist = {r.goal_id: set(r.techniques) for r in q(VIA_NIST).itertuples()}
    via_mit = q(VIA_MITIGATIONS)
    prof = set(q(PROFILE, software=profile.SOFTWARE_IDS, groups=profile.GROUP_IDS)["ids"][0])
    any_mit = set(q(ANY_MITIGATION)["ids"][0])
    total = q("MATCH (t:Technique) RETURN count(t) AS n")["n"][0]
    driver.close()

    mit_sets = {}
    for r in via_mit.itertuples():
        mit_sets.setdefault(r.goal_id, {}).setdefault(r.control_status, set()).update(r.techniques)
    all_mit = lambda gid: set().union(*mit_sets.get(gid, {}).values()) if mit_sets.get(gid) else set()

    goals["techniques_via_nist"] = goals["goal_id"].map(lambda g: len(via_nist.get(g, ())))
    goals["techniques_via_mitigations"] = goals["goal_id"].map(lambda g: len(all_mit(g)))
    goals["profile_via_nist"] = goals["goal_id"].map(lambda g: len(via_nist.get(g, set()) & prof))
    goals["profile_via_mitigations"] = goals["goal_id"].map(lambda g: len(all_mit(g) & prof))
    goals["breadth_ratio"] = (goals["techniques_via_nist"] / goals["techniques_via_mitigations"].replace(0, float("nan"))).round(1)

    def covered(view, statuses):
        """Profile techniques covered under a view, counting only goals/controls with the given statuses."""
        if view == "nist":
            ok = goals.loc[goals["status"].isin(statuses), "goal_id"]
            return set().union(*(via_nist.get(g, set()) for g in ok)) & prof
        control_statuses = {"met": {"implemented"}, "partial": {"partial"}, "missing": {"missing"}}
        allowed = set().union(*(control_statuses[s] for s in statuses))
        return set().union(*(ts for g in mit_sets.values() for st, ts in g.items() if st in allowed)) & prof

    pct = lambda s: f"{len(s)} ({100 * len(s) / len(prof):.1f}%)"
    breadth = pd.DataFrame([
        {"scenario": "Strict: only met goals / implemented controls",
         "compliance_view_NIST": pct(covered("nist", {"met"})), "mitigation_view": pct(covered("mit", {"met"}))},
        {"scenario": "Lenient: met + partial",
         "compliance_view_NIST": pct(covered("nist", {"met", "partial"})), "mitigation_view": pct(covered("mit", {"met", "partial"}))},
        {"scenario": "If all 20 goals were met",
         "compliance_view_NIST": pct(covered("nist", {"met", "partial", "missing"})),
         "mitigation_view": pct(covered("mit", {"met", "partial", "missing"}))},
        {"scenario": "Ceiling: every ATT&CK mitigation (Phase 1)", "compliance_view_NIST": "",
         "mitigation_view": pct(any_mit & prof)},
    ])

    OUT.mkdir(parents=True, exist_ok=True)
    goals.to_csv(OUT / "step2_3_goals.csv", index=False)
    breadth.to_csv(OUT / "step2_3_breadth.csv", index=False)
    pd.set_option("display.width", 220); pd.set_option("display.max_colwidth", 42)
    print(f"ATT&CK v20.1 techniques: {total}; healthcare threat profile: {len(prof)}\n")
    print(goals[["goal_id", "status", "title", "nist_controls", "nist_with_ctid_mapping", "techniques_via_nist",
                 "techniques_via_mitigations", "breadth_ratio", "profile_via_nist", "profile_via_mitigations"]].to_string(index=False))
    print(f"\nHealthcare threat profile covered ({len(prof)} techniques):")
    print(breadth.to_string(index=False))


if __name__ == "__main__":
    main()
