"""Scorecard (app screen 4, Executive view) and the coverage Snapshot.

KPIs, all computed from the `hospital` database with the same functions the notebook uses:
- coverage three ways (FINDINGS_SUMMARY finding 13): compliance view (HHS goals met -> NIST -> ATT&CK),
  mitigation view (implemented controls -> ATT&CK mitigations, anywhere), and on-the-system coverage
  (the control protects the system where the technique runs; the 38.5% headline);
- HHS cybersecurity performance goals met, per tier (essential / enhanced);
- the most exposed clinical service and the single points of failure (systems every service needs);
- open threat-watch items.

Snapshot: a (:Snapshot) node stores the coverage figures and the state of every control on a date, so the
scorecard can show "coverage over time" without inventing history. The baseline is written by
src/hospital/snapshot.py; the planned state (id 'planned', kind 'plan') by the budget planner
(src/queries/planner.py save_plan, from the app or `snapshot.py --plan`).
"""
import json

import pandas as pd

from .hospital import GOAL_STATUS_Q, coverage_views, dependencies, run

GOALS_Q = GOAL_STATUS_Q + """
RETURN g.id AS id, g.title AS title, g.tier AS tier, status, g.source_type AS source_type
ORDER BY id
"""
CONTROLS_Q = "MATCH (c:Control) RETURN c.id AS id, c.name AS name, c.status AS status ORDER BY id"


def goals(driver, *, database):
    """The 20 HHS goals with status: met (every control implementing it is implemented), partial, missing."""
    return run(driver, database, GOALS_Q)


def goal_counts(goal_table):
    """{tier: {met, partial, missing, total}}."""
    out = {}
    for tier, g in goal_table.groupby("tier"):
        counts = g["status"].value_counts()
        out[tier] = {s: int(counts.get(s, 0)) for s in ["met", "partial", "missing"]} | {"total": len(g)}
    return out


def single_points_of_failure(driver, *, database):
    """Systems that every clinical service needs, directly or through dependencies."""
    deps = dependencies(driver, database=database)
    total = int(run(driver, database, "MATCH (c:ClinicalService) RETURN count(c) AS n")["n"][0])
    return deps[deps["services_affected"] == total][["id", "system", "systems_depending"]], total


def coverage_levels(driver, profile_ids, pairs, *, database):
    """The three coverage levels (strict) plus lenient variants and ceilings, as % of the profile."""
    views = coverage_views(driver, profile_ids, database=database).set_index("view")["pct"]
    pct = lambda col: round(100 * pairs[col].mean(), 1)
    return {
        "compliance": float(views["Compliance view: met goals"]),
        "mitigation": float(views["Mitigation view: strict (implemented)"]),
        "mitigation_lenient": float(views["Mitigation view: lenient (+ partial)"]),
        "on_system": pct("strict"), "on_system_lenient": pct("lenient"), "on_system_ceiling": pct("ceiling"),
        "attack_ceiling": float(views["Phase 1 ceiling: every ATT&CK mitigation"]),
        "profile_techniques": len(profile_ids), "system_technique_pairs": len(pairs),
    }


# ---------------------------------------------------------------- snapshots
SNAPSHOT_FIELDS = ["coverage_compliance", "coverage_mitigation", "coverage_mitigation_lenient", "coverage_on_system",
                   "coverage_on_system_lenient", "coverage_on_system_ceiling", "profile_techniques",
                   "essential_goals_met", "enhanced_goals_met", "controls_implemented", "controls_partial",
                   "controls_missing", "controls_state"]
SNAPSHOTS_Q = """
MATCH (s:Snapshot)
RETURN s.id AS id, s.kind AS kind, s.label AS label, s.date AS date, s.taken_at AS taken_at,
       s.source_type AS source_type, s.source_ref AS source_ref, s.funded_controls AS funded_controls,
       s.risk_covered AS risk_covered, """ + ", ".join(f"s.{f} AS {f}" for f in SNAPSHOT_FIELDS) + """
ORDER BY date, id
"""


def snapshot_values(driver, profile_ids, pairs, *, database):
    """The figures a snapshot stores, from the current state of the graph."""
    cov = coverage_levels(driver, profile_ids, pairs, database=database)
    gc = goal_counts(goals(driver, database=database))
    ctl = run(driver, database, CONTROLS_Q)
    n = ctl["status"].value_counts()
    return {
        "coverage_compliance": cov["compliance"], "coverage_mitigation": cov["mitigation"],
        "coverage_mitigation_lenient": cov["mitigation_lenient"], "coverage_on_system": cov["on_system"],
        "coverage_on_system_lenient": cov["on_system_lenient"],
        "coverage_on_system_ceiling": cov["on_system_ceiling"], "profile_techniques": cov["profile_techniques"],
        "essential_goals_met": gc["essential"]["met"], "enhanced_goals_met": gc["enhanced"]["met"],
        "controls_implemented": int(n.get("implemented", 0)), "controls_partial": int(n.get("partial", 0)),
        "controls_missing": int(n.get("missing", 0)),
        # JSON text, so the node keeps a readable record of which control was in which state
        "controls_state": json.dumps(dict(zip(ctl["id"], ctl["status"]))),
    }


def snapshots(driver, *, database):
    """Every stored snapshot, oldest first (an empty table if none has been taken)."""
    df = run(driver, database, SNAPSHOTS_Q)
    if not df.empty:
        df["date"] = df["date"].astype(str)
    return df


# ---------------------------------------------------------------- recommendations (Phase 2 "so what")
def recommendations(coverage_by_system, levels):
    """FINDINGS_SUMMARY's Phase 2 "so what", ranked, with the figures filled in from the data."""
    by = coverage_by_system.set_index("name") if "name" in coverage_by_system.columns else coverage_by_system
    pharm = by.loc["Pharmacy and automated dispensing", "strict_pct"]
    ad_unc = int(by.loc["Active Directory / identity", "uncovered_strict"])
    return pd.DataFrame([
        ("Fix Active Directory first",
         f"MFA on admin accounts (today MFA covers email, VPN and the portal, not AD), tiered admin and central "
         f"logging. AD has {ad_unc} uncovered techniques, and every clinical service needs it."),
        ("Extend system-specific controls to the clinical systems",
         f"Start with pharmacy dispensing: lowest coverage ({pharm}%). Patching, backups and EDR don't reach it."),
        ("Patch the internet-facing edge, starting with the firewall/VPN",
         "It is the realistic way in (a Fortinet login bypass is on CISA's exploited list), and no patching process "
         "covers it today."),
        ("Break the Active Directory ↔ virtualization loop for recovery",
         "Each needs the other to come back. Keep a break-glass vCenter account and a domain controller off the "
         "shared cluster."),
        ("Measure coverage where it counts",
         f"Report on-the-system coverage ({levels['on_system']}%), not the compliance view "
         f"({levels['compliance']}%). Much of it is account controls: coverage on paper."),
    ], columns=["recommendation", "why"])
