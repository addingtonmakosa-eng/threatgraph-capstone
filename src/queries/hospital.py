"""Hospital-layer queries shared by notebooks/Hospital_Layer.ipynb and the Streamlit app (Phase 3).

Every function here takes a required keyword argument `database` ('hospital' for Willowmere, or
'hospital-<slug>'), checked by db.hospital_db: calling one without it fails loudly, and it can never reach
the default `neo4j` database (plan D2). NEO4J_DATABASE from .env is never read. The Cypher text is kept in module-level constants
so the notebook can print it next to its output (the rubric asks for visible Cypher).

Coverage rule (data/hospital/README.md): a technique is covered on a system when a control that
PROTECTS the system ALIGNS_WITH a mitigation that MITIGATES the technique.
  strict  = implemented controls only
  lenient = implemented + partial controls, on the systems they PROTECT
  ceiling = any ATT&CK mitigation exists for the technique
"""
import numpy as np
import pandas as pd

from . import db, profile


def run(driver, database, cypher, **params):
    """Run a query against one hospital database (name required and checked) and return a pandas DataFrame."""
    return driver.execute_query(cypher, params, database_=db.hospital_db(database),
                                result_transformer_=lambda r: r.to_df())


# ---------------------------------------------------------------- threat profile
PROFILE_Q = """
CALL () {
  MATCH (s:Software)-[:USES]->(t:Technique) WHERE s.id IN $software RETURN t
  UNION
  MATCH (g:Group)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t
  UNION
  MATCH (g:Group)-[:USES]->(:Software)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t
}
RETURN collect(DISTINCT t.id) AS ids
"""
ADVISORY_Q = "MATCH (:Advisory)-[:REPORTS]->(t:Technique) RETURN collect(DISTINCT t.id) AS ids"


def profile_techniques(driver, *, database):
    """The 292-technique healthcare threat profile (Phase 1), rebuilt from the graph."""
    return set(run(driver, database, PROFILE_Q, software=profile.SOFTWARE_IDS, groups=profile.GROUP_IDS)["ids"][0])


def advisory_techniques(driver, *, database):
    """Techniques reported in the CISA #StopRansomware advisories for profile strains."""
    return set(run(driver, database, ADVISORY_Q)["ids"][0])


# ---------------------------------------------------------------- whole-profile coverage views
GOAL_STATUS_Q = """
MATCH (g:Requirement {kind: 'HHS_CPG'})<-[:IMPLEMENTS]-(c:Control)
WITH g, collect(c.status) AS st
WITH g, CASE WHEN all(s IN st WHERE s = 'implemented') THEN 'met'
             WHEN all(s IN st WHERE s = 'missing') THEN 'missing' ELSE 'partial' END AS status
"""
COMPLIANCE_Q = GOAL_STATUS_Q + """
WHERE status IN $statuses
MATCH (g)-[:MAPS_TO]->(:Requirement {kind: 'NIST'})-[:PROTECTS_AGAINST]->(t:Technique)
WHERE t.id IN $techniques
RETURN count(DISTINCT t) AS n
"""
MITIGATION_Q = """
MATCH (c:Control)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t:Technique)
WHERE c.status IN $statuses AND t.id IN $techniques
RETURN count(DISTINCT t) AS n
"""
CEILING_Q = """
MATCH (:Mitigation)-[:MITIGATES]->(t:Technique) WHERE t.id IN $techniques
RETURN count(DISTINCT t) AS n
"""


def compliance_view(driver, goal_statuses, techniques, *, database):
    """Techniques named (via CTID NIST mappings) under HHS goals with the given statuses."""
    return int(run(driver, database, COMPLIANCE_Q, statuses=goal_statuses, techniques=sorted(techniques))["n"][0])


def mitigation_view(driver, control_statuses, techniques, *, database):
    """Techniques mitigated by a control with the given statuses, on any system."""
    return int(run(driver, database, MITIGATION_Q, statuses=control_statuses, techniques=sorted(techniques))["n"][0])


def ceiling(driver, techniques, *, database):
    """Techniques that any ATT&CK mitigation covers (the Phase 1 ceiling)."""
    return int(run(driver, database, CEILING_Q, techniques=sorted(techniques))["n"][0])


def n_controls(driver, *, database):
    return int(run(driver, database, "MATCH (c:Control) RETURN count(c) AS n")["n"][0])


def coverage_views(driver, techniques, *, database):
    """The compliance view, the mitigation view and the ceiling, as % of `techniques`."""
    rows = [
        ("Compliance view: met goals", compliance_view(driver, ["met"], techniques, database=database)),
        ("Compliance view: met + partial goals", compliance_view(driver, ["met", "partial"], techniques, database=database)),
        ("Compliance view: all 20 goals met", compliance_view(driver, ["met", "partial", "missing"], techniques, database=database)),
        ("Mitigation view: strict (implemented)", mitigation_view(driver, ["implemented"], techniques, database=database)),
        ("Mitigation view: lenient (+ partial)", mitigation_view(driver, ["implemented", "partial"], techniques, database=database)),
        (f"Mitigation view: all {n_controls(driver, database=database)} controls in place",
         mitigation_view(driver, ["implemented", "partial", "missing"], techniques, database=database)),
        ("Phase 1 ceiling: every ATT&CK mitigation", ceiling(driver, techniques, database=database)),
    ]
    out = pd.DataFrame(rows, columns=["view", "techniques_covered"])
    out["pct"] = (100 * out["techniques_covered"] / len(techniques)).round(1)
    return out


# ---------------------------------------------------------------- per-system coverage
# The platform rule is written out (instead of reading APPLIES_TO) so the same query works for the
# "profile + advisories" variant, whose extra techniques have no APPLIES_TO links.
PAIRS_Q = """
MATCH (s:System)-[:RUNS]->(p:Product)
WITH s, collect(p.platforms) AS lists
WITH s, reduce(acc = [], l IN lists | acc + [x IN l WHERE NOT x IN acc]) AS platforms
MATCH (t:Technique) WHERE t.id IN $techniques AND any(x IN t.platforms WHERE x IN platforms)
RETURN s.id AS system, t.id AS technique,
       EXISTS { MATCH (c:Control {status: 'implemented'})-[p:PROTECTS]->(s),
                      (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t)
                WHERE $orgwide OR p.basis = 'listed' } AS strict,
       EXISTS { MATCH (c:Control)-[p:PROTECTS]->(s) WHERE c.status IN ['implemented', 'partial']
                                                    AND ($orgwide OR p.basis = 'listed')
                MATCH (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) } AS lenient,
       EXISTS { (:Mitigation)-[:MITIGATES]->(t) } AS ceiling
"""
SYSTEMS_Q = """
MATCH (s:System)
RETURN s.id AS system, s.name AS name, s.internet_facing AS internet_facing,
       s.hosting AS hosting, s.source_type AS source_type
ORDER BY system
"""


# Plan D4: on a system the vendor runs (vendor-hosted EHR, cloud email...), most attack steps are the vendor's job.
# Only identity and access steps stay the hospital's: who can sign in, how, and from where. Base technique IDs;
# their sub-techniques count too.
IDENTITY_TECHNIQUES = {
    "T1078",   # Valid Accounts
    "T1133",   # External Remote Services
    "T1199",   # Trusted Relationship
    "T1110",   # Brute Force
    "T1621",   # Multi-Factor Authentication Request Generation
    "T1111",   # Multi-Factor Authentication Interception
    "T1136",   # Create Account
    "T1098",   # Account Manipulation
    "T1556",   # Modify Authentication Process
}
VENDOR_RUNS_Q = "MATCH (s:System {vendor_runs: true}) RETURN collect(s.id) AS ids"


def is_identity_step(technique_id):
    return technique_id.split(".")[0] in IDENTITY_TECHNIQUES


def technique_pairs(driver, techniques, orgwide=True, *, database, include_vendor=False):
    """One row per (system, technique) pair where the technique can run, with strict / lenient / ceiling flags.

    orgwide=False ignores the PROTECTS links added by the coverage audit: the "before the audit" numbers.
    Pairs on vendor-run systems that are not identity/access steps are the vendor's (plan D4) and left out,
    unless include_vendor=True (then a `responsibility` column says whose they are). Willowmere has no vendor-run
    systems, so its pairs are unchanged.
    """
    pairs = run(driver, database, PAIRS_Q, techniques=sorted(techniques), orgwide=orgwide)
    vendor = set(run(driver, database, VENDOR_RUNS_Q)["ids"][0])
    if not vendor:
        return pairs
    theirs = pairs["system"].isin(vendor) & ~pairs["technique"].map(is_identity_step)
    if include_vendor:
        return pairs.assign(responsibility=theirs.map({True: "vendor", False: "hospital"}))
    return pairs[~theirs].reset_index(drop=True)


def systems(driver, *, database):
    """Every system with its name, internet exposure, hosting and provenance."""
    return run(driver, database, SYSTEMS_Q)


def coverage_by_system(pairs, system_table):
    """Per-system counts and % for strict, lenient and ceiling coverage, plus uncovered (strict) techniques."""
    by = (pairs.groupby("system")[["strict", "lenient", "ceiling"]].sum()
               .join(pairs.groupby("system").size().rename("applicable")))
    by = system_table.set_index("system")[["name", "internet_facing"]].join(by).fillna(0)
    for c in ["strict", "lenient", "ceiling"]:
        by[f"{c}_pct"] = (100 * by[c] / by["applicable"].replace(0, np.nan)).round(1)
    by["uncovered_strict"] = by["applicable"] - by["strict"]
    return by.astype({c: int for c in ["applicable", "strict", "lenient", "ceiling", "uncovered_strict"]})


# ---------------------------------------------------------------- dependencies and KEV
DEPENDENCY_Q = """
MATCH (s:System)
OPTIONAL MATCH (x:System)-[:DEPENDS_ON*1..]->(s) WHERE x <> s
WITH s, count(DISTINCT x) AS systems_depending
OPTIONAL MATCH (s)<-[:DEPENDS_ON*0..]-(:System)-[:SUPPORTS]->(c:ClinicalService)
RETURN s.id AS id, s.name AS system, COUNT { (s)<-[:DEPENDS_ON]-() } AS direct_dependents,
       systems_depending, count(DISTINCT c) AS services_affected, coalesce(max(c.criticality), 0) AS max_criticality
ORDER BY systems_depending DESC, services_affected DESC
"""
LIKELY_KEV_Q = """
MATCH (s:System)-[:RUNS]->(p:Product)<-[a:AFFECTS]-(v:Vulnerability)
WHERE a.likely_applies
RETURN s.id AS system, v.id AS cve, v.vendor AS vendor, v.known_ransomware_use = 'Known' AS ransomware
"""
SERVICE_REACH_Q = """
MATCH (c:ClinicalService)<-[:SUPPORTS]-(d:System)
OPTIONAL MATCH (d)-[:DEPENDS_ON*1..]->(x:System)
WITH c, collect(DISTINCT d.id) AS direct, collect(DISTINCT x.id) AS via
RETURN c.id AS id, c.name AS service, c.criticality AS criticality, direct,
       [x IN via WHERE NOT x IN direct] AS via_dependencies
ORDER BY criticality DESC, service
"""


def dependencies(driver, *, database):
    """Per system: how many systems depend on it (directly or not) and which services would lose something."""
    return run(driver, database, DEPENDENCY_Q)


def likely_kev(driver, *, database):
    """One row per (system, KEV flaw) where the flaw affects a product the system runs and likely applies."""
    return run(driver, database, LIKELY_KEV_Q)


def kev_sets(kev_rows):
    """{system id: set of likely-applicable CVE IDs}."""
    return kev_rows.groupby("system")["cve"].apply(set).to_dict()


def service_reach(driver, *, database):
    """Per clinical service: the systems supporting it directly, and the further systems those depend on."""
    return run(driver, database, SERVICE_REACH_Q).set_index("id")


# ---------------------------------------------------------------- exposure factors
def build_factors(pairs, kev_by_system, system_table, deps, reach):
    """Factor tables for the exposure score (src/queries/exposure.py), for systems and for services.

    pairs          technique_pairs(...)
    kev_by_system  kev_sets(likely_kev(...)), or a variant of it
    system_table   systems(...)
    deps           dependencies(...)
    reach          service_reach(...)
    """
    ids = list(system_table["system"])
    internet = set(system_table.loc[system_table["internet_facing"], "system"])
    impact = deps.set_index("id")[["systems_depending", "max_criticality"]]
    uncovered = pairs[~pairs["strict"]].groupby("system")["technique"].apply(set).to_dict()

    sys_f = pd.DataFrame({
        "uncovered_techniques": {s: len(uncovered.get(s, ())) for s in ids},
        "likely_kev": {s: len(kev_by_system.get(s, ())) for s in ids},
        "internet_facing": {s: int(s in internet) for s in ids},
        "dependencies": impact["systems_depending"].to_dict(),
        "criticality": impact["max_criticality"].to_dict(),
    })
    sys_f.index.name = "system"

    rows = {}
    for sid, r in reach.iterrows():
        allsys = list(r["direct"]) + list(r["via_dependencies"])
        rows[sid] = {
            "uncovered_techniques": len(set().union(*(uncovered.get(s, set()) for s in allsys))),
            "likely_kev": len(set().union(*(kev_by_system.get(s, set()) for s in allsys))),
            "internet_facing": sum(s in internet for s in allsys),
            "dependencies": len(allsys),
            "criticality": r["criticality"],
            # the same counts using only the systems that support the service directly
            "uncovered_direct_only": len(set().union(*(uncovered.get(s, set()) for s in r["direct"]))),
            "likely_kev_direct_only": len(set().union(*(kev_by_system.get(s, set()) for s in r["direct"]))),
        }
    svc_f = pd.DataFrame(rows).T.astype(int)
    svc_f.index.name = "service"
    return sys_f, svc_f


# ---------------------------------------------------------------- one system in detail (app: Exposure map)
TECHNIQUE_INFO_Q = """
MATCH (t:Technique) WHERE t.id IN $techniques
RETURN t.id AS technique, t.name AS name,
       [(t)-[:PART_OF]->(ta:Tactic) | ta.name] AS tactics,
       size([(x)-[:USES]->(t) WHERE x.id IN $seeds | x]) AS profile_users_direct,
       COUNT { (:Mitigation)-[:MITIGATES]->(t) } > 0 AS has_mitigation
"""
SYSTEM_KEV_Q = """
MATCH (s:System {id: $system})-[:RUNS]->(p:Product)<-[a:AFFECTS]-(v:Vulnerability)
WHERE a.likely_applies
RETURN v.id AS cve, v.name AS flaw, p.name AS product, toString(v.date_added) AS kev_added,
       v.known_ransomware_use = 'Known' AS ransomware_linked,
       [(v)-[:ENABLES]->(t:Technique) | t.id] AS enables,
       v.source_type AS source_type
ORDER BY ransomware_linked DESC, kev_added DESC
"""
SYSTEM_CONTROLS_Q = """
MATCH (c:Control)-[r:PROTECTS|GAP_ON]->(:System {id: $system})
RETURN c.id AS control, c.name AS name, c.status AS status,
       CASE type(r) WHEN 'PROTECTS' THEN 'in place here' ELSE 'gap: should apply, not in place' END AS here,
       coalesce(r.basis, '') AS basis, coalesce(r.justification, '') AS why,
       [(c)-[:ALIGNS_WITH]->(m:Mitigation) | m.name] AS mitigations,
       r.source_type AS source_type
ORDER BY here DESC, status, control
"""
SYSTEM_SERVICES_Q = """
MATCH (s:System {id: $system})
OPTIONAL MATCH (s)<-[:DEPENDS_ON*0..]-(x:System)-[sp:SUPPORTS]->(c:ClinicalService)
WITH c, min(CASE WHEN x = s THEN 0 ELSE 1 END) AS indirect,
     collect(DISTINCT CASE WHEN x <> s THEN x.name END) AS through
WHERE c IS NOT NULL
RETURN c.name AS service, c.criticality AS criticality,
       CASE indirect WHEN 0 THEN 'directly' ELSE 'through systems that depend on it' END AS how,
       [n IN through WHERE n IS NOT NULL] AS through_systems, c.source_type AS source_type
ORDER BY indirect, criticality DESC, service
"""


def technique_info(driver, techniques, *, database):
    """Name, tactics, number of profile strains/groups using it directly, and whether any mitigation exists."""
    return run(driver, database, TECHNIQUE_INFO_Q, techniques=sorted(techniques), seeds=profile.SEED_IDS).set_index("technique")


def system_kev(driver, system_id, *, database):
    """Likely-applicable KEV flaws on one system ('potential exposure if unpatched')."""
    return run(driver, database, SYSTEM_KEV_Q, system=system_id)


def system_controls(driver, system_id, *, database):
    """Controls in place on one system (PROTECTS) and the gaps (GAP_ON)."""
    return run(driver, database, SYSTEM_CONTROLS_Q, system=system_id)


def system_services(driver, system_id, *, database):
    """Clinical services that need one system, directly or through systems that depend on it."""
    return run(driver, database, SYSTEM_SERVICES_Q, system=system_id)


# Where a KEV flaw can be used from, judged from CTID's `exploitation_technique` mapping:
#   internet = exploited through Exploit Public-Facing Application (T1190) or External Remote Services (T1133)
#   inside   = CTID-mapped, but exploited some other way (privilege escalation, a valid login, a user
#              opening a file or link, ...): it helps an attacker who already has a foothold
#   not classified = CTID has no mapping for the flaw (mappings lag the KEV catalog)
# Documented exceptions (data/hospital/kev_route_overrides.csv, loaded by load_kev.py) take their route from
# CISA's KEV description instead: two Fortinet login bypasses CTID maps as T1068 / T1556.
# `route_source` says which: 'CTID', 'KEV description', or null (not classified).
INTERNET_TECHNIQUES = ["T1190", "T1133"]
KEV_ROUTE_Q = """
MATCH (v:Vulnerability)
WITH v, [(v)-[e:ENABLES]->(t:Technique) WHERE e.mapping_type = 'exploitation_technique' | t.id] AS exploited_via,
     EXISTS { (v)-[:ENABLES]->() } AS ctid_mapped
WITH v, exploited_via, ctid_mapped,
     CASE WHEN any(x IN exploited_via WHERE x IN $internet) THEN 'internet'
          WHEN ctid_mapped THEN 'inside' ELSE 'not classified' END AS ctid_route
RETURN v.id AS cve, exploited_via, ctid_route,
       coalesce(v.route_override, ctid_route) AS route,
       CASE WHEN v.route_override IS NOT NULL THEN v.route_source
            WHEN ctid_mapped THEN 'CTID' END AS route_source,
       v.route_override_reason AS route_reason
"""
ROUTE_LABELS = {"internet": "usable from the internet", "inside": "once inside", "not classified": "not classified"}


def kev_routes(driver, *, database):
    """Per KEV flaw: route ('internet', 'inside' or 'not classified') and where it comes from (route_source).

    ctid_route is what CTID's mapping alone says; route differs from it only for documented overrides.
    """
    return run(driver, database, KEV_ROUTE_Q, internet=INTERNET_TECHNIQUES).set_index("cve")


def route_label(row):
    """'usable from the internet (KEV description)': the route, plus its source when it is not CTID."""
    label = ROUTE_LABELS[row["route"]]
    source = row["route_source"]
    shown = isinstance(source, str) and source != "CTID"   # pandas gives NaN, not None, for a missing source
    return label + (f" ({source})" if shown else "")


def entry_doors(system_table, kev_rows, by_system, kev_paths, routes):
    """Internet-facing systems: the ways in. One row per system.

    Likely KEV flaws and uncovered paths are split by route (see KEV_ROUTE_Q).
    kev_rows likely_kev(...); by_system coverage_by_system(...); kev_paths paths.kev_paths(...); routes kev_routes(...)
    """
    doors = system_table[system_table["internet_facing"]].set_index("system")[["name"]]
    kev = kev_rows.drop_duplicates(["system", "cve"]).join(routes["route"], on="cve")
    counts = kev.pivot_table(index="system", columns="route", values="cve", aggfunc="count")
    for route, col in [("internet", "kev_internet"), ("inside", "kev_inside"), ("not classified", "kev_unclassified")]:
        doors[col] = counts[route] if route in counts else 0
    doors["kev_ransomware"] = kev.groupby("system")["ransomware"].sum()
    doors["likely_kev"] = kev.groupby("system").size()
    doors = doors.join(by_system[["uncovered_strict"]])
    p = kev_paths.join(routes["route"], on="cve")
    doors["paths_internet"] = p[p["route"] == "internet"].groupby("entry_id").size()
    doors["paths_inside"] = p[p["route"] != "internet"].groupby("entry_id").size()
    num = [c for c in doors.columns if c != "name"]
    doors[num] = doors[num].fillna(0).astype(int)
    return doors.sort_values(["kev_internet", "likely_kev"], ascending=False)


# ---------------------------------------------------------------- unknown answers: coverage as a range (plan D3)
UNKNOWN_COVER_Q = """
MATCH (c:Control)-[:GAP_ON {answer: 'unknown'}]->(s:System)
MATCH (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t:Technique) WHERE t.id IN $techniques
RETURN DISTINCT s.id AS system, t.id AS technique
"""


def best_case_flags(driver, pairs, *, database):
    """For each pair: covered in the best case, i.e. if every "unknown" answer turned out to be "yes".
    The worst case is the strict flag itself (unknown counts as missing)."""
    extra = run(driver, database, UNKNOWN_COVER_Q, techniques=sorted(set(pairs["technique"])))
    keys = set(zip(extra.get("system", []), extra.get("technique", [])))
    return pairs["strict"] | pd.Series([k in keys for k in zip(pairs["system"], pairs["technique"])], index=pairs.index)


def coverage_range(driver, pairs, *, database):
    """(worst %, best %) on-the-system coverage. Equal when the hospital has no unknown answers (Willowmere)."""
    best = best_case_flags(driver, pairs, database=database)
    return round(float(100 * pairs["strict"].mean()), 1), round(float(100 * best.mean()), 1)
