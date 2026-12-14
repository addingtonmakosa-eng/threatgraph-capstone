"""Threat watch (app screen 2): recent threat items that touch our products or our threat profile.

Two kinds of item, both already in the `hospital` database:
- KEV flaws: CISA Known Exploited Vulnerabilities that AFFECT a product we run (step 2.4),
  newest first by the date CISA added them. "Potential exposure if unpatched", never a confirmed
  vulnerability: KEV has no version numbers.
- CISA #StopRansomware advisories for the ransomware strains in our profile (step 2.5).

For each item we answer two questions:
- Why it matters to us: product -> our systems -> the clinical services that need them.
- What to do: for a flaw, patch the product (with the state of our patching control on each
  system); for an advisory, the missing or partial controls that would cover the most of its
  techniques on systems where nothing covers them today.
"""
import pandas as pd

from .hospital import ROUTE_LABELS, kev_routes, route_label, run

PATCHING_CONTROL = "C01"   # Vulnerability scanning and patching

KEV_ITEMS_Q = """
MATCH (v:Vulnerability)-[a:AFFECTS]->(p:Product)<-[:RUNS]-(s:System)
WHERE a.likely_applies OR $include_unlikely
WITH v, collect(DISTINCT p.name) AS products, collect(DISTINCT s) AS systems,
     any(x IN collect(a.likely_applies) WHERE x) AS likely_applies
CALL (systems) {
  UNWIND systems AS s
  MATCH (s)<-[:DEPENDS_ON*0..]-(:System)-[:SUPPORTS]->(c:ClinicalService)
  RETURN collect(DISTINCT c.name) AS services, max(c.criticality) AS max_criticality
}
RETURN v.id AS cve, v.name AS flaw, v.description AS description,
       v.date_added AS date_added, v.due_date AS due_date,
       v.known_ransomware_use = 'Known' AS ransomware_linked, likely_applies, products,
       [s IN systems | s.name] AS systems,
       [s IN systems WHERE s.internet_facing | s.name] AS internet_facing_systems,
       [s IN systems | s.name + ': ' +
          CASE WHEN EXISTS { (:Control {id: $patching})-[:PROTECTS]->(s) } THEN 'patching in place (partial overall)'
               WHEN EXISTS { (:Control {id: $patching})-[:GAP_ON]->(s) } THEN 'NO patching process'
               ELSE 'patching not assessed' END] AS patching,
       services, max_criticality,
       [(v)-[e:ENABLES]->(t:Technique) WHERE t.id IN $profile | t.name] AS profile_techniques,
       v.source_type AS source_type, v.source_ref AS source_ref
ORDER BY date_added DESC, cve
"""

ADVISORIES_Q = """
MATCH (a:Advisory)
RETURN a.id AS id, a.title AS title, a.last_revised AS last_revised, a.url AS url,
       [(a)-[:DESCRIBES]->(s:Software) | s.name] AS strains,
       [(a)-[:DESCRIBES]->(:Software)<-[:USES]-(g:Group) | g.name] AS groups,
       [(a)-[:REPORTS]->(t:Technique) | t.id] AS techniques,
       a.source_type AS source_type
ORDER BY last_revised DESC, id
"""
FIXABLE_CONTROLS_Q = """
MATCH (c:Control) WHERE c.status IN ['missing', 'partial']
RETURN c.id AS control, c.name AS name, c.status AS status,
       [(c)-[:GAP_ON]->(s:System) | s.id] AS gap_systems,
       [(c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t:Technique) | t.id] AS techniques
ORDER BY control
"""


def kev_items(driver, profile_ids, include_unlikely=False, *, database):
    """KEV flaws in our products, newest first, with why they matter and our patching state.

    Adds `route` (usable from the internet / once inside / not classified), `route_source` (CTID or, for the
    documented overrides, KEV description) and `route_detail` (route with its source when not CTID).
    """
    items = run(driver, database, KEV_ITEMS_Q, include_unlikely=include_unlikely, patching=PATCHING_CONTROL,
                profile=sorted(profile_ids))
    items["date_added"] = pd.to_datetime(items["date_added"].astype(str))
    items["due_date"] = items["due_date"].astype(str)
    routes = kev_routes(driver, database=database)
    items["route"] = items["cve"].map(routes["route"].map(ROUTE_LABELS)).fillna("not classified")
    items["route_source"] = items["cve"].map(routes["route_source"])
    items["route_detail"] = items["cve"].map(routes.apply(route_label, axis=1)).fillna("not classified")
    return items


def advisories(driver, *, database):
    """The CISA #StopRansomware advisories for profile strains, newest revision first.

    `groups` = ATT&CK groups that use a strain the advisory describes ("groups known to deploy" it).
    """
    adv = run(driver, database, ADVISORIES_Q)
    adv["groups"] = adv["groups"].map(lambda g: sorted(set(g)))   # one group can reach a strain twice
    adv["last_revised"] = adv["last_revised"].map(lambda d: str(d) if d is not None and d == d else "not recorded")
    return adv


def fixable_controls(driver, *, database):
    """Missing or partial controls: where they are not in place (GAP_ON) and which techniques they mitigate."""
    df = run(driver, database, FIXABLE_CONTROLS_Q)
    df["techniques"] = df["techniques"].map(lambda t: sorted(set(t)))   # several mitigations can share a technique
    return df


def advisory_actions(advisory_techniques, pairs, controls, profile_ids, top=3):
    """For one advisory: how its techniques land on our systems, and the controls that would help most.

    advisory_techniques  technique IDs the advisory reports
    pairs                hospital.technique_pairs(...) over profile + advisory techniques
    controls             fixable_controls(...)
    Returns (summary dict, DataFrame of the top controls).
    A control "would cover" a technique when it mitigates it and would apply (GAP_ON) on a system
    where that technique can run and no implemented control covers it today.
    """
    reported = set(advisory_techniques)
    mine = pairs[pairs["technique"].isin(reported)]
    uncovered = mine[~mine["strict"]]
    gaps = set(map(tuple, uncovered[["system", "technique"]].values))
    summary = {
        "reported": len(reported),
        "in_profile": len(reported & set(profile_ids)),
        "land_on_our_systems": mine["technique"].nunique(),
        "uncovered_somewhere": uncovered["technique"].nunique(),
    }
    rows = []
    for _, c in controls.iterrows():
        helps = {t for s, t in gaps if s in c["gap_systems"] and t in set(c["techniques"])}
        if helps:
            rows.append({"control": c["control"], "name": c["name"], "status": c["status"],
                         "techniques_it_would_cover": len(helps)})
    best = (pd.DataFrame(rows, columns=["control", "name", "status", "techniques_it_would_cover"])
              .sort_values(["techniques_it_would_cover", "control"], ascending=[False, True]).head(top))
    return summary, best
