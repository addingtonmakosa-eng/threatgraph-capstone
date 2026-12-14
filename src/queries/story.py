"""Queries for the story app (story/, docs/STORY_APP_PLAN.md). Read-only, `hospital` database only.

Chapter 1: which systems each department directly needs (System -[:SUPPORTS]-> ClinicalService).
Chapter 2: how many dots and connections each source brings, how many connections join the sources,
and a small representative slice of the graph whose connections are all checked against the database.
"""
import pandas as pd

from queries import hospital as hq

# ---------------------------------------------------------------- chapter 1
SUPPORTS_Q = """
MATCH (s:System)-[:SUPPORTS]->(c:ClinicalService)
RETURN s.id AS system, s.name AS system_name, c.id AS service, c.name AS service_name, c.criticality AS criticality
ORDER BY service, system
"""


def department_systems(driver, *, database):
    """One row per (system, department it directly supports)."""
    return hq.run(driver, database, SUPPORTS_Q)


# ---------------------------------------------------------------- chapter 2: totals per source
# Which source each kind of dot comes from. Requirements (HHS goals, HICP practices, NIST controls) are
# government guidance; Snapshots are the app's saved coverage records for Willowmere.
SOURCES = {
    "MITRE ATT&CK": ["Group", "Campaign", "Technique", "Tactic", "Software", "Mitigation"],
    "Willowmere": ["Hospital", "ClinicalService", "System", "Control", "Product", "Vendor", "Snapshot"],
    "Government": ["Advisory", "Vulnerability", "Requirement"],
}
SOURCE_OF = {label: src for src, labels in SOURCES.items() for label in labels}

NODE_COUNTS_Q = "MATCH (n) WHERE NOT n:Metadata RETURN labels(n)[0] AS label, count(*) AS n"
REL_COUNTS_Q = """
MATCH (a)-[r]->(b) WHERE NOT a:Metadata AND NOT b:Metadata
RETURN labels(a)[0] AS a, type(r) AS type, labels(b)[0] AS b, count(*) AS n
"""


def source_totals(driver, *, database):
    """Dots and connections per source, plus the connections that join two different sources.

    Returns {"nodes": {source: n}, "rels": {source: n within it}, "joins": n, "join_types": DataFrame,
    "total_nodes": n, "total_rels": n}. Every label must belong to a source (no silent leftovers)."""
    nodes = hq.run(driver, database, NODE_COUNTS_Q)
    rels = hq.run(driver, database, REL_COUNTS_Q)
    unknown = (set(nodes["label"]) | set(rels["a"]) | set(rels["b"])) - set(SOURCE_OF)
    assert not unknown, f"labels without a source: {unknown}"
    nodes["source"] = nodes["label"].map(SOURCE_OF)
    rels["from"], rels["to"] = rels["a"].map(SOURCE_OF), rels["b"].map(SOURCE_OF)
    within = rels[rels["from"] == rels["to"]]
    joins = rels[rels["from"] != rels["to"]]
    join_types = (joins.groupby(["a", "type", "b", "from", "to"], as_index=False)["n"].sum()
                  .sort_values("n", ascending=False))
    return {
        "nodes": nodes.groupby("source")["n"].sum().to_dict(),
        "rels": within.groupby("from")["n"].sum().to_dict(),
        "joins": int(joins["n"].sum()),
        "join_types": join_types,
        "total_nodes": int(nodes["n"].sum()),
        "total_rels": int(rels["n"].sum()),
    }


# ---------------------------------------------------------------- chapter 2: the representative slice
# Two healthcare ransomware groups, their ransomware and four attack steps (MITRE ATT&CK); two
# departments, three systems, a product and two defenses (Willowmere); two CISA advisories and one
# flaw from CISA's known-exploited list (government). Every connection below must exist in the graph.
SLICE_LINKS = [
    # MITRE ATT&CK
    ("G1046", "USES", "S1070"), ("G1015", "USES", "S1068"),
    ("S1070", "USES", "T1486"), ("S1070", "USES", "T1490"), ("S1068", "USES", "T1486"),
    ("M1032", "MITIGATES", "T1078"), ("M1053", "MITIGATES", "T1486"),
    # Willowmere
    ("C03", "PROTECTS", "SYS-VPN"), ("C08", "PROTECTS", "SYS-EHR"),
    ("SYS-VPN", "DEPENDS_ON", "SYS-AD"), ("SYS-EHR", "DEPENDS_ON", "SYS-AD"), ("SYS-VPN", "RUNS", "P-FGT"),
    ("SYS-EHR", "SUPPORTS", "SVC-ED"), ("SYS-EHR", "SUPPORTS", "SVC-PHARM"),
    # joins between sources
    ("AA24-131A", "DESCRIBES", "S1070"), ("AA24-131A", "REPORTS", "T1566"), ("AA23-353A", "DESCRIBES", "S1068"),
    ("CVE-2024-55591", "AFFECTS", "P-FGT"), ("CVE-2024-55591", "ENABLES", "T1078"),
    ("C03", "ALIGNS_WITH", "M1032"), ("C08", "ALIGNS_WITH", "M1053"), ("T1486", "APPLIES_TO", "SYS-EHR"),
]
SLICE_CHECK_Q = """
UNWIND $links AS l
OPTIONAL MATCH (a {id: l[0]})-[r]->(b {id: l[2]}) WHERE type(r) = l[1]
RETURN l[0] AS a, l[1] AS type, l[2] AS b, count(r) > 0 AS exists, head(labels(a)) AS a_label,
       head(labels(b)) AS b_label, coalesce(a.name, a.title) AS a_name, coalesce(b.name, b.title) AS b_name
"""


def slice_graph(driver, links=SLICE_LINKS, *, database):
    """The slice's connections with their dots' labels and names; fails if any connection is missing."""
    rows = hq.run(driver, database, SLICE_CHECK_Q, links=[list(l) for l in links])
    missing = rows.loc[~rows["exists"], ["a", "type", "b"]].values.tolist()
    assert not missing, f"slice connections not in the graph: {missing}"
    rows["a_source"], rows["b_source"] = rows["a_label"].map(SOURCE_OF), rows["b_label"].map(SOURCE_OF)
    rows["join"] = rows["a_source"] != rows["b_source"]
    return rows


# ---------------------------------------------------------------- chapter 6: exposure ranking
def exposure_ranking(driver, *, database):
    """Systems and clinical services scored and ranked exactly as in notebooks/Hospital_Layer.ipynb
    (same functions as the full app's Exposure map). Returns (systems, services, services_top3_share)."""
    from queries import exposure
    profile_ids = hq.profile_techniques(driver, database=database)
    pairs, table = hq.technique_pairs(driver, profile_ids, database=database), hq.systems(driver, database=database)
    deps, reach = hq.dependencies(driver, database=database), hq.service_reach(driver, database=database)
    sys_f, svc_f = hq.build_factors(pairs, hq.kev_sets(hq.likely_kev(driver, database=database)), table, deps, reach)
    sys_scored = exposure.score(sys_f)
    svc_scored = exposure.score(svc_f[exposure.FACTORS])
    svc_scored.insert(0, "name", reach["service"])
    _, _, svc_top3 = exposure.sensitivity(svc_f[exposure.FACTORS])
    return sys_scored, svc_scored, svc_top3


# ---------------------------------------------------------------- chapter 6: the ripple and the trap
IMPACT_Q = """
// what stops if one system goes down: every system that depends on it (at any distance), and every
// department those systems support
MATCH (down:System {id: $system})
OPTIONAL MATCH (s:System)-[:DEPENDS_ON*1..]->(down) WHERE s <> down
WITH down, collect(DISTINCT s) AS systems
UNWIND systems + [down] AS s
OPTIONAL MATCH (s)-[:SUPPORTS]->(c:ClinicalService)
RETURN [x IN systems | x.id] AS systems_hit, collect(DISTINCT c.id) AS departments_hit
"""
CYCLES_Q = """
MATCH (a:System)-[:DEPENDS_ON]->(b:System)-[:DEPENDS_ON]->(a) WHERE a.id < b.id
RETURN a.id AS a, a.name AS a_name, b.id AS b, b.name AS b_name
"""


def impact(driver, system_id, *, database):
    """Systems and departments that lose something if this system goes down."""
    r = hq.run(driver, database, IMPACT_Q, system=system_id).iloc[0]
    return sorted(r["systems_hit"]), sorted(r["departments_hit"])


def mutual_dependencies(driver, *, database):
    """Pairs of systems that depend on each other (the recovery trap)."""
    return hq.run(driver, database, CYCLES_Q)


# ---------------------------------------------------------------- chapter 3: the two attack paths
# The worked examples of notebooks/Hospital_Layer.ipynb (src/queries/paths.py EXAMPLES): every hop is
# pulled from the graph by paths.example_detail(); this adds the defenses counted against the step.
PATH_DEFENSES_Q = """
MATCH (c:Control)-[p:PROTECTS]->(:System {id: $entry})
WHERE EXISTS { (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(:Technique {id: $technique}) }
RETURN c.id AS id, c.name AS name, c.status AS status, p.basis AS basis ORDER BY c.id
"""
PATH_PRODUCT_Q = """
MATCH (v:Vulnerability {id: $cve})-[:AFFECTS]->(p:Product)<-[:RUNS]-(:System {id: $entry})
RETURN p.id AS id, p.name AS name
"""


def attack_path(driver, key, *, database):
    """One worked example: its hops (from paths.example_detail), the product the flaw affects on the entry
    system, and the defenses that count against the enabled attack step on the entry system."""
    from queries import paths
    ex = paths.EXAMPLES[key]
    detail = paths.example_detail(driver, ex, database=database)
    assert len(detail) == 1, f"example {key} not found in the graph"
    product = hq.run(driver, database, PATH_PRODUCT_Q, cve=ex["cve"], entry=ex["entry"])
    defenses = hq.run(driver, database, PATH_DEFENSES_Q, entry=ex["entry"], technique=ex["technique"])
    return {"ids": {k: ex[k] for k in ["cve", "technique", "entry", "hub", "system", "service"]},
            "detail": detail.iloc[0].to_dict(), "product": product.iloc[0].to_dict(),
            "defenses": defenses.to_dict("records")}


# ---------------------------------------------------------------- chapters 4 and 5: the graded notebook's GDS runs
# The same projections and settings as notebooks/ThreatGraph_Analysis.ipynb sections 5.2 and 5.3, streamed on the
# `hospital` database (whose ATT&CK part is identical to the graded database: 1,842 / 21,838). Stream mode only:
# nothing is written; every projection is dropped afterwards.
RANK_GRAPH = "story_pagerank"   # base names; each run gets tg_<base>_<session> (gds.session_name)
RANK_PROJECTION = """
MATCH (a)-[:USES]->(b)
WHERE (a:Group OR a:Software) AND (b:Technique OR b:Software)
WITH gds.graph.project($name, a, b, {sourceNodeLabels: labels(a), targetNodeLabels: labels(b)}) AS p
RETURN p.nodeCount AS nodes, p.relationshipCount AS relationships
"""
PAGERANK_Q = """
CALL gds.pageRank.stream($name, {dampingFactor: 0.85, maxIterations: 20, tolerance: 1e-7, concurrency: 1})
YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS t, score WHERE t:Technique
RETURN t.id AS id, t.name AS name, score ORDER BY score DESC
"""
PPR_Q = """
MATCH (seed) WHERE (seed:Software OR seed:Group) AND seed.id IN $seeds
WITH collect(seed) AS seeds
CALL gds.pageRank.stream($name, {dampingFactor: 0.85, maxIterations: 20, tolerance: 1e-7,
                                 concurrency: 1, sourceNodes: seeds})
YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS t, score WHERE t:Technique
RETURN t.id AS id, score ORDER BY score DESC
"""


def technique_rankings(driver, *, database):
    """Every technique's global PageRank and healthcare Personalized PageRank (score and rank)."""
    from queries import profile
    from queries.db import hospital_db
    from queries.gds import drop_graph, session_name
    name = session_name(RANK_GRAPH)
    try:
        hq.run(driver, database, RANK_PROJECTION, name=name)
        pr = hq.run(driver, database, PAGERANK_Q, name=name)
        ppr = hq.run(driver, database, PPR_Q, name=name, seeds=profile.SEED_IDS)
    finally:
        drop_graph(driver, name, database_name=hospital_db(database))
    pr["pagerank_rank"] = range(1, len(pr) + 1)
    ppr["ppr_rank"] = range(1, len(ppr) + 1)
    out = pr.rename(columns={"score": "pagerank"}).merge(ppr.rename(columns={"score": "ppr"}), on="id")
    return out.set_index("id")


SIM_GRAPH, COMM_GRAPH = "story_similarity", "story_communities"   # base names, see RANK_GRAPH
SIMILARITY_CONFIG = {"topK": 10, "degreeCutoff": 10, "concurrency": 1}
SIM_STEPS = [
    """MATCH (g:Group)-[:USES]->(x) WHERE x:Technique OR x:Software
       WITH gds.graph.project($sim, g, x, {sourceNodeLabels: labels(g), targetNodeLabels: labels(x)}) AS p
       RETURN p.nodeCount AS n""",
    """CALL gds.nodeSimilarity.mutate($sim, {topK: 10, degreeCutoff: 10, concurrency: 1,
                                            mutateRelationshipType: 'SIMILAR', mutateProperty: 'score'})
       YIELD relationshipsWritten RETURN relationshipsWritten AS n""",
    """CALL gds.graph.relationships.toUndirected($sim, {relationshipType: 'SIMILAR',
            mutateRelationshipType: 'SIMILAR_UNDIRECTED', aggregation: 'MAX'})
       YIELD relationshipsWritten RETURN relationshipsWritten AS n""",
    """CALL gds.degree.mutate($sim, {relationshipTypes: ['SIMILAR_UNDIRECTED'], mutateProperty: 'similar_degree'})
       YIELD nodePropertiesWritten RETURN nodePropertiesWritten AS n""",
    """CALL gds.graph.filter($comm, $sim, 'n:Group AND n.similar_degree > 0.0', 'r:SIMILAR_UNDIRECTED')
       YIELD nodeCount RETURN nodeCount AS n""",
]
LOUVAIN_Q = """
CALL gds.louvain.stream($comm, {relationshipWeightProperty: 'score', concurrency: 1})
YIELD nodeId, communityId
WITH gds.util.asNode(nodeId) AS g, communityId
RETURN g.id AS id, g.name AS name, communityId
"""
LINKS_Q = """
CALL gds.graph.relationshipProperty.stream($comm, 'score', ['SIMILAR_UNDIRECTED'])
YIELD sourceNodeId, targetNodeId, propertyValue
WITH gds.util.asNode(sourceNodeId) AS a, gds.util.asNode(targetNodeId) AS b, propertyValue
WHERE a.id < b.id
RETURN a.id AS a, b.id AS b, propertyValue AS jaccard
"""


def group_families(driver, *, database):
    """Louvain communities of groups on the Node Similarity graph (notebook 5.1-5.2), lettered A, B, ... by size
    as in the notebook. Returns (members: id, name, community, links: within-graph similarity degree)."""
    from queries.db import hospital_db
    from queries.gds import drop_graph, session_name
    sim, comm = session_name(SIM_GRAPH), session_name(COMM_GRAPH)
    try:
        for q in SIM_STEPS:
            hq.run(driver, database, q, sim=sim, comm=comm)
        members = hq.run(driver, database, LOUVAIN_Q, comm=comm)
        links = hq.run(driver, database, LINKS_Q, comm=comm)
    finally:
        for g in (comm, sim):
            drop_graph(driver, g, database_name=hospital_db(database))
    sizes = members["communityId"].value_counts()
    letters = {cid: chr(65 + i) for i, cid in enumerate(sizes.index)}
    members["community"] = members["communityId"].map(letters)
    degree = pd.concat([links["a"], links["b"]]).value_counts()
    members["similar_links"] = members["id"].map(degree).fillna(0).astype(int)
    return members.drop(columns="communityId"), links


# ---------------------------------------------------------------- chapter 7: what to fix first
# The same coverage model as the budget planner and the scorecard (src/queries/planner.py, scorecard.py):
# a (system, attack step) pair counts as covered "where it counts" when a defense fully in place protects
# the system where the step runs. Switching a defense on = marking it fully in place (what-if, nothing written).
PLAN_CASE, PLAN_CASH, PLAN_HOURS = "likely", 250_000, 1_000    # the planner's default plan (PROJECT_CONTEXT)


def defense_model(driver, *, database):
    """Everything chapter 7 needs: the planner model, the three coverage levels, the default plan,
    the ceiling with every planned defense, and each defense's cost range (low / high case)."""
    from queries import costs as cost_data
    from queries import planner as pl
    from queries import profile
    from queries import scorecard as sc
    prof = sorted(hq.profile_techniques(driver, database=database))
    pairs = hq.technique_pairs(driver, prof, database=database)
    model = pl.build_model(driver, prof, profile.SEED_IDS, pairs, hq.service_reach(driver, database=database), database=database)
    controls = hq.run(driver, database, "MATCH (c:Control) RETURN c.id AS control_id, c.name AS name, c.status AS status")
    from queries import registry
    table = cost_data.control_table(cost_data.components(registry.data_dir(database) / "control_costs.csv"), controls)
    plan = model.plan(pl.scenario_costs(table, PLAN_CASE), PLAN_CASH, PLAN_HOURS)
    # cost range per defense: smallest and largest cash and staff hours across the low / likely / high cases
    # (not simply the low and high case: a cheaper option can take more staff hours, e.g. self-run logging)
    cases = [pl.scenario_costs(table, case)[["cash", "hours"]] for case in ("low", "likely", "high")]
    ranges = {cid: {f"{k}_{f.__name__}": float(f(cs.at[cid, k] for cs in cases)) for k in ("cash", "hours")
                    for f in (min, max)} for cid in cases[0].index}
    return {"model": model, "levels": sc.coverage_levels(driver, prof, pairs, database=database),
            "plan": {"funded": list(plan["funded"]["control"]), "cash_used": plan["cash_used"],
                     "hours_used": plan["hours_used"], "binding": plan["binding"],
                     "after": plan["after"]},
            "ceiling": model.views(list(model.cover))["coverage_on_system"],
            "ranges": ranges, "status": table.set_index("control_id")["status"].to_dict()}


def step_shares(model, steps, funded=()):
    """For each attack step: the share of the systems where it can run on which a defense now stops it."""
    p = model.pairs.assign(covered=model.covered_after(list(funded)))
    p = p[p["technique"].isin(steps)]
    return p.groupby("technique")["covered"].mean().round(3).to_dict()


# ---------------------------------------------------------------- chapter 8: a new warning arrives
NEW_WARNING = "CVE-2026-123890"    # the VMware vCenter login flaw (STORY_APP_PLAN chapter 8)
WARNING_Q = """
MATCH (v:Vulnerability {id: $cve})-[:AFFECTS]->(p:Product)<-[:RUNS]-(s:System)
OPTIONAL MATCH (patch:Control {id: 'C01'})-[g:GAP_ON]->(s)
CALL () {
  MATCH (x:Vulnerability)-[:AFFECTS]->(:Product)<-[:RUNS]-(:System)
  RETURN max(x.date_added) AS newest
}
RETURN v.id AS cve, v.name AS name, toString(v.date_added) AS date_added, p.id AS product,
       p.name AS product_name, s.id AS system, s.name AS system_name, g IS NOT NULL AS no_patching,
       v.date_added = newest AS is_newest
"""


def new_warning(driver, *, database):
    """The chapter 8 warning, the product and system it reaches, whether that system lacks patching,
    whether it is the newest flaw affecting our products, and what stops if that system is taken over."""
    row = hq.run(driver, database, WARNING_Q, cve=NEW_WARNING).iloc[0].to_dict()
    systems_hit, departments_hit = impact(driver, row["system"], database=database)
    return row | {"systems_hit": systems_hit, "departments_hit": departments_hit}
