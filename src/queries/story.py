"""Queries for the story app (story/, docs/STORY_APP_PLAN.md). Read-only, `hospital` database only.

Chapter 1: which systems each department directly needs (System -[:SUPPORTS]-> ClinicalService).
Chapter 2: how many dots and connections each source brings, how many connections join the sources,
and a small representative slice of the graph whose connections are all checked against the database.
"""
from queries import hospital as hq

# ---------------------------------------------------------------- chapter 1
SUPPORTS_Q = """
MATCH (s:System)-[:SUPPORTS]->(c:ClinicalService)
RETURN s.id AS system, s.name AS system_name, c.id AS service, c.name AS service_name, c.criticality AS criticality
ORDER BY service, system
"""


def department_systems(driver):
    """One row per (system, department it directly supports)."""
    return hq.run(driver, SUPPORTS_Q)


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


def source_totals(driver):
    """Dots and connections per source, plus the connections that join two different sources.

    Returns {"nodes": {source: n}, "rels": {source: n within it}, "joins": n, "join_types": DataFrame,
    "total_nodes": n, "total_rels": n}. Every label must belong to a source (no silent leftovers)."""
    nodes = hq.run(driver, NODE_COUNTS_Q)
    rels = hq.run(driver, REL_COUNTS_Q)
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


def slice_graph(driver, links=SLICE_LINKS):
    """The slice's connections with their dots' labels and names; fails if any connection is missing."""
    rows = hq.run(driver, SLICE_CHECK_Q, links=[list(l) for l in links])
    missing = rows.loc[~rows["exists"], ["a", "type", "b"]].values.tolist()
    assert not missing, f"slice connections not in the graph: {missing}"
    rows["a_source"], rows["b_source"] = rows["a_label"].map(SOURCE_OF), rows["b_label"].map(SOURCE_OF)
    rows["join"] = rows["a_source"] != rows["b_source"]
    return rows
