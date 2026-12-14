"""Attack paths from known-exploited flaws (KEV) to clinical services, shared by the notebook and the app.

Two parts:
1. KEV_PATHS_Q: every path the strict coverage rule leaves uncovered, of the shape
   KEV flaw -> product -> internet-facing system -> enabled profile technique (uncovered there)
   -> a hub the system depends on -> another system that depends on the hub -> a criticality-5 service.
2. The two worked examples (EXAMPLES), their detail queries and the small graph picture (draw_path).
   Their framing is fixed here so the notebook and the app tell the same story:
   - Example 1, CVE-2024-55591 (Fortinet): covered on paper, not in reality.
   - Example 2, CVE-2023-28252 (Windows CLFS): a second-stage flaw, after an attacker is already
     on the portal server.

CTID labels each flaw-to-technique link with a mapping_type: exploitation_technique (how the flaw is
exploited), primary_impact (what exploiting it directly gives), secondary_impact (what attackers went
on to do afterwards in reported campaigns).
"""
from . import profile
from .hospital import run

KEV_PATHS_Q = """
MATCH (v:Vulnerability)-[a:AFFECTS]->(p:Product)<-[:RUNS]-(entry:System {internet_facing: true})
WHERE a.likely_applies AND v.known_ransomware_use = 'Known'
MATCH (v)-[e:ENABLES]->(t:Technique)-[:APPLIES_TO]->(entry)
WHERE t.id IN $profile
  AND NOT EXISTS { MATCH (ctl:Control {status: 'implemented'})-[:PROTECTS]->(entry),
                         (ctl)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) }
MATCH (entry)-[:DEPENDS_ON]->(hub:System)<-[:DEPENDS_ON]-(sys:System)-[:SUPPORTS]->(svc:ClinicalService {criticality: 5})
WHERE sys <> entry
RETURN v.id AS cve, p.name AS product, e.mapping_type AS ctid_mapping, t.id + ' ' + t.name AS technique,
       entry.id AS entry_id, entry.name AS entry, hub.name AS hub, count(DISTINCT sys) AS systems_behind_hub,
       count(DISTINCT svc) AS critical_services
ORDER BY cve, technique, hub
"""

CVE_MAPPINGS_Q = """
MATCH (v:Vulnerability {id: $cve})-[e:ENABLES]->(t:Technique)
OPTIONAL MATCH (t)-[ap:APPLIES_TO]->(s:System {id: $entry})
RETURN e.mapping_type AS ctid_mapping, t.id AS id, t.name AS technique,
       t.id IN $profile AS in_profile,
       size([(x)-[:USES]->(t) WHERE x.id IN $seeds | x]) AS profile_users_direct,
       s IS NOT NULL AS applies_to_entry,
       EXISTS { MATCH (c:Control {status: 'implemented'})-[:PROTECTS]->(:System {id: $entry}),
                      (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) } AS covered_strict_on_entry
ORDER BY CASE ctid_mapping WHEN 'exploitation_technique' THEN 0 WHEN 'primary_impact' THEN 1 ELSE 2 END, id
"""

EXAMPLE_DETAIL_Q = """
MATCH (v:Vulnerability {id: $cve})-[a:AFFECTS]->(p:Product)<-[:RUNS]-(entry:System {id: $entry})
MATCH (v)-[e:ENABLES]->(t:Technique {id: $technique})-[ap:APPLIES_TO]->(entry)
MATCH (entry)-[d1:DEPENDS_ON]->(hub:System {id: $hub})<-[d2:DEPENDS_ON]-(sys:System {id: $system})
MATCH (sys)-[sp:SUPPORTS]->(svc:ClinicalService {id: $service})
RETURN v.id AS cve, v.name AS flaw, v.known_ransomware_use AS ransomware_use, toString(v.date_added) AS kev_added,
       p.name AS product, e.mapping_type AS ctid_mapping, t.name AS technique, ap.platforms AS shared_platforms,
       [(x)-[:USES]->(t) WHERE x.id IN $seeds | x.name] AS profile_users,
       [(adv:Advisory)-[:REPORTS]->(t) | adv.id] AS advisories,
       entry.name AS entry, d1.justification AS entry_depends_on_hub,
       hub.name AS hub, d2.justification AS system_depends_on_hub,
       sys.name AS system, sp.evidence AS evidence, svc.name AS service, svc.criticality AS criticality,
       v.description AS kev_description
"""

HOP_COVERAGE_Q = """
UNWIND $systems AS sid
MATCH (s:System {id: sid}), (t:Technique {id: $technique})
RETURN s.id AS id, s.name AS system,
       EXISTS { (t)-[:APPLIES_TO]->(s) } AS technique_applies,
       [(c:Control)-[p:PROTECTS]->(s) WHERE EXISTS { (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) }
         | c.id + ' ' + c.name + ' (' + c.status + ', ' + p.basis + ')'] AS controls_covering_it,
       size([(c:Control {status: 'implemented'})-[:PROTECTS]->(s)
             WHERE EXISTS { (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) } | c]) AS implemented_controls_covering_it,
       COUNT { MATCH (u:Technique)-[:APPLIES_TO]->(s)
               WHERE NOT EXISTS { MATCH (c:Control {status: 'implemented'})-[:PROTECTS]->(s),
                                        (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(u) } } AS uncovered_strict,
       COUNT { (u:Technique)-[:APPLIES_TO]->(s) } AS applicable
"""

# The two worked examples: which nodes, and how each picture is labelled.
EXAMPLES = {
    "fortinet": {
        "cve": "CVE-2024-55591", "technique": "T1078", "entry": "SYS-VPN", "hub": "SYS-AD",
        "system": "SYS-EHR", "service": "SVC-ED",
        "figure": "hl1_worked_path",
        "labels": {
            "cve": "FortiOS authentication bypass", "product": "Fortinet FortiGate\n(FortiOS)",
            "entry": "VPN / remote access", "entry_dep": "VPN logins are AD accounts",
            "applies": "APPLIES_TO\ncovered on paper by 4 account controls,\nbut the flaw skips login entirely",
            "applies_color": "#b45f06",
            "route": "Attack route: bypass login on the VPN appliance and become super-admin  →  create or take over "
                     "VPN accounts  →  they sign in through AD  →  reach systems that trust AD, such as the EHR  →  "
                     "the ED loses its record system",
            "title": "Example 1: a known-exploited Fortinet flaw to the Emergency Department "
                     "(covered on paper, not in reality)",
        },
    },
    "clfs": {
        "cve": "CVE-2023-28252", "technique": "T1486", "entry": "SYS-PORTAL", "hub": "SYS-AD",
        "system": "SYS-EHR", "service": "SVC-ED",
        "figure": "hl1b_worked_path_second_stage",
        "labels": {
            "cve": "Windows CLFS privilege escalation", "product": "Microsoft Windows\nServer 2022",
            "entry": "Patient portal", "entry_dep": "portal servers and admins sign in through AD",
            "applies": "APPLIES_TO\nnot covered (strict)", "applies_color": "#cc0000",
            "route": "After an attacker is already on the portal server: escalate to SYSTEM  →  use the server's AD "
                     "access  →  reach systems that trust AD, such as the EHR  →  encrypt them: the ED loses its "
                     "record system",
            "title": "Example 2: a second-stage flaw on the patient portal to the Emergency Department",
        },
    },
}


def kev_paths(driver, profile_ids, *, database):
    """Every (flaw, technique, hub) path the strict rule leaves uncovered that reaches a criticality-5 service."""
    return run(driver, database, KEV_PATHS_Q, profile=sorted(profile_ids))


def cve_mappings(driver, cve, entry, profile_ids, *, database):
    """Every CTID mapping for a flaw, and how each technique fares on the entry system."""
    return run(driver, database, CVE_MAPPINGS_Q, cve=cve, entry=entry, profile=sorted(profile_ids), seeds=profile.SEED_IDS)


def example_detail(driver, ex, *, database):
    """Every hop of one example path, pulled from the graph (one row)."""
    return run(driver, database, EXAMPLE_DETAIL_Q, seeds=profile.SEED_IDS,
               **{k: ex[k] for k in ["cve", "technique", "entry", "hub", "system", "service"]})


def hop_coverage(driver, ex, *, database):
    """The example technique on each hop: controls covering it, and uncovered profile techniques there."""
    return run(driver, database, HOP_COVERAGE_Q, systems=[ex["entry"], ex["hub"], ex["system"]], technique=ex["technique"])


RED, BLUE, GREEN, GREY = "#f4cccc", "#cfe2f3", "#d9ead3", "#eeeeee"


def draw_path(ex, detail, hops):
    """Small graph picture of one example: red = threat side, blue = our systems, green = patient care.

    Returns the matplotlib figure (the notebook saves it; the app shows it).
    """
    import matplotlib.pyplot as plt

    labels = ex["labels"]
    d = detail.iloc[0]
    unc = hops.set_index("id")["uncovered_strict"]
    fig, ax = plt.subplots(figsize=(13, 5.4))
    ax.set_xlim(-0.8, 5.3); ax.set_ylim(-0.8, 1.55); ax.axis("off")
    nodes = {
        "actors": (0.0, 1.1, f"Healthcare profile\n{len(d['profile_users'])} strains/groups\nuse it directly", RED),
        "tech":   (1.5, 1.1, f"{ex['technique']}\n{d['technique']}", RED),
        "cve":    (3.0, 1.1, f"{d['cve']}\n{labels['cve']}\nKEV, ransomware-linked", RED),
        "prod":   (4.5, 1.1, labels["product"], GREY),
        "entry":  (4.5, 0.0, f"{labels['entry']}\ninternet-facing\n{unc[ex['entry']]} uncovered techniques", BLUE),
        "hub":    (3.0, 0.0, f"Active Directory\n{unc[ex['hub']]} uncovered techniques", BLUE),
        "sys":    (1.5, 0.0, f"EHR\n{unc[ex['system']]} uncovered techniques", BLUE),
        "svc":    (0.0, 0.0, "Emergency\nDepartment\ncriticality 5", GREEN),
    }
    art = {k: ax.text(x, y, label, ha="center", va="center", fontsize=9.5,
                      bbox=dict(boxstyle="round,pad=0.5", fc=c, ec="#555555"))
           for k, (x, y, label, c) in nodes.items()}

    def edge(a, b, label, color="#333333", dy=0.08, dx=0.0):
        ax.annotate("", xy=(0.5, 0.5), xycoords=art[b], xytext=(0.5, 0.5), textcoords=art[a],
                    arrowprops=dict(arrowstyle="-|>", color=color, lw=1.6, shrinkA=4, shrinkB=4,
                                    patchA=art[a].get_bbox_patch(), patchB=art[b].get_bbox_patch()))
        (xa, ya), (xb, yb) = nodes[a][:2], nodes[b][:2]
        ax.text((xa + xb) / 2 + dx, (ya + yb) / 2 + dy, label, ha="center", fontsize=8, color=color, style="italic")

    edge("actors", "tech", "USES")
    edge("cve", "tech", f"ENABLES\n({d['ctid_mapping'].replace('_', ' ')})", dy=0.24)
    edge("cve", "prod", "AFFECTS", dy=0.2)
    edge("entry", "prod", "RUNS", dx=0.25, dy=0)
    edge("tech", "entry", labels["applies"], color=labels["applies_color"], dy=0.12, dx=0.5)
    edge("entry", "hub", f"DEPENDS_ON\n({labels['entry_dep']})", dy=-0.35)
    edge("sys", "hub", "DEPENDS_ON\n(staff sign in through AD)", dy=-0.35)
    edge("sys", "svc", "SUPPORTS", dy=-0.2)
    ax.text(2.25, -0.72, labels["route"], ha="center", fontsize=9.5, color="#cc0000")
    ax.set_title(labels["title"], fontsize=12)
    return fig
