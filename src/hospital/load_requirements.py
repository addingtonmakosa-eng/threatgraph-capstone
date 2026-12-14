"""Load the compliance layer into the Neo4j database `hospital` (Phase 2, step 2.3).

Creates (:Requirement) nodes and links:
    kind HHS_CPG  20 HHS HPH Cybersecurity Performance Goals   (data/hospital/hhs_cpg_goals.csv)
    kind HICP     10 HICP practices                           (data/hospital/hicp_practices.csv)
    kind NIST     NIST 800-53 rev5 controls named by the goals (data/hospital/hhs_cpg_nist.csv)
    (HHS_CPG)-[:MAPS_TO]->(NIST)          from the HHS page
    (HHS_CPG)-[:SUPPORTED_BY]->(HICP)     from the HHS page (sub-practice IDs kept on the link)
    (NIST)-[:PROTECTS_AGAINST]->(Technique)  CTID NIST 800-53 rev5 -> ATT&CK 16.1 mappings
    (Control)-[:IMPLEMENTS]->(HHS_CPG)    from data/hospital/controls.csv

Join rules (never silent):
- NIST IDs are normalised (CTID writes 'AC-02', HHS writes 'AC-2').
- ATT&CK 16.1 technique IDs missing from v20.1 are remapped only through MITRE's own `revoked-by` links
  (src/hospital/attack_remap.py); the original ID is kept on the link. Anything still unmatched is reported.
- Everything unmatched or unreferenced is written to data/hospital/reports/step2_3_join_report.csv.

Run after `extract_hhs_cpg.py` and `load_hospital.py`:
    ~/capstone-venv/bin/python src/hospital/load_requirements.py
"""
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from hospital import cli  # noqa: E402
from hospital.attack_remap import build_remap  # noqa: E402

# Folders default to Willowmere's; main() points them at --data / --reports (src/hospital/cli.py).
H = PROJECT / "data" / "hospital"
CTID = PROJECT / "data" / "external" / "ctid"
CTID_FILE = CTID / "nist_800_53-rev5_attack-16.1-enterprise.json"
REPORT = H / "reports" / "step2_3_join_report.csv"


def read(name):
    with open(H / name, newline="") as f:
        return list(csv.DictReader(f))


def norm_nist(c):
    """'AC-02' -> 'AC-2' (CTID zero-pads; HHS does not)."""
    return re.sub(r"-0*(\d+)", lambda m: "-" + m.group(1), c.strip())


def main():
    global H, REPORT
    args = cli.parse("Load the compliance layer (HHS goals, HICP, NIST, CTID) into one hospital database.")
    H, REPORT = args.data, args.reports / "step2_3_join_report.csv"
    print(f"Database: {args.database}  data: {H}")
    driver = db.connect()
    run = lambda q, **p: driver.execute_query(q, p, database_=args.database).records
    report = []   # (kind, id, detail)

    goals, practices = read("hhs_cpg_goals.csv"), read("hicp_practices.csv")
    goal_hicp, goal_nist, controls = read("hhs_cpg_hicp.csv"), read("hhs_cpg_nist.csv"), read("controls.csv")
    ctid_source = (CTID / "SOURCE.txt").read_text().strip().replace("\n", "; ")
    meta = json.loads(CTID_FILE.read_text())
    mapped_attack = meta["metadata"]["attack_version"]
    ctid_rows = [o for o in meta["mapping_objects"] if o["status"] == "complete" and o["mapping_type"] == "mitigates"]

    run("CREATE CONSTRAINT requirement_id IF NOT EXISTS FOR (r:Requirement) REQUIRE r.id IS UNIQUE")

    # ---- Requirement nodes ----
    run("""UNWIND $rows AS r MERGE (n:Requirement {id: r.goal_id})
           SET n.kind = 'HHS_CPG', n.tier = r.tier, n.title = r.title, n.description = r.description,
               n.cisa_cpg_ids = [x IN split(r.cisa_cpg_ids, ';') WHERE x <> ''],
               n.source_type = r.source_type, n.source_ref = r.source_ref""", rows=goals)
    run("""UNWIND $rows AS r MERGE (n:Requirement {id: r.hicp_id})
           SET n.kind = 'HICP', n.number = toInteger(r.number), n.title = r.name,
               n.source_type = r.source_type, n.source_ref = r.source_ref""", rows=practices)

    ctid_names = {norm_nist(o["capability_id"]): o["capability_description"] for o in ctid_rows}
    nist_ids = sorted({r["nist_control"] for r in goal_nist})
    run("""UNWIND $rows AS r MERGE (n:Requirement {id: r.id})
           SET n.kind = 'NIST', n.framework = 'NIST SP 800-53 rev5', n.title = r.title,
               n.source_type = 'real', n.source_ref = r.ref""",
        rows=[{"id": c, "title": ctid_names.get(c),
               "ref": f"Named by HHS CPG page; title from CTID mappings ({ctid_source})" if c in ctid_names
                      else "Named by HHS CPG page (no CTID mapping, so no title loaded)"} for c in nist_ids])

    # ---- Goal links (from the HHS page) ----
    page_ref = goals[0]["source_ref"]
    run("""UNWIND $rows AS r MATCH (g:Requirement {id: r.goal_id}), (n:Requirement {id: r.nist_control})
           MERGE (g)-[x:MAPS_TO]->(n) SET x.source_type = 'real', x.source_ref = $ref""", rows=goal_nist, ref=page_ref)
    subs = defaultdict(list)
    for r in goal_hicp:
        if r["kind"] == "sub-practice":
            subs[(r["goal_id"], r["hicp_id"])].append(f"{r['sub_practice_id']} {r['name']}")
        else:
            subs.setdefault((r["goal_id"], r["hicp_id"]), [])
    run("""UNWIND $rows AS r MATCH (g:Requirement {id: r.goal}), (p:Requirement {id: r.hicp})
           MERGE (g)-[x:SUPPORTED_BY]->(p)
           SET x.sub_practices = r.subs, x.source_type = 'real', x.source_ref = $ref""",
        rows=[{"goal": g, "hicp": h, "subs": s} for (g, h), s in subs.items()], ref=page_ref)
    for p in practices:
        if not any(h == p["hicp_id"] for (_, h) in subs):
            report.append(("hicp_practice_not_referenced_by_any_goal", p["hicp_id"], p["name"]))

    # ---- NIST -> Technique (CTID), with the revoked-by remap ----
    known = {r["id"] for r in run("MATCH (t:Technique) RETURN t.id AS id")}
    remap = build_remap()
    links, remapped, unmatched = {}, {}, defaultdict(int)
    file_rows = {"exact": 0, "revoked-by": 0, "unmatched": 0}   # whole CTID file, loaded or not
    for o in ctid_rows:
        control, tid = norm_nist(o["capability_id"]), o["attack_object_id"]
        # Technique matching is checked for EVERY CTID row, so the report covers the whole file
        if tid in known:
            target, via = tid, "exact"
        elif tid in remap:
            target, via = remap[tid][0], "revoked-by"
            remapped[tid] = remap[tid]
        else:
            target, via = None, "unmatched"
            unmatched[(tid, o["attack_object_name"])] += 1
        file_rows[via] += 1
        if target is None or control not in nist_ids:
            continue                      # only controls named by an HHS goal are loaded
        key = (control, target)
        # several old IDs can land on the same new technique: keep one link, remember all original IDs
        links.setdefault(key, {"c": control, "t": target, "orig": set(), "via": set()})
        links[key]["orig"].add(tid); links[key]["via"].add(via)
    run("""UNWIND $rows AS r MATCH (n:Requirement {id: r.c}), (t:Technique {id: r.t})
           MERGE (n)-[x:PROTECTS_AGAINST]->(t)
           SET x.mapping_attack_version = $v, x.ctid_technique_ids = r.orig, x.join = r.via,
               x.source_type = 'real', x.source_ref = $ref""",
        rows=[{**l, "orig": sorted(l["orig"]), "via": "revoked-by" if "revoked-by" in l["via"] and "exact" not in l["via"] else "exact"}
              for l in links.values()], v=mapped_attack, ref=f"CTID Mappings Explorer: {ctid_source}")

    mapped_controls = {c for c, _ in links}
    for c in nist_ids:
        if c not in mapped_controls:
            report.append(("nist_control_without_ctid_mapping", c, "named by an HHS goal; CTID has no ATT&CK mapping for it"))
    for (tid, name), n in sorted(unmatched.items()):
        report.append(("technique_not_in_attack_v20_1", tid, f"{name}; {n} CTID rows (whole file); no revoked-by replacement"))
    for tid, (new, name) in sorted(remapped.items()):
        report.append(("technique_remapped_via_revoked_by", tid, f"-> {new} {name}"))

    # ---- Control -> HHS goal ----
    bad_goal = [c["control_id"] for c in controls if c["hhs_goal_id"] not in {g["goal_id"] for g in goals}]
    run("""UNWIND $rows AS r MATCH (c:Control {id: r.control_id}), (g:Requirement {id: r.hhs_goal_id})
           MERGE (c)-[x:IMPLEMENTS]->(g)
           SET x.source_type = 'assumed', x.source_ref = 'data/hospital/controls.csv (our assignment of control to goal)'""",
        rows=controls)
    for c in bad_goal:
        report.append(("control_goal_not_found", c, "hhs_goal_id not among the 20 goals"))

    # ---- Validation and report ----
    counts = {r["kind"]: r["n"] for r in run("MATCH (r:Requirement) RETURN r.kind AS kind, count(*) AS n")}
    rels = {r["t"]: r["n"] for r in run("""MATCH (a)-[x]->(b) WHERE type(x) IN ['MAPS_TO','SUPPORTED_BY','PROTECTS_AGAINST','IMPLEMENTS']
                                           RETURN type(x) AS t, count(*) AS n""")}
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    with open(REPORT, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["kind", "id", "detail"]); w.writerows(report)

    ok = (counts.get("HHS_CPG") == 20 and counts.get("HICP") == 10 and counts.get("NIST") == len(nist_ids)
          and rels.get("IMPLEMENTS") == len(controls) and not bad_goal)
    print(f"Requirements: {counts}")
    print(f"Links: {rels}")
    print(f"CTID rows (complete, mitigates): {len(ctid_rows)}; technique match across the whole file: {file_rows}")
    print(f"NIST->Technique links loaded (controls named by HHS goals): {len(links)} "
          f"({sum(1 for l in links.values() if 'revoked-by' in l['via'] and 'exact' not in l['via'])} only via revoked-by)")
    kinds = defaultdict(int)
    for k, *_ in report:
        kinds[k] += 1
    print(f"Join report ({REPORT}): {dict(kinds)}")
    driver.close()
    print("\nCompliance layer loaded." if ok else "\nPROBLEMS FOUND - see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
