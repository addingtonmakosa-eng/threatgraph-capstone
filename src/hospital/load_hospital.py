"""Load a hospital layer (a folder of CSVs, by default data/hospital/ = Willowmere) into one hospital database.

Usage:
    ~/capstone-venv/bin/python src/hospital/load_hospital.py --database hospital            # idempotent (MERGE)
    ~/capstone-venv/bin/python src/hospital/load_hospital.py --database hospital --reset    # delete the layer first
    ... --data DIR --reports DIR   to load another hospital's CSVs (src/hospital/cli.py)

Safety: the database must be named explicitly and must be 'hospital' or 'hospital-<slug>' (db.hospital_db);
the default `neo4j` database, which holds the graded Phase 1 graph, is refused. ATT&CK nodes are only ever MATCHed, never created, changed or deleted here.
Every relationship whose endpoint is missing is reported, never silently dropped.
"""
import csv
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from hospital import cli  # noqa: E402

# Default folder (Willowmere); main() points it at --data.
DATA = PROJECT / "data" / "hospital"
LAYER_LABELS = ["Hospital", "ClinicalService", "System", "Product", "Vendor", "Control"]
SOURCE_TYPES = {"real", "assumed", "simulated"}
COST_COLUMNS = ["cost_onetime_low", "cost_onetime_likely", "cost_onetime_high", "cost_annual_low",
                "cost_annual_likely", "cost_annual_high", "staff_hours_per_year"]


def read(name):
    with open(DATA / name, newline="") as f:
        return list(csv.DictReader(f))


def split(value):
    return [x for x in (value or "").split(";") if x]


def clean(row, drop=()):
    """Drop empty values (so unfilled columns such as costs don't become empty-string properties)."""
    return {k: v for k, v in row.items() if v not in ("", None) and k not in drop}


class Loader:
    def __init__(self, driver, database):
        self.driver = driver
        self.database = db.hospital_db(database)
        self.failed_joins = []   # (relationship, from_id, to_id, reason)

    def run(self, query, **params):
        return self.driver.execute_query(query, params, database_=self.database).records

    def nodes(self, label, rows):
        self.run(f"UNWIND $rows AS r MERGE (n:{label} {{id: r.id}}) SET n += r", rows=rows)
        print(f"  {label:16} {len(rows):3} nodes")

    def rels(self, name, from_label, rel, to_label, pairs):
        """pairs: dicts with keys s (start id), e (end id) and p (relationship properties)."""
        result = self.run(f"""
            UNWIND $pairs AS r
            OPTIONAL MATCH (a:{from_label} {{id: r.s}})
            OPTIONAL MATCH (b:{to_label} {{id: r.e}})
            CALL (a, b, r) {{
              WITH a, b, r WHERE a IS NOT NULL AND b IS NOT NULL
              MERGE (a)-[x:{rel}]->(b) SET x += r.p
            }}
            RETURN r.s AS s, r.e AS e, a IS NULL AS no_start, b IS NULL AS no_end
        """, pairs=pairs)
        bad = [(rec["s"], rec["e"], "start not found" if rec["no_start"] else "end not found")
               for rec in result if rec["no_start"] or rec["no_end"]]
        self.failed_joins += [(name, s, e, why) for s, e, why in bad]
        print(f"  {name:38} {len(pairs) - len(bad):3} loaded" + (f", {len(bad)} FAILED" if bad else ""))


def main():
    global DATA
    args = cli.parse("Load a hospital layer (CSVs) into one hospital database.", flags=["--reset"])
    DATA, reset = args.data, args.reset
    print(f"Database: {args.database}  data: {DATA}")
    driver = db.connect()
    L = Loader(driver, args.database)

    if reset:
        for label in LAYER_LABELS:
            L.run(f"MATCH (n:{label}) DETACH DELETE n")
        print("Hospital layer deleted (ATT&CK untouched).")

    for label in LAYER_LABELS:
        L.run(f"CREATE CONSTRAINT {label.lower()}_id IF NOT EXISTS FOR (n:{label}) REQUIRE n.id IS UNIQUE")

    # ---- Nodes ----
    print("Nodes:")
    hosp = []
    for r in read("hospital.csv"):
        r = clean(r)
        r["id"] = r.pop("hospital_id")
        for k in ("beds", "it_staff", "security_staff"):
            r[k] = int(r[k])
        r["real_fields"], r["assumed_fields"] = split(r.get("real_fields")), split(r.get("assumed_fields"))
        hosp.append(r)
    L.nodes("Hospital", hosp)

    services = [{**clean(r, drop=("service_id",)), "id": r["service_id"], "criticality": int(r["criticality"])}
                for r in read("services.csv")]
    L.nodes("ClinicalService", services)

    # compiled hospitals add yes/no columns (vendor_runs, management_tool); store them as booleans too
    flags = [k for k in ("vendor_runs", "management_tool") if k in read("systems.csv")[0]]
    systems = [{**clean(r, drop=("system_id",)), "id": r["system_id"], "internet_facing": r["internet_facing"] == "true",
                **{k: r[k] == "true" for k in flags if r.get(k)}}
               for r in read("systems.csv")]
    L.nodes("System", systems)

    L.nodes("Vendor", [{**clean(r, drop=("vendor_id",)), "id": r["vendor_id"]} for r in read("vendors.csv")])

    products = read("products.csv")
    L.nodes("Product", [{**clean(r, drop=("product_id", "vendor_id")), "id": r["product_id"],
                         "platforms": split(r["platforms"])} for r in products])

    controls = read("controls.csv")
    L.nodes("Control", [{**clean(r, drop=("control_id", "mitigation_ids", "mitigation_link_source_type",
                                         "protects_system_ids", "gap_system_ids", "scope_added_system_ids",
                                         *COST_COLUMNS)),
                         "id": r["control_id"],
                         # costs stay null until Phase 4 fills them; numeric when present
                         **{k: float(r[k]) for k in COST_COLUMNS if r.get(k)}} for r in controls])

    # Controls removed from controls.csv (e.g. C19, split into C19a / C19b on Dec 5) are deleted with their links,
    # so the graph matches the file
    stale = L.run("MATCH (c:Control) WHERE NOT c.id IN $ids RETURN collect(c.id) AS ids",
                  ids=[r["control_id"] for r in controls])[0]["ids"]
    if stale:
        L.run("MATCH (c:Control) WHERE c.id IN $ids DETACH DELETE c", ids=stale)
        print(f"  removed controls no longer in controls.csv: {stale}")

    # ---- Relationships ----
    print("Relationships:")
    # compiled hospitals carry derived_by (which rule, answer or override made the row, plan D5); copied when present
    prov = lambda r: {"source_type": r["source_type"], "source_ref": r["source_ref"],
                      **({"derived_by": r["derived_by"]} if r.get("derived_by") else {})}
    L.rels("(Hospital)-[:PROVIDES]->(ClinicalService)", "Hospital", "PROVIDES", "ClinicalService",
           [{"s": h["id"], "e": s["id"], "p": {"source_type": "assumed", "source_ref": "docs/PHASE2_PLAN.md"}}
            for h in hosp for s in services])
    L.rels("(System)-[:SUPPORTS]->(ClinicalService)", "System", "SUPPORTS", "ClinicalService",
           [{"s": r["system_id"], "e": r["service_id"],
             "p": {**prov(r), "evidence": r["evidence"], "evidence_type": r["evidence_type"]}}
            for r in read("system_services.csv")])
    L.rels("(System)-[:DEPENDS_ON]->(System)", "System", "DEPENDS_ON", "System",
           [{"s": r["system_id"], "e": r["depends_on_system_id"], "p": {**prov(r), "justification": r["justification"]}}
            for r in read("dependencies.csv")])
    L.rels("(System)-[:RUNS]->(Product)", "System", "RUNS", "Product",
           [{"s": r["system_id"], "e": r["product_id"], "p": prov(r)} for r in read("system_products.csv")])
    L.rels("(Product)-[:MADE_BY]->(Vendor)", "Product", "MADE_BY", "Vendor",
           [{"s": r["product_id"], "e": r["vendor_id"], "p": {"source_type": "real", "source_ref": "vendor of the product"}}
            for r in products])
    cref = lambda r: {"source_type": "assumed", "source_ref": "data/hospital/controls.csv (scope per README rules)"}
    # PROTECTS comes from two columns (coverage audit, Dec 2): systems where the control is deployed
    # (`protects_system_ids`, basis 'listed') and, for organization-wide controls, the further systems
    # its scope rule reaches (`scope_added_system_ids`, basis 'org-wide scope rule', with the rule as justification).
    for r in controls:
        overlap = set(split(r.get("scope_added_system_ids"))) & (set(split(r["protects_system_ids"])) | set(split(r["gap_system_ids"])))
        if overlap:
            sys.exit(f"{r['control_id']}: scope_added_system_ids overlaps the listed or gap systems: {sorted(overlap)}")
    L.rels("(Control)-[:PROTECTS]->(System)", "Control", "PROTECTS", "System",
           [{"s": r["control_id"], "e": s, "p": {**cref(r), "basis": "listed"}}
            for r in controls for s in split(r["protects_system_ids"])]
           + [{"s": r["control_id"], "e": s,
               "p": {**cref(r), "basis": "org-wide scope rule", "justification": r["scope_rule"]}}
              for r in controls for s in split(r.get("scope_added_system_ids"))])
    # an "unknown" answer is stored as a gap (worst case) marked answer: 'unknown', so the best case can count it (D3)
    L.rels("(Control)-[:GAP_ON]->(System)", "Control", "GAP_ON", "System",
           [{"s": r["control_id"], "e": s,
             "p": {**cref(r), **({"answer": "unknown"} if s in split(r.get("unknown_system_ids")) else {})}}
            for r in controls for s in split(r["gap_system_ids"])])
    if (DATA / "connects_to.csv").exists():   # compiled hospitals: which systems each outside party reaches
        L.rels("(System)-[:CONNECTS_TO]->(System)", "System", "CONNECTS_TO", "System",
               [{"s": r["system_id"], "e": r["target_system_id"], "p": {**prov(r), "justification": r["justification"]}}
                for r in read("connects_to.csv")])
    L.rels("(Control)-[:ALIGNS_WITH]->(Mitigation)", "Control", "ALIGNS_WITH", "Mitigation",
           [{"s": r["control_id"], "e": m, "p": {"source_type": r["mitigation_link_source_type"],
                                                 "source_ref": "our mapping of control to ATT&CK mitigation"}}
            for r in controls for m in split(r["mitigation_ids"])])

    # ---- Validation ----
    print("\nValidation:")
    ok = True
    expected = {"Hospital": len(hosp), "ClinicalService": len(services), "System": len(systems),
                "Vendor": len(read("vendors.csv")), "Product": len(products), "Control": len(controls)}
    for label, n in expected.items():
        got = L.run(f"MATCH (n:{label}) RETURN count(n) AS c")[0]["c"]
        ok &= got == n
        print(f"  {'OK ' if got == n else 'BAD'} {label:16} expected {n:3}, in database {got:3}")

    bad_prov = L.run("""
        MATCH (n) WHERE any(l IN labels(n) WHERE l IN $labels)
          AND (n.source_type IS NULL OR NOT n.source_type IN $types OR coalesce(n.source_ref, '') = '')
        RETURN count(n) AS c""", labels=LAYER_LABELS, types=list(SOURCE_TYPES))[0]["c"]
    bad_rel_prov = L.run("""
        MATCH (a)-[r]->(b) WHERE any(l IN labels(a) WHERE l IN $labels)
          AND (r.source_type IS NULL OR NOT r.source_type IN $types OR coalesce(r.source_ref, '') = '')
        RETURN count(r) AS c""", labels=LAYER_LABELS, types=list(SOURCE_TYPES))[0]["c"]
    ok &= bad_prov == 0 and bad_rel_prov == 0
    print(f"  {'OK ' if bad_prov == 0 else 'BAD'} every hospital-layer node has a valid source_type and source_ref ({bad_prov} missing)")
    print(f"  {'OK ' if bad_rel_prov == 0 else 'BAD'} every hospital-layer relationship has them too ({bad_rel_prov} missing)")

    rule_breaks = L.run("""
        MATCH (c:Control)
        WITH c, COUNT { (c)-[:PROTECTS]->() } AS p, COUNT { (c)-[:GAP_ON]->() } AS g
        WHERE NOT ((c.status = 'implemented' AND p > 0 AND g = 0)
                OR (c.status = 'partial' AND p > 0 AND g > 0)
                OR (c.status = 'missing' AND p = 0 AND g > 0)
                OR (c.status = 'unknown' AND p = 0 AND g > 0))
        RETURN c.id AS id, c.status AS status, p AS protects, g AS gaps""")
    ok &= not rule_breaks
    print(f"  {'OK ' if not rule_breaks else 'BAD'} control status matches PROTECTS / GAP_ON rules"
          + "".join(f"\n      {r['id']} {r['status']}: protects {r['protects']}, gaps {r['gaps']}" for r in rule_breaks))

    if L.failed_joins:
        ok = False
        print(f"\nFAILED JOINS ({len(L.failed_joins)}): reported, not dropped silently")
        for name, s, e, why in L.failed_joins:
            print(f"  {name}: {s} -> {e} ({why})")
    else:
        print("  OK  no failed joins")

    driver.close()
    print("\nHospital layer loaded and validated." if ok else "\nPROBLEMS FOUND - see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
