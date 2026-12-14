"""Phase 2, step 2.4: KEV, CTID KEV mappings and platform-based APPLIES_TO, into the database `hospital`.

Loads
    (:Vulnerability)                      CISA KEV entries that match one of our products
    (Vulnerability)-[:AFFECTS]->(Product)  via the explicit table data/hospital/kev_product_matching.csv
    (Vulnerability)-[:ENABLES]->(Technique) CTID KEV -> ATT&CK 16.1 mappings (revoked IDs remapped via MITRE's revoked-by)
    (Technique)-[:APPLIES_TO]->(System)   ONLY for the 292 healthcare-profile techniques, where a technique's ATT&CK
                                          platforms overlap the platforms of the products the system runs (assumed)

Meaning of a KEV match: "potential exposure if unpatched". KEV records no versions, and our patching
control C01 is partial, so a match is never treated as a confirmed vulnerability. Windows CVEs from before
2021 (the release year of Windows 11 / Server 2022) are kept but flagged likely_applies = false.

Route overrides: data/hospital/kev_route_overrides.csv lists the few flaws whose route ("usable from the
internet" vs "once inside", app screens) is taken from CISA's KEV description instead of CTID's exploitation
mapping. They are stored on the Vulnerability node (route_override, route_source, route_override_reason) and
listed in the join report with the KEV description text.

Every KEV entry from one of our vendors is either matched or excluded by an explicit rule; entries with no rule
are reported as "unreviewed". Reports go to data/hospital/reports/step2_4_*.csv.

    ~/capstone-venv/bin/python src/hospital/load_kev.py
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db, profile  # noqa: E402
from hospital import cli  # noqa: E402
from hospital.attack_remap import build_remap  # noqa: E402

# Folders default to Willowmere's; main() points them at --data / --reports (src/hospital/cli.py).
H = PROJECT / "data" / "hospital"
EXT = PROJECT / "data" / "external"
REPORTS = H / "reports"
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
EXPOSURE = "potential exposure if unpatched"
WINDOWS_PRODUCTS = {"P-WIN11", "P-WINSRV"}
WINDOWS_RELEASE_YEAR = 2021


def cve_year(cve):
    return int(cve.split("-")[1])


def match_kev(kev, rules, scenario):
    """Return (matches, excluded, unreviewed) for one scenario, applying the explicit rule table."""
    by_name = defaultdict(list)
    for r in rules:
        if r["scenario"] == "base":
            by_name[(r["kev_vendorProject"], r["kev_product"])].append(r)
    if scenario != "base":
        # A variant's rules REPLACE the base rules for the same KEV product name (e.g. Office: exclude -> match)
        variant = defaultdict(list)
        for r in rules:
            if r["scenario"] == scenario:
                variant[(r["kev_vendorProject"], r["kev_product"])].append(r)
        by_name.update(variant)
    rules = [r for rs in by_name.values() for r in rs]
    vendors = {r["kev_vendorProject"] for r in rules}
    matches, excluded, unreviewed = [], [], []
    for v in kev:
        key = (v["vendorProject"], v["product"])
        if v["vendorProject"] not in vendors:
            continue
        applicable = [r for r in by_name.get(key, []) if not r["cve_filter"] or v["cveID"] in r["cve_filter"].split(";")]
        if not applicable:
            unreviewed.append(v)
            continue
        for r in applicable:
            if r["decision"] == "match":
                matches.append((v, r))
            else:
                excluded.append((v, r))
    return matches, excluded, unreviewed


def main():
    global H, REPORTS
    args = cli.parse("Load CISA KEV flaws, CTID KEV mappings and APPLIES_TO into one hospital database.")
    H, REPORTS = args.data, args.reports
    print(f"Database: {args.database}  data: {H}")
    kev_doc = json.loads((EXT / "kev" / "known_exploited_vulnerabilities.json").read_text())
    kev = kev_doc["vulnerabilities"]
    kev_version = f"KEV catalog {kev_doc['catalogVersion']} (released {kev_doc['dateReleased'][:10]}, downloaded "
    kev_version += (EXT / "kev" / "DOWNLOADED_AT.txt").read_text().strip() + ")"
    ctid = json.loads((EXT / "ctid" / "kev-07.28.2025_attack-16.1-enterprise.json").read_text())["mapping_objects"]
    ctid_ref = "CTID Mappings Explorer KEV 07/28/2025 -> ATT&CK 16.1; " + \
               (EXT / "ctid" / "SOURCE.txt").read_text().splitlines()[1]
    with open(H / "kev_product_matching.csv", newline="") as f:
        rules = list(csv.DictReader(f))
    with open(H / "kev_route_overrides.csv", newline="") as f:
        route_overrides = list(csv.DictReader(f))

    driver = db.connect()
    run = lambda q, **p: driver.execute_query(q, p, database_=args.database).records
    known_tech = {r["id"] for r in run("MATCH (t:Technique) RETURN t.id AS id")}
    products = {r["id"]: r["name"] for r in run("MATCH (p:Product) RETURN p.id AS id, p.name AS name")}
    remap = build_remap()

    # ---- Match KEV to our products (base scenario) ----
    matches, excluded, unreviewed = match_kev(kev, rules, "base")
    missing_products = {r["product_id"] for r in rules if r["decision"] == "match" and r["scenario"] == "base"} - set(products)
    assert not missing_products, f"matching table names products not in the graph: {missing_products}"

    ctid_by_cve = defaultdict(list)
    for o in ctid:
        if o["status"] == "complete":
            ctid_by_cve[o["capability_id"]].append(o)

    # Rebuild this step's data each run (derived data; avoids stale links)
    run("MATCH ()-[x:AFFECTS|ENABLES|APPLIES_TO]->() DELETE x")
    run("MATCH (v:Vulnerability) DETACH DELETE v")
    run("CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.id IS UNIQUE")

    vulns = {v["cveID"]: v for v, _ in matches}
    run("""UNWIND $rows AS r MERGE (v:Vulnerability {id: r.cveID})
           SET v.vendor = r.vendorProject, v.product = r.product, v.name = r.vulnerabilityName,
               v.date_added = date(r.dateAdded), v.due_date = date(r.dueDate), v.description = r.shortDescription,
               v.known_ransomware_use = r.knownRansomwareCampaignUse, v.cwes = r.cwes,
               v.source_type = 'real', v.source_ref = $ref""",
        rows=list(vulns.values()), ref=f"{KEV_URL}; {kev_version}")
    affects = [{"cve": v["cveID"], "pid": r["product_id"], "reason": r["reason"],
                "likely": not (r["product_id"] in WINDOWS_PRODUCTS and cve_year(v["cveID"]) < WINDOWS_RELEASE_YEAR)}
               for v, r in matches]
    run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve}), (p:Product {id: r.pid})
           MERGE (v)-[x:AFFECTS]->(p)
           SET x.exposure = $exposure, x.likely_applies = r.likely, x.match_reason = r.reason,
               x.source_type = 'assumed', x.source_ref = 'data/hospital/kev_product_matching.csv'""",
        rows=affects, exposure=EXPOSURE)

    # ---- Documented route overrides (see kev_route_overrides.csv) ----
    missing_overrides = {o["cve"] for o in route_overrides} - set(vulns)
    assert not missing_overrides, f"route overrides name CVEs not matched to our products: {missing_overrides}"
    run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve})
           SET v.route_override = r.route, v.route_source = r.route_source, v.route_override_reason = r.reason,
               v.route_override_ref = 'data/hospital/kev_route_overrides.csv'""", rows=route_overrides)
    # Optional route technique (column route_technique): the step the route uses for this flaw, read from the KEV
    # description by a person. Stored on the flaw; if CTID has no link to that technique, one is added and marked
    # assumed, with the override file and its reason as the source.
    tech_overrides = [o for o in route_overrides if (o.get("route_technique") or "").strip()]
    bad = {o["route_technique"] for o in tech_overrides} - known_tech
    assert not bad, f"route overrides name unknown techniques: {bad}"
    run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve}) SET v.route_technique = r.route_technique""",
        rows=tech_overrides)

    # ---- ENABLES (CTID), with revoked-by remap; failures reported ----
    enables, tech_report = {}, []
    for cve in vulns:
        for o in ctid_by_cve.get(cve, []):
            tid = o["attack_object_id"]
            target = tid if tid in known_tech else remap.get(tid, (None,))[0]
            if target is None:
                tech_report.append((cve, tid, o["attack_object_name"], "not in ATT&CK v20.1, no revoked-by replacement"))
                continue
            if target != tid:
                tech_report.append((cve, tid, o["attack_object_name"], f"remapped via revoked-by to {target}"))
            e = enables.setdefault((cve, target, o["mapping_type"]), {"cve": cve, "t": target, "type": o["mapping_type"], "orig": set()})
            e["orig"].add(tid)
    run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve}), (t:Technique {id: r.t})
           MERGE (v)-[x:ENABLES {mapping_type: r.type}]->(t)
           SET x.ctid_technique_ids = r.orig, x.source_type = 'real', x.source_ref = $ref""",
        rows=[{**e, "orig": sorted(e["orig"])} for e in enables.values()], ref=ctid_ref)
    run("""UNWIND $rows AS r MATCH (v:Vulnerability {id: r.cve}), (t:Technique {id: r.route_technique})
           WHERE NOT EXISTS { (v)-[:ENABLES]->(t) }
           MERGE (v)-[x:ENABLES {mapping_type: 'kev_description'}]->(t)
           SET x.source_type = 'assumed', x.reason = r.reason,
               x.source_ref = 'kev_route_overrides.csv (route_technique, from the CISA KEV description)'""",
        rows=tech_overrides)

    # ---- APPLIES_TO: profile techniques only, by platform overlap ----
    prof = run("""CALL () {
                    MATCH (s:Software)-[:USES]->(t:Technique) WHERE s.id IN $software RETURN t
                    UNION MATCH (g:Group)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t
                    UNION MATCH (g:Group)-[:USES]->(:Software)-[:USES]->(t:Technique) WHERE g.id IN $groups RETURN t }
                  RETURN collect(DISTINCT t.id) AS ids""", software=profile.SOFTWARE_IDS, groups=profile.GROUP_IDS)[0]["ids"]
    run("""MATCH (s:System)-[:RUNS]->(p:Product)
           WITH s, collect(p.platforms) AS lists
           WITH s, reduce(acc = [], l IN lists | acc + [x IN l WHERE NOT x IN acc]) AS platforms
           MATCH (t:Technique) WHERE t.id IN $prof
           WITH s, t, [x IN t.platforms WHERE x IN platforms] AS shared WHERE size(shared) > 0
           MERGE (t)-[x:APPLIES_TO]->(s)
           SET x.platforms = shared, x.source_type = 'assumed',
               x.source_ref = 'ATT&CK technique platforms matched to the platforms of products the system runs (data/hospital/products.csv)'""",
        prof=prof)

    # ---- Reports ----
    REPORTS.mkdir(parents=True, exist_ok=True)
    per_system = pd.DataFrame([dict(r) for r in run("""
        MATCH (s:System)
        OPTIONAL MATCH (s)-[:RUNS]->(:Product)<-[a:AFFECTS]-(v:Vulnerability)
        WITH s, collect(DISTINCT CASE WHEN a.likely_applies THEN v END) AS kev_likely, collect(DISTINCT v) AS kev_all
        RETURN s.id AS system, s.internet_facing AS internet_facing,
               COUNT { (:Technique)-[:APPLIES_TO]->(s) } AS profile_techniques_applicable,
               size(kev_all) AS kev_matched, size(kev_likely) AS kev_likely_applies,
               size([v IN kev_likely WHERE v.known_ransomware_use = 'Known']) AS kev_ransomware_known,
               CASE WHEN EXISTS { (:Control {id: 'C01'})-[:PROTECTS]->(s) } THEN 'in place'
                    WHEN EXISTS { (:Control {id: 'C01'})-[:GAP_ON]->(s) } THEN 'GAP (not in place)' ELSE 'out of scope' END AS patching_C01
        ORDER BY kev_likely_applies DESC, profile_techniques_applicable DESC""")])
    per_system.to_csv(REPORTS / "step2_4_per_system.csv", index=False)

    def summarize(ms):
        cves = {v["cveID"]: v for v, _ in ms}
        products_of = defaultdict(set)
        for v, r in ms:
            products_of[v["cveID"]].add(r["product_id"])
        # Unlikely to apply only if every matched product is Windows AND the CVE predates Windows 11 / Server 2022
        likely = {c for c in cves
                  if not (products_of[c] <= WINDOWS_PRODUCTS and cve_year(c) < WINDOWS_RELEASE_YEAR)}
        techs = {(remap.get(o["attack_object_id"], (o["attack_object_id"],))[0]) for c in likely for o in ctid_by_cve.get(c, [])}
        ransom = lambda cs: sum(cves[c]["knownRansomwareCampaignUse"] == "Known" for c in cs)
        return {"kev_matched": len(cves), "likely_applies": len(likely),
                "ransomware_known_all": ransom(cves), "ransomware_known_likely": ransom(likely),
                "ctid_mapped_all": sum(c in ctid_by_cve for c in cves),
                "ctid_mapped_likely": sum(c in ctid_by_cve for c in likely),
                "distinct_techniques_enabled": len(techs & known_tech) if techs else 0,
                "newest_added": max((v["dateAdded"] for v in cves.values()), default="")}

    by_product = []
    for pid, name in sorted(products.items()):
        ms = [(v, r) for v, r in matches if r["product_id"] == pid]
        by_product.append({"product_id": pid, "product": name, **summarize(ms)})
    by_product = pd.DataFrame(by_product).sort_values("kev_matched", ascending=False)
    by_product.to_csv(REPORTS / "step2_4_per_product.csv", index=False)

    # Fortinet vs Palo Alto (sensitivity variant; not loaded)
    variant, _, _ = match_kev(kev, rules, "palo_alto_variant")
    fgt = summarize([(v, r) for v, r in matches if r["product_id"] == "P-FGT"])
    pan = summarize([(v, r) for v, r in variant if r["product_id"] == "P-PANOS(variant)"])
    others = [(v, r) for v, r in matches if r["product_id"] != "P-FGT"]
    whole_fgt = summarize(matches)
    whole_pan = summarize(others + [(v, r) for v, r in variant if r["product_id"] == "P-PANOS(variant)"])
    comparison = pd.DataFrame([{"firewall_vpn": "Fortinet FortiGate (FortiOS) - loaded", **fgt},
                               {"firewall_vpn": "Palo Alto (PAN-OS) - variant, not loaded", **pan}])
    # Desktop Office (sensitivity variant; not loaded): Office-family KEV entries counted against Microsoft 365
    office_matches, _, _ = match_kev(kev, rules, "office_variant")
    office_only = [(v, r) for v, r in office_matches if r["product_id"] == "P-M365(variant)"]
    whole_office = summarize(matches + office_only)
    hospital_totals = pd.DataFrame([{"scenario": "as loaded (Fortinet, no desktop Office)", **whole_fgt},
                                    {"scenario": "variant: Palo Alto instead of Fortinet", **whole_pan},
                                    {"scenario": "variant: + desktop Office apps under Microsoft 365", **whole_office}])
    comparison.to_csv(REPORTS / "step2_4_fortinet_vs_paloalto.csv", index=False)
    pd.DataFrame([{"scenario": "Office entries alone", **summarize(office_only)}]).to_csv(
        REPORTS / "step2_4_office_variant.csv", index=False)
    hospital_totals.to_csv(REPORTS / "step2_4_hospital_variants.csv", index=False)

    excl = Counter((r["kev_vendorProject"], r["kev_product"], r["reason"]) for _, r in excluded)
    no_match_products = [p for p in by_product.itertuples() if p.kev_matched == 0]
    with open(REPORTS / "step2_4_join_report.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["kind", "id", "detail"])
        for p in no_match_products:
            w.writerow(["our_product_with_no_kev_match", p.product_id, p.product])
        for (vendor, prod, reason), n in sorted(excl.items(), key=lambda x: -x[1]):
            w.writerow(["kev_product_excluded", f"{vendor} / {prod}", f"{n} entries; {reason}"])
        for v in unreviewed:
            w.writerow(["kev_entry_unreviewed", v["cveID"], f"{v['vendorProject']} / {v['product']} (no rule in the matching table)"])
        for cve in sorted(c for c in vulns if c not in ctid_by_cve):
            w.writerow(["matched_kev_without_ctid_mapping", cve, f"{vulns[cve]['vendorProject']} / {vulns[cve]['product']}"])
        for cve, tid, name, why in tech_report:
            w.writerow(["ctid_technique_join", f"{cve} {tid}", f"{name}: {why}"])
        for o in route_overrides:
            ctid_exploit = sorted({x["attack_object_id"] for x in ctid_by_cve.get(o["cve"], [])
                                   if x["mapping_type"] == "exploitation_technique"})
            w.writerow(["kev_route_override", o["cve"],
                        f"route = {o['route']} (source: {o['route_source']}; CTID exploitation technique: "
                        f"{', '.join(ctid_exploit) or 'none'}). KEV description: \"{vulns[o['cve']]['shortDescription']}\" "
                        f"Reason: {o['reason']}"])

    rels = {r["t"]: r["n"] for r in run("MATCH ()-[x:AFFECTS|ENABLES|APPLIES_TO]->() RETURN type(x) AS t, count(*) AS n")}
    driver.close()

    pd.set_option("display.width", 220); pd.set_option("display.max_colwidth", 48)
    print(f"{kev_version}: {len(kev)} entries. Matched to our products: {len(vulns)} CVEs, {len(affects)} AFFECTS links "
          f"(label: '{EXPOSURE}').")
    print(f"Loaded links: {rels}. Profile techniques: {len(prof)}.")
    print(f"Unreviewed KEV entries from our vendors (no rule): {len(unreviewed)}")
    print("\nPer product:"); print(by_product.to_string(index=False))
    print("\nPer system:"); print(per_system.to_string(index=False))
    print("\nFirewall/VPN: Fortinet vs Palo Alto:"); print(comparison.to_string(index=False))
    print("\nWhole hospital under each variant:"); print(hospital_totals.to_string(index=False))
    print("\nDesktop Office entries alone (variant):"); print(summarize(office_only))
    print("\nExcluded KEV product names (top):")
    for (vendor, prod, reason), n in excl.most_common(8):
        print(f"  {n:3}  {vendor} / {prod}: {reason}")
    print(f"\nRoute overrides (source: KEV description): {[o['cve'] for o in route_overrides]}")
    print(f"\nCTID technique joins: {Counter(w.split(' ')[0] for *_, w in tech_report)}")
    return 0 if not unreviewed else 1


if __name__ == "__main__":
    sys.exit(main())
