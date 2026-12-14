"""Phase 2, step 2.5: CISA #StopRansomware advisories for the healthcare-profile strains, into the database `hospital`.

Reads the saved advisory pages in data/external/cisa_advisories/ (see DOWNLOADED_AT.txt and SEARCH_NOTES.txt).
Source of record: each advisory's ATT&CK technique tables (tables whose caption or header mentions ATT&CK or
Technique). The advisory's STIX file is used only as a cross-check; STIX-only IDs are reported, not loaded.

Loads
    (:Advisory)                              one per advisory
    (Advisory)-[:DESCRIBES]->(Software)      the profile ransomware the advisory is about
    (Advisory)-[:REPORTS]->(Technique)       techniques from the advisory's ATT&CK tables, each flagged:
        in_attack_software  ATT&CK already links the technique to that ransomware (Software USES)
        in_attack_groups    ATT&CK links it to a group known to deploy that ransomware (Group USES, direct)
        new                 neither of the above: information the advisory adds to ATT&CK

Technique IDs missing from ATT&CK v20.1 are remapped only through MITRE's revoked-by links; the rest are reported.
Reports: data/hospital/reports/step2_5_*.csv

    ~/capstone-venv/bin/python src/hospital/load_advisories.py
"""
import csv
import html
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from hospital import cli  # noqa: E402
from hospital.attack_remap import build_remap  # noqa: E402

# Folders default to Willowmere's; main() points them at --data / --reports (src/hospital/cli.py).
SRC = PROJECT / "data" / "external" / "cisa_advisories"
REPORTS = PROJECT / "data" / "hospital" / "reports"
URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/{}"
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# Advisory -> profile ransomware it describes (ATT&CK software IDs from src/queries/profile.py)
ADVISORIES = {
    "AA23-353A": ["S1068"],            # ALPHV BlackCat (Change Healthcare case study)
    "AA24-131A": ["S1070"],            # Black Basta (Ascension case study)
    "AA24-109A": ["S1129", "S1194"],   # Akira, Akira _v2
    "AA25-071A": ["S1244"],            # Medusa Ransomware
    "AA24-242A": ["S1212"],            # RansomHub
    "AA23-352A": ["S1162"],            # Play (Playcrypt)
    "AA23-075A": ["S1202"],            # LockBit 3.0 (general profile)
    "AA23-325A": ["S1202"],            # LockBit 3.0 affiliates exploiting Citrix Bleed (narrow)
}


def parse_page(code):
    raw = (SRC / f"{code.lower()}.html").read_text(encoding="utf-8", errors="replace")
    title = html.unescape(re.search(r"<title>(.*?)</title>", raw, re.S).group(1)).replace(" | CISA", "").strip()
    text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", raw)))
    dates = {k: datetime.strptime(v, "%B %d, %Y").date().isoformat()
             for k, v in re.findall(r"(Release Date|Last Revised)\s*:?\s*([A-Z][a-z]+ \d{1,2}, \d{4})", text)}
    ids, tables = set(), 0
    for t in re.findall(r"<table.*?</table>", raw, re.S):
        cap = html.unescape(re.sub(r"<[^>]+>", "", (re.search(r"<caption[^>]*>(.*?)</caption>", t, re.S) or [None, ""])[1]))
        head = html.unescape(re.sub(r"<[^>]+>", " ", (re.search(r"<thead.*?</thead>|<tr.*?</tr>", t, re.S) or [""])[0]))
        if re.search(r"ATT&CK|Technique", cap + " " + head, re.I) and TID.search(t):
            tables += 1
            ids |= set(TID.findall(t))
    return {"title": title, "release_date": dates.get("Release Date"), "last_revised": dates.get("Last Revised"),
            "attack_tables": tables, "ids": ids}


def stix_ids(code):
    f = SRC / f"{code.lower()}.stix.json"
    if not f.exists():
        return None
    return {i for o in json.loads(f.read_text())["objects"] if o.get("type") == "attack-pattern"
            for i in TID.findall(json.dumps(o))}


def main():
    global REPORTS
    args = cli.parse("Load the CISA #StopRansomware advisories into one hospital database.")
    REPORTS = args.reports
    print(f"Database: {args.database}")
    downloaded = (SRC / "DOWNLOADED_AT.txt").read_text().strip()
    driver = db.connect()
    run = lambda q, **p: driver.execute_query(q, p, database_=args.database).records
    known = {r["id"]: r["name"] for r in run("MATCH (t:Technique) RETURN t.id AS id, t.name AS name")}
    remap = build_remap()

    run("MATCH (a:Advisory) DETACH DELETE a")     # rebuilt each run (derived from saved pages)
    run("CREATE CONSTRAINT advisory_id IF NOT EXISTS FOR (a:Advisory) REQUIRE a.id IS UNIQUE")

    summary, per_tech, join_report = [], [], []
    for code, sw_ids in ADVISORIES.items():
        page = parse_page(code)
        url = URL.format(code.lower())
        sw = run("""MATCH (s:Software) WHERE s.id IN $ids
                    OPTIONAL MATCH (s)-[:USES]->(t:Technique)
                    RETURN collect(DISTINCT s.name) AS names, collect(DISTINCT t.id) AS techs""", ids=sw_ids)[0]
        grp = run("""MATCH (g:Group)-[:USES]->(s:Software) WHERE s.id IN $ids
                     OPTIONAL MATCH (g)-[:USES]->(t:Technique)
                     RETURN collect(DISTINCT g.name) AS names, collect(DISTINCT t.id) AS techs""", ids=sw_ids)[0]
        sw_techs, grp_techs = set(sw["techs"]), set(grp["techs"])

        reported = {}                       # v20.1 ID -> set of advisory IDs that map to it
        for tid in sorted(page["ids"]):
            if tid in known:
                reported.setdefault(tid, set()).add(tid)
            elif tid in remap:
                reported.setdefault(remap[tid][0], set()).add(tid)
                join_report.append((code, "technique_remapped_via_revoked_by", tid, f"-> {remap[tid][0]} {remap[tid][1]}"))
            else:
                join_report.append((code, "technique_not_in_attack_v20_1", tid, "no revoked-by replacement; not loaded"))
        st = stix_ids(code)
        if st is None:
            join_report.append((code, "no_stix_json", "", "advisory page offers no STIX JSON; tables only"))
        else:
            for tid in sorted(st - page["ids"]):
                join_report.append((code, "stix_only_id_not_loaded", tid, "in the STIX file but not in the advisory's ATT&CK tables"))

        rows = []
        for tid, orig in sorted(reported.items()):
            in_sw, in_grp = tid in sw_techs, tid in grp_techs
            parent = tid.split(".")[0]
            relative = (not in_sw and not in_grp) and any(
                t == parent or t.split(".")[0] == parent for t in sw_techs | grp_techs if t != tid)
            rows.append({"t": tid, "orig": sorted(orig), "in_sw": in_sw, "in_grp": in_grp,
                         "new": not in_sw and not in_grp, "relative": relative,
                         "join": "exact" if tid in orig else "revoked-by"})
            per_tech.append({"advisory": code, "technique_id": tid, "technique": known[tid], "advisory_ids": ";".join(sorted(orig)),
                             "in_attack_software": in_sw, "in_attack_groups": in_grp, "new": not in_sw and not in_grp,
                             "new_but_parent_or_sibling_known": relative})

        run("""MERGE (a:Advisory {id: $code})
               SET a.title = $title, a.url = $url, a.release_date = CASE WHEN $rel IS NULL THEN null ELSE date($rel) END,
                   a.last_revised = CASE WHEN $rev IS NULL THEN null ELSE date($rev) END,
                   a.source_type = 'real', a.source_ref = $ref""",
            code=code, title=page["title"], url=url, rel=page["release_date"], rev=page["last_revised"],
            ref=f"{url} (saved page, downloaded {downloaded}; ATT&CK tables)")
        run("""MATCH (a:Advisory {id: $code}) UNWIND $sw AS sid MATCH (s:Software {id: sid})
               MERGE (a)-[x:DESCRIBES]->(s) SET x.source_type = 'real', x.source_ref = $url""", code=code, sw=sw_ids, url=url)
        run("""MATCH (a:Advisory {id: $code}) UNWIND $rows AS r MATCH (t:Technique {id: r.t})
               MERGE (a)-[x:REPORTS]->(t)
               SET x.advisory_technique_ids = r.orig, x.join = r.join, x.in_attack_software = r.in_sw,
                   x.in_attack_groups = r.in_grp, x.new = r.new, x.new_but_parent_or_sibling_known = r.relative,
                   x.source_type = 'real', x.source_ref = $url""", code=code, rows=rows, url=url)

        n_new = sum(r["new"] for r in rows)
        summary.append({
            "advisory": code, "ransomware": ", ".join(sw["names"]), "title": page["title"],
            "date": page["last_revised"] or page["release_date"],
            "techniques_reported": len(rows),
            "already_linked_to_ransomware": sum(r["in_sw"] for r in rows),
            "linked_only_via_groups": sum(r["in_grp"] and not r["in_sw"] for r in rows),
            "new": n_new,
            "new_but_parent_or_sibling_known": sum(r["relative"] for r in rows),
            "attack_software_techniques": len(sw_techs),
            "attack_techniques_not_in_advisory": len(sw_techs - set(reported)),
            "groups_known_to_deploy_it": ", ".join(grp["names"]) or "(none in ATT&CK)",
        })

    REPORTS.mkdir(parents=True, exist_ok=True)
    s = pd.DataFrame(summary)
    s.to_csv(REPORTS / "step2_5_advisories.csv", index=False)
    pd.DataFrame(per_tech).to_csv(REPORTS / "step2_5_advisory_techniques.csv", index=False)
    with open(REPORTS / "step2_5_join_report.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(["advisory", "kind", "id", "detail"]); w.writerows(join_report)

    # Across all advisories: distinct techniques, and how many are new for every ransomware they were reported for
    allt = pd.DataFrame(per_tech)
    union = allt.groupby("technique_id").agg(new_everywhere=("new", "all"), advisories=("advisory", "nunique"))
    prof = run("MATCH (t:Technique) RETURN count(t) AS n")[0]["n"]
    counts = {r["t"]: r["n"] for r in run("MATCH ()-[x:DESCRIBES|REPORTS]->() RETURN type(x) AS t, count(*) AS n")}
    driver.close()

    pd.set_option("display.width", 230); pd.set_option("display.max_colwidth", 40)
    print(f"Advisories loaded: {len(s)}; links: {counts}")
    print(s.drop(columns=["title"]).to_string(index=False))
    print(f"\nAcross all advisories: {len(union)} distinct techniques; {int(union['new_everywhere'].sum())} are new "
          f"for every ransomware they were reported for; {int((union['advisories'] > 1).sum())} appear in more than one advisory.")
    kinds = pd.Series([k for _, k, *_ in join_report]).value_counts().to_dict() if join_report else {}
    print(f"Join report: {kinds}")


if __name__ == "__main__":
    main()
