"""On-demand "check for updates" against the live CISA KEV catalog (app screen 2, Threat watch).

What it does: download the current KEV JSON from CISA, compare it with the catalog version the
`hospital` database was loaded from (data/external/kev/), and list the entries added since,
classified with exactly the same explicit rules the loader uses (data/hospital/kev_product_matching.csv,
via src/hospital/load_kev.match_kev):
- "matches our products": a rule maps it to one of our products (likely_applies uses the loader's
  Windows rule: Windows CVEs from before 2021 are flagged unlikely);
- "from one of our vendors, needs review": no rule covers this product name yet;
- everything else (other vendors, or excluded by a rule) is only counted.

What it never does: write to the graph or overwrite the saved catalog. New entries become part of the
analysis only when someone re-runs src/hospital/load_kev.py (and reviews any new product names).
Near-real-time polling with stored Alert nodes is Phase 5.
"""
import json
import sys
import urllib.request
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from hospital.load_kev import WINDOWS_PRODUCTS, WINDOWS_RELEASE_YEAR, cve_year, match_kev  # noqa: E402

KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
LOADED_KEV = PROJECT / "data" / "external" / "kev" / "known_exploited_vulnerabilities.json"
RULES = PROJECT / "data" / "hospital" / "kev_product_matching.csv"


def loaded_catalog():
    """The KEV catalog the database was built from."""
    return json.loads(LOADED_KEV.read_text())


def fetch_latest(timeout=10):
    """Download the current KEV catalog from CISA. Raises on any network problem (the app falls back)."""
    req = urllib.request.Request(KEV_JSON_URL, headers={"User-Agent": "ThreatGraph capstone (KEV update check)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def new_since_loaded(latest, loaded=None):
    """Entries in `latest` that are not in the loaded catalog, classified against our products.

    Returns (summary dict, DataFrame with one row per new entry that matters to us).
    """
    loaded = loaded or loaded_catalog()
    known = {v["cveID"] for v in loaded["vulnerabilities"]}
    new = [v for v in latest["vulnerabilities"] if v["cveID"] not in known]
    rules = pd.read_csv(RULES, dtype=str).fillna("").to_dict("records")
    matches, excluded, unreviewed = match_kev(new, rules, "base")

    rows = []
    for v, r in matches:
        unlikely = r["product_id"] in WINDOWS_PRODUCTS and cve_year(v["cveID"]) < WINDOWS_RELEASE_YEAR
        rows.append({"cve": v["cveID"], "status": "matches our products", "product_id": r["product_id"],
                     "likely_applies": not unlikely, **_fields(v)})
    for v in unreviewed:
        rows.append({"cve": v["cveID"], "status": "from one of our vendors, needs review", "product_id": "",
                     "likely_applies": None, **_fields(v)})
    table = pd.DataFrame(rows, columns=["cve", "status", "product_id", "likely_applies", "vendor", "product",
                                        "name", "date_added", "due_date", "ransomware"])
    table = (table.drop_duplicates(["cve", "status", "product_id"])
                  .assign(_order=lambda d: (d["status"] != "matches our products").astype(int))
                  .sort_values(["_order", "date_added", "cve"], ascending=[True, False, False])
                  .drop(columns="_order"))
    summary = {
        "loaded_version": loaded.get("catalogVersion"), "latest_version": latest.get("catalogVersion"),
        "latest_released": latest.get("dateReleased", "")[:10],
        "new_entries": len(new),
        "new_matching_us": table.loc[table["status"] == "matches our products", "cve"].nunique(),
        "new_needing_review": table.loc[table["status"] != "matches our products", "cve"].nunique(),
        "new_excluded_by_rule": len({v["cveID"] for v, _ in excluded}),
    }
    return summary, table


def _fields(v):
    return {"vendor": v.get("vendorProject", ""), "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""), "date_added": v.get("dateAdded", ""),
            "due_date": v.get("dueDate", ""), "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known"}
