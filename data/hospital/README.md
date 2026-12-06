# Hospital layer data (Phase 2)

The anonymized hospital **NJ-CH-250**. Loaded into the Neo4j database `hospital` (never the default `neo4j`) by:

```bash
~/capstone-venv/bin/python src/hospital/load_hospital.py            # idempotent (MERGE)
~/capstone-venv/bin/python src/hospital/load_hospital.py --reset    # delete the hospital layer first (ATT&CK is never touched)
```

## Files
| File | Becomes | Notes |
|---|---|---|
| `hospital.csv` | `(:Hospital)` | `real_fields` (type, ownership, emergency services) come from CMS Hospital General Information, the most common NJ acute-care profile; see `real_fields_source_ref` and `cms_evidence` (`data/external/cms/`). `assumed_fields` (state, beds, staff) are assumptions. The node's overall `source_type` stays `assumed` because it mixes both. |
| `services.csv` | `(:ClinicalService)`, `(Hospital)-[:PROVIDES]->(ClinicalService)` | `criticality` 1–5 is assumed (used for Phase 4 risk weighting). `evidence` cites the case study where it applies. |
| `systems.csv` | `(:System)` | `internet_facing` true/false. |
| `system_services.csv` | `(System)-[:SUPPORTS]->(ClinicalService)` | All links are `assumed` (our hospital is fictional). `evidence_type` says whether a case-study report backs the link; the report is in `source_ref`. |
| `dependencies.csv` | `(System)-[:DEPENDS_ON]->(System)` | One-line `justification` each. Contains a deliberate cycle: AD ↔ virtualization (domain controllers are VMs; vCenter logs in through AD). |
| `vendors.csv` | `(:Vendor)` | |
| `products.csv` | `(:Product)`, `(Product)-[:MADE_BY]->(Vendor)` | Chosen in step 2.2, **before** KEV was loaded. `rationale` gives a public source or says "assumed typical choice". `platforms` uses ATT&CK platform names (for `APPLIES_TO` in step 2.4). |
| `system_products.csv` | `(System)-[:RUNS]->(Product)` | |
| `controls.csv` | `(:Control)`, `PROTECTS`, `GAP_ON`, `ALIGNS_WITH` | See the rules below. `scope` / `scope_rule` / `scope_added_system_ids` come from the coverage audit (Dec 2). Cost columns are empty until Phase 4. |

## Compliance layer (step 2.3)
Run order: `extract_hhs_cpg.py` (writes the three `hhs_cpg_*.csv` and `hicp_practices.csv` from the saved HHS page and the HICP PDF), then `load_hospital.py`, then `load_requirements.py`. `report_compliance.py` prints the per-goal and NIST-breadth tables.

| File | Becomes | Source |
|---|---|---|
| `hhs_cpg_goals.csv` | `(:Requirement {kind:'HHS_CPG'})`, 20 goals `ESS-01..10`, `ENH-01..10` (IDs are ours; HHS gives names only) | HHS CPG page, saved copy `data/external/hhs_cpg/` |
| `hicp_practices.csv` | `(:Requirement {kind:'HICP'})`, 10 practices | HICP Technical Volume 2, **2022 Edition** (bookmarks), `data/external/hicp/`. This is the volume the HHS CPG page links to for every sub-practice. HIPAA standards are not loaded (skipped for now). |
| `hhs_cpg_hicp.csv` | `(HHS_CPG)-[:SUPPORTED_BY]->(HICP)`, sub-practice IDs on the link | HHS CPG page; page spellings normalised to the official practice names |
| `hhs_cpg_nist.csv` | `(:Requirement {kind:'NIST'})` (121), `(HHS_CPG)-[:MAPS_TO]->(NIST)` | HHS CPG page; duplicates removed, a missing comma ("SR-6 AC-1") split |
| (raw JSON) | `(NIST)-[:PROTECTS_AGAINST]->(Technique)` | CTID NIST 800-53 rev5 → ATT&CK 16.1, `data/external/ctid/` (commit pinned in `SOURCE.txt`) |
| `controls.csv` | `(Control)-[:IMPLEMENTS]->(HHS_CPG)` (`assumed`) | our assignment |

Join rules: NIST IDs normalised (CTID `AC-02` = HHS `AC-2`); ATT&CK 16.1 technique IDs missing from v20.1 are remapped only through MITRE's `revoked-by` links (`src/hospital/attack_remap.py`), keeping the original ID on the link (`ctid_technique_ids`, `join`). Everything unmatched is listed in `reports/step2_3_join_report.csv`.

## KEV and platform links (step 2.4)
Run `src/hospital/load_kev.py` after the loaders above. It rebuilds its own data each run.

| Source | Becomes |
|---|---|
| CISA KEV catalog (`data/external/kev/`, catalog version and download time recorded) | `(:Vulnerability)` for KEV entries matching our products |
| `kev_product_matching.csv` (explicit rules: one row per KEV vendor/product name, `match` or `exclude` with a reason; `scenario` = `base`, `palo_alto_variant` or `office_variant`; a variant's rules replace the base rules for the same KEV product name) | `(Vulnerability)-[:AFFECTS]->(Product)`, label `exposure = "potential exposure if unpatched"` (KEV has no versions; patching control C01 is partial). Windows CVEs from before 2021 are kept with `likely_applies = false`. |
| CTID KEV → ATT&CK 16.1 (`data/external/ctid/`, pinned commit) | `(Vulnerability)-[:ENABLES {mapping_type}]->(Technique)` (exploitation_technique, primary_impact, secondary_impact); revoked IDs remapped via revoked-by |
| `kev_route_overrides.csv` (cve, route, route_source, reason) | `route_override`, `route_source`, `route_override_reason` on two `(:Vulnerability)` nodes. The app classifies a flaw as "usable from the internet" when CTID's exploitation technique is T1190 or T1133, "once inside" for any other CTID mapping, and "not classified" without one. This file is the documented exception: CVE-2024-55591 and CVE-2020-12812 (Fortinet login bypasses that CTID maps as T1068 / T1556) are classified from CISA's KEV description instead, with `route_source = 'KEV description'`. Both are listed in `reports/step2_4_join_report.csv` (`kind = kev_route_override`) with the description text. |
| ATT&CK technique `platforms` × product `platforms` | `(Technique)-[:APPLIES_TO]->(System)`, **healthcare-profile techniques only** (`assumed`) |

Every KEV entry from one of our vendors must be covered by a rule; entries without a rule are reported as unreviewed and make the loader fail. Reports: `reports/step2_4_*.csv`.

## CISA #StopRansomware advisories (step 2.5)
Run `src/hospital/load_advisories.py`; it rebuilds its own data from the saved pages in `data/external/cisa_advisories/` (download time in `DOWNLOADED_AT.txt`; CISA search for missing strains in `SEARCH_NOTES.txt`).

- 8 advisories for 7 profile strains: AA23-353A (BlackCat), AA24-131A (Black Basta), AA24-109A (Akira), AA25-071A (Medusa), AA24-242A (RansomHub), AA23-352A (Play), AA23-075A and AA23-325A (LockBit 3.0; both kept: the first is the general profile, the second is narrow, about Citrix Bleed). No #StopRansomware advisory exists for Qilin, INC/Lynx or LockBit 2.0 (CISA search, recorded in `SEARCH_NOTES.txt`).
- `(Advisory)-[:DESCRIBES]->(Software)`, `(Advisory)-[:REPORTS]->(Technique)`. The source of record is each advisory's **ATT&CK tables**; the STIX file is only a cross-check (STIX-only IDs, mostly retired ATT&CK IDs, are reported, not loaded).
- Each `REPORTS` link is flagged `in_attack_software`, `in_attack_groups` (a group ATT&CK links to that ransomware), `new` (neither), and `new_but_parent_or_sibling_known`. Retired IDs are remapped via revoked-by. Reports: `reports/step2_5_*.csv`.

## Analysis notebook (step 2.6)
`notebooks/Hospital_Layer.ipynb` reads this database and writes back only two derived node properties (GDS write mode, overwritten on every run): `dep_in_degree` and `dep_betweenness` on `System` and `ClinicalService` nodes, computed on a "needs" projection (`DEPENDS_ON` plus reversed `SUPPORTS`). The exposure score lives in `src/queries/exposure.py`.

## Provenance
Every hospital-layer node and relationship has `source_type` (`real` | `assumed` | `simulated`) and `source_ref`. Control → Mitigation links (`ALIGNS_WITH`) are always `assumed`: they are our judgment of which ATT&CK mitigation a control represents.

## Rules for controls (agreed Dec 2, 2026)
- **Status** is `implemented`, `partial` or `missing` (maturity per `docs/PHASE2_PLAN.md`, decision 2).
- **Partial controls are modelled by scope, not by a fraction.** Each control lists the systems where it is actually in place (`protects_system_ids` → `PROTECTS`) and the systems where it should apply but is not in place (`gap_system_ids` → `GAP_ON`). Examples: EDR is in place on workstations only; MFA is on email, VPN and the portal, not on admin consoles.
- Consistency rules (the loader checks them):
  - `implemented`: at least one `PROTECTS`, no `GAP_ON`.
  - `partial`: at least one `PROTECTS` **and** at least one `GAP_ON`.
  - `missing`: no `PROTECTS`, at least one `GAP_ON` (the scope it would cover once funded).
- A goal's status is derived from its controls: *met* if all are implemented, *missing* if all are missing, otherwise *partial*.
- **Scope (coverage audit, Dec 2).** Every implemented or partial control has a `scope` (`system-specific` or `org-wide`) and a one-line `scope_rule`. `protects_system_ids` lists where a control is deployed or named (`PROTECTS {basis: 'listed'}`). For `org-wide` controls, `scope_added_system_ids` lists the further systems the scope rule reaches (`PROTECTS {basis: 'org-wide scope rule', justification: <scope_rule>}`). The loader refuses an added system that is also listed or a gap. "Signs in through AD" means the system `DEPENDS_ON` SYS-AD in `dependencies.csv`.

## Coverage definitions (used in step 2.6)
A technique is **covered on a system** when a control that `PROTECTS` that system (either `basis`) `ALIGNS_WITH` a mitigation that `MITIGATES` the technique.
- **Strict:** only `implemented` controls count. A partial control counts as *not covered* anywhere.
- **Lenient:** `implemented` and `partial` controls count, but only on the systems they `PROTECT` (never on their `GAP_ON` systems).

Coverage is a prioritization aid, not a guarantee of protection (same caveat as Phase 1).

## Corrections log
| Date | Found in | Change | Why |
|---|---|---|---|
| 2026-12-05 | App entry doors (step 3.2 follow-up) | Added `kev_route_overrides.csv`: CVE-2024-55591 and CVE-2020-12812 are now "usable from the internet" (source: KEV description). Neither has a T1190/T1133 exploitation mapping in CTID (they are mapped as T1068 and T1556). No other data changed; re-running `load_kev.py` gave identical counts. | Both are remote login bypasses on our internet-facing FortiGate SSL VPN, per CISA's descriptions; under CTID alone the primary worked example would have counted as "once inside". The VPN's internet-usable flaws go 6 → 8. For every other flaw the split still follows CTID, so "from the internet" remains a lower bound. |
| 2026-12-02 | Review of the worked examples after the coverage audit | No data change. In `notebooks/Hospital_Layer.ipynb` section 3.1, CVE-2024-55591 (FortiOS authentication bypass) → Valid Accounts → VPN → AD → EHR → ED is again the **primary** example, now framed as "covered on paper, not in reality". CVE-2023-28252 is the **second** example, described as a Windows CLFS local privilege escalation ("after an attacker is already on the portal server"), with all its CTID mapping tiers shown. This replaces the "worked example changed" note in the audit row below. | Four org-wide account controls cover Valid Accounts on the VPN on paper, but none stops a flaw that skips login. CVE-2023-28252 is not an entry point: CTID maps its exploitation to Valid Accounts and its primary impact to Exploitation for Privilege Escalation. Its link to Data Encrypted for Impact is a secondary impact, a follow-on step reported in a Black Basta intrusion. |
| 2026-12-02 | Coverage audit before Phase 3 (per-system coverage is a headline number) | Added `scope`, `scope_rule`, `scope_added_system_ids` to `controls.csv`; 42 new `PROTECTS {basis: 'org-wide scope rule'}` links (61 → 103): C04 training +13 (every system staff use or administer, not medical devices), C06 joiner-mover-leaver +10 and C09 unique credentials +10 (every system that signs in through AD), C10 separate admin accounts +9 (systems hospital IT administers through AD, plus the firewall/VPN; not the vendor-managed pharmacy system, the clearinghouse or medical devices). C01, C02, C03, C05, C08, C17 judged system-specific; C18 perimeter IPS kept perimeter-only (flat network; crediting it everywhere would give 50.3%). Original lists unchanged in `protects_system_ids`. | These four controls act on people or accounts, so listing them on 2–4 systems understated coverage. Per-system strict coverage 14.3% → 38.5% (lenient 19.7% → 40.7%); pharmacy dispensing 0% → 28.9% (still lowest). Rankings: AD still #1 system, Pharmacy still #1 service. Worked example changed from CVE-2024-55591 (Valid Accounts on the VPN is now covered on paper) to CVE-2023-28252 → Data Encrypted for Impact → portal → AD → EHR → ED. See `notebooks/Hospital_Layer.ipynb` section 4.3. |
| 2026-12-02 | Step 2.4 (KEV per-system report) | Added `(SYS-PORTAL)-[:RUNS]->(P-WINSRV)` and `(SYS-PHARM)-[:RUNS]->(P-WINSRV)` in `system_products.csv` | Consistency correction, not a new product choice: the portal (Epic MyChart, assumed on IIS) and the dispensing-cabinet server were already modelled as Windows-based (their product `platforms` include Windows, and IIS flaws were matched to Windows Server "for the portal"), but had no RUNS link to Windows Server, so their KEV exposure showed 0. |

## Known limitations
- **Desktop Office is not counted.** Microsoft 365 subscriptions often include the desktop Office apps, but the step 2.2 product definition (Exchange Online, Teams) does not, and products were not widened after seeing KEV. The effect is reported as a sensitivity variant (`office_variant` in `kev_product_matching.csv`; `reports/step2_4_hospital_variants.csv` and `step2_4_office_variant.csv`), like the Palo Alto variant.
- **KEV has no version information.** A match means "potential exposure if unpatched", never a confirmed vulnerability; Windows CVEs from before 2021 are flagged `likely_applies = false`.
- **CTID KEV mappings lag the catalog.** The mapping snapshot is Jul 2025; the KEV catalog is Nov 2026, so most recent KEV entries have no technique mapping.
- **Platform overlap does not rank systems.** All Windows systems get a similar number of `APPLIES_TO` links; step 2.6 ranks exposure by uncovered techniques after controls, likely KEV flaws, internet exposure, dependencies and service criticality instead.
