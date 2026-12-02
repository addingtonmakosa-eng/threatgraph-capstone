# Phase 2 Plan: The Hospital Layer

*Agreed Dec 1, 2026. Read with `PROJECT_CONTEXT.md` and `ARCHITECTURE.md`.*

## Goal
Turn "hospital ransomware in general" into **"what threatens *our* hospital, and which patient services get hurt"**.

Deliverable: one working query that follows a real path:

> ransomware (advisory / profile) → technique → **no control of ours stops it** → a product or platform we run → a system → **a clinical service**

It must also fill in the Results row **"Clinical services most exposed"**.

## Decisions (agreed)
| # | Decision | Choice |
|---|---|---|
| 1 | How coverage is calculated | Through **ATT&CK mitigations** (as in Phase 1): each hospital Control is linked to the ATT&CK Mitigations it represents. The HHS goal → NIST control → technique chain is shown as the **compliance view**. NIST mappings are very broad (one HHS goal can list 24 NIST controls), so they'd make almost every gap look covered; report that effect, but don't use it for the coverage numbers. |
| 2 | Hospital maturity (assumed) | Most of the **10 essential** HHS goals met (2–3 only partial); most of the **10 enhanced** goals missing. This matches a small team, and the gaps match the Ascension lessons (segmentation, central logging and asset inventory are all enhanced goals). |
| 3 | Product names | **Real, typical product names**, tagged `assumed`, with a written rationale per product ("commonly deployed in community hospitals because…"). Choose products **before** loading KEV, and never choose them because they appear in KEV; that would bias the results. |
| 4 | Where Phase 2 lives | A **separate Neo4j database** named `hospital` inside the `threatgraph` instance, holding ATT&CK plus the hospital layer. The graded notebook and the default `neo4j` database stay **untouched**. Phase 2 analysis goes in `notebooks/Hospital_Layer.ipynb`. |

## Ground rules
- Never modify the default `neo4j` database or `notebooks/ThreatGraph_Analysis.ipynb`. After each step, confirm the graded notebook still shows 1,842 / 21,838.
- Every hospital-layer node carries `source_type` (`real` | `assumed` | `simulated`) and `source_ref` (URL or document).
- External datasets: store the version or download date, and keep raw downloads in `data/external/`.
- The hospital is anonymized and gets a codename (e.g. "NJ-CH-250"), **not** a realistic hospital name. Never scan, probe or look up security details of a real organization.
- Report every join that fails (technique IDs from older mappings, product names that don't match KEV); never drop them silently.
- Commit after each step; stop after each step with a plain-language summary.

## The hospital (profile)
An anonymized New Jersey community hospital: acute care, voluntary nonprofit, with an emergency department, about 250 beds, a small IT team and one security officer.
- **Real:** hospital type, ownership, emergency services and state, taken from CMS Hospital General Information (e.g. the most common profile among NJ acute-care hospitals). https://catalog.data.gov/dataset/hospital-general-information
- **Assumed:** bed count, staff size.

## Hospital graph model (in the `hospital` database)

**New nodes**
- `Hospital` (1)
- `ClinicalService`
- `System`
- `Product`
- `Vendor`
- `Control`
- `Requirement`: HHS goals (`kind: HHS_CPG`), HICP practices (`HICP`), NIST 800-53 controls (`NIST`), HIPAA Security Rule standards (`HIPAA`)
- `Vulnerability` (KEV)
- `Advisory` (CISA)

**New relationships**
- `(System)-[:SUPPORTS]->(ClinicalService)`
- `(System)-[:DEPENDS_ON]->(System)`
- `(System)-[:RUNS]->(Product)-[:MADE_BY]->(Vendor)`
- `(Control)-[:PROTECTS]->(System)`
- `(Control)-[:IMPLEMENTS]->(Requirement {kind:'HHS_CPG'})`
- `(Control)-[:ALIGNS_WITH]->(Mitigation)`: the coverage path, reusing ATT&CK's `MITIGATES`
- `(Requirement HHS_CPG)-[:MAPS_TO]->(Requirement NIST)`, `(Requirement HHS_CPG)-[:SUPPORTED_BY]->(Requirement HICP)`
- `(Requirement NIST)-[:PROTECTS_AGAINST]->(Technique)`: CTID mappings, the compliance view
- `(Vulnerability)-[:AFFECTS]->(Product)`, `(Vulnerability)-[:ENABLES]->(Technique)`
- `(Advisory)-[:DESCRIBES]->(Software)`, `(Advisory)-[:REPORTS]->(Technique)`
- `(Technique)-[:APPLIES_TO]->(System)`: from ATT&CK technique **platforms** (e.g. Windows, Linux, ESXi, Network Devices, Office Suite, Identity Provider) matched to each system's platform. This is an inferred link (`source_type: assumed`). It's needed because KEV mappings cover only a few hundred CVEs. Check whether the ETL keeps `x_mitre_platforms`; if not, extract it from the raw STIX.

**Clinical services (about 10), with evidence**
- Emergency Department
- Inpatient Care
- Surgery
- Pharmacy and Medication Administration
- Laboratory
- Radiology / Imaging
- Registration and Scheduling
- Billing and Claims
- Clinical Communications (paging and phones)
- Patient Portal

Evidence: the Ascension reports (lost EHR, lab, surgical and medication systems; paging; ambulance diversion) and Change Healthcare (claims, payments, prescriptions). Cite in `source_ref`.

**Systems (about 15)**
- EHR
- PACS (imaging)
- Laboratory Information System
- Pharmacy and dispensing
- Surgical scheduling
- Paging and VoIP phones
- Email (Microsoft 365)
- Active Directory / identity
- VPN / remote access
- Backups
- Virtualization hosts
- Clearinghouse connection (third party)
- Patient portal
- Medical-device network
- Firewalls
- Workstations

Add `DEPENDS_ON` links (most systems depend on Active Directory, the network and the virtualization hosts), each with a short justification.

**Controls (about 20)**
- One or more per HHS goal, with `status` = implemented | partial | missing (per decision 2).
- Each control links to its HHS goal(s), the systems it protects, and the ATT&CK Mitigation IDs it represents.
- **Cost columns, for the Phase 4 budget planner** (add them now to avoid rework; filling them in can wait until Phase 4): `cost_onetime_low`, `cost_onetime_likely`, `cost_onetime_high`, `cost_annual_low`, `cost_annual_likely`, `cost_annual_high`, `staff_hours_per_year`, `cost_source_type`, `cost_source_ref`. Leave them empty rather than guessing; costs are researched from public sources in Phase 4.

## Data sources for Phase 2
- **HHS HPH Cybersecurity Performance Goals:** the 20 goals, each with its NIST controls and HICP sub-practices. https://hhscyber.hhs.gov/cybersecurity-performance-goals.html (extract from the page; don't retype from memory)
- **HHS 405(d) HICP 2023**, the 10 practices: https://405d.hhs.gov
- **HIPAA Security Rule** standards (45 CFR 164.308 / .310 / .312): label-level only
- **CTID Mappings Explorer**: NIST 800-53 rev5 → ATT&CK, and KEV → ATT&CK (raw data in the GitHub repo `center-for-threat-informed-defense/mappings-explorer`). The mappings target ATT&CK 14.1 / 15.1; report the IDs that don't match v20.1.
- **CISA KEV** catalog (CSV/JSON): https://www.cisa.gov/known-exploited-vulnerabilities-catalog. Keep the `knownRansomwareCampaignUse` flag.
- **CISA #StopRansomware advisories** (STIX JSON and ATT&CK tables), one per profile strain where it exists: ALPHV BlackCat AA23-353A, Black Basta AA24-131A, Akira AA24-109A, Medusa AA25-071A, RansomHub AA24-242A, Play AA23-352A, and LockBit (find the current advisory). https://www.cisa.gov/stopransomware
- **CMS Hospital General Information** (profile traits).

Legal hook for the presentation: since Public Law 116-321 (2021), HHS must consider "recognized security practices" such as 405(d) HICP when it sets HIPAA penalties and audit outcomes.

## Build steps
| Step | What | Check |
|---|---|---|
| 2.1 | Create the `hospital` database. Load ATT&CK into it with `NEO4J_DATABASE=hospital`. If the instance can't create a second database, stop and tell me; don't fall back to the default database. | 1,842 / 21,838 in `hospital`; default database unchanged |
| 2.2 | Hospital model: CSVs in `data/hospital/` (hospital, services, systems, dependencies, products with rationale, vendors, controls) plus a loader in `src/hospital/`. Products are chosen here, before KEV. | Counts per label; every node has `source_type` and `source_ref` |
| 2.3 | Requirements: 20 HHS goals, 10 HICP practices, NIST controls, the CTID NIST mappings; Controls → goals and mitigations. | Number of mapped techniques per goal; list of unmatched technique IDs; show the "NIST breadth" effect |
| 2.4 | KEV plus CTID KEV mappings; match KEV vendor/product to our Products through an explicit, documented matching table. Add the platform-based `APPLIES_TO` links. | How many KEV entries hit our products (and how many are ransomware-linked); `APPLIES_TO` counts per system |
| 2.5 | CISA advisories for the profile strains: Advisory nodes; REPORTS links to techniques. | Per advisory: techniques reported, how many ATT&CK already links to that software, and how many are new |
| 2.6 | `notebooks/Hospital_Layer.ipynb`: (a) the core exposure query, end to end, with one worked example path; (b) **clinical services most exposed**, counting uncovered profile techniques that reach each service through its systems and their dependencies; (c) single points of failure in the `DEPENDS_ON` graph (GDS degree / betweenness; expect Active Directory); (d) coverage under the assumed controls vs the Phase 1 ceiling; (e) the HHS-goal compliance view and why it overstates coverage; (f) one slide-ready chart per result. | Runs top to bottom from a clean kernel; summary of key results in plain language |

After 2.6: add the results to `PROJECT_CONTEXT.md` (Results and Progress) and add Phase 2 findings to `FINDINGS_SUMMARY.md`.
