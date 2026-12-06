# ThreatGraph: Project Context

*Read this first. It sums up the project and every decision so far, so work can pick up where we left off.*

*Last updated: Wed Dec 2, 2026*

## Who we are
- **Addington Makosa** and **Nicolette Mtisi**, students in the **Data Analytics & Visualization (DAV)** program at Yeshiva University.
- Course: **DAV-6500 Capstone, Fall 2026** (Neo4j / Graph Data Science).
- Addington is comfortable with SQL, but new to web apps. Please explain new concepts in **simple terms** and give ready-to-run code.

## The project in one paragraph
**ThreatGraph** is a living security map for one **anonymized New Jersey community hospital** (about 250 beds, small IT team, one security officer). One Neo4j graph connects two worlds: the **threat world** (MITRE ATT&CK, CISA ransomware advisories, exploited vulnerabilities, security news) and **our hospital** (clinical services, IT systems, products, vendors and defenses, each backed by national health-sector guidance). Graph Data Science then answers the hospital's real questions: what threatens us, where are our gaps, what do we fix next, and what happens to patient care if we're hit.

## Why the project changed (Dec 1)
Feedback on an early presentation: to be meaningful, the work must **answer a specific need for a specific organization** and **show implementation**. The original plan (generic ATT&CK analysis in a notebook) is kept as the foundation, and the hospital focus and app are built on top of it.

## Key decisions
| Decision | Choice |
|---|---|
| Organization | An anonymized NJ community hospital. **Not** a named real hospital. |
| Why healthcare | It's the most targeted sector: FBI IC3 2025 reported 460 ransomware attacks and 182 data breaches against healthcare, the most of any critical-infrastructure sector. |
| Out of scope | Schools and water utilities (dropped entirely). |
| Case studies | **Change Healthcare** (Feb 2024, ALPHV/BlackCat, about 193 million people affected) and **Ascension** (May 2024, Black Basta, hospitals lost EHR, lab, surgical and medication systems; ambulances diverted). |
| Users | Two levels: an **Executive view** (KPIs, charts, trends) and a **Security workspace** for the CISO / security officer, who is the main user. |
| App technology | **Streamlit** (pure Python) connected live to Neo4j. |
| Alerts | Near real-time (polling every ~15 minutes) for *outside* threats: advisories, KEV, news. Detecting attacks *inside* the hospital's network needs its own logs, so that is **simulated**. |
| Realism rule | The business side can be real (public data). The security side (systems, products, defenses) is **assumed** from national guidance. Every hospital record is tagged `source_type` = real / assumed / simulated, plus a `source_ref`. |
| Ethics | Never scan, probe or collect security details about a real organization. Use only public, openly licensed data. |
| Build approach | Top-down architecture; build in phases, each ending in something presentable (see `ARCHITECTURE.md`). |
| Healthcare threat profile (Dec 1) | 11 ransomware strains (BlackCat, Black Basta and the FBI IC3 top list) plus the 8 groups ATT&CK links to them; IDs in `src/queries/profile.py`. Notes: thin data for Water Galura and Playcrypt; Moonstone Sleet is state-backed; RansomHub and LockBit have no linked group. |
| Attribution wording (Dec 1) | Always "groups known to deploy the ransomware used at Change Healthcare / Ascension", never "the attackers". |
| Where Cypher lives in Phase 1 (Dec 1) | Written directly in notebook cells (the rubric wants each query visible). `src/queries/` holds only shared helpers (db, profile IDs, greedy coverage, GDS cleanup). Queries move into `src/queries/` for the app in Phase 3. |
| Phase 2 product choices (Dec 2) | EHR Epic; firewall/VPN Fortinet (2.4 also reports a Palo Alto variant); clearinghouse generic; ESS-09 met, ESS-07 partial. |
| Partial controls and coverage (Dec 2) | Partial controls are modelled by scope: `PROTECTS` where in place, `GAP_ON` where not. Coverage is reported strict (implemented only) and lenient (implemented + partial, on protected systems only). See `data/hospital/README.md`. |
| Desktop Office and KEV (Dec 2) | Keep the step 2.2 product list (no desktop Office). Office is reported as a sensitivity variant, like Palo Alto, and listed as a limitation. |
| Advisory techniques and the profile (Dec 2) | Keep the 292-technique profile as the main analysis; "profile + advisories" (312) is a variant, calling out ESXi Administration Command, Data Destruction, Password Spraying and Adversary-in-the-Middle. 91 of 111 advisory techniques (82%) already in the profile = independent validation of Phase 1. |
| Coverage audit (Dec 2) | Organization-wide controls (C04 training, C06 joiner-mover-leaver, C09 unique credentials, C10 separate admin accounts) are linked explicitly to every system their scope rule reaches (`PROTECTS {basis: 'org-wide scope rule'}` + one-line justification), not special-cased in the metric, so the notebook and the app share one coverage definition. Perimeter IPS (C18) stays perimeter-only. Per-system coverage headline: 38.5% strict / 40.7% lenient (was 14.3% / 19.7%). |
| Exposure ranking in step 2.6 (Dec 2) | Rank systems and services by uncovered techniques after controls, likely KEV flaws, internet exposure, dependencies and service criticality, not by platform overlap (which is similar for every Windows system). |

## Current graph: MITRE ATT&CK Enterprise v20.1 (downloaded Nov 30, 2026)
Revoked and deprecated objects are filtered out. 706 `detects` relationships were skipped by the ETL; they're planned to be loaded later.

| Node | Count | Relationship | Count |
|---|---|---|---|
| Group | 178 | (Software)-[:USES]->(Technique) | 11,608 |
| Software | 842 | (Group)-[:USES]->(Technique) | 4,815 |
| Technique | 706 | (Mitigation)-[:MITIGATES]->(Technique) | 1,477 |
| Campaign | 57 | (Campaign)-[:USES]->(Technique) | 1,213 |
| Mitigation | 44 | (Group)-[:USES]->(Software) | 1,166 |
| Tactic | 15 | (Technique)-[:PART_OF]->(Tactic) | 881 |
| | | (Technique)-[:SUBTECHNIQUE_OF]->(Technique) | 479 |
| | | (Campaign)-[:USES]->(Software) | 173 |
| | | (Campaign)-[:ATTRIBUTED_TO]->(Group) | 26 |
| **Total** | **1,842** | **Total** | **21,838** |

### Healthcare-relevant items already in the graph
- **BlackCat** (S1068): the Change Healthcare ransomware. It's used by **Scattered Spider** (G1015), which also hit MGM.
- **Black Basta** (S1070): the Ascension ransomware. It's used by G1046.
- **FBI's top ransomware variants against healthcare** (IC3 2025) present as Software: Akira (S1129, S1194), Qilin (S1242), INC Ransomware (S1139), Playcrypt (S1162), RansomHub (S1212), LockBit 2.0 / 3.0 (S1199, S1202), Medusa Ransomware (S1244). This list forms the hospital's **threat profile**.
- Other well-documented items: APT29 (G0016) and the SolarWinds Compromise (C0024).

## Data sources (all free and public)
**Threat side**
- MITRE ATT&CK STIX data: https://github.com/mitre-attack/attack-stix-data
- CISA #StopRansomware advisories. Each has an ATT&CK technique table and usually a STIX JSON download: https://www.cisa.gov/stopransomware
- CISA Known Exploited Vulnerabilities (KEV), available as CSV/JSON: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CTID Mappings Explorer (KEV, NIST 800-53, M365, AWS, Azure, GCP → ATT&CK). The mappings target ATT&CK 14.1 / 15.1, so report technique IDs that don't match v20.1: https://center-for-threat-informed-defense.github.io/mappings-explorer/
- Security news RSS feeds (for alerts)

**Hospital side**
- HHS Healthcare and Public Health Cybersecurity Performance Goals (10 essential + 10 enhanced; each lists its NIST controls): https://hhscyber.hhs.gov/cybersecurity-performance-goals.html
- HIPAA Security Rule (administrative, physical, technical safeguards)
- HHS 405(d) Health Industry Cybersecurity Practices (HICP): https://405d.hhs.gov
- NIST Cybersecurity Framework and NIST 800-53. This gives the chain **HHS goal → NIST control → ATT&CK technique**.
- CMS Hospital General Information (real hospital profile traits): https://catalog.data.gov/dataset/hospital-general-information
- HHS OCR Breach Portal (real healthcare breach history): https://ocrportal.hhs.gov/ocr/breach
- Public incident reporting on Change Healthcare and Ascension (evidence for System → ClinicalService links)

## Progress
- [x] Proposal submitted (Nov 15)
- [x] ATT&CK v20.1 downloaded, ETL written, loaded into Neo4j, counts validated
- [x] 9 EDA charts produced (confirm all 10 EDA questions are complete in the notebook)
- [x] Hospital pivot and architecture decided (Dec 1)
- [x] Set up on Addington's Mac (Dec 1): venv at `~/capstone-venv` (Python 3.15), Neo4j 2026.10.2 + GDS 2026.10.2; data reloaded and counts validated (1,842 / 21,838); all 10 EDA questions in the notebook run cleanly and match the written findings. EDA 1–9 have saved charts; EDA 10 (campaigns per group) is a table only.
- [x] **Phase 1:** case-study notebook (finish EDA, 4 deeper Cypher, 3 GDS, healthcare framing). Complete Dec 1; runs top to bottom from a clean kernel; key findings in `docs/FINDINGS_SUMMARY.md`
  - [x] Step 1: `src/queries/` helpers (`db.py`, `profile.py`); notebook setup uses them; EDA outputs unchanged
  - [x] Step 2: notebook section 3 (Change Healthcare and Ascension case studies with sources, FBI IC3 2025 context, profile queries 3A–3C, chart `hc_threat_profile.png`)
  - [x] Steps 3–6: section 4 deeper Cypher (4.1 hidden capabilities, 4.2 defense coverage with greedy top 3 via `src/queries/coverage.py`, 4.3 shared toolkits, 4.4 unmitigated chokepoints); charts `dc1_`–`dc4_*.png`
  - [x] Steps 7–9: section 5 GDS (5.1 Node Similarity with degreeCutoff 10, mutate; 5.2 Louvain on undirected SIMILAR, write `louvain_community`; 5.3 PageRank + Personalized PageRank, write `pagerank` and `ppr_healthcare`); projections dropped after each section; counts stay 1,842 / 21,838; charts `gds1_`–`gds3_*.png`
  - [x] Step 10: section 6 conclusions (defense-priority table built from notebook results, limitations, next steps); capability caveats added to sections 3, 4.1, 4.2, 4.4
- [x] Phase 2: hospital layer and core exposure query (plan: `docs/PHASE2_PLAN.md`)
  - [x] Step 2.1 (Dec 1): `hospital` database created in the `threatgraph` instance; ATT&CK loaded into it with `NEO4J_DATABASE=hospital` (1,842 / 21,838, all counts OK). Default `neo4j` database and graded notebook untouched; `src/hospital/check_isolation.py` verifies this after every step. Technique `platforms` are present for all 706 techniques (needed for `APPLIES_TO` in 2.4).
  - [x] Step 2.2 (Dec 2): hospital model NJ-CH-250 in `data/hospital/` (rules in its README) loaded by `src/hospital/load_hospital.py`: 1 hospital, 10 clinical services, 16 systems (5 internet-facing), 17 products, 9 vendors, 22 controls; 313 relationships; no failed joins; idempotent. Products chosen before KEV: Epic, Fortinet FortiGate, Veeam, VMware, Microsoft 365/AD, generic clearinghouse (rationales and sources in `products.csv`). Maturity: essential 7 met / 3 partial; enhanced 8 missing / 2 partial. HHS goal titles taken from the saved HHS page (`data/external/hhs_cpg/`, downloaded 2026-12-02). CMS Hospital General Information (aggregate NJ counts computed in the browser, `data/external/cms/`, retrieved 2026-12-02): hospital type, ownership ('Voluntary non-profit - Private', 49/61 NJ acute-care hospitals) and emergency services (55/61) upgraded to `real`; `cms_check: done`.
  - [x] Step 2.3 (Dec 2): compliance layer. 20 HHS goals, 10 HICP practices (Technical Volume 2, 2022 Edition; practice #9 Network Connected Medical Devices is referenced by no goal), 121 NIST controls named by the goals, CTID NIST rev5 → ATT&CK 16.1 (pinned commit). Joins: NIST IDs normalised; 56 of 121 HHS NIST controls have a CTID mapping, 65 have none (mostly PM, PS, AU, MP). Technique IDs across the whole CTID file: 5,138 rows exact, 175 remapped via MITRE revoked-by (15 IDs, mostly T1562 Impair Defenses → T1685/T1686–T1690), 1 unmatched (T1521.003 SSL Pinning). NIST breadth on the 292-technique profile: compliance view 69.5% (met goals) vs mitigation view 55.8% strict / 60.3% lenient; all 20 goals met barely moves the compliance view (69.9%). Reports in `data/hospital/reports/`. HICP source: Technical Volume 2, 2022 Edition, the volume the HHS CPG page links to. HIPAA standards skipped for now.
  - [x] Step 2.4 (Dec 2): KEV catalog 2026.11.30 (1,810 entries) matched to our products through `data/hospital/kev_product_matching.csv` (182 explicit rules, 0 unreviewed): 291 CVEs, 181 likely applicable (Windows CVEs before 2021 flagged), 58 likely applicable and ransomware-linked, 67 of the 181 with a CTID technique mapping (CTID KEV snapshot is Jul 2025). Labelled "potential exposure if unpatched". Fortinet vs Palo Alto: FortiOS 21 entries (13 ransomware-linked, 10 CTID-mapped) vs PAN-OS 13 (6, 3). APPLIES_TO limited to the 292 profile techniques: 2,849 links; Windows systems 253–262 each, firewall/VPN 50, email 39, clearinghouse 31, medical devices 0. Consistency correction (Dec 2): portal and pharmacy systems now RUN Windows Server (logged in `data/hospital/README.md`).
  - [x] Step 2.5 (Dec 2): 8 CISA #StopRansomware advisories (7 strains; none exist for Qilin, INC/Lynx, LockBit 2.0) loaded from their ATT&CK tables: 209 technique reports, 111 distinct techniques. Per advisory, most reported techniques are new to ATT&CK's entry for that ransomware (e.g. Akira 46 of 62, RansomHub 23 of 27, LockBit 3.0 25 of 32). 91 of the 111 are already in the 292-technique profile; 20 are outside it (incl. T1675 ESXi Administration Command, T1485 Data Destruction, T1110.003 Password Spraying). Joins: 10 retired IDs remapped via revoked-by, 1 unmatched (T1604, Akira), 13 STIX-only IDs not loaded. Decided Dec 2: the profile stays at 292; profile + advisories is a variant (see Key decisions).
  - [x] Step 2.6 (Dec 2): `notebooks/Hospital_Layer.ipynb` (runs top to bottom from a clean kernel, reads the `hospital` database): core exposure query plus two worked example paths (`hl1_worked_path.png`: CVE-2024-55591 → Valid Accounts → VPN → AD → EHR → ED, covered on paper; `hl1b_worked_path_second_stage.png`: CVE-2023-28252 after a foothold on the portal); coverage strict / lenient / ceiling per system and compliance vs mitigation view (`hl2_coverage.png`); single points of failure with GDS degree, betweenness and SCC on a "needs" projection, written back as `dep_in_degree` / `dep_betweenness` (`hl3_single_points_of_failure.png`); transparent 5-factor exposure score for systems and services in `src/queries/exposure.py`, with a weight-sensitivity check (`hl4_system_exposure.png`, `hl5_score_sensitivity.png`, `hl6_services_exposed.png`); variants table (Palo Alto, desktop Office, profile + advisories). Isolation check passes.
  - [x] Coverage audit (Dec 2): org-wide controls linked to every system their scope reaches (42 links, `controls.csv` `scope*` columns, logged in `data/hospital/README.md`); notebook section 4.3 (before/after, per-control contribution, C18 sensitivity); worked examples reorganized (Fortinet primary, CLFS second); notebook re-run from a clean kernel; isolation check passes.
- [ ] Phase 3: security workspace (plan: `docs/APP_PLAN.md`, agreed Dec 2; demo Tue Dec 15, working by ~Dec 9)
  - [x] 3.1 App skeleton (Dec 2): Streamlit app in `app/` (`~/capstone-venv/bin/streamlit run app/Home.py`); role switch (Security officer / Executive, not a login), demo-data banner, Overview page (counts, versions, 292 techniques, 38.5% / 40.7% per-system coverage, hospital fields with `source_type`), placeholder pages for the five screens. Shared hospital queries moved to `src/queries/hospital.py` (always names the `hospital` database); `Hospital_Layer.ipynb` now calls it and prints the Cypher, re-run with identical numbers. Smoke test `app/smoke_test.py` passes; isolation check passes. Screenshots in `outputs/app_screens/`. Installed in the venv: streamlit 1.68, plotly 7.2.
  - [x] 3.2 Exposure map (Dec 2): most exposed systems (score + share of random weightings in the top 3) next to entry doors (internet-facing systems: likely KEV flaws, ransomware-linked, uncovered paths to critical care); one-system panel (uncovered techniques, likely KEV flaws "potential exposure if unpatched", controls in place vs gaps with basis, services that need it, `source_type` shown); both worked paths (Fortinet: covered on paper, not in reality; CLFS: after an attacker is already on the portal server); services ranking (Pharmacy first, next five within 0.03). Path queries and the path picture moved to `src/queries/paths.py`; system-detail queries and `entry_doors` added to `hospital.py`; `exposure.sensitivity` vectorized (identical results, ~80x faster). `app/smoke_test.py` now checks every system/service score and rank, top-3 shares and KEV path counts against the notebook's saved output. Overview: KEV headline "181 likely to apply" (291 matched in total). Cold load 0.9 s.
  - [x] 3.2 follow-up (Dec 2): entry doors split likely KEV flaws by CTID `exploitation_technique` (from the internet = T1190/T1133; once inside = other CTID-mapped; unclassified = no CTID mapping) and paths likewise (portal: 1 / 41 / 85 flaws, all 80 paths once inside; VPN: 6 / 4 / 11, its 2 paths from the internet). Caveat shown: CTID maps the exploitation of CVE-2024-55591 and CVE-2020-12812 (Fortinet login bypasses) as T1068 / T1556, so "from the internet" is a lower bound. Coverage card confirmed per system (AD's own 101/262 = 38.5% coincides with the hospital-wide figure; card now says so); medical-device network shows n/a. Pages moved from `app/pages/` to `app/screens/` (a `pages/` folder made Streamlit bypass the router on direct links to a fresh server). Smoke test checks all 16 coverage cards and that the route split adds up.
  - [x] 3.3 Threat watch (Dec 2): KEV flaws in our products newest first (filters: period, ransomware-only, include older Windows), each as a card with why it matters (product → systems → services) and what to do (patch; C01 patching in place vs no process per system; internet-usable + internet-facing flagged first); 8 #StopRansomware advisories with techniques reported / in profile / uncovered on our systems and the missing or partial controls that would cover most of them. Optional "Check CISA now" (`src/alerts/kev_feed.py`): downloads the current KEV JSON, lists entries added since the loaded catalog using the loader's own matching rules (`load_kev.match_kev`), never writes to the graph; falls back to loaded data offline (live check Dec 2: catalog still 2026.11.30). Queries in `src/queries/threat_watch.py` (no APOC). Last 12 months: 26 likely KEV flaws, 2 ransomware-linked, 0 classifiable as usable from the internet (CTID mappings stop at Jul 2025). Smoke test: counts, offline update-check classification, CISA-unreachable fallback.
  - [x] Route exception (Dec 5): `data/hospital/kev_route_overrides.csv` (loaded by `load_kev.py` onto the Vulnerability node; listed in the step 2.4 join report with the KEV description text) classifies CVE-2024-55591 and CVE-2020-12812 as usable from the internet, with source "KEV description". CTID maps them as T1068 / T1556; every other flaw follows CTID (T1190/T1133 = internet), so "from the internet" stays a lower bound. VPN and firewall: 6 → 8 internet-usable flaws; the portal is unchanged (1 / 41 / 85). Smoke test checks the override, its label and the report.
  - [x] 3.4 Incident triage (Dec 5): pick observed techniques (searchable by name or ID) or press "Load demo scenario". The demo has 8 Black Basta-style techniques: email bombing → fake help-desk Teams call → Quick Assist → PowerShell → tool download → domain account and network discovery → LSASS dump. It is built from CISA AA24-131A and Microsoft's May 2024 Storm-1811 report. Logic in `src/queries/triage.py`, computed in Python because the selection is not a graph node and the app is read-only. **Likely groups:** compared at technique level (sub-technique → parent; a group's techniques include its software's). Ranked by observed techniques matched with Jaccard as tie-break, a **change from the plan's Jaccard-only ranking**: Jaccard alone favours thinly documented groups (Evilnum 0.156 first; Storm-1811 58th although it is known to use all 8). Jaccard is still shown, with a toggle. Demo top 5: Storm-1811 (8/8, Black Basta), INC Ransom, Moonstone Sleet, Cobalt Group, OilRig. **Next steps ("likely, not certain"):** techniques the top 5 use in tactics after the stage reached (ATT&CK matrix order, ignoring C2 and Impact), stage = Discovery. 20 steps are used by ≥3 of the top 5, including SMB/RDP lateral movement, pass-the-hash, data encryption and inhibit recovery. **At risk:** 9 of the 20 have no implemented control on any system (including Data Encrypted for Impact); 8 of 13 systems at risk support a criticality-5 service. **First actions:** 6 explicit rules with control status (EDR partial, segmentation and SIEM missing, backups partial). Smoke test presses the demo button and checks the result.
  - [x] 3.4 follow-up (Dec 5): matched-count ranking approved, with Jaccard as tie-break and the toggle; the page explains why and notes the lean toward heavily documented groups. **Second demo scenario (Akira, from CISA AA24-109A):** password spraying → VPN login without MFA → valid account → new domain account 'itadm' → LSASS dump → Advanced IP Scanner → nltest domain trusts → AnyDesk. Result: the **Akira group ranks 3rd** under both rankings. By steps matched (7 of 8; ATT&CK doesn't record password spraying for it), it sits behind Wizard Spider and Sandworm Team (8 of 8, with 114 / 135 known techniques). By Jaccard (0.152) it sits behind FIN5 and DarkVishnya (small technique sets). Independence is partial: ATT&CK cites the CISA Akira advisory for 4 of the Akira group's technique links; the rest come from Cisco, Arctic Wolf, Secureworks and others. Smoke test checks the quoted numbers.
  - [x] 4.1 Scorecard (Dec 5): coverage three ways with one-line explanations: on paper (compliance) 69.5%, defenses we have (mitigation) 55.8%, on the system 38.5% (lenient 40.7%, ceiling 76.2%). Also: HHS essential goals 7 of 10 met (3 partial), enhanced 0 of 10 (2 partial, 8 missing); most exposed service Pharmacy (top 3 in 100% of random weightings); single points of failure firewall, AD and virtualization (needed by all 10 services); 7 new KEV flaws in the last 90 days plus 8 advisories; the 5 Phase 2 recommendations ranked, with figures filled in from the data; HHS goal table. **Baseline Snapshot:** `src/hospital/snapshot.py` writes one `(:Snapshot {id:'baseline'})` (date 2026-12-05; coverage figures, goals met, control counts, `controls_state` JSON; source_type assumed). It is idempotent and refuses to overwrite a differing baseline without `--replace`. The app only reads it. The chart shows the baseline plus an empty "after the planned budget" slot for step 4.3; no invented history. Logic in `src/queries/scorecard.py`. Smoke test: the page's KPIs vs FINDINGS_SUMMARY, and the snapshot vs the live graph. The hospital DB now has 2,368 nodes (+1 Snapshot).
  - [ ] 3.4 Incident triage
- [ ] Phase 4: executive dashboard
- [ ] Phase 5: alert pipeline
- [ ] Phase 6: planning roadmap and tabletop drills
- [ ] 10-minute presentation

## Notebook requirements (course rubric, Option 2)
- **EDA:** at least 8 questions (we plan 10). Each shows its Cypher query and the output.
- **Deeper Cypher:** at least 2 (we plan 4). Each needs (a) the query in a labeled cell, (b) a Markdown explanation of how the traversal works, and (c) commentary on the conclusions.
- **GDS:** at least 1 (we plan 3: Node Similarity, Louvain, PageRank). Each needs (a) the projection plus an explanation of its design, (b) a stream-mode run, then write or mutate, (c) the full code in labeled cells, and (d) commentary on why it fits, its theory (directed or undirected, weights, complexity) and what the results mean.
- Everything goes in **one Jupyter notebook**.

## Presentation
- **Tue Dec 15:** 10 minutes plus live Q&A, presented by us. No AI avatar for now.
- Story: what happened at Change Healthcare / Ascension → our hospital → ThreatGraph shows its exposure and what to fix → live app demo.

## Results (update as we go)
| Finding | Result |
|---|---|
| Healthcare threat profile | 11 ransomware strains + 8 groups can use 292 techniques (41% of ATT&CK); 61 (20.9%) have no mitigation vs 15.7% graph-wide; 30 of those 61 are Discovery techniques |
| Top techniques (PageRank / Personalized PageRank) | Global: Ingress Tool Transfer, Web Protocols, System Information Discovery. Healthcare PPR: Data Encrypted for Impact (global #35), File and Directory Discovery, Inhibit System Recovery (global #58), Service Stop (#66); only 4 techniques in both top 10s |
| Most similar groups | Overall: Sidewinder–Confucius (Jaccard 0.34). Healthcare: Akira, INC Ransom, Play, Medusa Group form a tight cluster (0.16–0.25); Medusa's nearest is BlackByte (0.31). Medusa only marginally the hub once size-adjusted; Scattered Spider falls 2nd → 5th. Water Galura excluded (degreeCutoff 10) |
| Number / type of communities | 4 communities, modularity 0.411: A phishing-led smaller espionage groups (53); B internet-facing intruders, China-heavy (31; Storm-1811); C ransomware and financial crime (30; Akira, INC, Play, Medusa); D heavily documented broad-playbook groups (24; Scattered Spider) |
| Best mitigation overall | Privileged Account Management: in the greedy top 3 for Scattered Spider, Storm-1811, the whole profile and the shared core |
| Top 3 defenses for our hospital's threat profile | User Account Management, Privileged Account Management, Network Intrusion Prevention: 124 of 292 techniques (42.5%) vs 39.7% for top 3 by count; ceiling with every mitigation 79.1% |
| Hidden capabilities | Storm-1811 31 direct → 147 with software (79% hidden; Cobalt Strike, QakBot); Scattered Spider 64 → 163 (61%; mostly Vidar, not BlackCat); 7 of 8 profile groups have more hidden than direct |
| Shared toolkits | All 28 group pairs share something; PsExec (5 of 8 groups), Mimikatz and Rclone (4); common core of 28 techniques used by ≥3 groups, 7 unmitigated |
| Unmitigated chokepoints | 27 techniques used by ≥10 groups with no mitigation (15 Discovery); 25 used by the profile; File and Directory Discovery (T1083) used by all 11 strains and all 8 groups |
| Prevention ceiling | Every mitigation together covers 79.1% of the profile; the rest needs detection |
| Clinical services most exposed | **Pharmacy and Medication Administration** (score 1.00; top 3 under every weighting and 100% of 1,000 random weightings). The next five are nearly tied (Clinical Communications 0.891, ED 0.889, Inpatient Care and Surgery 0.887); their order depends on the assumed criticality. Dependencies add 7–45 uncovered techniques per service (Clinical Communications +45, 36 from AD); 8 of 10 services converge on the same 172 through the shared core (AD, virtualization, firewall, EHR). AD's 161 uncovered techniques and 132 likely KEV flaws reach all 10 services |
| Most exposed system | **Active Directory** (0.80; top 3 in all 12 alternative weightings, 86% of random weightings), then EHR (0.69) and pharmacy dispensing (0.64). VPN ranks 15th because nothing depends on it; the path query shows it is a door into AD |
| Advisory validation | 91 of 111 CISA advisory techniques (82%) already in the 292 profile; 16 of the other 20 have a parent or sub-technique in it |
| Worked exposure paths | **Primary (covered on paper, not in reality):** CVE-2024-55591 (FortiOS auth bypass, KEV, ransomware-linked) → Valid Accounts → VPN → AD → EHR → ED; four account controls count as covering the VPN step, but the flaw skips login; patching is not in place on the firewall/VPN. **Second (after a foothold):** CVE-2023-28252, a Windows CLFS privilege escalation (CTID: exploitation Valid Accounts, primary Exploitation for Privilege Escalation, secondary incl. Data Encrypted for Impact from a reported Black Basta intrusion) → portal → AD → EHR → ED. 82 KEV paths uncovered under the strict rule (38 via secondary-impact mappings; 80 start at the portal) |
| Coverage under our controls | Compliance view 69.5% vs mitigation view 55.8% strict / 60.3% lenient (whole profile). On the system where the technique runs: **38.5% strict, 40.7% lenient** (after the coverage audit; was 14.3% / 19.7%), ceiling 76.2% (Phase 1 ceiling 79.1%). Pharmacy dispensing lowest (28.9%); phones and virtualization 32.3%. Perimeter IPS credited everywhere would give 50.3% (not done: flat network) |
| Single points of failure | Firewall (15 systems depend on it), AD (13) and virtualization (13) are each needed by all 10 services; the EHR has the highest betweenness (14.5 vs AD 4.0), so it is the broker between care and infrastructure; AD ↔ virtualization circular dependency (GDS SCC) |
| Variants | Before the coverage audit: same system top 3 (Spearman 0.99), Surgery instead of Clinical Communications in the service top 3. Palo Alto and profile + advisories change no ranking (1.00). Desktop Office on workstations shifts the service order (0.85). AD and Pharmacy stay on top in every variant |

## Timeline
- **Dec 9:** Phase 1 complete
- **Sun Dec 13, 11:59 PM:** final notebook due
- **Tue Dec 15:** presentation and Q&A
- Phases 2–4 next, in order; Phases 5–6 as time allows
