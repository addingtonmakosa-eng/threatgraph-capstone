# ThreatGraph: Architecture and Build Plan

Top-down plan for the DAV-6500 capstone. Each phase ends with something presentable, so the project can stop at any phase and still be complete.

## 1. The big picture

ThreatGraph is a living security map for one anonymized New Jersey community hospital (about 250 beds, small IT team). It connects two worlds in one Neo4j graph:

- **The threat world:** MITRE ATT&CK, CISA ransomware advisories, CISA's Known Exploited Vulnerabilities (KEV) list, security news.
- **Our hospital:** clinical services, IT systems, products, vendors and defenses, each backed by national health-sector guidance.

It serves two user levels:

- **Executive view** (CEO, CFO, board): KPIs, charts, trend over time.
- **Security workspace** (CISO / security officer, the main user): weekly threat watch, incident triage, planning, tabletop drills, alerts.

## 2. Architecture, top to bottom

| Layer | What it does | Technology |
| --- | --- | --- |
| 1. Presentation | Executive dashboard and security workspace, two logins or tabs | Streamlit (Python) |
| 2. Application logic | Exposure, triage, roadmap and drill functions; each wraps Cypher or GDS | Python modules |
| 3. Alerting | Checks feeds every 15 minutes, matches new items to our hospital, raises alerts | Python scheduler (APScheduler or cron), RSS/JSON polling |
| 4. Analytics | Cypher multi-hop queries; GDS: Node Similarity, Louvain, PageRank and Personalized PageRank, centrality, shortest path | Neo4j GDS |
| 5. Knowledge graph | Threat nodes plus hospital nodes, every hospital record tagged real, assumed or simulated | Neo4j |
| 6. Ingestion (ETL) | Parse and load each source; record version and download date | Python (existing etl.py and load_neo4j.py, extended) |
| 7. Data sources | ATT&CK v20.1, CISA advisories (STIX), KEV, CTID control mappings, HHS goals, CMS hospital data, HHS breach portal, news feeds | Public downloads |

## 3. Data sources and what each one backs

**Threat side**

- MITRE ATT&CK Enterprise v20.1: groups, techniques, software, mitigations, campaigns, detections (load the 706 skipped detects links).
- CISA #StopRansomware advisories: technique lists for the gangs that hit healthcare (BlackCat, Black Basta, Akira, Medusa and others).
- CISA KEV: exploited flaws by vendor and product, with a ransomware-use flag.
- News feeds: security news RSS, for early warning.

**Hospital side (national requirements and guidance)**

- HHS Healthcare and Public Health Cybersecurity Performance Goals (essential and enhanced): the defenses a hospital is expected to have.
- HIPAA Security Rule: administrative, physical and technical safeguards.
- HHS 405(d) Health Industry Cybersecurity Practices (HICP): typical setup and practices for a medium-sized hospital.
- NIST Cybersecurity Framework and NIST 800-53, linked to ATT&CK through CTID mappings, creating the chain HHS goal → NIST control → technique.
- CMS Hospital General Information: real profile traits for the anonymized hospital.
- HHS breach portal: real breach history for comparable hospitals.
- Incident reports (Change Healthcare, Ascension): evidence for which systems support which clinical services.

## 4. Graph data model

**Existing threat nodes:** Group, Software, Technique, Tactic, Mitigation, Campaign.

**New nodes:** ClinicalService, System, Product, Vendor, Control, Requirement (HHS goal, HIPAA safeguard, NIST control), Vulnerability (KEV), Advisory, Alert, Snapshot.

**Key new relationships:**

- (System)-[:SUPPORTS]->(ClinicalService)
- (System)-[:DEPENDS_ON]->(System)
- (System)-[:RUNS]->(Product)-[:MADE_BY]->(Vendor)
- (Vulnerability)-[:AFFECTS]->(Product); (Vulnerability)-[:ENABLES]->(Technique)
- (Control)-[:IMPLEMENTS]->(Requirement); (Requirement)-[:MAPS_TO]->(Technique)
- (Control)-[:PROTECTS]->(System)
- (Advisory)-[:DESCRIBES]->(Software or Group); (Advisory)-[:REPORTS]->(Technique)
- (Alert)-[:CONCERNS]->(Product, Group or Technique)

Every hospital node carries `source_type` (real, assumed, simulated) and `source_ref`.

## 5. Build phases (each one presentable)

**Phase 0: Foundation (done)** ATT&CK loaded and validated; 9 EDA charts.

**Phase 1: Case study notebook (the minimum complete project)**

- Finish EDA, the 4 deeper Cypher questions and the 3 GDS analyses.
- Reframe them around healthcare: Change Healthcare (BlackCat / Scattered Spider) and Ascension (Black Basta).
- Deliverable: the notebook due Dec 13, plus a case-study talk.

**Phase 2: Hospital layer**

- Build the anonymized hospital from CMS, HHS goals, HIPAA, 405(d) and incident reports.
- Load KEV, CISA advisories and the CTID mappings.
- Write the core exposure query: advisory → technique → uncovered → product → system → clinical service.
- Deliverable: a slide showing one real path from threat to clinical impact.

**Phase 3: Security workspace (core)**

- Weekly threat watch and incident triage, using Node Similarity and Personalized PageRank.
- Deliverable: a working Streamlit app for the security officer.

**Phase 4: Executive dashboard**

- KPIs: coverage of healthcare ransomware techniques, HHS goals met, top 3 exposed clinical services, open critical alerts, coverage trend.
- **Budget planner** (added Dec 1): "We have $X this year: what do we buy, and what does it get us?"
  - Inputs: for each missing or partial Control, a cost range (low / likely / high) for one-time setup, yearly cost and staff hours. Costs come from public sources and are tagged `assumed`. The hospital can type in its own quotes, and the plan updates.
  - Risk weight per technique: its Personalized PageRank score (`ppr_healthcare`) × the importance of the clinical services it threatens (e.g. Emergency Department above Patient Portal).
  - Method: budgeted greedy selection. Repeatedly pick the control with the highest *weighted risk reduction per dollar* (only counting techniques not already covered) until the budget runs out. This extends the Phase 1 greedy coverage helper (`src/queries/coverage.py`).
  - Outputs: funded vs deferred controls; coverage and weighted risk reduction gained; a diminishing-returns curve (spend vs risk reduced); a tight-budget scenario next to a fully funded one; low / likely / high cost bands.
  - Context, not prediction: real incident costs for comparison (e.g. Ascension's fiscal-year results showed a $1.8 billion operating loss, largely due to the 2024 attack; cite the source).
  - Wording rule: "a $250k budget is best spent on…"; never present the cost estimates as exact prices.
- Deliverable: a second view in the same app.

**Phase 5: Alert pipeline**

- Poll CISA advisories, KEV and news RSS every 15 minutes; match to the hospital graph; store Alert nodes; show them in both views.
- Near real-time for outside threats; internal attack detection is simulated.

**Phase 6: Planning and tabletop drills**

- Next-best-defense roadmap, board report, quarterly snapshots.
- Tabletop drill: step through a BlackCat attack on the hospital and score the response.

## 6. Limitations to state openly

- The hospital is anonymized; its systems and defenses are assumptions backed by national guidance, not a real hospital's data.
- Coverage is a priority signal, not a guarantee of protection.
- ATT&CK does not record attack order; "what happens next" is likely, not certain.
- Mappings lag ATT&CK releases; report how many technique IDs fail to match.
- Real-time detection inside the network needs the hospital's own logs and is out of scope.

## 7. Timeline

- Phase 1: by Dec 9 (notebook due Sun Dec 13, 11:59 PM)
- Phases 2 to 4: next, in order
- Phases 5 and 6: as time allows
- Presentation: Tue Dec 15, 10 minutes plus Q&A
