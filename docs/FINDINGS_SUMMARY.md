# ThreatGraph: Phase 1 key findings

*Plain-language summary for building the presentation. Every number comes from `notebooks/ThreatGraph_Analysis.ipynb` (ATT&CK Enterprise v20.1, run Dec 1, 2026). Charts are in `outputs/figures/`.*

**Our question:** for an anonymized community hospital, which defenses matter most against the ransomware that actually hits hospitals?

**The healthcare threat profile:** 11 ransomware strains (BlackCat and Black Basta from the two case studies, plus the FBI's top variants against healthcare that are in ATT&CK), and the 8 groups that ATT&CK links to them.

**Wording rule:** say "groups known to deploy the ransomware used at Change Healthcare / Ascension", never "the attackers".

---

## 1. Hospital ransomware draws on a large toolbox
The 11 strains and 8 groups can use **292 techniques, 41% of all 706 in ATT&CK**. Of these, 180 are linked directly to a group or strain; the other 112 come only through the groups' other software (tool capability, not confirmed use).
- **Section:** 3
- **Chart:** `hc_threat_profile.png` (left panel)

## 2. More of it can't be prevented than average, and the gap is in Discovery
**61 of the 292 techniques (20.9%) have no mitigation**, against 15.7% across all of ATT&CK. **30 of those 61 are Discovery techniques**: the attacker looking around the network before encrypting.
- **Section:** 3
- **Chart:** `hc_threat_profile.png` (right panel)

## 3. A group's direct list shows only part of what its tools can do
- **Storm-1811** (a group known to deploy the ransomware used at Ascension) has **31 direct techniques, but 147 once its software is counted (79% hidden)**, mostly through Cobalt Strike and QakBot.
- **Scattered Spider** (a group known to deploy the ransomware used at Change Healthcare) goes from **64 to 163**. Most of its hidden capability comes from **credential stealers (Vidar 43, WarzoneRAT 22, Raccoon Stealer 19)**, not from BlackCat (14).
- 7 of the 8 groups have more hidden than direct techniques.
- *Caveat:* this is tool capability, not confirmed use.
- **Section:** 4.1
- **Chart:** `dc1_hidden_capabilities.png`

## 4. Three defenses cover about 43%
The hospital's best three, chosen greedily (each picked for what it *adds*), are **User Account Management, Privileged Account Management and Network Intrusion Prevention**. Together they cover **124 of 292 techniques (42.5%)**, against 39.7% for the three most-connected defenses. **Privileged Account Management** is in every top-3 list.
- **Section:** 4.2
- **Chart:** `dc2_defense_coverage.png`

## 5. Prevention has a ceiling
Even **every mitigation in ATT&CK together reaches only 79.1%** of the profile (72.1% for Storm-1811). Returns diminish fast: 3 defenses give about 43%, 10 give about 70%. The last fifth can only be detected.
- **Section:** 4.2
- **Chart:** `dc2_defense_coverage.png` (left panel, dashed ceilings)

## 6. The gangs share ordinary admin tools, not malware
**All 28 pairs** of healthcare-linked groups share something. The shared software is mostly legitimate tools: **PsExec (5 of 8 groups), Mimikatz (4), Rclone (4)**; 7 of the 9 shared items are tools. Controlling who can run them protects against several gangs at once.
- **Section:** 4.3
- **Chart:** `dc3_shared_toolkits.png`

## 7. One step happens in every attack, and nothing prevents it
**File and Directory Discovery** is used by **all 11 ransomware strains and all 8 groups**, and ATT&CK lists no mitigation for it. Of the **27 widely used unmitigated "chokepoints"**, **25** are used by the healthcare profile. Bursts of discovery activity are the hospital's clearest early warning.
- **Section:** 4.4
- **Chart:** `dc4_chokepoints.png`

## 8. The ransomware gangs behave alike, but Medusa is only marginally the hub
After adjusting for list size (Jaccard similarity), **Akira, INC Ransom, Play and Medusa Group** form a tight cluster (0.16–0.25). Medusa Group stays first, but **only 3% ahead** (it was 20% ahead on raw overlap). **Scattered Spider drops from 2nd to 5th**: it overlapped with everyone mainly because its own list is long. Water Galura was left out because it has too little data (5 known items).
- **Section:** 5.1
- **Chart:** `gds1_node_similarity.png`

## 9. Four families, and the case-study groups are not in the ransomware family
Louvain finds **4 families (modularity 0.411)**:
- **A:** phishing-led espionage groups (53)
- **B:** internet-facing intruders using admin tools (31), which includes **Storm-1811**
- **C:** ransomware and financial crime (30), which includes **Akira, INC Ransom, Play and Medusa Group**
- **D:** heavily documented, broad-playbook groups (24), which includes **Scattered Spider**

The same ransomware arrives through different playbooks, so the hospital should defend by playbook, not by ransomware name.
- **Section:** 5.2
- **Chart:** `gds2_louvain_communities.png`

## 10. What matters to a hospital is not what matters on average
- **Global PageRank** puts general techniques first (Ingress Tool Transfer, Web Protocols, System Information Discovery).
- **Personalized PageRank**, which measures importance only from the healthcare profile, puts the ransomware steps first:
  - **Data Encrypted for Impact:** #1 (global #35)
  - **File and Directory Discovery:** #2 (global #5)
  - **Inhibit System Recovery:** #3 (global #58)
  - **Service Stop:** #4 (global #66)
- Only 4 techniques appear in both top-10 lists.
- **Section:** 5.3
- **Chart:** `gds3_pagerank_vs_ppr.png`

---

## Defense priorities (the "so what" slide)
1. **Prevent:** User Account Management, Privileged Account Management and Network Intrusion Prevention (42.5% coverage).
2. **Control admin tools:** restrict and monitor PsExec, Mimikatz and Rclone.
3. **Protect accounts first:** credential stealers and Valid Accounts (used directly by 5 of 8 groups).
4. **Detect what can't be prevented:** discovery activity, especially File and Directory Discovery.
5. **Defend by playbook, not ransomware name.**
6. **Focus on the hospital-specific techniques:** encryption, file discovery, disabling recovery, stopping services.

## Caveats to say out loud
- ATT&CK reflects *reported* behavior, so well-known groups look bigger (reporting bias).
- Techniques counted through software are tool capability, not confirmed use.
- ATT&CK does not record attack order.
- "Coverage" is not a guarantee of protection.
- Thin-data groups were excluded from the similarity analysis.
- Nothing here identifies who actually attacked Change Healthcare or Ascension.
- Single ATT&CK version: v20.1.

## Story for the 10-minute talk
1. Change Healthcare and Ascension: what happened to patient care.
2. Why hospitals: FBI 2025, the most targeted sector.
3. Findings 1–2: the size of the threat and the Discovery blind spot.
4. Findings 4–5: what to fund first, and the ceiling.
5. Findings 6–7: shared tools, and the step every attack takes.
6. Findings 9–10: defend by playbook; what matters to *us*.
7. Next: the hospital layer and the live app (Phases 2–6).
