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

---

# Phase 2 key findings: the hospital layer

*Every number comes from `notebooks/Hospital_Layer.ipynb` (Neo4j database `hospital`: ATT&CK v20.1 + hospital NJ-CH-250, KEV catalog 2026.11.30, CISA advisories, CTID mappings; run Dec 2, 2026). Charts `hl1_`–`hl6_*.png` are in `outputs/figures/`. The hospital's systems, controls, dependencies and criticality are **assumed** from national guidance.*

## 11. Real incidents confirm our threat list
**91 of the 111 techniques (82%)** that CISA reported in its #StopRansomware advisories for our strains were already in the Phase 1 profile. CISA built those lists from incident response, not from ATT&CK, so this is independent validation. 16 of the other 20 are close relatives of profile techniques. The profile stays at 292; "profile + advisories" (312) is a variant. Four advisory techniques to name: **ESXi Administration Command** (encrypting VMs from the hypervisor) and **Data Destruction** (both truly new), **Password Spraying** and **Adversary-in-the-Middle**.
- **Section:** 2, 8

## 12. Covered on paper, not in reality: one known flaw to the Emergency Department
**Primary example.** **CVE-2024-55591** (Fortinet FortiOS authentication bypass, on CISA's KEV list, used in ransomware) lets an unauthenticated attacker become super-admin on our firewall/VPN appliance → **Valid Accounts** (CTID primary impact; used by 5 profile groups) → **VPN** → **Active Directory** → **EHR** → **Emergency Department**.
- **On paper, the VPN step is covered.** Four implemented account controls count against Valid Accounts there: training, joiner-mover-leaver, unique credentials and separate admin accounts (plus partial MFA).
- **In reality, none of them stops this flaw.** It skips login entirely, and a super-admin can create accounts of their own. Only patching the appliance would close it, and patching is not in place on the firewall/VPN.
- **Lesson:** coverage counts whether a mapped defense exists, not whether it works against a specific flaw. Read the 38.5% headline with this in mind.

**Second example: what follows a foothold.** **CVE-2023-28252** is a Windows CLFS driver **privilege escalation**, not an entry point: CTID notes it is exploited by "an adversary that has gained local access". CTID maps it in three tiers:
- **exploitation technique:** Valid Accounts (the attacker needs a login first)
- **primary impact:** Exploitation for Privilege Escalation (SYSTEM rights)
- **secondary impacts** (what attackers did next in a reported **Black Basta** intrusion, the ransomware used at Ascension): Data Encrypted for Impact, credential dumping, lateral movement

The path reads: *after an attacker is already on the patient portal server*, the flaw gives SYSTEM rights → the server's AD trust → EHR → **Data Encrypted for Impact** (used by 18 of 19 profile actors; uncovered on every hop, since backups are only partial) → Emergency Department. The link to encryption is a reported follow-on step, not something the flaw does.

- **About the path count:** 82 KEV paths like this one are left uncovered by the strict rule. 38 rest on secondary-impact mappings, 36 on primary impacts and only 8 on how a flaw is exploited. 80 start at the patient portal. Most of them describe what can follow a foothold, not a door from the internet.
- **Section:** 3.1
- **Charts:** `hl1_worked_path.png` (Example 1), `hl1b_worked_path_second_stage.png` (Example 2)

## 13. Compliance is not coverage
- Compliance view (HHS goals met → NIST → ATT&CK): **69.5%** of the profile.
- Real control-to-mitigation links: **55.8%** strict, **60.3%** lenient.
- Counting only where the control applies **on the system where the technique runs**: **38.5%** strict, **40.7%** lenient. The ceiling is 76.2%.
- **Pharmacy dispensing is the weakest system (28.9%)**, then the phones and the virtualization hosts (32.3%).
- **Coverage audit (Dec 2):** the per-system figure was first reported as 14.3% / 19.7%. Four organization-wide controls (training, joiner-mover-leaver, unique credentials, separate admin accounts) had been linked to only 2–4 systems each; linking them everywhere their scope reaches gives 38.5% / 40.7%. Most of the gain comes from ATT&CK's broad account mitigations, so it is coverage on paper. The perimeter IPS stays perimeter-only (crediting it everywhere would give 50.3%).
- **Section:** 4 (audit in 4.3)
- **Chart:** `hl2_coverage.png`

## 14. Three single points of failure, and one broker
The **firewall, Active Directory and the virtualization hosts** are each needed by **all 10 clinical services**. GDS betweenness puts the **EHR** first (14.5 vs AD 4.0): it is the broker between patient care and the infrastructure. **AD and virtualization depend on each other** (found by GDS Strongly Connected Components). That is a recovery trap: you can't restore one without the other.
- **Section:** 5
- **Chart:** `hl3_single_points_of_failure.png`

## 15. Most exposed: Active Directory (system) and Pharmacy (service)
The score has five visible factors: uncovered techniques, likely KEV flaws, internet-facing, dependencies and criticality.
- **Active Directory** is the most exposed system (0.80), followed by the EHR (0.69) and pharmacy dispensing (0.64). It is in the top 3 in **all 12** alternative weightings and in 86% of 1,000 random weightings.
- **Pharmacy and Medication Administration** is the most exposed service. It is top 3 under **every** weighting. Both case studies hit it: Ascension lost medication systems, and Change Healthcare disrupted prescriptions.
- **The next five services are nearly tied** (Clinical Communications, ED, Inpatient Care, Surgery, Billing; scores 0.86–0.89). Their order depends on the assumed criticality.
- **Dependencies spread exposure in breadth more than in depth.** They add 7–45 uncovered techniques per service. But AD's 161 uncovered techniques and 132 likely KEV flaws reach all 10 services at once, and 8 of 10 services end up with the same 172 uncovered techniques through the shared core (AD, virtualization, firewall, EHR).
- **Section:** 6, 7
- **Charts:** `hl4_system_exposure.png`, `hl5_score_sensitivity.png`, `hl6_services_exposed.png`

## 16. The answer survives the alternatives
The coverage audit, Palo Alto instead of Fortinet and profile + advisories leave the system top 3 unchanged (Spearman 0.99–1.00). Counting desktop Office on workstations shifts the service order the most (0.85). AD and Pharmacy stay on top in every variant.
- **Section:** 8

## Phase 2 "so what"
1. **Fix Active Directory first.** Add MFA on admin accounts (today MFA covers email, VPN and the portal, but not AD), tiered admin and central logging. One investment protects all 10 services.
2. **Extend the system-specific controls to the clinical systems**, starting with pharmacy dispensing (lowest coverage at 28.9%; only the organization-wide account controls reach it; patching, backups and EDR don't).
3. **Patch the internet-facing edge, starting with the firewall/VPN.** It is the realistic way in (Example 1), and patching is not in place there today. Keep the portal's monthly patching on time, because the uncovered KEV paths start there.
4. **Break the AD ↔ virtualization loop for recovery:** a break-glass vCenter account, and a domain controller off the shared cluster.
5. **Measure coverage where it counts:** report per-system coverage (38.5%), not the compliance view (69.5%), and remember the account controls behind most of it are coverage on paper.

## Phase 2 caveats to say out loud
- The hospital's systems, controls, dependencies and criticality are assumed. Service ranks below Pharmacy depend on the assumed criticality.
- Coverage is not protection: account controls count against Valid Accounts on the VPN, yet the Fortinet authentication bypass (Example 1) skips them. KEV matches mean "potential exposure if unpatched".
- Medical devices are invisible to ATT&CK Enterprise.
- The score rates systems one at a time. Entry points like the VPN (ranked 15th) need the path view.

---

# App: what the live demo shows

*From the Streamlit app (`app/`, run `~/capstone-venv/bin/streamlit run app/Home.py`), reading the `hospital` database. Click-path: `docs/DEMO_SCRIPT.md`; backup screenshots: `outputs/app_screens/final/`. Every number below was checked in the running app on Dec 5, 2026.*

## 17. Covered on paper is visible in the app, not just the notebook
The Exposure map draws finding 12 as a picture. CVE-2024-55591 (Fortinet login bypass, known-exploited, used by ransomware) → *Valid Accounts*, which **4 account controls cover on paper**. But the flaw skips login, and the firewall/VPN has no patching. From there it reaches the VPN → Active Directory → EHR → Emergency Department.
- **Screen:** Exposure map, Example 1

## 18. The newest known-exploited flaw lands on a single point of failure
The newest KEV entry in our products, **CVE-2026-123890** (vCenter authentication bypass, added Nov 20, 2026), affects the virtualization hosts. They have **no patching process**, and **all 10 clinical services** need them. In total, 22 likely KEV flaws apply to the virtualization hosts, 8 of them used by ransomware.
- **Screen:** Threat watch

## 19. Triage turns observed steps into likely next steps and exposed systems
Eight Black Basta-style steps (email bombing, fake help desk, Quick Assist, LSASS dumping) match **Storm-1811 on 8 of 8**. Storm-1811 is a group known to deploy Black Basta, the ransomware used at Ascension.
- The top groups' other techniques give **20 likely, not certain, next steps**. **9 of them have no implemented control on any system** where they can run, including encryption (T1486, none of 11 systems).
- **8 of 13 life-critical systems** are at risk.
- A second scenario, from CISA's Akira advisory (AA24-109A), ranks the Akira group 3rd. So the method is not circular.
- **Screen:** Incident triage

## 20. Three ways to count, one gap
Compliance (HHS goals met) **69.5%**, defenses we have **55.8%**, on the system where techniques run **38.5%**: the gap from 69.5 to 38.5 is the gap between passing an audit and being protected. HHS essential goals met: 7 of 10. Single points of failure: firewall, Active Directory, virtualization hosts.
- **Screen:** Scorecard

## 21. People, not money, limit the plan
At **$250k cash and 1,000 staff hours** (likely costs), the best plan funds offsite backups (C08), configuration baselines (C22), server EDR (C17) and a managed SIEM (C20).
- Coverage on the system rises from **38.5% to 51.7%** (weighted risk covered: 34.1% → 49.0%).
- It uses **only $26k** of the cash: staff hours run out first.
- **Not one assumption deep:** at 500 / 1,000 / 2,000 staff hours the plan reaches 48.6% / 51.7% / 54.7%. The budget is never spent: $48k / $26k / $175k.
- **Contractor hours** bought with leftover cash (GSA CALC+ median $131/h, medium confidence): 53.6%, with cash then the limit.
- **Fully funded**, all 14 controls (about $437k cash, 3,414 staff hours), coverage stops at **54.7%**. The rest of the way to the 76.2% ceiling needs defenses that no control on our list provides.
- C19b, medical-device access control, adds nothing to these figures, because ATT&CK Enterprise does not model medical devices.
- **For scale:** Ascension reported a $1.8 billion operating loss for FY2024, including the effects of its May 2024 ransomware attack.
- **Screen:** Budget planner

## App caveats to say out loud
- **The hospital is fictional and its controls are assumed.** Threat data is real; costs are researched **ranges**, not quotes, each with a confidence rating.
- **Triage next steps are likely, not certain:** ATT&CK records which techniques a group uses, not their order.
- **The planner is a greedy heuristic with two limits** (cash and staff hours), not a guaranteed optimum. It tries two ranking rules and keeps the better plan.
- **The two planner percentages differ:** *coverage on the system* is the headline; *weighted risk covered* (technique importance × service criticality) is what the planner ranks by.

# Portability findings: a second hospital (multi-hospital, Dec 13)

Juniper Ridge Community Hospital is **fictional**: a 25-bed rural critical access hospital with a vendor-hosted EHR,
cloud-only sign-in, one internet line and an outside IT company, compiled from one answer file
(`profiles/juniper/profile.yaml`) by the same rules for every hospital. Same threats, same queries, same algorithms.

## 22. The weak point moves with the setup
Willowmere's single point of failure is the **login system** (13 systems, all 10 departments). Juniper has no on-site
login server; its weak point is the **single internet line**: 16 systems and all 9 departments lose something if it
goes down. No recovery trap: with cloud-only sign-in, no two systems need each other.

## 23. Outside access is a way in that needs no flaw
3 of Juniper's 4 outside parties connect without confirmed multi-factor login (the imaging vendor's TeamViewer: no;
the EHR and pharmacy vendors: don't know). Each is a route to a department (EHR vendor → patient records → Emergency;
imaging vendor → image archive → Radiology) with no vulnerability needed. Willowmere's hand-built data has none.

## 24. Hosting moves the work, not the risk
7 of Juniper's systems are run by vendors, so 173 of its 1,881 (system, attack step) pairs are the vendor's job and
are left out of its coverage. What remains is covered about as poorly as Willowmere's: **38–43%** where it counts
(Willowmere 38.5%), 69% on paper (Willowmere 69.5%). A flaw hackers use (SonicWall SSL VPN) still reaches the
Emergency Department in four steps. Its step is acting as a valid account (T1078, read from CISA's description,
as for Willowmere's Fortinet route); three account defenses are fully in place against it on paper, but the flaw
bypasses the login they guard.

## 25. "Don't know" is a range, never a guess
Three Juniper answers are "don't know" (locked offsite backups, separate admin accounts, EDR). The story shows
coverage as 38–43% instead of one number, and the plan's first step is to **find out** (about 12 staff hours), not to buy.

## 26. For a small hospital, money buys time
$60k a year with 150 own hours: the plan (locked-down settings, central logging, MFA, penetration testing) spends
about $47k of it on 358 extra hours from the IT company, and takes coverage where it counts to 50–53%. Unlike
Willowmere's, this plan is **not** the exact best: trying every combination finds one 0.23 points better
(Validation check 15).

## Portability caveats to say out loud
- **G1b is not a test: rules were written from Willowmere's data.** Compiling Willowmere's answers with the rules gives back its hand-built layer, which only shows the rules encode those choices. There is no evidence yet that the rules are right for other hospitals.
- **Juniper is fictional and every answer is assumed.** Its name was checked against CMS Hospital General Information (Dec 13): no real hospital has it.
- **Nine new products and four new flaw-matching rules are unreviewed** (rules for SonicWall, ScreenConnect, TeamViewer and Hyper-V; `data/library/`, `review_status`), and one flaw (CVE-2024-53704) is counted as usable from the internet, with Valid Accounts (T1078) as its step, on the strength of CISA's description (`kev_route_overrides.csv`). CTID's own rows for it are T1199 / T1212 (the way in) and T1078.004 / T1083 (after-effects); the route used to take T1083 only because of an alphabetical tie-break.
- **Juniper's "most exposed system" is weaker:** the virtual servers stay in the top 3 under 70% of random weightings (check 14). Its most exposed department, Pharmacy, stays under all of them.
- **Costs are Willowmere's researched ranges, scaled** by beds or servers (minimum 10–30%), not quotes for a small hospital.

