# Live demo script (3–4 minutes inside the 10-minute talk)

Six screens, about 35 seconds each. For each screen: **what to click**, **what to say**, and **the one number to point at**. All numbers below were checked against the running app on Dec 5, 2026. If a number on screen differs, the data was reloaded: say the number on screen.

**Wording rules (say them this way):**
- The hospital is **fictional** (NJ-CH-250): never name a real hospital except in the case studies.
- Say "groups known to deploy the ransomware used at Ascension / Change Healthcare", never "the attackers".
- Next steps in triage are "**likely, not certain**". Costs are **ranges, not quotes**.

## Before the talk (10 minutes ahead)

1. Start Neo4j Desktop and the `threatgraph` instance.
2. In a terminal, from the project folder, start the app:
   ```bash
   ~/capstone-venv/bin/streamlit run app/Home.py
   ```
3. Open the address it prints in Chrome. Use full screen and **browser zoom 110–125%** so the back row can read it.
4. **Warm the app:** click through all six screens once, in both roles. The first visit to a page loads its data; after that every page opens in under half a second. On the Budget planner, leave the settings at their defaults ($250k, 1,000 hours, likely costs, contractor hours **off**).
5. Go back to **Overview** with the role on **Security officer**. Close other tabs and notifications.
6. **No internet needed.** Only Threat watch's "Check CISA now" button goes online. Don't press it in the demo.
7. **Backup:** `outputs/app_screens/final/` has every screen in this order (`01_…` to `06_…`). Keep the folder open in a second window. If the app fails, say "here is the same screen from this morning" and click through the pictures.

## 1. Overview (Security officer), about 25 s

**Click:** nothing. Start here.

**Say:** "This is ThreatGraph running on a fictional 250-bed community hospital, NJ-CH-250. The threat side is real: MITRE ATT&CK, CISA's catalog of known-exploited flaws, and CISA's ransomware advisories. The hospital side, its 16 systems and 23 security controls, is assumed from national guidance, and the yellow banner says so on every page. We took the ransomware that actually hits hospitals: 292 attacker techniques. Then we asked how many are stopped on the system where they would run."

**Point at:** **Covered where they run: 38.5%.**

## 2. Exposure map: the Fortinet path, about 40 s

**Click:** **Exposure map** in the sidebar, then scroll down to **Two attack paths, step by step**. Example 1 (Fortinet VPN flaw) is the tab already open.

**Say:** "Here is why 38.5% is still optimistic. This is a real flaw on CISA's known-exploited list, CVE-2024-55591 in the Fortinet appliance that runs our firewall and VPN. It lets someone with no login become super-admin. The mapping says its effect is *Valid Accounts*, and four of our account controls count against Valid Accounts. So on paper this step is covered. In reality it isn't: the flaw skips login entirely, and only patching closes it, which we don't have on the firewall. From the VPN it reaches Active Directory, then the EHR, then the Emergency Department."

**Point at:** the orange arrow labelled **"covered on paper by 4 account controls, but the flaw skips login entirely"**.

## 3. Threat watch: vCenter on the virtualization hosts, about 30 s

**Click:** **Threat watch**. The first card is the newest flaw.

**Say:** "Threat watch lists what is new and touches our products. The newest entry, added to CISA's list on November 20, is a vCenter authentication bypass, CVE-2026-123890: anyone who can reach vCenter on the network gets in without logging in. It sits on our virtualization hosts, which have **no patching process**. Every one of our 10 clinical services runs on those hosts. They're one of three single points of failure."

**Point at:** on the first card, **"Clinical services that need them: 10, up to criticality 5"**, and under *What to do*, **"No patching process on Virtualization hosts"**.

## 4. Incident triage: the demo scenario, about 40 s

**Click:** **Incident triage**, then **Load demo scenario**. Scroll a little so the four metrics and **1. Who does this resemble?** are visible.

**Say:** "Now suppose something is happening. The demo loads eight steps from a Black Basta-style intrusion, built from CISA's Black Basta advisory and Microsoft's reporting: email bombing, a fake help-desk call, Quick Assist, credential dumping. The graph compares them with every group's known playbook. The closest match is Storm-1811, a group known to deploy Black Basta, the ransomware used at Ascension. From there it lists what those groups usually do next. These are likely, not certain. Encryption is among them, and no control covers encryption on any of the 11 systems where it could run."

**Point at:** **Life-critical systems at risk: 8 of 13**. If there's time, also point at **Closest match: Storm-1811, 8 of 8**.

## 5. Scorecard (Executive), about 35 s

**Click:** switch **View as** to **Executive** in the sidebar, then **Scorecard**.

**Say:** "This is the board's view: three honest ways to count. On paper, by the HHS goals we meet, we cover 69.5% of the ransomware playbook. That's what an audit would report. Counting the defenses we actually have, 55.8%. Counting only where they actually run, 38.5%. The gap between 69.5 and 38.5 is the difference between passing an audit and being protected. The pale bars on the right are the plan from the next screen."

**Point at:** the **69.5% → 38.5%** gap (first and third cards).

## 6. Budget planner: people, not money, about 40 s

**Click:** **Budget planner**. Leave the defaults.

**Say:** "What does $250,000 buy? The planner prices every missing control from public price lists and government sources, as ranges, and funds the most risk reduction per dollar. Offsite backups, configuration baselines, server EDR and a managed SIEM take coverage on the system from 38.5 to 51.7%. Then it stops, with only $26,000 spent, because the staff hours ran out. More money alone buys nothing more: the limit is people. And even fully funded, every control in place, coverage stops at about 55%. The rest needs defenses that no control on our list provides. For scale, Ascension reported a $1.8 billion operating loss for the year of its 2024 attack."

**Point at:** **"Staff hours ran out first: … only $26k of the $250k cash"**. If asked about the staff-hours assumption, scroll to **Does the answer depend on the staff-hours guess?**: at 500, 1,000 and 2,000 hours the plan reaches 48.6%, 51.7% and 54.7%, and never spends the budget.

**Close (back to the slides):** "So for this hospital: patch the internet-facing edge, fix Active Directory, and fund people before products."

## Likely questions

| Question | Short answer | Where to show it |
|---|---|---|
| Is this a real hospital? | No. NJ-CH-250 is fictional, built from HHS/CISA guidance and CMS data for New Jersey hospitals. The threat data is real. | Banner; Overview, "Sources and versions" |
| Why trust the 38.5%? | It is strict: a technique counts only if a control that is in place protects the system where it runs. Example 1 shows it is still optimistic. | Exposure map, Example 1 |
| Is the triage attributing the attack? | No. It ranks groups by overlap with public playbooks. A second scenario from CISA's Akira advisory ranks the Akira group 3rd, so the method isn't circular. | Triage, **Load Akira scenario** |
| Where do the costs come from? | Public price lists and government sources first, published surveys next, otherwise marked assumed. Each row has a confidence rating. Ranges, not quotes. | Planner tables; `docs/COST_RESEARCH.md` |
| What if we hire contractors? | Turn on "use unspent cash to buy contractor hours" (GSA CALC+ rates, medium confidence). At $250k, coverage reaches 53.6% and cash becomes the limit. | Planner toggle |
| Is the plan optimal? | No: a greedy heuristic with two limits, not a guaranteed optimum. It tries two ranking rules and keeps the better plan. | Planner, "How the planner chooses" |
