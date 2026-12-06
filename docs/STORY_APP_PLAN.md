# Story App Plan: ThreatGraph for Willowmere Community Hospital

*Agreed Dec 6, 2026. This replaces `APP_PLAN.md` for the presentation. Read with `PROJECT_CONTEXT.md` and `FINDINGS_SUMMARY.md`.*

## Why we're changing direction
The first app grew into a tool for a security professional: too much jargon, and too far from the course, which is about **graph databases and graph data science**. The presenters are data analysts and must be able to explain every screen in plain words.

The new app is a **visual story in 8 chapters**. Each chapter answers one question with **one large animated picture tied directly to the graph**, a short plain-English caption, and a small **"How the graph found this"** section with the details for Q&A.

Nothing is thrown away. Tag the current state in git as `full-version-app` before starting, and leave `app/` as it is. Build the new app in a new folder, `story/`.

## Name and honesty
- The hospital is now called **Willowmere Community Hospital** in everything the audience sees. Internal IDs (e.g. NJ-CH-250) can stay in the data.
- Remove the yellow "fictional / demonstration data" banner.
- Keep **one line, once**, on the first chapter: *"Willowmere is a fictional hospital modeled on a typical New Jersey community hospital. All threat data is real (MITRE ATT&CK, CISA)."* Don't repeat it elsewhere.
- Keep the attribution rule in plain words: "groups known to use the ransomware from the Change Healthcare / Ascension attacks", never "the attackers".

## Plain-language rules (apply everywhere on the main screens)
- **No codes on main screens.** Say "the Fortinet login flaw", not "CVE-2024-55591"; "encrypting files", not "T1486". Codes may appear only inside "How the graph found this".
- Short sentences, everyday words. Translate terms:
  - technique → "attack step"
  - mitigation / control → "defense"
  - tactic → "stage of an attack"
  - node → "dot"; relationship → "connection"
  - Active Directory → "the login system (Active Directory)", introduced once, then "the login system"
  - EHR → "patient records system"
  - KEV → "government list of flaws hackers are actively using"
- One headline number per chapter at most.
- **"How the graph found this"** (collapsed by default): 3–5 plain sentences on the graph method (what was connected, which query or algorithm, why a graph suits it), then the Cypher or GDS call, for the grader and Q&A.

## The 8 chapters
Each chapter is one screen with **Back / Next** buttons and a chapter list in the sidebar.

**1. Meet Willowmere**
- A simple, friendly hospital map: departments as icons (Emergency, Pharmacy, Surgery, Lab, Imaging, Inpatient, Registration, Billing, Phones and paging, Patient portal).
- Animation: lines draw out from each department to the computer systems it depends on.
- Caption: what a community hospital like Willowmere runs and why ransomware hurts patients (Change Healthcare, Ascension, one sentence each).
- The single "fictional hospital" line goes here.

**2. Building the graph**
- Animation of the graph assembling in layers:
  1. hacker groups and their attack steps (MITRE ATT&CK);
  2. Willowmere's departments, systems and defenses;
  3. government warnings (CISA advisories and the list of actively exploited flaws);
  4. the connections drawing in between.
- Counters tick up (dots and connections per source).
- **This is the data-analytics chapter:** caption explains that the sources were separate and didn't line up (different IDs, versions, formats), and the graph joins them into one picture.
- Readability first: the full graph is too dense, so animate a **representative slice** (e.g. the healthcare ransomware groups, their main steps and Willowmere's systems) and say so in the caption, with the true totals shown as numbers.

**3. How an attack travels**
- A red pulse moves along the real path: internet → VPN → login system → patient records system → Emergency Department, each step lighting up.
- Caption: on paper this step is "covered" by account defenses, but this flaw skips logging in entirely ("covered on paper, not in reality").
- Optional second path (the Windows flaw used after an attacker is already inside), via a toggle.

**4. What matters most to a hospital**
- The network's dots smoothly resize from "important in general" (PageRank) to "important for hospital ransomware" (Personalized PageRank).
- "Encrypting files" grows to the biggest; "deleting backups" and "stopping services" jump up.
- Caption: a general ranking hides what matters to a hospital; the graph lets us measure importance from the hospital's point of view.

**5. Gangs that behave alike**
- The hacker groups start mixed, then drift into colored clusters (Louvain communities on the Node Similarity graph).
- The ransomware gangs (Akira, INC, Play, Medusa) form their own family; the groups linked to the case-study ransomware sit in other families.
- Caption: the same ransomware can arrive through different playbooks, so defend against the playbook, not the name.

**6. One weak point takes down everything**
- Click (or auto-play) the login system: a ripple spreads through the dependency connections to all 10 departments, which turn red.
- Then show the circular trap: the login system and the virtualization servers depend on each other ("you can't restore one without the other").
- Headline: Pharmacy is Willowmere's most exposed department (both case-study attacks hit medication services).

**7. What to fix first**
- A row of defense switches (e.g. offsite locked backups, server protection, central logging, network zones).
- Switching one on turns the attack steps it stops green on the graph, and a coverage bar fills.
- Show the three honest coverage levels as three bars: "on paper" 69.5%, "defenses we have" 55.8%, "where it counts" 38.5%.
- End with the ceiling: even with every planned defense, about 55%; the rest needs detection, not just prevention.
- Optional simple budget line: "the limit is people's time more than money" (from the planner), in one sentence.

**8. Every month: staying ahead** (how Willowmere uses the graph again and again)
- **(a) Something new arrives:** animation of a new government warning dropping into the graph as a new dot. It connects to a product Willowmere uses, and a ripple shows which departments it reaches. Use the real newest relevant flaw already loaded (the VMware vCenter login flaw on the virtualization servers, which have no patching process). Caption: "the graph answers 'does this affect us?' in seconds, because the connections already exist".
- **(b) Refresh in one click:** a "Check for new warnings" button (reuse the existing offline-safe update check). The data pipeline can be re-run on each new MITRE or CISA release.
- **(c) Progress over time:** a simple monthly timeline: today's baseline, then the planned fixes, clearly labeled "plan, not measurement". No invented history.
- **(d) A monthly routine** in three plain steps: refresh the data → see what's new and who it affects → track progress on fixes.

## Technology
- **Streamlit** shell for navigation, captions and buttons; run with `~/capstone-venv/bin/streamlit run story/Home.py`.
- Animations:
  - network animations with **vis-network or D3**, embedded through `st.components.v1.html`;
  - smooth chart transitions with **Plotly animation frames**.
- **Works fully offline:** bundle every JavaScript library locally in the repo (no CDN links), because the presentation room's internet can't be trusted.
- Data comes from the existing functions in `src/queries/` (the `hospital` database), precomputed into small JSON files per chapter where that keeps animations fast. Use the same numbers as the notebooks.
- Same safety rules as before:
  - read the `hospital` database only, named in code;
  - never touch the default `neo4j` database or `notebooks/ThreatGraph_Analysis.ipynb`;
  - run `src/hospital/check_isolation.py` after each step.
- Style: calm, clean hospital palette; large readable text for a projector; animations of 3–8 seconds with a replay button; nothing flashing.

## Build steps
| Step | What | Check |
|---|---|---|
| S1 | Tag `full-version-app`. Create `story/` with navigation (Back / Next, chapter list), the Willowmere name, plain-language style, locally bundled animation libraries, and one reusable graph-animation component | Runs offline; isolation check passes |
| S2 | Chapters 1 and 2 | Animations play smoothly; counts match the notebooks |
| S3 | Chapters 3 and 6 (paths and ripples) | Path and dependency results match `Hospital_Layer.ipynb` |
| S4 | Chapters 4 and 5 (PageRank / Personalized PageRank morph; communities) | Rankings and clusters match the graded notebook's results |
| S5 | Chapters 7 and 8 | Coverage numbers match; the update check works offline |
| S6 | Polish: plain-language read-through of every screen (no codes outside the detail sections); `docs/DEMO_SCRIPT.md` rewritten for a ~4-minute demo (suggested chapters 1 → 3 → 6 → 8); export each animation as a short MP4 or GIF in `outputs/story_videos/` for the slides; backup screenshots; update the README setup section and `PROJECT_CONTEXT.md` | Every chapter loads in under ~2 s; works offline |

Stop after each step with screenshots (and a short screen recording for animated chapters, if possible) and a plain-language summary.
