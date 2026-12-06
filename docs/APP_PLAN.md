# App Plan: Phases 3 and 4 (ThreatGraph app)

> **Replaced for the presentation by `STORY_APP_PLAN.md` (Dec 6).** The app built from this plan stays in `app/` (git tag `full-version-app`).

*Agreed Dec 2, 2026. Read with `PROJECT_CONTEXT.md`, `ARCHITECTURE.md`, `PHASE2_PLAN.md` and `FINDINGS_SUMMARY.md`.*

## Goal
A working app for the fictional hospital NJ-CH-250 that answers the reviewers' feedback: **show implementation for a specific organization.** It will be demonstrated live in the 10-minute presentation on **Tue Dec 15**. Target: working by **about Dec 9**, leaving time for slides and rehearsal.

## Technology and ground rules
- **Streamlit** (pure Python) in `app/`, run with `~/capstone-venv/bin/streamlit run app/Home.py`. Use Streamlit's multipage layout (`app/pages/`).
- **Reads the `hospital` database only**, named explicitly in code. Never use `NEO4J_DATABASE` in `.env`, and never touch the default `neo4j` database or `notebooks/ThreatGraph_Analysis.ipynb`. Run `src/hospital/check_isolation.py` after each step.
- **Read-only by default.** The app doesn't write to the graph, except where a step below explicitly says so (alert records, snapshots, edited costs), and then only to hospital-layer nodes.
- **One source of truth:** queries and calculations live in `src/queries/` (move them out of the notebooks where needed, e.g. `exposure.py`, `coverage.py`). The notebooks and the app call the same functions; re-check that `Hospital_Layer.ipynb` still runs after any move.
- **Fast and reliable for a live demo:** cache query results (`st.cache_data`), with no step slower than about 2 seconds after the first load. The app must work offline during the presentation. Any "refresh feeds" action is optional, and the app falls back to the loaded data.
- **Honesty on screen:** a visible banner, "Fictional hospital NJ-CH-250: demonstration data", and the `source_type` (real / assumed / simulated) shown wherever hospital data appears. Keep the attribution wording rule ("groups known to deploy…").
- **Plain language** in every label and tooltip; the users are a security officer and executives, not data scientists.
- Charts: Plotly or Altair, consistent colors across pages.
- Commit after each step; stop after each step with a plain-language summary and a screenshot of the page.

## Users and navigation
A simple role switch in the sidebar: **Security officer** or **Executive**. It isn't a real login, just two views of the same data; say so in the app.

## Security workspace (Phase 3)

**Screen 1: Exposure map**
- Two side-by-side lists: **most exposed systems** (the five-factor score, each factor as a column, plus the sensitivity result) and **entry doors** (internet-facing systems with KEV flaws and the paths that start there). This fixes the "VPN ranks 15th" blind spot.
- Click a system to see its uncovered techniques, its likely KEV flaws (labelled "potential exposure if unpatched"), the controls in place vs gaps (PROTECTS / GAP_ON), and the clinical services it supports.
- The two worked paths as small graph pictures:
  - Fortinet CVE-2024-55591: "covered on paper, not in reality";
  - CLFS CVE-2023-28252: "after an attacker is already on the portal server".
- Clinical services ranking: show **Pharmacy first**, and say that the order below it isn't meaningful (scores within 0.03).

**Screen 2: Threat watch**
- Recent items that touch **our products or our threat profile**:
  - KEV entries by `dateAdded`, matched to our products;
  - CISA advisories for profile strains.
- Each item shows why it matters to us (product → system → service) and what to do (the relevant control or patch).
- Optional "Check for updates" button that downloads the latest KEV JSON and shows what's new since the loaded version. It runs on demand; the near real-time polling every 15 minutes, with stored `Alert` nodes, is Phase 5.

**Screen 3: Incident triage**
- The analyst selects observed techniques (searchable by name or ID).
- Results:
  - **Likely groups:** Jaccard similarity between the observed techniques and each group's techniques. This is the same idea as the Phase 1 Node Similarity; compute it in Python or GDS and explain which.
  - **Their usual next steps:** techniques the top groups use in later tactic stages. Label them "likely, not certain", because ATT&CK doesn't record attack order.
  - **At risk here:** our systems those next steps apply to, which of them have no control in place, and the clinical services behind them.
  - **First actions:** e.g. isolate a system, reset accounts, check backups, based on the at-risk systems and the controls in place.
- Include a **"Load demo scenario"** button with a realistic Black Basta-style set of observed techniques, for the presentation.

## Executive view (Phase 4)

**Screen 4: Scorecard**
- KPIs:
  - the three coverage levels side by side: compliance 69.5%, mitigation 55.8%, on-the-system 38.5%, with a one-line explanation each;
  - HHS goals met (essential and enhanced);
  - the top exposed service (Pharmacy);
  - single points of failure (firewall, AD, virtualization);
  - number of open threat-watch items.
- **Coverage over time:** store a `Snapshot` node (date, coverage figures, controls state) for today's baseline. The chart shows the baseline plus "after the planned budget" from Screen 5. Don't invent past history.
- Phase 2's "so what" recommendations as a short, ranked list.

**Screen 5: Budget planner** (design in `ARCHITECTURE.md`, Phase 4)
- **Cost research first (separate step, stop for review):** fill the empty cost columns in `controls.csv` for every missing or partial control, as low / likely / high ranges (one-time, yearly, staff hours), from public sources: vendor list prices, government or industry guidance, published surveys.
  - Each value gets `cost_source_type` and `cost_source_ref`.
  - Where no source exists, mark it `assumed` and explain the reasoning.
  - Never present a figure as an exact price.
- **The planner:**
  - Budget slider.
  - Risk weight per technique: `ppr_healthcare` × the criticality of the clinical services it threatens.
  - Budgeted greedy selection (most weighted risk reduction per dollar, counting only techniques not yet covered), extending `src/queries/coverage.py`.
- **Outputs:**
  - funded vs deferred controls;
  - coverage and weighted risk reduction gained (show the on-the-system coverage level);
  - a diminishing-returns curve;
  - a tight budget next to a fully funded one;
  - low / likely / high bands.
- **Editable costs:** the hospital can type in its own quotes (`st.data_editor`), and the plan updates. Edits are kept in the session; there's an optional "save" to a CSV, not to the source file.
- **Context:** real incident costs for comparison, with sources (e.g. Ascension's $1.8 billion operating loss, largely due to the 2024 attack).
- **Wording:** "a $250k budget is best spent on…".

## Build steps
| Step | What | Check |
|---|---|---|
| 3.1 | App skeleton: `app/Home.py`, role switch, banner, connection to the `hospital` database, move the needed query functions into `src/queries/`, simple smoke test that every page loads | App starts; `Hospital_Layer.ipynb` still runs; isolation check passes |
| 3.2 | Screen 1: Exposure map | Numbers match `Hospital_Layer.ipynb` |
| 3.3 | Screen 2: Threat watch (with optional update check) | Works offline |
| 3.4 | Screen 3: Incident triage, with the demo scenario | Demo scenario gives sensible groups and next steps |
| 4.1 | Screen 4: Scorecard and the baseline snapshot | KPIs match `FINDINGS_SUMMARY.md` |
| 4.2 | Cost research for missing or partial controls. **Stop and show me the cost table with sources before building the planner.** | Every cost has a source or an `assumed` reason |
| 4.3 | Screen 5: Budget planner | A tight and a full budget produce different, sensible plans; the curve flattens |
| 4.4 | Demo polish: a `docs/DEMO_SCRIPT.md` (a 3–4 minute click-path for the presentation), a final check of every page, and screenshots of each screen in `outputs/app_screens/` as a backup in case the live demo fails | All pages load in under ~2 s after the first load. **Done Dec 5:** 0.2–0.4 s after the first load, offline; checked by the smoke test |

After 4.4: update `PROJECT_CONTEXT.md` (Progress) and add an "App" section to `FINDINGS_SUMMARY.md`.
