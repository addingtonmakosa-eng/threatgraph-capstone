# ThreatGraph for any hospital: multi-hospital plan (v2)

**Goal.** Turn ThreatGraph from "the Willowmere demo" into a tool a community or rural hospital can set up itself. It gives that hospital the same chapters, animations and analysis, computed from *its* systems, its outside connections and its defenses.

**Time box.** 3 build days, Wed Dec 9 to Fri Dec 11, with a **freeze at 8 PM Friday**. Sat Dec 12 is only for the graded notebook (due Sun Dec 13, 11:59 PM). The talk is Tue Dec 15.

**Status.** v2, Dec 8, 2026. This revises v1 after two reviews, from a user (a rural hospital IT manager, plus CEO/CFO and outside-IT-company views) and from a software engineer (read-only code review). Section 9 lists what changed and why. Read with `CLAUDE.md`, `docs/PROJECT_CONTEXT.md`, `docs/STORY_APP_PLAN.md`, `data/hospital/README.md`.

---

## 1. The idea in one picture

```
            ┌────────────────────── SHARED KNOWLEDGE (same for every hospital, updated monthly) ──────────────────────┐
            │ MITRE ATT&CK · CISA known-exploited flaws · CISA ransomware advisories · CTID mappings · HHS goals         │
            │ + LIBRARIES we curate: system types · dependency rules · departments · defenses+costs · products+KEV rules │
            └───────────────────────────────────────────────────┬────────────────────────────────────────────────────────┘
                                                                │
  Wizard (~30 questions, templates, "don't know") ─► profile.yaml ─► COMPILER ─► 10 CSVs (today's format) ─► BUILDER ─► database
                                                                    + compile_report.md                       hospital-<slug>
  Willowmere: stays as its hand-built CSVs in the existing `hospital` database (reference, never recompiled)       │
                                                     same queries · same algorithms · same chapters ◄─────────────┘
```

---

## 2. Decisions (answered Dec 13 during Block A; "Answer as built" says what the code does)

| # | Decision | Choice | Answer as built (Dec 13) |
|---|---|---|---|
| D1 | **Database names** | `hospital-<slug>` (letters, digits, dots, dashes). Willowmere stays in `hospital`. | **Verified** with `CREATE DATABASE` on Neo4j 2026.10.2 **Enterprise**: `hospital-g1test` is accepted **only inside backticks** (`` CREATE DATABASE `hospital-g1test` ``); unquoted it is a syntax error, and `hospital_x` (underscore) is rejected outright. The builder always backticks names. Multiple databases need the Enterprise edition (our local install has it; see the deployment note in 3.1). |
| D2 | **Database passing** | Explicit everywhere; no `NEO4J_DATABASE`; no module constants; guard; no `--reset`. | `db.hospital_db(name)` is the guard (allows `hospital` and `hospital-*`; refuses `neo4j`, `system`, `None`). Every hospital-layer function in `src/queries/` takes a **required** keyword `database=` (calling without it is a `TypeError`); `hq.run(driver, database, cypher)` checks it. Only the ATT&CK-only helpers of the graded notebook (`db.run`, `gds.*`) default to `neo4j`. `db.database()` no longer reads `.env`. Every loader takes `--database` (required), `--data`, `--reports` (`src/hospital/cli.py`); `load_neo4j.py` takes `--database` (default `neo4j`) and refuses `--reset` on hospital databases. `hq.DATABASE` and every `DATABASE = "hospital"` constant are gone. |
| D2b | **Cache keys** (section 4) | Every cache keyed by database. | Every `st.cache_data` / `st.cache_resource` function in `app/common.py` and `story/common.py` takes `database` as its **first argument**; pages read it once (`DB = c.database()`, from `st.session_state["database"]`, default `hospital`, guarded) and pass it on. No cached function reads the current hospital implicitly. The one shared resource is the driver (a connection, not data). File-based inputs (control costs) are found through `src/queries/registry.py`, which raises for an unknown database instead of falling back to Willowmere. |
| D3 | **"Unknown" defenses** | Own status; coverage as a range; "verify first" in the planner. | A control may be `unknown` (every answer unknown) and any single system's answer may be unknown. An unknown answer is stored as **`GAP_ON {answer: 'unknown'}`** (changed from the first idea of PROTECTS: a gap is the worst case by default, so every existing query that only trusts `implemented` + `PROTECTS` already treats it as missing, and the planner still sees the systems). Worst case = the strict rule as is; best case = also count `GAP_ON {answer:'unknown'}` (`hq.coverage_range`, `hq.best_case_flags`). Planner (`pl.budget_plan`): a control whose status is `unknown` is not bought; it gets a **verify-first** action (0 cash, 4 own staff hours, assumed). `load_hospital.py` accepts status `unknown` with gaps only. Willowmere has no unknowns, so its numbers don't change (G1a re-checked in the final pass). |
| D4 | **Vendor-hosted systems** | Vendor's steps are shown but left out of the hospital's coverage denominator, except identity and access. | System property **`vendor_runs: true`**, set only by the compiler (hosting `vendor_hosted`, `saas` or `third_party_saas`). Willowmere's hand-built "SaaS" systems (email, clearinghouse) have no such property and keep counting as the hospital's, exactly as in every documented Willowmere number (noted for review). `hq.technique_pairs` drops pairs on `vendor_runs` systems unless the technique is an identity/access step (`IDENTITY_TECHNIQUES`: T1078, T1133, T1199, T1110, T1621, T1111, T1136, T1098, T1556 and their sub-techniques); `include_vendor=True` returns them with `responsibility = 'vendor'`. Juniper: 173 of 1,881 pairs are the vendors'. |
| D5 | **Provenance for generated data** | `derived_by`, weakest `source_type`, both refs. | Every compiled row carries `derived_by` (`rule:<id>`, `library`, `override`, `answer`, `default`); `source_type` = the weakest of its inputs (`simulated` < `assumed` < `real`); `source_ref` joins the rule's source and the profile. The loader copies `derived_by` onto the node or relationship. |
| D6 | **ATT&CK-side algorithms** | Compute once; session-suffixed `tg_` projection names. | Projections are named `tg_<base>_<pid>_<random>` (`gds.session_name`); `hospital_planner_ppr` → `tg_planner_ppr_…`, the story's `tg_story_*` likewise. In the story app, PageRank/PPR (chapter 4) and Louvain families (chapter 5) are cached **by database name** like every other query (simpler and never wrong; they run once per hospital, a few seconds). Their results are the same in every database because the ATT&CK part is identical (checked by `check_isolation.py`). |
| D7 | **Rebuilds** | Drop and recreate on every build. | `build_hospital.py` runs `` CREATE OR REPLACE DATABASE `x` WAIT `` (refuses `hospital`, `neo4j`, `system`), then the loaders in README order, the snapshots and the isolation check; the build stops at the first failing step. Willowmere's `hospital` is never rebuilt. |

---|---|---|
| D1 | **Database names** | Neo4j names allow letters, digits, dots and dashes only, so use **`hospital-<slug>`** (e.g. `hospital-juniper`). Verify with one `CREATE DATABASE` first. Willowmere stays in `hospital`. |
| D2 | **Database passing** | The database name is passed **explicitly** through every query, loader and cache. Never through `NEO4J_DATABASE`. Remove module constants (`hq.DATABASE`, `from .hospital import DATABASE` in planner, `DATABASE = "hospital"` in loaders). Guard everywhere: `assert db.startswith("hospital") and db not in ("neo4j", "system")`. The builder never calls `load_neo4j.py --reset`. |
| D3 | **"Unknown" defenses** | Status `unknown` is stored as its own value. A `PROTECTS` edge carries `status`. Every status comparison is found by grep and decides explicitly. Coverage = range: best case (unknown counts as in place) and worst case (counts as missing). In the planner, an unknown control gets a near-free **"verify first"** action instead of being "bought". |
| D4 | **Vendor-hosted systems** | Attack steps on a system the vendor runs (hosted EHR, hosted PACS) are the **vendor's responsibility**. They are shown, but left out of the hospital's coverage denominator, except identity and access steps (accounts, MFA, remote access), which stay the hospital's job. |
| D5 | **Provenance for generated data** | Each generated row gets `derived_by` (`rule:<id>`, `library`, `override`, `answer`). `source_type` = the weakest of its inputs (simulated < assumed < real). `source_ref` lists both. |
| D6 | **ATT&CK-side algorithms** | PageRank, Personalized PageRank and Louvain use only ATT&CK nodes, which are identical in every database. Compute them **once** (cached by ATT&CK version), not per hospital. GDS projection names get a session suffix, and every projection uses the `tg_` prefix so `drop_all` finds it (rename `hospital_planner_ppr`). |
| D7 | **Rebuilds** | A hospital database is **dropped and recreated** on every build (MERGE alone would leave rows the profile removed). |

---

## 3. The building blocks

### 3.1 Databases
- `hospital`: Willowmere, unchanged, read by both notebooks and the app.
- `hospital-<slug>`: one per additional hospital. Each holds a copy of the shared knowledge (~2,000 nodes) plus its hospital layer, so queries run unchanged against another database.
- The default `neo4j` database and the graded notebook are never touched.
- **Deployment note (say it honestly):** many databases on one machine is for our demo and for a future outside-IT-company mode. A real hospital installation would hold **one** hospital, which also fits the free single-database edition of Neo4j. The Neo4j license for production use must be checked before any real pilot.

### 3.2 Libraries (`data/library/`)

| Library | Contents | Size for the demo |
|---|---|---|
| `system_types.csv` | Roles: EHR, lab, imaging, pharmacy, medical devices, phones, email, identity, firewall/network, remote access, backups, virtual servers, workstations, patient portal, clearinghouse, **plus the new types below** | All |
| `dependency_rules.csv` | Rule ID, condition on the profile, edge, justification template, source | About 15 rules |
| `departments.csv` | Departments with default criticality and evidence, plus rural additions (Outpatient Clinic, Swing Beds / Long-term Care) | All |
| `controls.csv`, `control_costs.csv` | The 23 defenses; costs as per-unit × size driver, with separate rows for **cash, MSP hours (cost cash) and in-house hours** | All 23 |
| `products.csv`, `product_kev_rules.csv` | Platforms, short name (≤ 18 characters), KEV matching rules with reason and source | Today's 17 + **only the ~8 Juniper needs**: MEDITECH Expanse (hosted), SonicWall, Hyper-V, Entra ID (cloud-only), ScreenConnect, Datto, hosted VoIP, a hosted PACS. Everything else loads as **"not matched yet"** and is listed in the health check. |

**New system types (from the user review):**
- **Outside remote-access parties.** One system per outside party that can connect in: the outside IT company, the EHR vendor, the imaging vendor, the pharmacy-cabinet vendor, biomed. Each has its tool and **MFA yes/no/unknown**. This is the realistic entry door for rural hospitals.
- **The outside IT company's management tool.** The tool it uses to manage all its clients. If it is breached, every hospital it serves goes down at once.
- **Internet connection(s).** One or two lines. A vendor-hosted EHR depends on it, so a single line becomes a single point of failure in chapter 6.

**KEV rules are reviewed by a person.** `match_kev` writes an "unreviewed matches" list; we check it before the demo. Firmware versions are not asked, so every match means **"potential exposure if unpatched"**, as today.

### 3.3 The profile (`profiles/<slug>/profile.yaml`)
```yaml
hospital:   {name: Juniper Ridge Community Hospital, slug: juniper, state: PA, type: critical_access,
             beds: 25, staff: 180, workstations: 120, servers: 6, sites: 2, fictional: true,
             fictional_line: "Juniper Ridge is fictional, modeled on a typical rural critical access hospital."}
departments: [ED, INPT, LAB, RAD, PHARM, CLINIC, SWING, REG, BILL]
systems:
  ehr:        {product: meditech_expanse, hosting: vendor_hosted}
  lab:        {part_of: ehr}
  pharmacy:   {product: pyxis, hosting: on_prem}
  pacs:       {product: hosted_pacs, hosting: vendor_hosted}
  identity:   {product: entra_id, mode: cloud_only}
  email:      {product: m365}
  firewall:   {product: sonicwall, also_vpn: true}
  servers:    {product: hyperv}
  backups:    {product: datto, offsite: true, immutable: unknown}
  phones:     {product: hosted_voip}
  internet:   {lines: 1}
outside_access:                     # every outside party that can connect in
  - {party: managed_it, tool: screenconnect, mfa: yes, management_tool: true}
  - {party: ehr_vendor, tool: vendor_vpn, mfa: unknown}
  - {party: imaging_vendor, tool: teamviewer, mfa: no}
  - {party: pharmacy_vendor, tool: vendor_vpn, mfa: unknown}
defenses: {C04: yes, C17: unknown, ...}   # yes | partly | no | unknown, optionally per system
budget:   {cash_per_year: 60000, own_hours_per_year: 150, msp_hours_per_year: 100, msp_rate: assumed}
overrides: {dependencies_add: [], dependencies_remove: []}   # each with a reason; capped (see G1b)
```

### 3.4 Compiler → builder → health check
- **Compiler** (`src/hospital/compile_profile.py`): profile + libraries → the same 10 CSVs → `profiles/<slug>/compiled/`, plus `compile_report.md`. That report lists every rule that fired, every assumption, every override, every unmatched product and every unknown.
- **Builder** (`src/hospital/build_hospital.py --profile profiles/<slug>`): compile, drop and recreate `hospital-<slug>` (D7), load the shared knowledge with the existing loaders (database passed explicitly), load the compiled layer, write snapshots, run the isolation check, run the health check, register in `profiles/registry.yaml`.
- **Health check**, also shown in the app:
  - unmatched products;
  - systems no department uses;
  - departments with no system;
  - unknown answers;
  - dependency loops;
  - single internet line;
  - outside access without MFA;
  - share of assumed answers;
  - hospital-dependent validation: exposure ranking under 1,000 random weightings; planner vs exact best when there are ≤ 20 candidate controls, otherwise skipped with a note.

---

## 4. The story app for any hospital

**Correctness first.**
- Every `@st.cache_data` / `cache_resource` function takes the database name as an argument. Caches are keyed by hospital, so nothing needs clearing.
- The sidebar switcher reads the registry.
- All names come from the profile.
- The engine (`graph_anim`) is unchanged. `scenes.py` (~70 Willowmere references), `common.py` (~30) and `src/queries` (~10, including `NEW_WARNING`, `'C01'` in `WARNING_Q`, `triage.py`'s fixed controls and `SYS-AD`) become queries or layout functions.
- **Willowmere's hand choices become its expected output**, kept as a presentation override where needed (its ring order), never as data.

| Chapter | For any hospital | Empty case (must have a sentence and a test) |
|---|---|---|
| 1 · Meet the hospital | Headline: departments that need the most-shared system. Ring: simple ordering by shared systems. | — |
| 2 · Building the graph | Totals from the hospital's database; the slice = its top chapter 3 route in fixed slots | Empty slot → hide that column |
| 3 · How an attack travels | **Route finder**: fixed hop shape, `LIMIT`. Ranking: (1) usable from the internet, (2) known ransomware use, (3) not covered, (4) reaches the highest-criticality department, (5) fewest hops. **Outside-access parties without MFA are candidate entry doors.** Willowmere must still pick the Fortinet route. | "None found **with your answers and our product library**". Never "you're safe". |
| 4 · What matters most | Same for everyone (it's about the threat) | — |
| 5 · Gangs that behave alike | Same for everyone | — |
| 6 · One weak point | Centre = the system whose failure stops the most departments (ties: most systems). Ripple by shortest path to each department (`scenes` currently assumes one hop). The recovery trap from the loop query. **A single internet line can be the centre** for a hosted-EHR hospital. | No loop → "no recovery trap found" |
| 7 · What to fix first | The hospital's controls, costs and budget. Coverage as a range when there are unknowns. "Verify first" actions for unknowns. Hours split into own hours and outside-IT hours. | — |
| 8 · Staying ahead | The newest CISA flaw matching the hospital's products, picked by query (no fixed CVE). Per-database snapshots. | No match → "nothing new for your products this month" |

**New pages:**
- **Compare hospitals:** Willowmere vs Juniper side by side: coverage (three ways), most exposed system, first fix, what one failure stops. One line explains structural differences (e.g. cloud identity removes Active Directory steps; vendor-hosted systems move steps to the vendor).
- **One-page board summary** (printable, also saved as PDF). For any hospital:
  - our exposure (coverage range);
  - the one weak point;
  - the top 3 fixes with cost and hours;
  - what $X buys;
  - what happens if we do nothing;

  all labelled by HHS goal, dated, and marked "draft for internal review".
- **Set up a hospital:** a thin wizard (section 5).

**Trust features (from the user review):**
- Every headline number has a **"Why this number?"** expander: the chain of connections behind it, the rules that created them (from the compile report), and which answers were assumed vs real.
- For wizard-built hospitals, headline percentages are **rounded to whole numbers** or shown as ranges; Willowmere keeps its documented decimals.

**Lock the tool down:**
- Streamlit config `server.address = "localhost"`, so other computers on the network can't open it.
- The app refuses to start if Neo4j still has its default password.
- `profiles/private/` is gitignored.
- The setup page says plainly where the profile file is and that it is sensitive.

**Label safety.** `capture.py` runs every chapter × every registered hospital × two window sizes, with zero overlaps and zero outside requests.

---

## 5. The wizard (thin version)
One page, pre-filled from a template ("Community hospital, on-site EHR" = Willowmere-like, or "Rural critical access hospital, hosted EHR, outside IT company" = Juniper-like). Sections are expanders. Every question has **"don't know"** and a **"where to find this"** hint, for example: "your IT company's management console", "the cyber insurance application", "your EHR contract".

1. **About you:** name, state, type, beds, staff, workstations, servers, sites, departments.
2. **Main systems:** EHR product and who hosts it; lab/pharmacy/imaging part of the EHR or separate; patient portal.
3. **Infrastructure:** sign-in (on-site AD / cloud only / both), email, firewall/VPN brand, servers, backups (offsite? locked?), phones, **internet lines (1 or 2)**.
4. **Who can connect in from outside (new):** for each of IT company, EHR vendor, imaging vendor, pharmacy vendor, biomed: yes/no, tool, MFA yes/no/don't know. Also: does the IT company use a management tool for all its clients?
5. **Defenses:** 12 plain questions mapped to the 23 controls, worded like the HHS goals and the common cyber insurance questions, so answers can be reused.
6. **Budget:** cash per year, your own hours, your IT company's hours and rate.

**Build** writes `profile.yaml`, runs the builder (target under 60 s), shows the health check, and registers the hospital.

---

## 6. Safety gates

| Gate | Rule |
|---|---|
| **G0 Backup** | Commit everything; `git tag willowmere-demo-v1`; work on branch `multi-hospital`; keep `outputs/story_final/` as the fallback demo. |
| **G1a Plumbing (exact, blocking)** | The new builder loads the **existing `data/hospital/` CSVs** into a scratch database `hospital-g1test`. Every number must equal today's: 2,370 / 30,349 (including both snapshot nodes); 69.5 / 55.8 / 38.5%; 13 systems / 10 departments; AD 0.80; 38.5 → 51.7% with $26k; the KEV path counts. All 79 smoke-test checks pass against it. Then drop `hospital-g1test`. **If G1a isn't green by 3 PM Wednesday:** hand-write Juniper's CSVs and skip the compiler. |
| **G1b Rule fidelity (measured, not forced)** | Compile `profiles/willowmere/profile.yaml` with **rules only, no overrides**, and diff against the hand-built CSVs by key: dependency edges, PROTECTS/GAP_ON sets, system→department pairs, cost totals per control. Report recall and precision (e.g. "rules recover 36 of 41 hand-built dependencies and add 3"). This is a finding for the talk. Overrides for Juniper are capped at about 10, each with a reason. |
| **G2 Chapter parity** | With the generalized code, Willowmere's chapters match the S6 screenshots. The route finder picks the Fortinet route; the hub is the login system. |
| **G3 Juniper sanity** | Juniper's results differ for reasons we can trace (hosted EHR, cloud identity, outside access without MFA, single internet line). About 5 headline numbers are re-computed by **independent Cypher** in `Validation.ipynb` section F (not by calling the functions being checked). Each hospital has a golden-number file a person approves once. Smoke tests = invariant checks for every hospital + golden numbers. |
| **G4 Isolation** | `neo4j` stays at 1,842 / 21,838; `check_isolation.py` passes for every hospital database; the graded notebook is unchanged (git diff empty). |
| **G5 Honesty** | Hospitals are fictional (check the names against CMS Hospital General Information); costs are ranges; unknowns are always shown; "none found" never reads as "safe". |

---

## 7. Three-day schedule

| Day | Build (in this order) | Cut line |
|---|---|---|
| **Wed Dec 9 · Foundation** | G0 → decisions D1–D7 written in this file → explicit database parameter + guards everywhere → builder from explicit CSVs → **G1a** → libraries (small) → compiler → Juniper profile → build `hospital-juniper` → G1b diff report → health check | 3 PM: if G1a fails, hand-write Juniper's CSVs instead of compiling |
| **Thu Dec 10 · App** | Switcher + cache keys + G2 smoke → chapter 6 → chapter 7 (ranges, verify-first, split hours) → chapter 3 (route finder, outside-access doors) → chapter 1 (ring) → **compare page** → "Why this number?" expanders → label checks | 6 PM: chapters 2 and 8 for Juniper fall back to "same as Willowmere" with a note |
| **Fri Dec 11 · Trust + setup** | **Board summary page** → invariant smoke tests + golden numbers → Validation section F → lock-down (localhost, password check) → thin wizard → docs (README "Set up a hospital", PROJECT_CONTEXT, FINDINGS_SUMMARY portability findings) → recordings of both hospitals | **8 PM freeze.** Merge to main and tag `multi-hospital-v1` only if all gates pass; otherwise demo from the branch, falling back to `willowmere-demo-v1` |
| **Sat Dec 12** | **Graded notebook only** (validation wording fixes, final run, submit) | |
| Mon Dec 14 | Slides and rehearsal | |

**Cut order if behind** (first to go first):
1. Wizard UI. Show `profile.yaml` + compile report instead, and say "one 80-line file", not "15 minutes".
2. Chapters 2 and 8 for Juniper.
3. "Why this number?" on everything except chapters 6 and 7.
4. Board summary as a PDF (keep it on screen).

**Never cut:**
- G1a and G4;
- database/cache-key correctness;
- the switcher;
- chapters 1, 3, 6, 7 for Juniper;
- the compare page;
- Saturday for the notebook.

**Roadmap, not this week:**
- third hospital;
- full product library;
- personal lines in chapters 4–5;
- outside-IT-company multi-hospital mode;
- importing counts from IT management tools;
- insurance questionnaire mapping;
- installer.

---

## 8. What we say in the talk
- **Problem:** small hospitals have one IT person, outside vendors connecting in, and ransomware gangs that target them.
- **What it does:** one graph joins what hackers do, what's being exploited right now, and how *this* hospital is built. It tells the hospital, in plain words, where an attack would travel, what one failure stops, and what to fix first with the hours it really has.
- **Portability:** flip the switcher on chapters 6 and 7, then show the compare page and the one-page board summary. Use the G1b number: "our rules rebuilt 36 of 41 of Willowmere's hand-made connections automatically."
- **Honest limits** (below), then the roadmap.

## 9. Known limits (say them)
- Default dependencies come from rules. A real hospital should review them; the compile report lists every one.
- CISA matching is only as good as the product library and ignores versions, so every match means "potential exposure if unpatched". Unmatched products are flagged, not ignored.
- The tool doesn't prove an organization is safe. "None found" means none found with these answers.
- Templates are modeled on public data, not a real hospital's network. The threat side is the same healthcare profile for every hospital.
- Long term, someone must own and update the product library (e.g. a state hospital association or rural health network), and the Neo4j license must be checked before a real pilot.
- Legal: a dated coverage document should go to the hospital's counsel before anyone circulates it.

## 10. What changed from v1, and why
| Change | From |
|---|---|
| Willowmere stays hand-built in `hospital`; G1 split into G1a (exact plumbing) and G1b (measured rule fidelity) | Engineer: forcing exact reproduction through overrides is circular |
| Database names with dashes; explicit database everywhere; guards; no `--reset`; drop-and-recreate | Engineer: underscores rejected, environment and constant hazards, stale MERGE rows |
| Cache keys by hospital; shared ATT&CK algorithms; projection names | Engineer: biggest risk is silently showing the wrong hospital |
| Unknown / vendor-hosted / provenance decisions up front | Engineer: these touch every status comparison |
| Library cut to ~8 new products, with human-reviewed KEV rules | Engineer: about 275 matching decisions otherwise |
| Outside access parties + MFA, IT company's management tool, internet lines, split hours | User: that's the real rural picture |
| "Why this number?", rounding, "none found ≠ safe" wording | User: trust and liability |
| One-page board summary | User + CEO/CFO: what they'd actually use |
| Lock down: localhost, password, sensitive-file warning; license note | User: security of the tool itself |
| Compare before wizard; thin wizard; no third hospital; Friday 8 PM freeze | Engineer: ~40% over capacity |
