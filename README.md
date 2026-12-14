# ThreatGraph: Mapping Hacker Playbooks with Neo4j and Graph Data Science

DAV-6500 Capstone, Fall 2026. Team: Addington Makosa, Nicolette Mtisi.

## Folders
- `data/raw/`: MITRE ATT&CK Enterprise STIX 2.1 bundle (`enterprise-attack.json`, v20.1, downloaded 2026-11-30)
- `data/processed/`: ETL output (node CSVs, `rels.csv`, `summary.json`)
- `src/etl.py`: parses STIX into nodes and relationships, dropping revoked and deprecated objects
- `src/load_neo4j.py`: loads the CSVs into Neo4j, creates uniqueness constraints and validates the counts
- `notebooks/`: analysis notebook (EDA, deeper Cypher, GDS)
- `data/hospital/`, `data/external/`: the fictional hospital NJ-CH-250 and the public data it is checked against
- `src/hospital/`: hospital-layer loaders; `src/queries/`: queries shared by the notebooks and the app
- `story/`: the presentation app, ThreatGraph as an 8-chapter visual story about Willowmere Community Hospital (`docs/STORY_APP_PLAN.md`)
- `app/`: the full analyst tool (Security officer and Executive views; git tag `full-version-app`)
- `docs/`: proposal, plans, findings (`FINDINGS_SUMMARY.md`), demo script
- `profiles/`: one folder per compiled hospital (`profile.yaml` → `compiled/`), `registry.yaml` (the sidebar's list);
  `profiles/private/` (wizard output, never committed). `data/library/`: the shared rules the compiler uses

## Run
```bash
~/capstone-venv/bin/python src/etl.py data/raw/enterprise-attack.json data/processed
~/capstone-venv/bin/python src/load_neo4j.py data/processed      # reads the Neo4j login from .env
~/capstone-venv/bin/streamlit run story/Home.py                  # the presentation app (after the setup below)
~/capstone-venv/bin/streamlit run app/Home.py                    # the full analyst tool
~/capstone-venv/bin/python story/smoke_test.py                   # story app checks for Willowmere (no browser)
~/capstone-venv/bin/python story/smoke_any.py                    # invariant checks for every other hospital
```

## Set up a hospital
Willowmere (database `hospital`) is hand-built and is never rebuilt. Every other hospital is **compiled** from one
answer file and gets its own database `hospital-<slug>`; the story app's sidebar switches between them.
All hospitals are fictional: check a new name against the CMS Hospital General Information list first.

**In the app:** *More → Set up a hospital*. Pick a template, answer the questions ("don't know" is always allowed),
tick the CMS name check, press **Build** (about 15 s). It writes `profiles/private/<slug>/profile.yaml` (sensitive,
never committed), builds the database, registers it and shows the health check.

**From the command line** (what the wizard runs):
```bash
~/capstone-venv/bin/python src/hospital/compile_profile.py profiles/juniper                     # profile → CSVs + compile_report.md
~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-juniper --profile profiles/juniper
~/capstone-venv/bin/python src/hospital/check_isolation.py                                     # after every build
~/capstone-venv/bin/python story/smoke_any.py --database hospital-juniper                       # invariant checks
~/capstone-venv/bin/python src/queries/golden.py --database hospital-juniper                    # propose golden numbers
~/capstone-venv/bin/python src/queries/board.py --database hospital-juniper                     # board summary PDF
~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-juniper --drop    # remove it again
```
Reports land in `outputs/builds/<database>/` (build log, `health.md`, board summary). A person reads the proposed
`outputs/golden/<database>.json` once and fills in `approved_by`; from then on `smoke_any.py` fails if a number moves.
The builder refuses `hospital` and `neo4j`; the apps refuse Neo4j's default password and only listen on localhost.

## Setup on a new laptop

**Teammate quick start:** accept the GitHub invite → steps 1–3 (Neo4j Desktop with GDS and a `hospital`
database, the code and packages, your own `.env` with your own Neo4j password) → steps 4–6 (load the data) →
step 7 (checks) → step 8 (`streamlit run story/Home.py`). The repository is private; never commit `.env`.

From an empty laptop to the working presentation app, in order. Takes about 30 minutes, most of it downloads. Every
script checks its own counts and prints `OK` or `BAD`; stop at the first `BAD`. Tested on Dec 5, 2026 from a
fresh copy of this repo, a new virtual environment and an empty Neo4j 2026.10.2 Enterprise server with GDS:
every count matched and the smoke test passed.

**1. Neo4j Desktop and GDS**
1. Install [Neo4j Desktop](https://neo4j.com/download/) (free).
2. Create a local instance named `threatgraph`, version **2026.10.x**, and choose a password. Keep the password
   to yourself: it goes only into `.env` (step 3), never into code, chat or git.
3. In the instance's **Plugins** panel, install **Graph Data Science**, then start the instance.
4. Open the query window, switch to the `system` database and create the second database:
   ```cypher
   CREATE DATABASE hospital IF NOT EXISTS WAIT
   ```
   Then `SHOW DATABASES` should list `neo4j`, `hospital` and `system`, all `online`. (Desktop instances are
   Enterprise developer editions, so they allow more than one database.)

**2. Code and Python packages**
```bash
git clone https://github.com/addingtonmakosa-eng/threatgraph-capstone.git ThreatGraph && cd ThreatGraph
python3 -m venv ~/capstone-venv                       # tested with Python 3.15
~/capstone-venv/bin/pip install -r requirements.txt
```
All commands below run from the `ThreatGraph` folder. The repository includes every input file (the ATT&CK
bundle, CISA and CTID data, the hospital CSVs), so nothing has to be downloaded. `git clone` asks you to sign in
to GitHub the first time (or install the GitHub CLI and run `gh auth login` first).

On Windows, create the environment with `py -m venv %USERPROFILE%\capstone-venv` and replace
`~/capstone-venv/bin/python` (and `.../bin/pip`, `.../bin/streamlit`) in every command below with
`%USERPROFILE%\capstone-venv\Scripts\python` (`pip`, `streamlit`). Set `NEO4J_DATABASE` in step 5 with
`set NEO4J_DATABASE=hospital` on its own line first, and remove it afterwards with `set NEO4J_DATABASE=`.

**3. The `.env` file** (login for every script, notebook and the app; `.gitignore` keeps it out of git).
Create a file named `.env` in the `ThreatGraph` folder with these three lines, then replace the placeholder
with your own Neo4j password:
```
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=PUT_YOUR_PASSWORD_HERE
```
Don't add `NEO4J_DATABASE` to `.env`: no script reads it. Every hospital command names its database with `--database`.

**4. ATT&CK into the default database** (Phase 1, the graded notebook's graph)
```bash
~/capstone-venv/bin/python src/load_neo4j.py data/processed
```
Expect `All counts match.` (1,842 nodes, 21,838 relationships). The ETL output in `data/processed/` is in git.
To rebuild it from the STIX file first: `~/capstone-venv/bin/python src/etl.py data/raw/enterprise-attack.json data/processed`
(only the `source_file` path in `summary.json` changes).

**5. ATT&CK into the `hospital` database** (the same graph, which the hospital layer builds on)
```bash
~/capstone-venv/bin/python src/load_neo4j.py data/processed --database hospital
```

**6. The hospital layer, in this order** (each script needs `--database`; they use MERGE, so re-running one is safe)
```bash
~/capstone-venv/bin/python src/hospital/load_hospital.py --database hospital      # hospital, services, systems, products, controls
~/capstone-venv/bin/python src/hospital/load_requirements.py --database hospital  # HHS goals, HICP, NIST, CTID mappings
~/capstone-venv/bin/python src/hospital/load_kev.py --database hospital           # CISA KEV flaws in our products
~/capstone-venv/bin/python src/hospital/load_advisories.py --database hospital    # CISA #StopRansomware advisories
~/capstone-venv/bin/python src/hospital/snapshot.py --database hospital           # scorecard baseline
~/capstone-venv/bin/python src/hospital/snapshot.py --database hospital --plan    # scorecard "after the planned budget" bar
```
Any other hospital database (`hospital-<slug>`) is built in one command, which drops and recreates it first:
`~/capstone-venv/bin/python src/hospital/build_hospital.py --database hospital-<slug> --data <folder of CSVs>`.
All inputs are saved in `data/external/` and `data/hospital/`, so nothing is downloaded. Notices such as
"property key does not exist" on a first run are harmless.

**7. Check**
```bash
~/capstone-venv/bin/python src/hospital/check_isolation.py   # expect: hospital total 2,370 nodes, 30,349 relationships
~/capstone-venv/bin/python story/smoke_test.py               # story app: expect "All story checks passed." (79 OK lines)
~/capstone-venv/bin/python app/smoke_test.py                 # full analyst tool: every line starts with OK (27 lines)
```
Optional, in a real browser with the internet blocked (needs Google Chrome and
`~/capstone-venv/bin/pip install playwright`): start the story app
(step 8), then `~/capstone-venv/bin/python story/capture.py 8598 outputs/story_screens/latest`. It checks every
animation at two screen sizes (no overlapping or cut-off names, names inside dots fit, also while the animation
plays), takes screenshots and records each animation to `outputs/story_videos/`. Convert a recording to MP4
with `ffmpeg -i in.webm -c:v libx264 -pix_fmt yuv420p -crf 20 -movflags +faststart out.mp4`.

**8. Use it**
- Presentation (story) app: `~/capstone-venv/bin/streamlit run story/Home.py` (add
  `--server.port 8598` for the capture script), then open the address it prints. 8 chapters about Willowmere
  Community Hospital, fully offline (D3 is bundled in `story/vendor/`); only chapter 8's "Check for new
  warnings" button tries to go online, and without internet it says so and keeps the loaded data.
  Read-only: it never writes to the database.
- Full analyst tool: `~/capstone-venv/bin/streamlit run app/Home.py`. Also offline; only Threat watch's
  "check for new KEV entries" button goes online, and it falls back to the saved data.
- Notebooks: `~/capstone-venv/bin/jupyter lab`. `ThreatGraph_Analysis.ipynb` (graded) uses the default
  database; `Hospital_Layer.ipynb` uses `hospital`. Both run top to bottom.
- Demo click-path (story app, about 4 minutes, chapters 1 → 3 → 6 → 7 → 8): `docs/DEMO_SCRIPT.md`; backup
  screenshots and MP4s in demo order: `outputs/story_final/`.

Optional, only when the source data changes: `src/hospital/extract_hhs_cpg.py` rebuilds the HHS goal CSVs from
the saved HHS page; `src/hospital/cost_table.py --write` refills the cost columns of `controls.csv`.

## Graph (ATT&CK v20.1)
| Nodes | Count | Relationships | Count |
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
