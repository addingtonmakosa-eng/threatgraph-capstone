# CLAUDE.md: ThreatGraph

Instructions for Claude Code working in this project.

## Read first
1. `docs/PROJECT_CONTEXT.md`: what the project is, the decisions so far, data facts and progress.
2. `docs/ARCHITECTURE.md`: the layers, graph model and build phases.

Follow the phase order in `ARCHITECTURE.md`. Finish and verify one phase before starting the next, so the project is always presentable.

## About the user
- Addington is a DAV student. He's comfortable with SQL, but new to web apps (no React or TypeScript background).
- Explain what you're doing in **plain language**, and explain new concepts simply.
- Prefer simple, readable Python over clever code. Comment the *why*, not the obvious.

## Project layout
```
data/raw/            MITRE ATT&CK STIX bundle (enterprise-attack.json, v20.1)
data/processed/      ETL output: node CSVs, rels.csv, summary.json
src/etl.py           STIX → node and relationship CSVs (drops revoked and deprecated objects)
src/load_neo4j.py    CSVs → Neo4j, with uniqueness constraints and count validation
notebooks/           ThreatGraph_Analysis.ipynb (the graded deliverable)
outputs/figures/     charts (eda1–eda9 exist)
docs/                proposal, PROJECT_CONTEXT.md, ARCHITECTURE.md
```
Planned additions (create when the phase needs them):
```
data/hospital/       hospital layer CSVs (systems, services, controls, requirements…)
data/external/       KEV, CISA advisories, CTID mappings, CMS, HHS breach data
src/hospital/        hospital-layer ETL and loader
src/queries/         reusable Cypher/GDS functions used by both the notebook and the app
src/alerts/          feed polling and alert matching
app/                 Streamlit app (Executive view + Security workspace)
```

## Running things
```bash
~/capstone-venv/bin/python src/etl.py data/raw/enterprise-attack.json data/processed
~/capstone-venv/bin/python src/load_neo4j.py data/processed   # reads Neo4j login from .env
```
- Neo4j runs at `bolt://localhost:7687` with the GDS plugin. The login (NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD) lives in the project `.env` file, which `load_neo4j.py` reads and `.gitignore` excludes. Reuse that `.env` loading in new code. Never print, hard-code or commit the password.
- If the venv path or Neo4j setup differs on this machine, ask; don't guess.

## Rules for this project
- **Don't break what works.** `etl.py` and `load_neo4j.py` already produce validated counts (1,842 nodes and 21,838 relationships). Extend them; don't rewrite them. Re-check the counts after any change.
- **Loads must be idempotent.** Use `MERGE` and uniqueness constraints, so re-running a loader never duplicates data.
- **Provenance on hospital data.** Every hospital-layer node carries `source_type` (`real` | `assumed` | `simulated`) and `source_ref` (a URL or document name).
- **The hospital stays anonymized.** Never name a real hospital. Never scan, probe or look up security details (IPs, exposed services, products) of a real organization. Use only public, openly licensed data.
- **Record versions.** For every external dataset, store its version or download date (as `summary.json` already does for ATT&CK).
- **One source of truth for queries.** Put Cypher and GDS logic in `src/queries/`, so the notebook and the app call the same functions.
- **Mappings lag ATT&CK.** CTID mappings target ATT&CK 14.1 / 15.1, while we use v20.1. Join on technique ID, and report how many IDs don't match; never silently drop them.
- **The notebook is graded.** Follow the rubric in `PROJECT_CONTEXT.md` (Cypher shown with output; Markdown explanation and commentary; GDS projection, stream mode, then write or mutate, plus theory). Keep it runnable top to bottom.

## After finishing a piece of work
- Update the **Progress** and **Results** sections of `docs/PROJECT_CONTEXT.md`.
- Summarize what changed in plain language, plus how to run or see it.
