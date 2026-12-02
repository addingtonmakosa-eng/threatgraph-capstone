# Hospital layer data (Phase 2)

The anonymized hospital **NJ-CH-250**. Loaded into the Neo4j database `hospital` (never the default `neo4j`) by:

```bash
~/capstone-venv/bin/python src/hospital/load_hospital.py            # idempotent (MERGE)
~/capstone-venv/bin/python src/hospital/load_hospital.py --reset    # delete the hospital layer first (ATT&CK is never touched)
```

## Files
| File | Becomes | Notes |
|---|---|---|
| `hospital.csv` | `(:Hospital)` | `real_fields` (type, ownership, emergency services) come from CMS Hospital General Information, the most common NJ acute-care profile; see `real_fields_source_ref` and `cms_evidence` (`data/external/cms/`). `assumed_fields` (state, beds, staff) are assumptions. The node's overall `source_type` stays `assumed` because it mixes both. |
| `services.csv` | `(:ClinicalService)`, `(Hospital)-[:PROVIDES]->(ClinicalService)` | `criticality` 1–5 is assumed (used for Phase 4 risk weighting). `evidence` cites the case study where it applies. |
| `systems.csv` | `(:System)` | `internet_facing` true/false. |
| `system_services.csv` | `(System)-[:SUPPORTS]->(ClinicalService)` | All links are `assumed` (our hospital is fictional). `evidence_type` says whether a case-study report backs the link; the report is in `source_ref`. |
| `dependencies.csv` | `(System)-[:DEPENDS_ON]->(System)` | One-line `justification` each. Contains a deliberate cycle: AD ↔ virtualization (domain controllers are VMs; vCenter logs in through AD). |
| `vendors.csv` | `(:Vendor)` | |
| `products.csv` | `(:Product)`, `(Product)-[:MADE_BY]->(Vendor)` | Chosen in step 2.2, **before** KEV was loaded. `rationale` gives a public source or says "assumed typical choice". `platforms` uses ATT&CK platform names (for `APPLIES_TO` in step 2.4). |
| `system_products.csv` | `(System)-[:RUNS]->(Product)` | |
| `controls.csv` | `(:Control)`, `PROTECTS`, `GAP_ON`, `ALIGNS_WITH` | See the rules below. Cost columns are empty until Phase 4. |

## Provenance
Every hospital-layer node and relationship has `source_type` (`real` | `assumed` | `simulated`) and `source_ref`. Control → Mitigation links (`ALIGNS_WITH`) are always `assumed`: they are our judgment of which ATT&CK mitigation a control represents.

## Rules for controls (agreed Dec 2, 2026)
- **Status** is `implemented`, `partial` or `missing` (maturity per `docs/PHASE2_PLAN.md`, decision 2).
- **Partial controls are modelled by scope, not by a fraction.** Each control lists the systems where it is actually in place (`protects_system_ids` → `PROTECTS`) and the systems where it should apply but is not in place (`gap_system_ids` → `GAP_ON`). Examples: EDR is in place on workstations only; MFA is on email, VPN and the portal, not on admin consoles.
- Consistency rules (the loader checks them):
  - `implemented`: at least one `PROTECTS`, no `GAP_ON`.
  - `partial`: at least one `PROTECTS` **and** at least one `GAP_ON`.
  - `missing`: no `PROTECTS`, at least one `GAP_ON` (the scope it would cover once funded).
- A goal's status is derived from its controls: *met* if all are implemented, *missing* if all are missing, otherwise *partial*.

## Coverage definitions (used in step 2.6)
A technique is **covered on a system** when a control that `PROTECTS` that system `ALIGNS_WITH` a mitigation that `MITIGATES` the technique.
- **Strict:** only `implemented` controls count. A partial control counts as *not covered* anywhere.
- **Lenient:** `implemented` and `partial` controls count, but only on the systems they `PROTECT` (never on their `GAP_ON` systems).

Coverage is a prioritization aid, not a guarantee of protection (same caveat as Phase 1).
