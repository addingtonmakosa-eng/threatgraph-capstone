# ThreatGraph: How we validated

*Notebook: `notebooks/Validation.ipynb` (runs top to bottom in about 40 s). Table: `outputs/validation_summary.csv`. Run Dec 13, 2026 on ATT&CK v20.1, Neo4j / GDS 2026.10.2; section F added for the second hospital.*

**Approach.** Each check states the claim, the method, and a threshold fixed *before* the result was seen (one exception, marked: check 14). Nothing was tuned afterwards. The notebook uses the graded notebook's exact GDS settings. Our queries run in Neo4j **read transactions**, so the database would refuse a write. A before/after fingerprint (counts plus the stored PageRank, PPR and Louvain values) shows the databases unchanged (`neo4j` and `hospital`; `hospital-juniper` in section F).

**Result: 9 PASS · 5 FAIL · 1 PENDING (manual).** Checks 1–12: 8 / 3 / 1. Section F (Juniper Ridge): 1 PASS, 2 FAIL.

| # | What we tested | How | Threshold | Result | |
|---|---|---|---|---|---|
| 1 | Data integrity | IDs per label; `rels.csv` endpoints vs node CSVs; DB relationships vs `rels.csv` row by row | 0 problems, 1,842 / 21,838 | 0 duplicates, 0 missing IDs, 0 dangling, CSV = DB, all 9 patterns match, 1,842 / 21,838 | **PASS** |
| 2 | ETL vs MITRE's website | 15 random relationships (seed 42) with their attack.mitre.org pages | 15 / 15 confirmed by a person | `outputs/validation_spotcheck.csv` ready to fill in | **PENDING** |
| 3 | Jaccard is what we say | Plain Cypher set math \|A∩B\| / \|A∪B\| vs GDS | equal to 3 decimals | 22 pairs, max difference 0.0 (Sidewinder–Confucius 0.342) | **PASS** |
| 4 | Ransomware cluster vs parameters | degreeCutoff 5/10/15 × topK 5/10/20 | each of Akira, INC, Play, Medusa keeps ≥ 2 of the other 3 in its top-K, all 9 settings | holds at topK 10 and 20; at **topK 5** Play and Medusa keep only 1 | **FAIL** |
| 5 | Louvain stability | 20 runs at concurrency 4, 20 Leiden runs; adjusted Rand index (ARI) vs baseline | mean ARI ≥ 0.80 (Louvain), ≥ 0.60 (Leiden) | Louvain 1.000 (identical every run); Leiden 0.874, always 4 communities; the 4 ransomware groups always together | **PASS** |
| 6 | Modularity beats chance | 100 degree-preserving rewirings (`networkx double_edge_swap`) + Louvain | z ≥ 3 | real 0.411 (networkx agrees: 0.411) vs random 0.216 ± 0.006 (max 0.229): **z = 35** | **PASS** |
| 7 | Why PageRank stops at 3 iterations | cycle test and longest path on the exported projection | acyclic; iterations ≤ longest path + 1 | acyclic, longest path 2 (Group → Software → Technique), 3 iterations | **PASS** |
| 8 | GDS PageRank = our formula | numpy re-implementation, d = 0.85, no dangling redistribution, PPR restarts on the 19 seeds | max diff < 1e-6, Spearman ≥ 0.999 | max diff 1e-14 (PR) / 3e-17 (PPR), Spearman 1.000, same top 10 | **PASS** |
| 9 | PPR headline is robust | damping 0.75 / 0.85 / 0.95; leave each of the 19 seeds out | T1486, T1490, T1489 stay top 10 in all 22 runs; ≥ 7/10 overlap | T1486 always #1, T1490 #3–4; **T1489 falls to #11 without Akira _v2**; overlap ≥ 8 | **FAIL** |
| 10 | PPR matches the real world | precision@20 vs the 111 techniques in 8 CISA #StopRansomware advisories | PPR above global PageRank and group count | PPR **0.80** vs 0.60 and 0.60 (random 0.16) | **PASS** |
| 11 | Greedy top-3 defenses | brute force over all 13,244 sets of 3 of 44 mitigations | greedy = optimum | greedy 124 (42.5%), **optimum 125 (42.8%)** | **FAIL** |
| 12 | Budget planner | all 2^14 subsets under $250k and 1,000 h (likely costs) | gap < 0.01 pp | greedy = optimum (C08, C17, C20, C22: 49.0% risk, 51.7% on system); also optimal at all 12 budget/hour combinations tried (the grid includes $250k / 1,000 h) | **PASS** |

### F. A second hospital (multi-hospital gate G3; Juniper Ridge, `hospital-juniper`)
Thresholds written in the notebook before the checks ran. Read-only; `hospital-juniper`'s fingerprint is equal before and after.

| # | What we tested | How | Threshold | Result | |
|---|---|---|---|---|---|
| 13 | Juniper's headlines come from the data | five numbers recomputed a different way: departments needing the most-needed system (pandas), the weak-point ripple (networkx walk), the newest matching flaw (pandas sort), the route hop by hop (separate Cypher), verify-first list and plan cash | every number identical to the story app | **7 of 7 identical** (route CVE-2024-53704 / T1078 → Emergency, 3 defenses in place on its step; ripple of the internet line 16 systems / 9 departments; newest flaw CVE-2026-19868; verify first C08, C10, C17) | **PASS** |
| 14 | "Most exposed" is stable for Juniper | 1,000 random weightings of the five exposure factors (seed 0) | top system and top department each in the top 3 in ≥ 80% | Pharmacy (department) **100%**; virtual servers (system) **70%** | **FAIL** |
| 15 | Juniper's budget plan | every subset of the candidate defenses ($60k, 150 own + 100 IT-company hours, extra hours at the GSA rate; unknowns verified, not bought) | gap < 0.01 pp | greedy C22, C20, C03 = 40.82% risk; **optimum C16, C20, C22 = 41.05%**; gap 0.23 pp | **FAIL** |

Not independently checked: Juniper's coverage percentages use the same platform and vendor rules as Willowmere's.

## What the failures mean (and what we change in how we say things)
- **Check 4 (similarity cluster).** The cluster holds at the graded setting (topK 10) and at 20. At topK 5, Play's and Medusa's other nearest neighbours lie outside the four (Medusa's nearest is BlackByte, as 5.1 already says). The degreeCutoff changes nothing. *Say:* "near neighbours, and always in the same Louvain community" (check 5), not "each other's closest matches".
- **Check 9 (PPR).** Encrypting files (#1) and deleting backups (#3–4) are robust to damping and to every seed. **Service Stop's #4 depends on one strain** (Akira _v2: #11 without it; #7 without INC Ransomware). Akira enters the seeds three times (S1129, S1194, G1024), which gives its techniques extra weight. *Say:* "#4 stop services" is sensitive to the seed list.
- **Check 11 (greedy top 3).** Greedy is near-optimal, not optimal: 124 vs 125 techniques (99.2% of the best). The best trio is **Privileged Account Management + Network Intrusion Prevention + Audit**, which leaves out User Account Management, greedy's first pick. Greedy is also 2 short at k = 2, and optimal at k = 1, 4 and 5. *Say:* 42.5% is greedy's coverage; the true optimum is 42.8%. The recommendation (Privileged Account Management in every top 3) stands.

- **Check 13, changed Dec 14 (stated openly).** The route's step changed from T1083 to T1078 (a documented route override). The re-run then showed two flaws in the check itself: the app side of the route row was typed in (0 defenses, true for the old step) instead of read from the app, and the independent count counted a defense once per matching mitigation (C09 twice). Now the app side is read live and the count is distinct: 3 = 3.
- **Check 14 (Juniper exposure).** The most exposed *department* (Pharmacy) is robust; the most exposed *system* is not (virtual servers 70%; we have not established why). *Say:* the Juniper story names the department; the Compare page shows the system with its 70%. Not a blind threshold: the build's health check had shown 70% before it was written.
- **Check 15 (Juniper planner).** With cash as the limit and extra hours bought from the IT company, one-at-a-time picking is 0.23 points short of the best set (it buys MFA, C03, where the optimum buys vulnerability remediation, C16). Willowmere's plan was exact (check 12), where staff hours, not cash, were the binding limit; whether that difference is the cause is not tested. *Say:* "a quick rule, close to the best"; Juniper's chapter 7 prints the gap.

## Caveats on the passes
- **Check 10:** PPR beats the generic rankings, but a simple count of **how many of the 19 seeds use a technique** does as well (0.79 at @20; 0.67 vs 0.60 at @50). The gain comes from the healthcare focus, not from the random walk itself. Also, ATT&CK's strain entries cite some of the same advisories, so the benchmark is mostly, not fully, independent.
- **Check 5:** `concurrency 4` never changed the result, so non-determinism was allowed but did not occur. Leiden, a different algorithm, is the stronger test.
- **Check 2** is a human task: open each link and fill in `confirmed`. The website shows the current ATT&CK release, so a v20.1 difference is a version change, not an ETL error.
