# Gate G1b: rule consistency on Willowmere

**Not a test: rules were written from Willowmere's data.** The numbers below are not a finding.

Compiled from the profile with rules only, the library recovers 41 of Willowmere's 41 hand-built dependencies and adds 0; across all 358 hand-built items it recovers 358 (recall 100%, precision 100%).

Caveat: the library's tags, defense scopes and department links were written by reading Willowmere, so this shows the rules encode the hand choices; it does not show they generalize to other hospitals.

| what | hand_built | rules_made | recovered | recall | precision |
|---|---|---|---|---|---|
| dependency edges | 41 | 41 | 41 | 100% | 100% |
| PROTECTS (defense in place on a system) | 103 | 103 | 103 | 100% | 100% |
| GAP_ON (defense missing on a system) | 114 | 114 | 114 | 100% | 100% |
| system -> department | 24 | 24 | 24 | 100% | 100% |
| system -> product | 23 | 23 | 23 | 100% | 100% |
| systems | 16 | 16 | 16 | 100% | 100% |
| control status | 23 | 23 | 23 | 100% | 100% |
| first-year cost per control (likely) | 14 | 14 | 14 | 100% | 100% |

## Differences (first 6 each)

