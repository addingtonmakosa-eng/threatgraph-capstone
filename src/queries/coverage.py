"""Greedy mitigation coverage: which k mitigations together cover the most techniques?

Picking the k mitigations with the highest individual counts double-counts techniques
they share. Greedy selection instead picks, at each step, the mitigation that adds the
most techniques *not yet covered*. This is the standard approximation for the
maximum-coverage problem (guaranteed to reach at least ~63% of the best possible
coverage, and usually much closer), and it mirrors how a budget is actually spent:
one defense at a time, each chosen for what it adds.
"""
import pandas as pd


def greedy_cover(pairs, total_techniques, k=3):
    """Pick k mitigations greedily.

    pairs: DataFrame with columns mitigation_id, mitigation, technique_id
           (one row per mitigation-technique link inside the technique set of interest).
    total_techniques: size of the whole technique set, including techniques no
           mitigation covers, so percentages are of the full set.
    Returns one row per pick: step, id, mitigation, new_techniques, covered, pct_covered.
    """
    sets = (pairs.dropna(subset=["mitigation_id"])
                 .groupby(["mitigation_id", "mitigation"])["technique_id"].apply(set))
    covered, rows = set(), []
    for step in range(1, k + 1):
        # Gain = techniques this mitigation adds; ties broken by mitigation ID so results are reproducible.
        gains = sorted(((len(ts - covered), mid, name) for (mid, name), ts in sets.items()),
                       key=lambda g: (-g[0], g[1]))
        gain, mid, name = gains[0]
        if gain == 0:
            break  # nothing left that any mitigation can cover
        covered |= sets[(mid, name)]
        rows.append({"step": step, "id": mid, "mitigation": name, "new_techniques": gain,
                     "covered": len(covered),
                     "pct_covered": round(100 * len(covered) / total_techniques, 1)})
    return pd.DataFrame(rows)


def union_coverage(pairs, mitigation_ids):
    """Number of distinct techniques covered by a given set of mitigations."""
    return pairs.loc[pairs["mitigation_id"].isin(mitigation_ids), "technique_id"].nunique()
