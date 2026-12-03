"""Exposure score for hospital systems and clinical services (Phase 2, step 2.6).

Deliberately simple and transparent, so every rank can be explained on one slide:

1. Each factor stays visible as its own column.
2. Each factor is scaled to 0-1 by dividing by its largest value (the most exposed item gets 1).
3. The score is a weighted sum of the scaled factors (weights add up to 1).

Factors (the same five for systems and for services; the notebook defines how each is counted):
    uncovered_techniques  profile techniques that land here and that no implemented control covers
    likely_kev            known-exploited flaws (CISA KEV) in products here, likely applicable
    internet_facing       reachable from the internet (systems: 0/1; services: how many such systems they need)
    dependencies          systems: how many systems depend on it; services: how many systems they need
    criticality           how much patient care is at stake (1-5, assumed)

The first three describe how likely an attack is to succeed; the last two describe how much harm it does.
Weights lean slightly towards likelihood (0.60 vs 0.40). `sensitivity()` checks that the top ranks do
not hinge on these particular numbers.
"""
import numpy as np
import pandas as pd

FACTORS = ["uncovered_techniques", "likely_kev", "internet_facing", "dependencies", "criticality"]

WEIGHTS = {
    "uncovered_techniques": 0.25,  # the gap after our controls: the core of the question
    "likely_kev": 0.20,            # concrete, known-exploited ways in
    "internet_facing": 0.15,       # a yes/no flag; lower weight because it already separates sharply
    "dependencies": 0.20,          # how far a hit spreads
    "criticality": 0.20,           # what it means for patients
}


def score(factors, weights=WEIGHTS):
    """Add scaled factors, each factor's contribution, the total score and the rank (1 = most exposed).

    factors: DataFrame indexed by system or service, with one column per name in FACTORS.
    """
    out = factors.copy()
    total = sum(weights.values())
    out["score"] = 0.0
    for f in FACTORS:
        top = out[f].max()
        scaled = out[f] / top if top > 0 else out[f] * 0.0
        out[f"contrib_{f}"] = scaled * weights.get(f, 0) / total
        out["score"] += out[f"contrib_{f}"]
    out["score"] = out["score"].round(3)
    # Ties share the better rank; the order is still reproducible because the index breaks ties in sorting.
    out["rank"] = out["score"].rank(ascending=False, method="min").astype(int)
    return out.sort_values(["rank"], kind="stable")


def _ranks(factors, weights):
    return score(factors, weights)["rank"]


def _spearman(a, b):
    """Spearman rank correlation without SciPy: Pearson correlation of the ranks.

    Aligns b to a's index first, so two rankings sorted in different orders compare item by item.
    """
    b = b.reindex(a.index)
    return float(np.corrcoef(a.rank(), b.rank())[0, 1])


def sensitivity(factors, weights=WEIGHTS, top=3, n_random=1000, seed=0):
    """Re-rank under other weightings and report how stable the ranking is.

    Scenarios: equal weights; each factor dropped (the rest keep their relative weights);
    each factor's weight doubled. Plus `n_random` random weight sets (uniform over all
    weightings that add up to 1).

    Returns (ranks, summary, top_share):
      ranks     rank of every item in every scenario (columns = scenarios)
      summary   per scenario: its top items, overlap with the base top, Spearman vs base
      top_share per item: share of random weightings that put it in the top `top`
    """
    scenarios = {"base": dict(weights), "equal weights": {f: 1.0 for f in FACTORS}}
    for f in FACTORS:
        scenarios[f"drop {f}"] = {g: (0.0 if g == f else w) for g, w in weights.items()}
    for f in FACTORS:
        scenarios[f"double {f}"] = {g: (2 * w if g == f else w) for g, w in weights.items()}

    ranks = pd.DataFrame({name: _ranks(factors, w) for name, w in scenarios.items()})
    base = ranks["base"]
    base_top = set(base[base <= top].index)
    summary = pd.DataFrame([
        {"scenario": name,
         f"top_{top}": ", ".join(ranks[name].sort_values(kind="stable").index[:top]),
         f"overlap_with_base_top_{top}": len(base_top & set(ranks[name][ranks[name] <= top].index)),
         "spearman_vs_base": round(_spearman(base, ranks[name]), 2)}
        for name in ranks.columns])

    counts = pd.Series(_random_top_counts(factors, top, n_random, seed), index=factors.index)
    top_share = (100 * counts / n_random).round(1).sort_values(ascending=False).rename(f"pct_random_weights_in_top_{top}")
    return ranks, summary, top_share


def _random_top_counts(factors, top, n_random, seed):
    """For each item, how many of `n_random` random weightings put it in the top `top`.

    Same arithmetic as score(), in the same order, but for all weightings at once with numpy
    (about 50x faster than calling score() 1,000 times, which matters for the app).
    An item is in the top `top` when fewer than `top` items score strictly higher
    (the same as rank <= top with ties sharing the better rank).
    """
    rng = np.random.default_rng(seed)
    w = rng.dirichlet(np.ones(len(FACTORS)), size=n_random)          # one row per weighting
    total = sum(w[:, j] for j in range(len(FACTORS)))                  # added in the same order as score()
    acc = np.zeros((n_random, len(factors)))
    for j, f in enumerate(FACTORS):
        col = factors[f].to_numpy(dtype=float)
        top_value = col.max()
        scaled = col / top_value if top_value > 0 else col * 0.0
        acc += scaled[None, :] * w[:, [j]] / total[:, None]
    scores = np.round(acc, 3)
    higher = (scores[:, None, :] > scores[:, :, None]).sum(axis=2)    # [weighting, item]: items scoring higher
    return (higher < top).sum(axis=0)
