"""Hospital health check and hospital-dependent validation (docs/MULTI_HOSPITAL_PLAN.md 3.4), shared by
src/hospital/health_check.py, the app's health panel and notebooks/Validation.ipynb section F.

Read-only: every query here only MATCHes.

"None found" never reads as "safe": each check says what it looked for, and an empty result is worded as
"none found with these answers and our product library".
"""
import itertools

import numpy as np
import pandas as pd

from . import exposure
from . import hospital as hq
from . import planner as pl
from . import profile, registry

EXACT_LIMIT = 20    # plan: compare the planner with the exact best only when there are at most 20 candidate defenses

CHECKS_Q = {
    "Products with no known-exploited flaw matched": """
        MATCH (p:Product) WHERE NOT EXISTS { (:Vulnerability)-[:AFFECTS]->(p) }
        RETURN p.id + ' ' + p.name AS item ORDER BY item""",
    "Systems no department uses (directly or through systems that need them)": """
        MATCH (s:System) WHERE NOT EXISTS { (s)<-[:DEPENDS_ON*0..]-(:System)-[:SUPPORTS]->(:ClinicalService) }
          AND coalesce(s.system_type, '') <> 'outside_access'
        RETURN s.id + ' ' + s.name AS item ORDER BY item""",
    "Departments with no system": """
        MATCH (c:ClinicalService) WHERE NOT EXISTS { (:System)-[:SUPPORTS]->(c) }
        RETURN c.id + ' ' + c.name AS item ORDER BY item""",
    "Unknown answers (defense status not known on a system)": """
        MATCH (c:Control)-[g:GAP_ON {answer: 'unknown'}]->(s:System)
        RETURN c.id + ' ' + c.name + ': ' + s.name AS item ORDER BY item""",
    "Dependency loops (recovery traps)": """
        MATCH (a:System)-[:DEPENDS_ON]->(b:System)-[:DEPENDS_ON]->(a) WHERE a.id < b.id
        RETURN a.name + ' <-> ' + b.name AS item ORDER BY item""",
    "Single internet line": """
        MATCH (s:System {system_type: 'internet'})
        RETURN s.name + ': ' + toString(COUNT { (s)<-[:DEPENDS_ON]-() }) + ' systems need it directly' AS item""",
    "Outside access without MFA": """
        MATCH (s:System {system_type: 'outside_access'}) WHERE s.mfa <> 'yes'
        RETURN s.name + ' (MFA: ' + s.mfa + ')' AS item ORDER BY item""",
}
ASSUMED_Q = """
MATCH (n) WHERE n:Hospital OR n:ClinicalService OR n:System OR n:Product OR n:Vendor OR n:Control
RETURN n.source_type AS source_type, count(*) AS n
"""


def graph_checks(driver, *, database):
    """{check name: list of findings}. An empty list means none found (not 'safe')."""
    out = {name: hq.run(driver, database, q).get("item", pd.Series(dtype=str)).tolist() for name, q in CHECKS_Q.items()}
    st = hq.run(driver, database, ASSUMED_Q).set_index("source_type")["n"]
    out["Share of assumed hospital facts"] = [f"{100 * st.get('assumed', 0) / st.sum():.0f}% assumed, "
                                              f"{100 * st.get('real', 0) / st.sum():.0f}% real "
                                              f"({int(st.sum())} hospital-layer nodes)"]
    return out


# ---------------------------------------------------------------- hospital-dependent validation
def ranking_stability(driver, *, database, n_random=1000):
    """The exposure ranking (systems and departments) under n_random random weightings of the five factors:
    for each, the share of weightings that keep it in the top 3."""
    profile_ids = hq.profile_techniques(driver, database=database)
    pairs, table = hq.technique_pairs(driver, profile_ids, database=database), hq.systems(driver, database=database)
    deps, reach = hq.dependencies(driver, database=database), hq.service_reach(driver, database=database)
    sys_f, svc_f = hq.build_factors(pairs, hq.kev_sets(hq.likely_kev(driver, database=database)), table, deps, reach)
    _, _, sys_top3 = exposure.sensitivity(sys_f[exposure.FACTORS], n_random=n_random)
    _, _, svc_top3 = exposure.sensitivity(svc_f[exposure.FACTORS], n_random=n_random)
    return {"systems": exposure.score(sys_f), "services": exposure.score(svc_f[exposure.FACTORS]),
            "systems_top3_share": sys_top3, "services_top3_share": svc_top3}


def plan_inputs(driver, *, database, case="likely"):
    """The planner model, this hospital's costs and budget (as the app and the snapshot use them)."""
    from . import costs as cost_data
    prof = sorted(hq.profile_techniques(driver, database=database))
    pairs = hq.technique_pairs(driver, prof, database=database)
    model = pl.build_model(driver, prof, profile.SEED_IDS, pairs, hq.service_reach(driver, database=database),
                           database=database)
    folder = registry.data_dir(database)
    controls = hq.run(driver, database, "MATCH (c:Control) RETURN c.id AS control_id, c.name AS name, c.status AS status")
    table = cost_data.control_table(cost_data.components(folder / "control_costs.csv"), controls)
    return model, pl.scenario_costs(table, case), pl.hospital_budget(folder)


def exact_best(model, costs, budget):
    """The best set of defenses for the budget, by trying every subset of the candidates that add coverage
    (same rules as budget_plan: unknown answers are verified, not bought; extra hours cost the outside rate).
    Returns None when there are more than EXACT_LIMIT candidates."""
    buyable = costs.drop(index=[c for c in budget["verify_first"] if c in costs.index])
    cand = [c for c in buyable.index if c in model.cover and (model.cover[c] & ~model.baseline).any()]
    if len(cand) > EXACT_LIMIT:
        return None
    hours_limit = budget["hours"] - budget["verify_hours"]
    rate = budget["msp_rate"]
    # group the risk pairs by which candidates would cover them (few distinct groups), so each subset is cheap
    open_pairs = ~model.baseline
    sig = np.stack([model.cover[c][open_pairs] for c in cand], axis=1) if cand else np.zeros((0, 0), bool)
    atoms, inverse = np.unique(sig, axis=0, return_inverse=True)
    w = np.bincount(inverse.ravel(), weights=model.weight[open_pairs], minlength=len(atoms))
    cash, hours = buyable.loc[cand, "cash"].to_numpy(), buyable.loc[cand, "hours"].to_numpy()
    best, best_set = -1.0, ()
    for k in range(len(cand) + 1):
        for combo in itertools.combinations(range(len(cand)), k):
            idx = list(combo)
            extra = max(0.0, hours[idx].sum() - hours_limit)
            if extra > 0 and not rate:
                continue
            if cash[idx].sum() + extra * (rate or 0) > budget["cash"] + 1e-9:
                continue
            gain = w[atoms[:, idx].any(axis=1)].sum() if idx else 0.0
            if gain > best + 1e-12:
                best, best_set = gain, tuple(cand[i] for i in idx)
    total = model.weight.sum()
    base = model.weight[model.baseline].sum()
    return {"candidates": cand, "best_set": list(best_set), "risk_covered": round(100 * (base + best) / total, 2)}


def planner_vs_exact(driver, *, database):
    model, costs, budget = plan_inputs(driver, database=database)
    plan = pl.budget_plan(model, costs, budget, fill_goals=False)
    exact = exact_best(model, costs, budget)
    covered = model.covered_after(list(plan["funded"]["control"]))
    greedy = round(float(100 * model.weight[covered].sum() / model.weight.sum()), 2)   # same rounding as exact_best
    if exact is None:
        return {"status": "skipped", "note": f"more than {EXACT_LIMIT} candidate defenses", "greedy": greedy}
    return {"status": "PASS" if exact["risk_covered"] - greedy < 0.01 else "FAIL",
            "greedy_set": list(plan["funded"]["control"]), "greedy": greedy, **exact,
            "gap_pp": round(exact["risk_covered"] - greedy, 2)}
