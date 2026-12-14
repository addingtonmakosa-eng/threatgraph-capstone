"""Budget planner (app screen 5): which missing or partial controls to fund first, within a cash budget and a
limit on staff hours.

Risk model (docs/APP_PLAN.md, screen 5)
- Unit of risk: a (system, technique) pair where a healthcare-profile technique can run on the system (the
  same 2,849 pairs as the 38.5% on-the-system coverage).
- Weight of a pair = ppr_healthcare(technique) x criticality(system).
  ppr_healthcare = Personalized PageRank seeded on the 11 ransomware strains + 8 groups, with Phase 1's exact
  projection and settings (GDS stream on the `hospital` database; nothing written). criticality(system) = the
  highest criticality (1-5) of the clinical services that need the system, directly or through systems that
  depend on it; at least 1, so systems no service needs directly (the VPN, the backups) still count.
- Funding a control makes it fully implemented: it then covers a pair when it would protect the system
  (PROTECTS or GAP_ON today) and is aligned with a mitigation for the technique (the strict coverage rule).

Greedy selection (extends the Phase 1 greedy set cover in src/queries/coverage.py with costs): repeatedly fund
the control with the most newly covered risk per dollar (or per staff hour, see `rank`), as long as it fits
both the remaining cash and the remaining staff hours. By default both rules run and the plan covering more
weighted risk is kept: with two limits, no single greedy rule is safe, and even the better of the two is a
heuristic, not a guaranteed optimum. Optionally, cash left over buys contractor hours (GSA CALC+ rates). Only risk not yet covered counts. "Per dollar" uses the full first-year cost: cash plus
staff time valued at BLS rates (src/queries/costs.py). Otherwise a control costing $0 in cash but 560 staff
hours would always come first, although staff hours are the scarcer resource here. The two limits stay separate:
the cash budget counts cash only; the staff-hour limit counts hours. It stops when nothing that adds coverage
fits, and reports which limit bound.
Controls with no ATT&CK mitigation link (asset inventory, third-party processes, penetration testing,
tabletops, medical-device NAC) add no coverage in this model. Optionally, money and hours left over fund them
afterwards, cheapest first, for the HHS goals they implement.

Greedy is a heuristic, not a proven optimum; for 14 controls it is easy to explain, which matters more here.
"""
import numpy as np
import pandas as pd

from .db import hospital_db
from .gds import drop_graph, session_name
from .hospital import run

RANK_RULES = ["dollar", "hour"]
RANK_NAMES = {"dollar": "risk per dollar", "hour": "risk per staff hour"}

# Contractor hours (optional): GSA CALC+ ceiling rates for "information security analyst" labor categories,
# 646 records, downloaded 2026-12-05 (data/external/gsa_calc/summary.json). 25th percentile / median /
# 75th percentile for the low / likely / high cost cases. Confidence medium under the rule "government source
# used as a proxy = medium" (src/queries/costs.py): ceiling prices for federal buyers, standing in for what a
# hospital would pay a contractor or MSSP.
CONTRACTOR_RATE = {"low": 107.08, "likely": 131.23, "high": 160.19}
CONTRACTOR_CONFIDENCE = "medium"
CONTRACTOR_SOURCE = ("GSA CALC+ ceiling rates, information security analyst labor categories (646 records, "
                     "downloaded 2026-12-05)", "https://buy.gsa.gov/pricing/")

PPR_GRAPH = "planner_ppr"   # base name; each run projects tg_planner_ppr_<session> (gds.session_name)
PPR_PROJECTION = """
MATCH (a)-[:USES]->(b)
WHERE (a:Group OR a:Software) AND (b:Technique OR b:Software)
WITH gds.graph.project($name, a, b, {sourceNodeLabels: labels(a), targetNodeLabels: labels(b)}) AS p
RETURN p.nodeCount AS nodes, p.relationshipCount AS relationships
"""
PPR_STREAM = """
MATCH (seed) WHERE (seed:Software OR seed:Group) AND seed.id IN $seeds
WITH collect(seed) AS seeds
CALL gds.pageRank.stream($name, {dampingFactor: 0.85, maxIterations: 20, tolerance: 1e-7,
                                  concurrency: 1, sourceNodes: seeds})
YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS t, score WHERE t:Technique
RETURN t.id AS technique, score
"""
CONTROLS_Q = """
MATCH (c:Control)
RETURN c.id AS control, c.name AS name, c.status AS status,
       [(c)-[:PROTECTS|GAP_ON]->(s:System) | s.id] AS systems,
       [(c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t:Technique) | t.id] AS techniques,
       [(c)-[:IMPLEMENTS]->(g:Requirement) | g.id] AS goals
ORDER BY control
"""
GOAL_TECHNIQUES_Q = """
MATCH (g:Requirement {kind: 'HHS_CPG'})
OPTIONAL MATCH (g)-[:MAPS_TO]->(:Requirement {kind: 'NIST'})-[:PROTECTS_AGAINST]->(t:Technique)
WHERE t.id IN $techniques
RETURN g.id AS goal, collect(DISTINCT t.id) AS techniques
"""


def ppr_scores(driver, seeds, *, database):
    """Personalized PageRank on the healthcare profile (Phase 1 settings), streamed; the projection is dropped."""
    name = session_name(PPR_GRAPH)
    try:
        run(driver, database, PPR_PROJECTION, name=name)
        return run(driver, database, PPR_STREAM, name=name, seeds=seeds).set_index("technique")["score"]
    finally:
        drop_graph(driver, name, database_name=hospital_db(database))


def system_criticality(reach):
    """{system id: highest criticality of the services that need it (directly or via dependencies), at least 1}."""
    crit = {}
    for _, svc in reach.iterrows():
        for s in set(svc["direct"]) | set(svc["via_dependencies"]):
            crit[s] = max(crit.get(s, 1), int(svc["criticality"]))
    return crit


class Model:
    """Everything the planner needs that doesn't depend on the budget: pairs, weights, what each control covers."""

    def __init__(self, pairs, ppr, criticality, controls, goal_techniques, profile_ids):
        self.pairs = pairs.reset_index(drop=True)[["system", "technique", "strict"]].copy()
        self.pairs["ppr"] = self.pairs["technique"].map(ppr).fillna(0.0)
        self.pairs["criticality"] = self.pairs["system"].map(criticality).fillna(1).astype(int)
        self.weight = (self.pairs["ppr"] * self.pairs["criticality"]).to_numpy()
        self.baseline = self.pairs["strict"].to_numpy()
        self.controls = controls.set_index("control")
        self.profile = set(profile_ids)
        self.goal_techniques = goal_techniques
        key = self.pairs["system"] + "|" + self.pairs["technique"]
        self.cover = {}
        for cid, c in self.controls.iterrows():
            if c["status"] == "implemented":
                continue
            want = {f"{s}|{t}" for s in c["systems"] for t in set(c["techniques"])}
            self.cover[cid] = key.isin(want).to_numpy()

    # ---- the three coverage views for any set of implemented controls (scorecard "after the budget")
    def views(self, funded=()):
        implemented = set(self.controls.index[self.controls["status"] == "implemented"]) | set(funded)
        covered = self.covered_after(funded)
        mitigated = {t for cid in implemented for t in self.controls.at[cid, "techniques"]} & self.profile
        met = [g for g, ctl in self.goal_controls().items() if set(ctl) <= implemented]
        compliant = {t for g in met for t in self.goal_techniques.get(g, [])}
        n = len(self.profile)
        return {"coverage_compliance": round(100 * len(compliant) / n, 1),
                "coverage_mitigation": round(100 * len(mitigated) / n, 1),
                "coverage_on_system": round(float(100 * covered.mean()), 1),
                "risk_covered": round(float(100 * self.weight[covered].sum() / self.weight.sum()), 1)}

    def goal_controls(self):
        out = {}
        for cid, c in self.controls.iterrows():
            for g in c["goals"]:
                out.setdefault(g, []).append(cid)
        return out

    def covered_after(self, funded):
        covered = self.baseline.copy()
        for cid in funded:
            covered |= self.cover.get(cid, False)
        return covered

    # ---- greedy plan
    def gain(self, cid, covered):
        return self.weight[self.cover[cid] & ~covered].sum() if cid in self.cover else 0.0

    def plan(self, costs, cash_budget, hours_limit, fill_goals=True, rank="auto", contractor_rate=None):
        """Greedy plan for one cash budget and staff-hour limit.

        costs: DataFrame indexed by control with `cash`, `hours` and `value` (first year) for one cost case.
        rank: "dollar" = most new risk per dollar of first-year cost (cash + staff time valued);
              "hour"   = most new risk per staff hour (the scarce resource when hours bind);
              "auto"   = run both and keep the plan that covers more weighted risk (ties: per dollar).
        contractor_rate: $/hour. When set, cash left over buys contractor hours for work our own staff
              have no time for (a control fits if its cash plus the contractor hours it needs fit the cash).
        Returns funded controls (in funding order), deferred controls with the reason, the limit that bound
        (cash, staff hours, both, or none), the coverage views before and after, and the rule used."""
        if rank != "auto":
            return self._plan(costs, cash_budget, hours_limit, fill_goals, rank, contractor_rate)
        both = {r: self._plan(costs, cash_budget, hours_limit, fill_goals, r, contractor_rate)
                for r in RANK_RULES}
        key = lambda r: (both[r]["after"]["risk_covered"], both[r]["after"]["coverage_on_system"],
                         r == "dollar")
        best = max(RANK_RULES, key=key)
        out = both[best]
        out["rank_compare"] = {r: {"risk_covered": both[r]["after"]["risk_covered"],
                                   "coverage_on_system": both[r]["after"]["coverage_on_system"],
                                   "funded": list(both[r]["funded"]["control"]),
                                   "cash_used": both[r]["cash_used"]} for r in RANK_RULES}
        return out

    def _plan(self, costs, cash_budget, hours_limit, fill_goals, rank, contractor_rate):
        covered = self.baseline.copy()
        cash_left, hours_left = float(cash_budget), float(hours_limit)
        total = self.weight.sum()
        funded = []
        contractor_hours = 0.0

        def needs(cid):
            """(cash needed including contractor hours, own staff hours used, contractor hours) or None."""
            cash, hours = costs.at[cid, "cash"], costs.at[cid, "hours"]
            own = min(hours, hours_left)
            extra = hours - own
            if extra > 0 and not contractor_rate:
                return None
            need_cash = cash + extra * (contractor_rate or 0)
            return (need_cash, own, extra) if need_cash <= cash_left else None

        def score(cid, g):
            value, hours = costs.at[cid, "value"], costs.at[cid, "hours"]
            per_dollar = np.inf if value == 0 else g / value
            if rank == "hour":
                return (np.inf if hours == 0 else g / hours, per_dollar)
            return (per_dollar, g)

        todo = [c for c in costs.index if c in self.cover]
        while True:
            options = []
            for cid in todo:
                g = self.gain(cid, covered)
                if g > 0 and needs(cid) is not None:
                    options.append((score(cid, g), g, cid))
            if not options:
                break
            _, g, cid = max(options, key=lambda o: (o[0], o[2]))
            need_cash, own, extra = needs(cid)
            newly = self.cover[cid] & ~covered
            covered |= self.cover[cid]
            cash_left -= need_cash
            hours_left -= own
            contractor_hours += extra
            todo.remove(cid)
            funded.append({"control": cid, "why": "adds coverage", "cash": need_cash, "hours": own,
                           "contractor_hours": extra, "risk_gain": 100 * g / total, "pairs_gained": int(newly.sum())})

        # Which limit bound: what stops each control that would still add coverage
        def blocked_by(cid):
            cash, hours = costs.at[cid, "cash"], costs.at[cid, "hours"]
            if contractor_rate:   # hours can be bought, so only cash can run out
                return "cash"
            over_cash, over_hours = cash > cash_left, hours > hours_left
            return "both" if over_cash and over_hours else "cash" if over_cash else "staff hours"
        still = [c for c in todo if self.gain(c, covered) > 0]
        reasons = {c: blocked_by(c) for c in still}
        kinds = set(reasons.values())
        binding = ("none" if not kinds else kinds.pop() if len(kinds) == 1 else "both")

        if fill_goals:   # no coverage gain in this model: fund for the HHS goals, cheapest first
            done = {f["control"] for f in funded}
            rest = [c for c in costs.index if c not in done and c not in reasons]
            for cid in sorted(rest, key=lambda c: (costs.at[c, "value"], c)):
                n = needs(cid)
                if n is not None:
                    cash_left -= n[0]
                    hours_left -= n[1]
                    contractor_hours += n[2]
                    funded.append({"control": cid, "why": "HHS goal (adds no ATT&CK coverage)", "cash": n[0],
                                   "hours": n[1], "contractor_hours": n[2], "risk_gain": 0.0, "pairs_gained": 0})
        funded_df = pd.DataFrame(funded, columns=["control", "why", "cash", "hours", "contractor_hours",
                                                  "risk_gain", "pairs_gained"])
        funded_ids = set(funded_df["control"])
        deferred = []
        for cid in costs.index:
            if cid in funded_ids:
                continue
            if cid in reasons:
                why = {"cash": "not enough cash left", "staff hours": "not enough staff hours left",
                       "both": "not enough cash or staff hours left"}[reasons[cid]]
            elif cid in self.cover and self.cover[cid].any():
                why = "adds nothing once the funded controls are in place"
            else:
                why = "no ATT&CK coverage; HHS goal waits for cash/hours" if fill_goals else "adds no ATT&CK coverage"
            deferred.append({"control": cid, "why": why, "cash": costs.at[cid, "cash"],
                             "hours": costs.at[cid, "hours"],
                             "risk_gain": 100 * self.gain(cid, covered) / total})
        return {"funded": funded_df,
                "deferred": pd.DataFrame(deferred, columns=["control", "why", "cash", "hours", "risk_gain"]),
                "cash_used": float(cash_budget) - cash_left, "hours_used": float(hours_limit) - hours_left,
                "cash_left": cash_left, "hours_left": hours_left, "binding": binding, "rank": rank,
                "contractor_hours": contractor_hours,
                "contractor_cash": contractor_hours * (contractor_rate or 0),
                "after": self.views(funded_df["control"]), "before": self.views(())}

    def curve(self, costs, budgets, hours_limit, fill_goals=False, contractor_rate=None):
        """On-the-system coverage and risk covered for each cash budget (diminishing returns)."""
        rows = []
        for b in budgets:
            p = self.plan(costs, b, hours_limit, fill_goals=fill_goals, contractor_rate=contractor_rate)
            rows.append({"budget": b, **p["after"], "controls": len(p["funded"]), "rank": p["rank"]})
        return pd.DataFrame(rows)


def build_model(driver, profile_ids, seeds, pairs, reach, *, database):
    controls = run(driver, database, CONTROLS_Q)
    gt = run(driver, database, GOAL_TECHNIQUES_Q, techniques=sorted(profile_ids)).set_index("goal")["techniques"].to_dict()
    return Model(pairs, ppr_scores(driver, seeds, database=database), system_criticality(reach), controls, gt, profile_ids)


def scenario_costs(table, case, edits=None):
    """First-year cash, staff hours and full value (cash + staff time in dollars) per control, for one cost case.

    `edits`: a frame indexed by control with `cash` and/or `hours` that replace the researched figures (the
    planner's editable table). Staff time is valued at the control's own mix of security and IT rates."""
    hours = table[f"hours_first_year_{case}"].astype(float)
    staff_usd = (table[f"staff_onetime_usd_{case}"] + table[f"staff_annual_usd_{case}"]).astype(float)
    c = pd.DataFrame({"cash": table[f"cash_first_year_{case}"].astype(float).to_numpy(), "hours": hours.to_numpy(),
                      "rate": (staff_usd / hours.where(hours > 0)).fillna(0).to_numpy()},
                     index=pd.Index(table["control_id"], name="control"))
    if edits is not None:
        c.update(edits[[col for col in ("cash", "hours") if col in edits.columns]].astype(float))
    c["value"] = c["cash"] + c["hours"] * c["rate"]
    return c[["cash", "hours", "value"]]


# ---------------------------------------------------------------- the planned state for the scorecard
def save_plan(driver, plan, cash_budget, hours_limit, case, edited=False, taken_on=None, *, database):
    """Store the plan as (:Snapshot {id: 'planned'}) for the scorecard's "after the planned budget" bar.
    Hospital-layer write only (MERGE, so saving again replaces the previous plan)."""
    import json
    from datetime import date, datetime, timezone
    a = plan["after"]
    funded = list(plan["funded"]["control"])
    label = (f"After the planned budget: ${cash_budget / 1000:,.0f}k cash and {hours_limit:,.0f} staff hours, "
             f"{case} costs{' (edited)' if edited else ''}")
    run(driver, database, "CREATE CONSTRAINT snapshot_id IF NOT EXISTS FOR (s:Snapshot) REQUIRE s.id IS UNIQUE")
    run(driver, database, """
        MERGE (s:Snapshot {id: 'planned'})
        SET s.kind = 'plan', s.label = $label, s.date = date($date), s.taken_at = $taken_at,
            s.coverage_compliance = $a.coverage_compliance, s.coverage_mitigation = $a.coverage_mitigation,
            s.coverage_on_system = $a.coverage_on_system, s.risk_covered = $a.risk_covered,
            s.budget_cash = $cash, s.staff_hours_limit = $hours, s.cost_case = $case, s.costs_edited = $edited,
            s.cash_used = $cash_used, s.hours_used = $hours_used, s.binding_limit = $binding,
            s.funded_controls = $funded,
            s.source_type = 'simulated',
            s.source_ref = 'budget planner plan (src/queries/planner.py) on the assumed control costs'
        """, label=label, date=(taken_on or date.today()).isoformat(),
        taken_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ"), a=a, cash=float(cash_budget),
        hours=float(hours_limit), case=case, edited=bool(edited), cash_used=float(plan["cash_used"]),
        hours_used=float(plan["hours_used"]), binding=plan["binding"], funded=json.dumps(funded))
    return label


# ---------------------------------------------------------------- context: what an attack cost a real system
ASCENSION = {
    "headline": "$1.8 billion",
    "text": ("Ascension, a large US health system, reported a **$1.8 billion operating loss** for its fiscal year "
             "ended June 30, 2024, \"including the cyber impact\" of the May 2024 ransomware attack, which hit "
             "May and June. For the ten months to April 30, before the attack, it reported a loss from recurring "
             "operations of $79 million (its own measure). The total also includes $402 million of one-time, "
             "non-cash write-downs and non-recurring losses."),
    "caveat": ("Not a like-for-like comparison: Ascension is many times our size, and not all of the loss is "
               "the attack. It shows the order of magnitude a hospital ransomware attack can reach."),
    "sources": [("Ascension: Q4 FY24 financial results (Sep 2024)",
                 "https://about.ascension.org/news/2024/09/ascension-releases-q4-fy24-financial-results"),
                ("Healthcare Dive: Ascension cyberattack hurts 2024 earnings",
                 "https://www.healthcaredive.com/news/ascension-cyberattack-hurts-2024-earnings/727470/")],
}


# ---------------------------------------------------------------- each hospital's own budget (multi-hospital plan)
WILLOWMERE_BUDGET = {"cash": 250_000.0, "own_hours": 1_000.0, "msp_hours": 0.0, "msp_rate": None,
                     "verify_first": [], "verify_hours_each": 0}


def hospital_budget(data_dir):
    """The default budget for one hospital. Willowmere (hand-built, no budget.json): $250k cash and 1,000 staff
    hours. A compiled hospital: its profile's cash, its own staff hours, the hours included in its outside IT
    company's contract, that company's rate for extra hours, and its "verify first" defenses (unknown answers).
    `hours` = own hours + the outside company's included hours (both are already paid for)."""
    import json
    from pathlib import Path
    f = Path(data_dir) / "budget.json"
    if not f.exists():
        b = dict(WILLOWMERE_BUDGET)
    else:
        raw = json.loads(f.read_text())
        b = {"cash": raw["cash_per_year"], "own_hours": raw["own_hours_per_year"], "msp_hours": raw["msp_hours_per_year"],
             "msp_rate": raw["msp_rate"], "verify_first": raw["verify_first"], "verify_hours_each": raw["verify_hours_each"]}
    b["hours"] = b["own_hours"] + b["msp_hours"]
    b["verify_hours"] = len(b["verify_first"]) * b["verify_hours_each"]
    return b


def budget_plan(model, costs, budget, **kw):
    """The planner's plan for one hospital's budget (plan D3 and section 4, chapter 7):
    - defenses whose answer is "unknown" are not bought: each gets a "verify first" action (no cash, a few own
      staff hours, taken off the top);
    - extra hours beyond own + included outside-IT hours are bought from the outside IT company at its rate
      (the planner's contractor option); for Willowmere there is no rate, so hours are a hard limit as before.
    For Willowmere (no unknowns, no outside company) this is exactly model.plan(costs, 250_000, 1_000)."""
    buyable = costs.drop(index=[c for c in budget["verify_first"] if c in costs.index])
    plan = model.plan(buyable, budget["cash"], budget["hours"] - budget["verify_hours"],
                      contractor_rate=budget["msp_rate"], **kw)
    plan["verify_first"] = list(budget["verify_first"])
    plan["verify_hours"] = budget["verify_hours"]
    # hours split: own staff first, then the outside company's included hours, then bought hours
    used = plan["hours_used"] + budget["verify_hours"]
    plan["own_hours_used"] = min(used, budget["own_hours"])
    plan["msp_included_hours_used"] = max(0.0, used - budget["own_hours"])
    plan["msp_bought_hours"] = plan["contractor_hours"]
    return plan
