"""Control costs (step 4.2): per-control totals from data/hospital/control_costs.csv.

One source of truth for the cost table script (src/hospital/cost_table.py), controls.csv's cost columns
and the budget planner (app screen 5).

control_costs.csv has one row per cost component: low / likely / high unit price x quantity, a source type
and source, and a confidence:
    high   = public price list or government source
    medium = published survey, or a government source used as a proxy (e.g. GSA contract ceiling rates
             standing in for what a hospital would pay)
    low    = vendor blog / vendor-affiliated estimate, or our assumption
A control's cost confidence is the lowest confidence among the cash components that carry its likely cost
(when the likely cash is $0: among the components that make it $0, ignoring options priced only in the high case). Staff hours are always our assumption.

Staff time in dollars. Hourly wage = BLS median pay, May 2024 (Occupational Outlook Handbook):
- security work: Information Security Analysts, $124,910 a year = $60.05 an hour;
- IT work: Network and Computer Systems Administrators, $96,800 a year = $46.54 an hour.
Loaded with benefits: BLS Employer Costs for Employee Compensation, December 2025 (released March 2026):
wages are 70.1% of private-industry compensation, so loaded rate = wage / 0.701. National medians.
"""
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
COSTS_CSV = PROJECT / "data" / "hospital" / "control_costs.csv"
CASES = ["low", "likely", "high"]
WAGE = {"security": 60.05, "it": 46.54}        # BLS OOH median hourly pay, May 2024
WAGE_SHARE = 0.701                               # BLS ECEC Dec 2025: wages / total compensation, private industry
RATE = {role: round(w / WAGE_SHARE, 2) for role, w in WAGE.items()}   # loaded $/hour
WAGE_SOURCES = [
    "https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm",
    "https://www.bls.gov/ooh/computer-and-information-technology/network-and-computer-systems-administrators.htm",
    "https://www.bls.gov/news.release/archives/ecec_03202026.pdf",
]
CONFIDENCE = {"price list": "high", "government": "high", "published survey": "medium",
              "published estimate": "low", "assumed": "low"}
_RANK = {"low": 0, "medium": 1, "high": 2}


def components(path=COSTS_CSV):
    c = pd.read_csv(path)
    bad = set(c["source_type"]) - set(CONFIDENCE)
    assert not bad, f"unknown source types in {path.name}: {bad}"
    assert (c["confidence"] == c["source_type"].map(CONFIDENCE)).all(), "confidence must follow the source type"
    for k in CASES:
        c[k] = c[f"unit_{k}"] * c[f"qty_{k}"]
    c["is_hours"] = c["unit"] == "staff hours"
    return c


def _confidence(cash):
    carrying = cash[cash["likely"] > 0]
    # when the likely cash is $0, judge the components that make it $0 (ignore options priced only in the high case)
    pool = carrying if not carrying.empty else cash[~((cash["likely"] == 0) & (cash["high"] > 0))]
    return min(pool["confidence"], key=_RANK.get) if not pool.empty else "low"


def control_table(comp, controls=None):
    """One row per control: cash (one-time, yearly), staff hours and their dollar value, first-year totals,
    confidence and the source types behind it, for low / likely / high."""
    rows = []
    for cid, g in comp.groupby("control_id", sort=True):
        cash, hours = g[~g["is_hours"]], g[g["is_hours"]]
        row = {"control_id": cid}
        for k in CASES:
            one, ann = cash["timing"] == "one_time", cash["timing"] == "annual"
            row[f"cash_onetime_{k}"] = cash.loc[one, k].sum()
            row[f"cash_annual_{k}"] = cash.loc[ann, k].sum()
            row[f"hours_onetime_{k}"] = hours.loc[hours["timing"] == "one_time", k].sum()
            row[f"hours_annual_{k}"] = hours.loc[hours["timing"] == "annual", k].sum()
            usd = hours[k] * hours["role"].map(RATE)
            row[f"staff_onetime_usd_{k}"] = usd[hours["timing"] == "one_time"].sum()
            row[f"staff_annual_usd_{k}"] = usd[hours["timing"] == "annual"].sum()
            row[f"cash_first_year_{k}"] = row[f"cash_onetime_{k}"] + row[f"cash_annual_{k}"]
            row[f"hours_first_year_{k}"] = row[f"hours_onetime_{k}"] + row[f"hours_annual_{k}"]
            row[f"total_first_year_{k}"] = (row[f"cash_first_year_{k}"] + row[f"staff_onetime_usd_{k}"]
                                           + row[f"staff_annual_usd_{k}"])
        row["confidence"] = _confidence(cash)
        row["source_types"] = ", ".join(sorted(set(cash["source_type"])))
        row["sources"] = " ; ".join(dict.fromkeys(s for s in cash["source_ref"] if s != "our estimate"))
        row["free_options"] = "; ".join(cash.loc[cash["source_type"] == "government", "component"])
        rows.append(row)
    out = pd.DataFrame(rows)
    if controls is not None:
        meta = controls.set_index("control_id")[["name", "status"]]
        out = meta.join(out.set_index("control_id"), how="inner").reset_index()
    money = [col for col in out.columns if col.startswith(("cash_", "staff_", "total_"))]
    out[money] = out[money].round(0).astype(int)
    return out
