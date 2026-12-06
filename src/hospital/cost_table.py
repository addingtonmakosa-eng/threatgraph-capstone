"""Phase 4, step 4.2: cost table for every missing or partial control (for review before the budget planner).

    ~/capstone-venv/bin/python src/hospital/cost_table.py

Reads data/hospital/control_costs.csv (one row per cost component, each with low / likely / high, a source
type and a source) and writes data/hospital/reports/step4_2_cost_table.csv: one row per control with
- cash: one-time and yearly, low / likely / high;
- staff: hours (one-time and yearly) and their value in dollars, from BLS wages (below);
- the mix of source types behind the numbers.
Nothing is written to the graph or to controls.csv yet: that waits for review.

Staff time in dollars. Hourly wage = BLS median pay, May 2024 (Occupational Outlook Handbook):
- security work: Information Security Analysts, $124,910 a year = $60.05 an hour;
- IT work: Network and Computer Systems Administrators, $96,800 a year = $46.54 an hour.
Loaded with benefits: BLS Employer Costs for Employee Compensation, December 2025 (released March 2026):
wages are 70.1% of private-industry compensation, so loaded rate = wage / 0.701.
These are national medians, not hospital-specific pay.
"""
import sys
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
COSTS = PROJECT / "data" / "hospital" / "control_costs.csv"
CONTROLS = PROJECT / "data" / "hospital" / "controls.csv"
OUT = PROJECT / "data" / "hospital" / "reports" / "step4_2_cost_table.csv"

WAGE = {"security": 60.05, "it": 46.54}        # BLS OOH median hourly pay, May 2024
WAGE_SHARE = 0.701                               # BLS ECEC Dec 2025: wages / total compensation, private industry
RATE = {role: round(w / WAGE_SHARE, 2) for role, w in WAGE.items()}   # loaded $/hour
WAGE_SOURCES = [
    "https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm",
    "https://www.bls.gov/ooh/computer-and-information-technology/network-and-computer-systems-administrators.htm",
    "https://www.bls.gov/news.release/archives/ecec_03202026.pdf",
]
CASES = ["low", "likely", "high"]


def control_table(components, controls):
    c = components.copy()
    for k in CASES:
        c[k] = c[f"unit_{k}"] * c[f"qty_{k}"]
    is_hours = c["unit"] == "staff hours"
    rows = []
    for cid, g in c.groupby("control_id", sort=True):
        row = {"control_id": cid}
        for k in CASES:
            cash, hours = g[~is_hours[g.index]], g[is_hours[g.index]]
            row[f"cash_onetime_{k}"] = cash.loc[cash["timing"] == "one_time", k].sum()
            row[f"cash_annual_{k}"] = cash.loc[cash["timing"] == "annual", k].sum()
            row[f"hours_onetime_{k}"] = hours.loc[hours["timing"] == "one_time", k].sum()
            row[f"hours_annual_{k}"] = hours.loc[hours["timing"] == "annual", k].sum()
            staff = hours.assign(usd=hours[k] * hours["role"].map(RATE))
            row[f"staff_onetime_usd_{k}"] = staff.loc[staff["timing"] == "one_time", "usd"].sum()
            row[f"staff_annual_usd_{k}"] = staff.loc[staff["timing"] == "annual", "usd"].sum()
            row[f"total_first_year_{k}"] = (row[f"cash_onetime_{k}"] + row[f"cash_annual_{k}"]
                                           + row[f"staff_onetime_usd_{k}"] + row[f"staff_annual_usd_{k}"])
        cash_rows = g[~is_hours[g.index]]
        row["source_types"] = ", ".join(sorted(set(cash_rows["source_type"])))
        row["free_options"] = "; ".join(g.loc[(g["source_type"] == "government") |
                                              ((g["unit_low"] == 0) & (g["unit_likely"] == 0) & ~is_hours[g.index]),
                                              "component"])
        rows.append(row)
    out = pd.DataFrame(rows)
    meta = controls.set_index("control_id")[["name", "status", "status_rationale"]]
    out = meta.join(out.set_index("control_id"), how="inner").reset_index()
    money = [col for col in out.columns if col.startswith(("cash_", "staff_", "total_"))]
    out[money] = out[money].round(0).astype(int)
    return out


def main():
    components = pd.read_csv(COSTS)
    controls = pd.read_csv(CONTROLS)
    need = set(controls.loc[controls["status"] != "implemented", "control_id"])
    have = set(components["control_id"])
    assert need == have, f"cost rows missing for {need - have}, or extra for {have - need}"
    assert set(components["source_type"]) <= {"price list", "government", "published estimate", "assumed"}
    table = control_table(components, controls)
    OUT.parent.mkdir(exist_ok=True)
    table.to_csv(OUT, index=False)

    pd.set_option("display.width", 250)
    print(f"Loaded staff rates: security ${RATE['security']}/h, IT ${RATE['it']}/h")
    show = table[["control_id", "status"] + [f"cash_onetime_{k}" for k in CASES] + [f"cash_annual_{k}" for k in CASES]
                 + [f"hours_annual_likely", "total_first_year_likely"]]
    print(show.to_string(index=False))
    tot = table[[f"total_first_year_{k}" for k in CASES]].sum()
    print("\nAll 13 controls, first year (cash + staff time):", {k: f"${v:,.0f}" for k, v in tot.items()})
    print(f"Wrote {OUT.relative_to(PROJECT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
