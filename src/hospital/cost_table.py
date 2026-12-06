"""Phase 4, step 4.2: cost table for every missing or partial control, and the cost columns of controls.csv.

    ~/capstone-venv/bin/python src/hospital/cost_table.py          # report only
    ~/capstone-venv/bin/python src/hospital/cost_table.py --write  # also fill the cost columns in controls.csv

Reads data/hospital/control_costs.csv (one row per cost component with low / likely / high, source type,
source and confidence; totals in src/queries/costs.py) and writes data/hospital/reports/step4_2_cost_table.csv.

With --write, controls.csv gets (cash only; staff time stays in control_costs.csv):
  cost_onetime_low/likely/high, cost_annual_low/likely/high   dollars
  staff_hours_per_year                                         likely yearly staff hours
  cost_confidence                                              high / medium / low (see src/queries/costs.py)
  cost_source_type, cost_source_ref                            source types behind the cash figures; the file
Re-run src/hospital/load_hospital.py afterwards to put the values on the Control nodes.
"""
import csv
import sys
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import costs  # noqa: E402

CONTROLS = PROJECT / "data" / "hospital" / "controls.csv"
OUT = PROJECT / "data" / "hospital" / "reports" / "step4_2_cost_table.csv"


def main(write=False):
    controls = pd.read_csv(CONTROLS, dtype=str, keep_default_na=False)
    comp = costs.components()
    need = set(controls.loc[controls["status"] != "implemented", "control_id"])
    have = set(comp["control_id"])
    assert need == have, f"cost rows missing for {sorted(need - have)}, or extra for {sorted(have - need)}"
    table = costs.control_table(comp, controls)
    OUT.parent.mkdir(exist_ok=True)
    table.to_csv(OUT, index=False)

    if write:
        t = table.set_index("control_id")
        for k in costs.CASES:
            controls[f"cost_onetime_{k}"] = controls["control_id"].map(t[f"cash_onetime_{k}"]).map(_num)
            controls[f"cost_annual_{k}"] = controls["control_id"].map(t[f"cash_annual_{k}"]).map(_num)
        controls["staff_hours_per_year"] = controls["control_id"].map(t["hours_annual_likely"]).map(_num)
        controls["cost_confidence"] = controls["control_id"].map(t["confidence"]).fillna("")
        controls["cost_source_type"] = controls["control_id"].map(t["source_types"]).fillna("")
        controls["cost_source_ref"] = controls["control_id"].map(
            lambda c: "data/hospital/control_costs.csv (components and sources); docs/COST_RESEARCH.md" if c in t.index else "")
        controls.to_csv(CONTROLS, index=False, quoting=csv.QUOTE_MINIMAL)
        print(f"Filled the cost columns of {len(t)} controls in {CONTROLS.relative_to(PROJECT)}")

    pd.set_option("display.width", 250)
    print(f"Loaded staff rates: security ${costs.RATE['security']}/h, IT ${costs.RATE['it']}/h")
    cols = ["control_id", "status", "confidence"] + [f"cash_first_year_{k}" for k in costs.CASES] \
        + [f"hours_first_year_{k}" for k in costs.CASES] + ["total_first_year_likely"]
    print(table[cols].to_string(index=False))
    tot = table[[f"total_first_year_{k}" for k in costs.CASES] + [f"cash_first_year_{k}" for k in costs.CASES]].sum()
    print("\nAll controls, first year:", {k: f"${v:,.0f}" for k, v in tot.items()})
    print(f"Wrote {OUT.relative_to(PROJECT)}")
    return 0


def _num(v):
    """Whole dollars/hours as text ('' when the control has no cost row, i.e. it is implemented)."""
    return "" if pd.isna(v) else str(int(round(v)))


if __name__ == "__main__":
    sys.exit(main(write="--write" in sys.argv))
