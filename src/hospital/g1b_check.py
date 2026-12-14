"""Gate G1b (docs/MULTI_HOSPITAL_PLAN.md 6): how much of Willowmere's hand-built layer do the library rules recover?

    ~/capstone-venv/bin/python src/hospital/g1b_check.py

Compiles profiles/willowmere/profile.yaml with rules only (no overrides) into a scratch folder and compares it,
by key, with the hand-built CSVs in data/hospital/: dependency edges, PROTECTS and GAP_ON sets, system ->
department pairs, products per system and first-year cost per control. Recall = share of hand-built items the
rules recover; precision = share of rule-made items that are in the hand-built layer. Not a test: rules were written from Willowmere's data,
so a full match is expected and is not a finding. Writes outputs/g1b_report.md. Reads files only (no database).

Caveat (say it in the talk): the library's tags, scopes and department links were first written by reading
Willowmere, so recall here shows the rules *encode* the hand choices; it does not prove they generalize.
"""
import sys
import tempfile
from pathlib import Path

import pandas as pd

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from hospital.compile_profile import Compiler  # noqa: E402
from queries import costs  # noqa: E402

HAND = PROJECT / "data" / "hospital"


def split(x):
    return [s for s in str(x if isinstance(x, str) else "").split(";") if s]


def keysets(folder):
    f = lambda n: pd.read_csv(Path(folder) / n, dtype=str).fillna("")
    c = f("controls.csv")
    protects = {(r.control_id, s) for r in c.itertuples() for s in split(r.protects_system_ids) + split(r.scope_added_system_ids)}
    gaps = {(r.control_id, s) for r in c.itertuples() for s in split(r.gap_system_ids)}
    table = costs.control_table(costs.components(Path(folder) / "control_costs.csv")).set_index("control_id")
    return {
        "dependency edges": set(map(tuple, f("dependencies.csv")[["system_id", "depends_on_system_id"]].values)),
        "PROTECTS (defense in place on a system)": protects,
        "GAP_ON (defense missing on a system)": gaps,
        "system -> department": set(map(tuple, f("system_services.csv")[["system_id", "service_id"]].values)),
        "system -> product": set(map(tuple, f("system_products.csv")[["system_id", "product_id"]].values)),
        "systems": set(f("systems.csv")["system_id"]),
        "control status": set(map(tuple, c[["control_id", "status"]].values)),
        "first-year cost per control (likely)": {(i, int(v)) for i, v in table["total_first_year_likely"].items()},
    }


def md_table(df):
    """A Markdown table without the optional tabulate package."""
    head = "| " + " | ".join(df.columns) + " |\n|" + "---|" * len(df.columns)
    return head + "".join("\n| " + " | ".join(str(v) for v in row) + " |" for row in df.itertuples(index=False))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        Compiler(PROJECT / "profiles" / "willowmere", rules_only=True).write(tmp)
        got = keysets(tmp)
    want = keysets(HAND)
    rows = []
    for k in want:
        hit = len(want[k] & got[k])
        rows.append({"what": k, "hand_built": len(want[k]), "rules_made": len(got[k]), "recovered": hit,
                     "recall": f"{hit / len(want[k]):.0%}" if want[k] else "-",
                     "precision": f"{hit / len(got[k]):.0%}" if got[k] else "-",
                     "missed": sorted(want[k] - got[k])[:6], "extra": sorted(got[k] - want[k])[:6]})
    df = pd.DataFrame(rows)
    dep = df.iloc[0]
    sentence = (f"Compiled from the profile with rules only, the library recovers {dep.recovered} of Willowmere's "
                f"{dep.hand_built} hand-built dependencies and adds {dep.rules_made - dep.recovered}; across all "
                f"{df['hand_built'].sum()} hand-built items it recovers {df['recovered'].sum()} "
                f"(recall {df['recovered'].sum() / df['hand_built'].sum():.0%}, precision "
                f"{df['recovered'].sum() / df['rules_made'].sum():.0%}).")
    md = ["# Gate G1b: rule consistency on Willowmere", "",
          "**Not a test: rules were written from Willowmere's data.** The numbers below are not a finding.", "",
          sentence, "",
          "Caveat: the library's tags, defense scopes and department links were written by reading Willowmere, so "
          "this shows the rules encode the hand choices; it does not show they generalize to other hospitals.", "",
          md_table(df.drop(columns=["missed", "extra"])), "", "## Differences (first 6 each)", ""]
    for r in df.itertuples():
        if r.missed or r.extra:
            md += [f"- **{r.what}**: missed {r.missed}; extra {r.extra}"]
    (PROJECT / "outputs" / "g1b_report.md").write_text("\n".join(md) + "\n")
    print(df.drop(columns=["missed", "extra"]).to_string(index=False))
    print("\n" + sentence)
    for r in df.itertuples():
        if r.missed or r.extra:
            print(f"  {r.what}: missed {r.missed}; extra {r.extra}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
