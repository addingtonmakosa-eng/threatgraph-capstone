"""Health check for one hospital database (docs/MULTI_HOSPITAL_PLAN.md 3.4). Read-only.

    ~/capstone-venv/bin/python src/hospital/health_check.py --database hospital-juniper

Lists: products with no known-exploited flaw matched, systems no department uses, departments with no system,
unknown answers, dependency loops, a single internet line, outside access without MFA, the share of assumed
facts; then the hospital-dependent validation: the exposure ranking under 1,000 random weightings, and the
budget planner against the exact best plan (when there are at most 20 candidate defenses). Prints the result and
writes it to outputs/builds/<database>/health.md. An empty list means "none found with these answers and our
product library", never "safe".
"""
import argparse
import logging
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from queries import checks, db  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--database", required=True, type=db.hospital_db)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    logging.getLogger("neo4j").setLevel(logging.ERROR)
    driver = db.connect()
    found = checks.graph_checks(driver, database=args.database)
    lines = [f"# Health check: {args.database}", "",
             "An empty list means none found with these answers and our product library; it never means safe.", ""]
    for name, items in found.items():
        lines += [f"## {name} ({len(items)})", ""] + ([f"- {x}" for x in items] or ["- none found"]) + [""]
    stab = checks.ranking_stability(driver, database=args.database)
    top_sys = stab["systems"].index[0]
    top_svc = stab["services"].index[0]
    lines += ["## Validation (this hospital)", "",
              f"- Exposure ranking under 1,000 random weightings: the most exposed system ({top_sys}) stays in the "
              f"top 3 under {stab['systems_top3_share'][top_sys]:.0f}% of them; the most exposed department ({top_svc}) "
              f"under {stab['services_top3_share'][top_svc]:.0f}%."]
    pe = checks.planner_vs_exact(driver, database=args.database)
    if pe["status"] == "skipped":
        lines.append(f"- Planner vs exact best: skipped ({pe['note']}).")
    else:
        lines.append(f"- Planner vs exact best ({len(pe['candidates'])} candidate defenses, all subsets tried): "
                     f"{pe['status']}: planner {pe['greedy_set']} covers {pe['greedy']:.2f}% of weighted risk; "
                     f"best {pe['best_set']} covers {pe['risk_covered']:.2f}% (gap {pe['gap_pp']:.2f} points).")
    driver.close()
    out = args.out or PROJECT / "outputs" / "builds" / args.database / "health.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"Written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
