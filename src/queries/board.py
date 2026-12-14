"""Board summary: one page for a hospital's board, from that hospital's own database (always named explicitly).

Used by the story app's "Board summary" page and, for a PDF, from the command line:
    ~/capstone-venv/bin/python src/queries/board.py --database hospital-juniper
writes outputs/builds/<database>/board_summary.pdf.

Wording rules (multi-hospital plan section 4): plain language, no codes; "none found" never reads as "safe";
every number says whether it is measured, assumed or simulated.
"""
import argparse
import logging
import datetime as dt
import sys
import textwrap
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from queries import db, registry  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import story as story_q  # noqa: E402

PROJECT = Path(__file__).resolve().parents[2]
logging.getLogger("neo4j").setLevel(logging.ERROR)   # hide notices such as "relationship type does not exist"


def _money(x):
    return f"${x / 1000:,.0f}k" if x >= 1000 else f"${x:,.0f}"


def _lower(name):
    """'Internet connection' -> 'internet connection', but keep 'VPN ...' and 'Microsoft ...' as they are."""
    first = name.split()[0]
    return name if first.isupper() or first in ("Microsoft", "Windows", "MEDITECH", "Epic", "Active", "Fortinet", "SonicWall") else name[0].lower() + name[1:]


def _rng(a, z):
    return f"{a:.0f}%" if round(a) == round(z) else f"{a:.0f}–{z:.0f}%"


def summary(driver, *, database):
    """The board summary as {"title", "subtitle", "sections": [(heading, [sentences])], "footer"}."""
    database = db.hospital_db(database)
    info = registry.entry(database)
    short = info["short"]
    name = lambda sid: hq.run(driver, database, "MATCH (s {id: $id}) RETURN s.name AS n", id=sid)["n"][0]
    dname = lambda sid: hq.run(driver, database, "MATCH (c:ClinicalService {id: $id}) RETURN c.name AS n", id=sid)["n"][0]
    dm = story_q.defense_model_any(driver, database=database)
    plan, b = dm["plan"], dm["budget"]
    lo, hi = dm["range_now"]
    alo, ahi = dm["range_after"]
    controls = hq.run(driver, database, "MATCH (c:Control) RETURN c.id AS id, c.name AS name").set_index("id")["name"]

    where = [f"On paper, {dm['levels']['compliance']:.0f}% of the government's health-sector security goals are met.",
             f"Where attacks actually land (on the systems they can run on), defenses in place cover {_rng(lo, hi)} "
             "of the attack steps used against hospitals."]
    if lo != hi:
        where.append(f"It is a range because {len(plan['verify_first'])} answers were \"don't know\": the low end "
                     "counts them as missing, the high end as in place.")

    risks = []
    route = story_q.best_route(driver, database=database)
    if route is None:
        risks.append("No route from a flaw hackers are using to a department was found with your answers and our "
                     "product library. That does not mean there is none: the library may not list every product.")
    else:
        risks.append(f"A flaw hackers are using right now (on the {_lower(name(route['entry']))}) can reach the "
                     f"{dname(route['service'])} through the {_lower(name(route['hub']))} and the "
                     f"{_lower(name(route['system']))}.")
    doors = story_q.door_routes(driver, database=database)
    if len(doors):
        risks.append(f"{len(doors)} outside companies connect in without confirmed multi-factor login: a way in "
                     "that needs no flaw at all.")
    centre, _ = story_q.weak_point_centre(driver, database=database)
    s_hit, d_hit = story_q.impact(driver, centre, database=database)
    risks.append(f"If the {_lower(name(centre))} goes down, {len(s_hit)} systems stop and {len(d_hit)} departments "
                 "lose something they need.")
    traps = story_q.mutual_dependencies(driver, database=database)
    if len(traps):
        risks.append(("Two systems need" if len(traps) == 1 else f"{len(traps)} pairs of systems need")
                     + " each other to restart: after an attack, neither can be brought back first (a recovery trap).")

    act = []
    if plan["verify_first"]:
        act.append("First, find out: " + "; ".join(controls[c].rstrip(".") for c in plan["verify_first"])
                   + f" (about {plan['verify_hours']:,.0f} staff hours).")
    act.append(("Then fund" if plan["verify_first"] else "Fund") + ", in this order: " + "; ".join(controls[c].rstrip(".") for c in plan["funded"]) + ".")
    act.append(f"Cost: about {_money(plan['cash_used'])} of the {_money(b['cash'])} a year"
               + (f", including {plan['msp_bought_hours']:,.0f} extra hours from the IT company" if plan["msp_bought_hours"] else "")
               + f". Coverage where it counts goes from {_rng(lo, hi)} to {_rng(alo, ahi)}."
               + (" The limit is staff time, not money." if plan["binding"] == "staff hours" else ""))
    act.append(f"Even with every planned defense, about {dm['ceiling']:.0f}% is the ceiling: the rest looks like "
               "normal work, so the hospital also needs to spot attackers at work (detection).")

    return {"title": f"{info['name']}: cyber risk on one page",
            "subtitle": f"Board summary, {dt.date.today():%d %B %Y}. {info['name']} is a fictional hospital.",
            "sections": [("Where we stand", where), ("The biggest risks", risks), ("What to do this year", act)],
            "footer": "Real: attack knowledge (MITRE ATT&CK), the government's list of flaws hackers use (CISA), "
                      "health-sector goals (HHS). Assumed: the hospital's systems and answers, costs (researched "
                      "prices, scaled). Simulated: the plan's effect. ThreatGraph, a student capstone project."}


def to_pdf(s, path):
    """One A4 page with matplotlib (no extra PDF library needed)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig = plt.figure(figsize=(8.27, 11.69))
    y = 0.95
    write = lambda text, size, y, weight="normal", color="#1d2b36", width=88: (
        fig.text(0.08, y, "\n".join(textwrap.wrap(text, width)), fontsize=size, weight=weight, color=color, va="top",
                  parse_math=False),   # "$60k" is money, not maths
        y - (len(textwrap.wrap(text, width)) * size * 1.45 / 842))[1]
    y = write(s["title"], 17, y, "bold", width=50) - 0.008
    y = write(s["subtitle"], 10, y, color="#5b6b77") - 0.02
    for heading, lines in s["sections"]:
        y = write(heading, 13, y, "bold", "#1f4e79") - 0.006
        for line in lines:
            y = write("•  " + line, 10.5, y, width=92) - 0.008
        y -= 0.015
    write(s["footer"], 8, 0.07, color="#5b6b77", width=120)   # pinned to the bottom of the page
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)
    plt.close(fig)
    return path


def main():
    ap = argparse.ArgumentParser(description="Write a hospital's board summary PDF.")
    ap.add_argument("--database", required=True)
    args = ap.parse_args()
    d = db.connect()
    try:
        s = summary(d, database=args.database)
    finally:
        d.close()
    out = to_pdf(s, PROJECT / "outputs" / "builds" / args.database / "board_summary.pdf")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
