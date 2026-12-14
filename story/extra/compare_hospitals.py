"""Compare hospitals (docs/MULTI_HOSPITAL_PLAN.md 4, new pages): every registered hospital side by side.
Each column is computed from that hospital's own database (every cached call names its database), so the page
can't mix two hospitals' numbers."""
import pandas as pd
import streamlit as st

import common as c
from queries import registry

st.title("Compare hospitals")
st.markdown('<div class="tg-question">Same threats, different hospitals: what changes, and why?</div>',
            unsafe_allow_html=True)


def rng(a, z):
    return f"{a:.0f}%" if round(a) == round(z) else f"{a:.0f}–{z:.0f}%"


rows, notes = {}, []
for entry in registry.entries():
    DB = entry["database"]
    dm, wp = c.defense_model_any(DB), c.weak_point_any(DB)
    sysrank = c.system_exposure(DB)
    lo, hi = dm["range_now"]
    first = next((f for f in dm["plan"]["funded_rows"] if f["risk_gain"] > 0), None)
    facts = c.structure_facts(DB)
    rows[entry["short"]] = {
        "On paper (government goals met)": f"{dm['levels']['compliance']:.0f}%",
        "Defenses we have": f"{dm['levels']['mitigation']:.0f}%",
        "Where it counts": rng(lo, hi),
        "Unknown answers": f"{len(dm['plan']['verify_first'])} defenses to verify" if dm["plan"]["verify_first"] else "none",
        "Most exposed system": f"{c.system_label(DB, sysrank[0])} (top 3 under "
                               f"{c.system_top3_share(DB).get(sysrank[0], 0):.0f}% of weightings)",
        "First fix the planner buys": c.defense_label(first["control"]) if first else "nothing adds coverage",
        "One failure stops": f"{c.system_label(DB, wp['centre'])}: {len(wp['departments_hit'])} departments, "
                             f"{len(wp['systems_hit'])} systems",
        "Budget": f"{c.money(dm['budget']['cash'])} and {dm['budget']['hours']:,.0f} hours a year",
    }
    notes.append((entry["short"], facts))

st.dataframe(pd.DataFrame(rows), use_container_width=True, height=330)
st.subheader("Why they differ")
for short, facts in notes:
    st.markdown(f"**{short}.** " + (" ".join(facts) or "Its own IT staff runs its systems, mostly on site; its cloud email and claims connection "
                                         "count as its own. Its hand-built data has no outside-access ways in."))
st.markdown('<p class="tg-note">"Where it counts" is a range when a hospital answered "don\'t know": the low end '
            "counts those defenses as missing, the high end as in place. Every hospital here is fictional.</p>",
            unsafe_allow_html=True)
with st.expander("How the graph found this"):
    st.markdown("Each column runs the same queries on that hospital's own database: the three coverage views "
                "(chapter 7), the exposure ranking (chapter 6's five factors), the budget planner's first funded "
                "defense, and the system whose failure stops the most departments. The structural lines come from "
                "properties the compiler sets: `vendor_runs` (systems the vendor runs), the sign-in system's hosting, "
                "outside-access systems' `mfa`, and an internet-line system (one line only).")
