"""How we checked our work: the validation results, read from outputs/validation_summary.csv when the page opens
(written by notebooks/Validation.ipynb). Nothing here is typed in by hand except the plain-language sentences."""
from pathlib import Path

import pandas as pd
import streamlit as st

import common as c  # noqa: F401  (page style comes from the router)

CSV = Path(__file__).resolve().parents[2] / "outputs" / "validation_summary.csv"

# One plain sentence per check that did not pass. A failure not listed here still shows, with its raw result.
EXPLAIN = {
    4: "The four ransomware gangs stay close in 30 of 36 settings; only at the strictest setting (each gang keeps "
       "just its 5 nearest neighbours) Play's and Medusa's nearest groups fall outside the four, so chapter 5 shows "
       "the graded setting and says so.",
    9: "Encrypting files stays #1 and deleting backups #3–4 whatever we change; stopping services slips to #11 when "
       "one Akira strain is left out, because Akira appears three times among the starting points, so chapter 4 "
       "says 'usually' for that one.",
    11: "Picking defenses one at a time found 124 of the best possible 125 attack steps for a top three: 99% of the "
        "best, not the best itself, so we call it near-optimal.",
    14: "For Juniper Ridge, the most exposed *department* (Pharmacy) is in the top 3 under every weighting, but the "
        "most exposed *system* (the virtual servers) only under 70% of them, so the story names the department, and "
        "the comparison page shows the system with its 70%.",
    15: "For Juniper Ridge the one-at-a-time planner lands a quarter of a point short of the best possible plan for "
        "its budget, and its chapter 7 says so.",
}
PENDING = {2: "A person still has to open 15 random connections on MITRE's website and confirm them; the sheet "
              "is ready (outputs/validation_spotcheck.csv)."}

st.title("How we checked our work")
st.markdown('<div class="tg-question">Why should anyone trust these numbers?</div>', unsafe_allow_html=True)

if not CSV.exists():
    st.warning("The validation results are missing (outputs/validation_summary.csv). Run notebooks/Validation.ipynb. "
               "Until then, nothing on this page is checked, which does not mean it is fine.")
    st.stop()

v = pd.read_csv(CSV)
n = v["status"].value_counts()
st.markdown(f'<p class="tg-headline"><b>{n.get("PASS", 0)} of {len(v)}</b> checks passed; '
            f'{n.get("FAIL", 0)} did not, and we say what each one means.</p>', unsafe_allow_html=True)
st.markdown("Every check had its pass mark written down **before** it ran. A check that fails is kept and "
            "explained, not dropped. Last run: " + str(v["run_on"].max()) + ".")

fails = v[v["status"] == "FAIL"]
if len(fails):
    st.subheader("What did not pass, and what it means")
    for _, r in fails.iterrows():
        st.markdown(f"- **{r['what']}.** " + EXPLAIN.get(int(r["check"]), f"Result: {r['result']}"))
pend = v[v["status"] == "PENDING"]
for _, r in pend.iterrows():
    st.info(f"**Still open: {r['what']}.** " + PENDING.get(int(r["check"]), str(r["result"])))

st.subheader("A result that is closer than it looks")
st.markdown("Our healthcare ranking found 80% of the attack steps that government ransomware warnings list among "
            "its top 20. That beats the general ranking (60%), but a much simpler count, how many of the hospital "
            "gangs use each step, scores **79%**. So the gain comes from looking at the attackers that hit hospitals, "
            "not from the graph method itself; the graph's advantage is that one query does it on every hospital.")

st.subheader("Every check")
show = v[["check", "area", "what", "status"]].rename(columns=str.capitalize)
st.dataframe(show, hide_index=True, use_container_width=True, height=min(60 + 36 * len(v), 600))
with st.expander("How the graph found this"):
    st.markdown("The checks are in `notebooks/Validation.ipynb` (read-only transactions; each database's "
                "fingerprint is compared before and after) and written up in `docs/VALIDATION.md`. This page reads "
                "`outputs/validation_summary.csv` each time it opens. Full results per check:")
    st.dataframe(v[["check", "threshold", "result"]], hide_index=True, use_container_width=True)
