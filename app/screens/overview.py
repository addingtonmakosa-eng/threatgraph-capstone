"""Overview: what the app is, who it is for, and proof that it reads the hospital database."""
import time

import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)

st.title("ThreatGraph: ransomware exposure for a community hospital")
st.markdown(
    f"ThreatGraph links **what ransomware groups do** (MITRE ATT&CK, CISA alerts) to **what hospital "
    f"{c.HOSPITAL} runs and protects**. It answers one question: *which defenses matter most against the "
    f"ransomware that actually hits hospitals, and where are we exposed?*")

left, right = st.columns(2)
with left:
    st.subheader("Security workspace")
    st.markdown("For the **security officer**:\n"
                "- **Exposure map:** most exposed systems, entry doors and attack paths\n"
                "- **Threat watch:** new known-exploited flaws and advisories that touch our products\n"
                "- **Incident triage:** from observed attacker steps to likely next steps and first actions")
with right:
    st.subheader("Executive view")
    st.markdown("For **executives and the board**:\n"
                "- **Scorecard:** coverage, goals met, top exposed service, single points of failure\n"
                "- **Budget planner:** what a given budget buys, and what it leaves uncovered")
st.caption("Use **View as** in the sidebar to switch between the two views.")

st.divider()
st.subheader("Data loaded")
t0 = time.perf_counter()
ov = c.overview(DB)
cov = c.headline_coverage(DB)
n_profile = len(c.profile_techniques(DB))
elapsed = time.perf_counter() - t0

n = ov["counts"]
cols = st.columns([1, 1, 1, 2.2])   # the KEV figure is a phrase, so it gets a wide column
cols[0].metric("Systems", n.get("System", 0))
cols[1].metric("Clinical services", n.get("ClinicalService", 0))
cols[2].metric("Security controls", n.get("Control", 0))
cols[3].metric("Known-exploited flaws", f"{ov['kev_likely']} likely to apply",
               help=f"{n.get('Vulnerability', 0)} matched in total (older Windows flaws flagged unlikely). "
                    "CISA Known Exploited Vulnerabilities in products we run; a match means "
                    "'potential exposure if unpatched', not a confirmed vulnerability.")

cols = st.columns(4)
cols[3].metric("CISA advisories", n.get("Advisory", 0))
cols[0].metric("Threat-profile techniques", n_profile,
               help="The healthcare threat profile: everything the 11 hospital ransomware strains and the 8 groups known to deploy them can do.")
cols[1].metric("Covered where they run", f"{cov['strict']}%",
               help=f"Threats covered on the system where they run: across {cov['pairs']:,} technique-system pairs, the share where an implemented control "
                    "maps to an ATT&CK mitigation. This is coverage on paper: a mapped control may still "
                    "fail against a specific flaw.")
cols[2].metric("…with partial controls", f"{cov['lenient']}%")

with st.expander("Sources and versions"):
    st.markdown(
        f"- **Database:** `{DB}` (the hospital layer on top of ATT&CK; the Phase 1 database is never used)\n"
        f"- **MITRE ATT&CK:** Enterprise v{ov['attack_version']}\n"
        f"- **CISA KEV:** {ov['kev_ref']}. Latest entry matched to our products: {ov['kev_latest']}\n"
        f"- **Loaded in:** {elapsed:.2f} s (cached after the first load)")

st.divider()
st.subheader(f"Hospital {c.HOSPITAL}")
st.markdown("A **fictional** 250-bed community hospital in New Jersey. Every piece of hospital data says "
            "where it comes from:")
st.markdown("\n".join(f"- **{k}**: {v}" for k, v in c.SOURCE_TYPES.items()))
st.dataframe(c.hospital_fields(ov["hospital"]), hide_index=True,
             column_config={"field": "Field", "value": "Value", "source_type": "Source"})
st.caption("Groups named here are known to deploy the ransomware used at Change Healthcare and Ascension. "
           "Nothing here identifies who attacked those hospitals.")
