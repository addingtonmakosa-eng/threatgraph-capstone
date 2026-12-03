"""Overview: what the app is, who it is for, and proof that it reads the hospital database."""
import time

import streamlit as st

import common as c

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
ov = c.overview()
cov = c.headline_coverage()
n_profile = len(c.profile_techniques())
elapsed = time.perf_counter() - t0

n = ov["counts"]
cols = st.columns(5)
cols[0].metric("Systems", n.get("System", 0))
cols[1].metric("Clinical services", n.get("ClinicalService", 0))
cols[2].metric("Security controls", n.get("Control", 0))
cols[3].metric("Known-exploited flaws", n.get("Vulnerability", 0),
               help="CISA Known Exploited Vulnerabilities that match a product we run. A match means "
                    "'potential exposure if unpatched', not a confirmed vulnerability.")
cols[4].metric("CISA ransomware advisories", n.get("Advisory", 0))

cols = st.columns(3)
cols[0].metric("Techniques in the healthcare threat profile", n_profile,
               help="Everything the 11 hospital ransomware strains and the 8 groups known to deploy them can do.")
cols[1].metric("Threats covered on the system where they run", f"{cov['strict']}%",
               help=f"Across {cov['pairs']:,} technique-system pairs, the share where an implemented control "
                    "maps to an ATT&CK mitigation. This is coverage on paper: a mapped control may still "
                    "fail against a specific flaw.")
cols[2].metric("…counting partial controls too", f"{cov['lenient']}%")

with st.expander("Sources and versions"):
    st.markdown(
        f"- **Database:** `{c.hq.DATABASE}` (the hospital layer on top of ATT&CK; the Phase 1 database is never used)\n"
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
st.caption("Wording rule: we say “groups known to deploy the ransomware used at Change Healthcare / Ascension”, "
           "never “the attackers”. Nothing here identifies who attacked those hospitals.")
