"""Incident triage (Security workspace: we see these attacker steps; who is it likely to be, and what comes next?). Placeholder until step 3.4."""
import streamlit as st

import common as c

st.title("Incident triage")
st.caption("Security workspace: we see these attacker steps; who is it likely to be, and what comes next?")
c.coming_soon("3.4", [
    "Pick the techniques you observed (search by name or ATT&CK ID)",
    "Likely groups (similarity between what you saw and what each group is known to do)",
    "Their usual next steps (likely, not certain: ATT&CK does not record attack order)",
    "Our systems at risk, the controls missing there, and first actions",
    "A “Load demo scenario” button with a Black Basta-style intrusion",
])
