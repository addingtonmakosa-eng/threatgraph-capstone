"""Scorecard (Executive view: how protected are we, in one page?). Placeholder until step 4.1."""
import streamlit as st

import common as c

st.title("Scorecard")
st.caption("Executive view: how protected are we, in one page?")
c.coming_soon("4.1", [
    "Coverage three ways: compliance 69.5%, mitigation 55.8%, on the system 38.5%",
    "HHS cybersecurity goals met (essential and enhanced)",
    "Most exposed clinical service (Pharmacy) and the single points of failure",
    "Coverage today vs after the planned budget",
    "The ranked recommendations",
])
