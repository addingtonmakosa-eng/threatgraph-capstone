"""Exposure map (Security workspace: where are we most exposed, and how could an attack get in?). Placeholder until step 3.2."""
import streamlit as st

import common as c

st.title("Exposure map")
st.caption("Security workspace: where are we most exposed, and how could an attack get in?")
c.coming_soon("3.2", [
    "Most exposed systems (five-factor score, each factor visible) and how stable the ranking is",
    "Entry doors: internet-facing systems with known-exploited flaws, and the paths that start there",
    "Click a system: uncovered techniques, likely KEV flaws, controls in place vs gaps, services it supports",
    "The two worked attack paths (Fortinet: covered on paper, not in reality; CLFS: after a foothold)",
    "Clinical services ranking (Pharmacy first; the order below it is not meaningful)",
])
