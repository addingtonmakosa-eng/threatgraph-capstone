"""Threat watch (Security workspace: what is new that touches our products or our threat profile?). Placeholder until step 3.3."""
import streamlit as st

import common as c

st.title("Threat watch")
st.caption("Security workspace: what is new that touches our products or our threat profile?")
c.coming_soon("3.3", [
    "Recent CISA known-exploited flaws (KEV) matched to our products",
    "CISA #StopRansomware advisories for the strains in our profile",
    "Why each item matters to us (product → system → clinical service) and what to do",
    "Optional “Check for updates” (the app works offline with the loaded data)",
])
