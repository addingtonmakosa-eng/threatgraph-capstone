"""ThreatGraph app: entry point.

Run:  ~/capstone-venv/bin/streamlit run app/Home.py

This file is the "router": it draws the sidebar (role switch), the banner shown on every page,
and the page menu. The pages themselves live in app/pages/. Which pages appear depends on the
role, but the role is NOT a login: both views read the same data.
"""
import streamlit as st

from common import HOSPITAL, ROLES, banner

st.set_page_config(page_title=f"ThreatGraph: {HOSPITAL}", page_icon="🛡️", layout="wide")

# ---- sidebar: role switch
with st.sidebar:
    st.markdown("### ThreatGraph")
    role = st.radio("View as", ROLES, key="role",
                    help="Two views of the same data, not a real login.")
    st.caption("Switching role only changes which screens are listed. "
               "It is not a login and does not hide any data.")

# ---- page menu (files in app/pages/)
overview = st.Page("pages/overview.py", title="Overview", icon="🏠", default=True)
security = [
    st.Page("pages/1_exposure_map.py", title="Exposure map", icon="🗺️"),
    st.Page("pages/2_threat_watch.py", title="Threat watch", icon="📡"),
    st.Page("pages/3_incident_triage.py", title="Incident triage", icon="🚨"),
]
executive = [
    st.Page("pages/4_scorecard.py", title="Scorecard", icon="📊"),
    st.Page("pages/5_budget_planner.py", title="Budget planner", icon="💰"),
]
menu = {"": [overview]}
if role == "Security officer":
    menu["Security workspace"] = security
else:
    menu["Executive view"] = executive

page = st.navigation(menu)
banner()
page.run()
