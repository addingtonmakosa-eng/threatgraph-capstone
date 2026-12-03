"""ThreatGraph app: entry point.

Run:  ~/capstone-venv/bin/streamlit run app/Home.py

This file is the "router": it draws the sidebar (role switch), the banner shown on every page,
and the page menu. Which pages appear depends on the role, but the role is NOT a login: both
views read the same data.

The pages live in app/screens/, deliberately not app/pages/: Streamlit treats a folder named
pages/ as an automatic page list, and on a freshly started server a direct link to a page would
then skip this router (no banner, no role switch).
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

# ---- page menu (files in app/screens/)
overview = st.Page("screens/overview.py", title="Overview", icon="🏠", default=True)
security = [
    st.Page("screens/1_exposure_map.py", title="Exposure map", icon="🗺️"),
    st.Page("screens/2_threat_watch.py", title="Threat watch", icon="📡"),
    st.Page("screens/3_incident_triage.py", title="Incident triage", icon="🚨"),
]
executive = [
    st.Page("screens/4_scorecard.py", title="Scorecard", icon="📊"),
    st.Page("screens/5_budget_planner.py", title="Budget planner", icon="💰"),
]
menu = {"": [overview]}
if role == "Security officer":
    menu["Security workspace"] = security
else:
    menu["Executive view"] = executive

page = st.navigation(menu)
banner()
page.run()
