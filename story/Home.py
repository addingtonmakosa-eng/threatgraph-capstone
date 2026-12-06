"""ThreatGraph story app: Willowmere Community Hospital in 8 chapters (docs/STORY_APP_PLAN.md).

Run:  ~/capstone-venv/bin/streamlit run story/Home.py

This file is the "router": it sets the page style, lists the chapters in the sidebar and opens the
chosen one. Each chapter has Back / Next buttons at the bottom (story/common.py, chapter_nav).
The full analyst tool from Phases 3-4 is unchanged in app/ (git tag full-version-app).

The chapters live in story/chapters/, deliberately not story/pages/: Streamlit treats a folder named
pages/ as an automatic page list, which would bypass this router.
"""
import streamlit as st

import common as c

st.set_page_config(page_title=f"ThreatGraph: {c.HOSPITAL}", page_icon="🏥", layout="wide")
c.style()

with st.sidebar:
    st.markdown(f"### ThreatGraph\n{c.HOSPITAL}")

# Address of each chapter: /meet-willowmere, /building-the-graph, ... (chapter 1 is also the start page, /)
chapters = [st.Page(path, title=f"{i}. {title}", default=(i == 1), url_path=c.chapter_url(path))
            for i, (path, title, _) in enumerate(c.CHAPTERS, start=1)]
# Builder's check page for the animation component: reachable at /component_check, not listed.
check = st.Page("chapters/component_check.py", title="Component check", url_path="component_check",
                visibility="hidden")

page = st.navigation({"Chapters": chapters + [check]})
page.run()
