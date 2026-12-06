"""Chapter 1 (placeholder from step S1; built in step S2)."""
import streamlit as st

import common as c

c.chapter_header(1)
st.markdown(c.FICTIONAL_LINE)   # the only place this line appears (docs/STORY_APP_PLAN.md)
c.coming_in("S2", "a friendly map of Willowmere's departments, with lines drawing out to the computer systems "
                  "each one depends on, and why ransomware hurts patients.")
c.chapter_nav(1)
