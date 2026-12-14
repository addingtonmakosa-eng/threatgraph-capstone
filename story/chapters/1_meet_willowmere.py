"""Chapter 1: Meet Willowmere. Departments and the computer systems each one directly needs."""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
if not c.is_hand_built(DB):   # any other hospital: the same chapter, drawn by rule (story/any_hospital.py)
    import any_hospital
    any_hospital.chapter1(DB)
    st.stop()
import any_hospital
import scenes
from graph_anim import graph_animation

rows = c.department_systems(DB)
needs_records = sorted({r["service"] for r in rows if r["system"] == scenes.CENTER})

c.chapter_header(1)
c.headline(f"<b>{len(needs_records)} of {len(c.DEPARTMENTS)}</b> departments can't work normally "
           "without one system: patient records.")
any_hospital.why([f"Each department is linked to the systems it needs (`SUPPORTS`); {len(needs_records)} of the "
                  f"{len(c.DEPARTMENTS)} departments link to the patient records system.",
                  "Willowmere's links were written by hand (`data/hospital/system_services.csv`), each with a "
                  "source: case-study reports of the Ascension and Change Healthcare attacks. They are **assumed** "
                  "for a typical community hospital, not measured."])
graph_animation(**scenes.meet_willowmere(rows))

st.markdown("Like every community hospital, Willowmere runs on computers. Each department needs a few "
            "systems, and most need the same one. When ransomware locks that system, care slows down "
            "everywhere at once. That has already happened:")
left, right = st.columns(2)
left.markdown('<div class="tg-case"><b>Change Healthcare, February 2024.</b> Ransomware hit a company that '
              "handles insurance claims and prescriptions for much of the country. Pharmacies struggled to "
              "fill prescriptions, and many hospitals went weeks without payment.</div>", unsafe_allow_html=True)
right.markdown('<div class="tg-case"><b>Ascension, May 2024.</b> Ransomware hit one of the largest US hospital '
               "chains. Staff lost patient records, lab, surgery and medication systems for weeks and went "
               "back to paper. Some ambulances were sent to other hospitals.</div>", unsafe_allow_html=True)

c.how_the_graph_found_this(
    "Every department and every computer system is a dot. A connection means *this system supports this "
    "department* (`SUPPORTS`). One query follows those connections and counts, for each system, how many "
    "departments hang off it: a single hop in the graph. The patient records system (`SYS-EHR`) supports 8. "
    "Staff computers (`SYS-WKS`) also support four departments (Emergency, Inpatient, Registration, Billing); "
    "they're left out of the picture so it stays readable. What these systems depend on in turn comes in chapter 6.",
    """
MATCH (s:System)-[:SUPPORTS]->(d:ClinicalService)
RETURN s.name AS system, count(d) AS departments, collect(d.name) AS which
ORDER BY departments DESC""")

c.chapter_nav(1)
c.footnote(c.FICTIONAL_LINE)   # the only place this line appears (docs/STORY_APP_PLAN.md)
