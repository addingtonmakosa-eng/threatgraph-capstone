"""Chapter 2: Building the graph. Three separate sources joined into one picture (a representative slice)."""
import pandas as pd
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
if not c.is_hand_built(DB):   # any other hospital: the same chapter, drawn by rule (story/any_hospital.py)
    import any_hospital
    any_hospital.chapter2(DB)
    st.stop()
import scenes
from graph_anim import graph_animation

totals = c.source_totals(DB)
scene = scenes.building_the_graph(c.slice_graph(DB), totals)

c.chapter_header(2)
c.headline(f"The graph adds <b>{totals['joins']:,}</b> connections that link three separate sources together.")
graph_animation(**scene)

st.markdown(
    "Three sources, made separately: **MITRE ATT&CK** (hacker groups and their attack steps), **Willowmere** "
    "(departments, systems and defenses, modeled on national guidance) and **CISA**, the US government's cyber "
    "agency (warnings, and the list of flaws hackers are actively using). They didn't line up: different IDs, "
    "different versions of MITRE's catalog, flaws named by product. Matching them is what turns three lists into "
    "one graph. The brown connections are where the next chapters find their answers.")
st.markdown(f'<p class="tg-note">The picture shows a small slice: {len(scene["nodes"])} of '
            f'{totals["total_nodes"]:,} dots. The counters and this table show the full graph.</p>',
            unsafe_allow_html=True)
c.simple_table(
    ["Source", "Dots", "Connections"],
    [[s, totals["nodes"][s], totals["rels"].get(s, 0)] for s in ["MITRE ATT&CK", "Willowmere", "Government"]]
    + [["Connections joining the sources", None, totals["joins"]],
       ["Whole graph", totals["total_nodes"], totals["total_rels"]]],
    strong_last=True)

with st.expander("How the graph found this"):
    st.markdown(
        "Each dot has a type (its *label*), and each type belongs to one source: ATT&CK (`Group`, `Software`, "
        "`Technique`, `Mitigation`…), Willowmere (`System`, `ClinicalService`, `Control`, `Product`…) or government "
        "(`Advisory`, `Vulnerability` from CISA's KEV list, `Requirement` from HHS and NIST). One query counts every "
        "connection by the types at its two ends; a connection whose ends come from different sources is a *join*. "
        "The joins were built in Phase 2: CISA advisories' technique IDs (10 retired IDs remapped, 1 unmatched), "
        "CTID's NIST-to-ATT&CK mappings (175 rows remapped, 1 unmatched), KEV flaws matched to Willowmere's products "
        "by 182 reviewed vendor/product rules, and attack steps linked to the systems they can run on. "
        "Every connection in the slice is checked against the database when the page loads.")
    st.code("""
MATCH (a)-[r]->(b) WHERE NOT a:Metadata AND NOT b:Metadata
RETURN labels(a)[0] AS from, type(r) AS connection, labels(b)[0] AS to, count(*) AS n
// a join = 'from' and 'to' belong to different sources""".strip(), language="cypher")
    st.dataframe(pd.DataFrame(totals["join_types"]).rename(columns={"a": "from", "b": "to", "type": "connection",
                 "from": "from source", "to": "to source"}), hide_index=True, use_container_width=True)

c.chapter_nav(2)
