"""Chapter 6: One weak point takes down everything. A ripple from the login system to every department,
the login system <-> virtual servers recovery trap, and the most exposed department."""
import pandas as pd
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
import scenes
from graph_anim import graph_animation

wp = c.weak_point(DB)
supports = c.department_systems(DB)
_, depends = c.hospital_map(DB)
services = pd.DataFrame(wp["services"])
top = services.iloc[0]
share = wp["top3_share"][top["service"]]
cycle = (wp["cycles"][0]["a"], wp["cycles"][0]["b"])

c.chapter_header(6)
c.headline(f"<b>{c.DEPARTMENTS[top['service']][0]}</b> is Willowmere's most exposed department: in the top 3 "
           f"under {'every one' if share == 100 else f'{share:.0f}%'} of 1,000 ways of weighing the risks.")
graph_animation(**scenes.one_weak_point(supports, depends, wp["systems_hit"], wp["departments_hit"], top["service"]))
st.markdown(f'<p class="tg-note">The picture shows one route to each department; the counter counts all '
            f'{len(wp["systems_hit"])} systems that stop.</p>', unsafe_allow_html=True)
st.markdown(f"Almost every system at Willowmere signs in through one login system. If it goes down, "
            f"{len(wp['systems_hit'])} systems stop and all {len(wp['departments_hit'])} departments lose something.")

st.subheader("The recovery trap")
graph_animation(**scenes.recovery_trap(depends, cycle))
st.markdown("The login system runs on the virtual servers, and the virtual servers need the login system to let "
            "anyone in. After an attack, neither can be brought back first, and the backup server signs in "
            "through the login system too. Loops like this are one reason recovery after ransomware can take weeks.")
st.markdown(f"**Why the pharmacy?** The graph scores every department on five things: attack steps left undefended "
            "on the systems it needs, flaws on the government list, exposure to the internet, how far a failure "
            "spreads, and how critical it is for patients. The pharmacy comes out on top, and both real attacks "
            "(Change Healthcare and Ascension) disrupted medications.")

with st.expander("How the graph found this"):
    st.markdown(
        "**Ripple:** a variable-length path, `(s:System)-[:DEPENDS_ON*1..]->(:System {id:'SYS-AD'})`, finds every "
        "system that needs the login system directly or indirectly; one more hop over `SUPPORTS` gives the "
        "departments. **Trap:** GDS Strongly Connected Components on the projected *needs* graph (in "
        "`Hospital_Layer.ipynb`) finds one group of systems that all reach each other: Active Directory and the "
        "virtualization hosts. A plain Cypher check of `DEPENDS_ON` in both directions confirms it. **Ranking:** "
        "the same weighted score as the notebook (uncovered techniques, likely KEV flaws, internet-facing, "
        "dependencies, criticality), re-run with 1,000 random weightings.")
    st.code("""
// what stops if the login system goes down
MATCH (s:System)-[:DEPENDS_ON*1..]->(:System {id: 'SYS-AD'})
OPTIONAL MATCH (s)-[:SUPPORTS]->(c:ClinicalService)
RETURN collect(DISTINCT s.name) AS systems, collect(DISTINCT c.name) AS departments

// the recovery trap (notebook): strongly connected components of the 'needs' graph
CALL gds.scc.stream('tg_needs') YIELD nodeId, componentId
WITH componentId, collect(gds.util.asNode(nodeId).name) AS members
WHERE size(members) > 1 RETURN componentId, members""".strip(), language="cypher")
    st.dataframe(services.assign(top_3_share=services["service"].map(wp["top3_share"]))
                 .rename(columns={"service": "id", "top_3_share": "% of weightings in top 3"}),
                 hide_index=True, use_container_width=True)

c.chapter_nav(6)
