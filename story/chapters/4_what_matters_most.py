"""Chapter 4: What matters most. Attack steps re-ranked from 'important in general' (PageRank) to
'important for hospital ransomware' (Personalized PageRank), as in the graded notebook (section 5.3)."""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
import scenes
from graph_anim import graph_animation

rank = c.technique_rankings(DB)
enc = rank["T1486"]

c.chapter_header(4)
c.headline(f"Encrypting files is #{enc['pagerank_rank']} in general, but <b>#{enc['ppr_rank']}</b> "
           "for the ransomware that hits hospitals.")
graph_animation(**scenes.what_matters_most(rank))

st.markdown("Some attack steps show up almost everywhere: many hacker groups and their tools download more "
            "tools and check system details, so a general ranking puts those first. Seen from the ransomware that hits hospitals, "
            "the order changes: encrypting files, deleting backups and stopping services rise to the top. Those are "
            "the steps that disrupt patient care. The graph lets us measure importance from the hospital's point of view.")
c.simple_table(["Attack step", "Rank in general", "Rank for hospital ransomware"],
               [[scenes.STEPS[i], f"#{rank[i]['pagerank_rank']}", f"#{rank[i]['ppr_rank']}"] for i in scenes.WATCH])

c.how_the_graph_found_this(
    "PageRank scores a dot by how many important dots point at it. Here the dots are hacker groups and their tools "
    "pointing at the attack steps they use (`Group`/`Software` `-[:USES]->` `Technique`/`Software`), the same "
    "projection and settings as the graded notebook (section 5.3). *Personalized* PageRank starts every random walk "
    "from the 11 ransomware strains and 8 groups in the hospital threat profile, so importance flows out from the "
    "attackers that matter to Willowmere. Both run in stream mode on the hospital database and give the notebook's "
    "numbers (`T1486`: #35 → #1; `T1490`: #58 → #3; `T1489`: #66 → #4). A table can count uses; only the graph can "
    "pass importance along chains of connections.",
    """
// general importance
CALL gds.pageRank.stream('tg_pagerank', {dampingFactor: 0.85, maxIterations: 20, tolerance: 1e-7, concurrency: 1})

// importance seen from the hospital threat profile
MATCH (seed) WHERE (seed:Software OR seed:Group) AND seed.id IN $profile_seeds
WITH collect(seed) AS seeds
CALL gds.pageRank.stream('tg_pagerank', {dampingFactor: 0.85, maxIterations: 20, tolerance: 1e-7,
                                         concurrency: 1, sourceNodes: seeds})
YIELD nodeId, score
WITH gds.util.asNode(nodeId) AS t, score WHERE t:Technique
RETURN t.id, t.name, score ORDER BY score DESC""")

c.chapter_nav(4)
