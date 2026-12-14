"""Chapter 5: Gangs that behave alike. Hacker groups drifting into Louvain communities on the Node Similarity
graph, as in the graded notebook (sections 5.1 and 5.2)."""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
SHORT = c.hospital_info(DB)["short"]   # "Willowmere" for Willowmere
import scenes
from graph_anim import graph_animation

members, links = c.group_families(DB)
n_links = len(links)
families = {f: [m for m in members if m["community"] == f] for f in scenes.FAMILIES}
scene = c.gangs_scene(DB)
lines = scenes.strongest_links(members, links)
family_of = {m["id"]: m["community"] for m in members}
inside = sum(family_of[a] == family_of[b] for a, b in lines)
n_shown = len([n for n in scene["nodes"] if not n.get("text")])

c.chapter_header(5)
c.headline(f"Hacker groups fall into <b>{len(families)}</b> families, and the same ransomware can arrive "
           "through different families.")
st.markdown("**Two groups count as alike when they use many of the same attack steps and tools.**")
graph_animation(**scene)
st.markdown(f'<p class="tg-note">The picture shows {n_shown} of the {len(members)} groups the graph compared. Only '
            "the ransomware gangs and the two groups linked to the case studies are named. Each line joins a group "
            f"to its closest match among the groups shown: {inside} of the {len(lines)} lines stay inside a "
            "family.</p>", unsafe_allow_html=True)

st.markdown("The ransomware gangs (Akira, INC Ransom, Play, Medusa) share one family. But **Storm-1811**, a group "
            "known to use Black Basta, the ransomware from the Ascension attack, is grouped with the break-in experts. "
            "**Scattered Spider**, known to use BlackCat, the ransomware from the Change Healthcare attack, sits with "
            "the big, well-documented groups. So " + SHORT + " should defend against the playbook, not the "
            "ransomware's name.")
st.markdown("**How sure are we?** The four ransomware gangs land in the same family in **every one** of 40 repeat "
            "runs. If each group keeps only its 5 closest matches instead of 10, Play's and Medusa's closest groups "
            "fall outside the four, so the families shown use the graded setting of 10.")
c.simple_table(["Family", "Groups"],
               [[title, len(families[f])] for f, (title, _, _, _) in scenes.FAMILIES.items()])

c.how_the_graph_found_this(
    "**Node Similarity** compares every pair of groups by what they use directly (attack steps and tools) with the "
    "Jaccard score: shared items ÷ all items of the two. Each group keeps its 10 most similar groups (`topK: 10`); "
    "groups with fewer than 10 known items are left out (`degreeCutoff: 10`). The links are made undirected, and "
    "**Louvain** then finds the groups that link more to each other than to the rest, weighted by the Jaccard score. "
    f"Same projection and settings as the graded notebook (sections 5.1–5.2): {len(members)} groups, "
    f"{n_links:,} similarity links, 4 families of 53, 31, 30 and 24 groups. Here it runs in stream / mutate mode on "
    "the hospital database and writes nothing. The faint lines in the picture are, for each group shown, its "
    "highest-Jaccard `SIMILAR` link to another group shown (streamed from the in-memory projection). The family names are ours, from each family's most used steps "
    "(phishing attachments; exploiting internet-facing applications; ransomware tools; very large playbooks). "
    "**Robustness** (`notebooks/Validation.ipynb`, checks 4–5): 20 Louvain runs at concurrency 4 and 20 Leiden runs "
    "keep Akira, INC, Play and Medusa together 100% of the time; at `topK: 5` Play has only Medusa, and Medusa only "
    "INC, among its nearest groups (the others are outside the four), at every `degreeCutoff` tried.",
    """
CALL gds.nodeSimilarity.mutate('tg_similarity', {topK: 10, degreeCutoff: 10, concurrency: 1,
                               mutateRelationshipType: 'SIMILAR', mutateProperty: 'score'})
CALL gds.graph.relationships.toUndirected('tg_similarity',
       {relationshipType: 'SIMILAR', mutateRelationshipType: 'SIMILAR_UNDIRECTED', aggregation: 'MAX'})
// ... keep the groups with at least one similarity link (gds.graph.filter), then:
CALL gds.louvain.stream('tg_communities', {relationshipWeightProperty: 'score', concurrency: 1})
YIELD nodeId, communityId
RETURN gds.util.asNode(nodeId).name AS group, communityId""")

c.chapter_nav(5)
