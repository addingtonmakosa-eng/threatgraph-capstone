"""Chapter 8: Every month, staying ahead. (a) A new government warning (the VMware login flaw, the newest flaw
affecting Willowmere's software) drops into the graph and ripples to the departments it reaches; (b) the
offline-safe "Check for new warnings" button (src/alerts/kev_feed.py, never writes); (c) a progress timeline
labelled "plan, not measurement"; (d) the 3-step monthly routine."""
from datetime import date

import plotly.graph_objects as go
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
if not c.is_hand_built(DB):   # any other hospital: the same chapter, drawn by rule (story/any_hospital.py)
    import any_hospital
    any_hospital.chapter8(DB)
    st.stop()
import any_hospital
import scenes
from alerts import kev_feed
from graph_anim import graph_animation
from queries import story as story_q

w = c.new_warning(DB)
supports, depends = c.hospital_map(DB)
added = date.fromisoformat(w["date_added"])

c.chapter_header(8)
c.headline(f"When a new warning arrives, the graph shows in seconds that it reaches all "
           f"<b>{len(w['departments_hit'])}</b> departments.")

# ------------------------------------------------------------------ (a) something new arrives
st.subheader("Something new arrives")
any_hospital.why(["The warning is the newest flaw on the government's list that matches a product Willowmere runs "
                  "(the same query picks it for any hospital), on the virtual servers.",
                  f"Its reach: every system that needs the virtual servers, directly or not ({len(w['systems_hit'])}), "
                  f"and every department those systems support ({len(w['departments_hit'])}).",
                  "The flaw is **real** (CISA); the product match uses a reviewed rule; the systems and links are "
                  "**assumed**."])
graph_animation(**scenes.new_warning(w, supports, depends))
st.markdown(f'<p class="tg-note">The picture shows one route to each department; the counter counts all '
            f'{len(w["systems_hit"])} systems reached.</p>', unsafe_allow_html=True)
st.markdown(f"On {added.day} {added:%B %Y}, the government added a VMware login flaw to its list of flaws hackers "
            "are actively using. It is the newest one that touches Willowmere's software. It hits the virtual "
            "servers, which have no regular patching process, and almost everything runs on them. **The graph "
            "answers “does this affect us?” in seconds, because the connections already exist.**")

# ------------------------------------------------------------------ (b) refresh in one click
st.subheader("Refresh in one click")
with st.container(border=True):
    left, right = st.columns([2.2, 1])
    left.markdown("Ask the government's list for anything added since Willowmere's data was loaded. "
                  "Without internet it says so and keeps working with the loaded data. Nothing in the graph "
                  "changes until the data is refreshed.")
    if right.button("Check for new warnings", type="primary", width="stretch"):
        try:
            with st.spinner("Asking the government's list…"):
                st.session_state["warning_check"] = kev_feed.new_since_loaded(kev_feed.fetch_latest(timeout=5))
        except Exception as e:    # offline or unreachable: keep going with what is loaded
            st.session_state["warning_check"] = e
    result = st.session_state.get("warning_check")
    loaded = kev_feed.loaded_catalog()
    if isinstance(result, Exception):
        st.info(f"No internet connection right now, so the app keeps using the list as loaded "
                f"(released {loaded['dateReleased'][:10]}). Everything on these pages still works.", icon="📴")
    elif result is not None:
        summary, table = result
        if summary["new_entries"] == 0:
            st.success("Up to date: nothing new on the government's list since the data was loaded.", icon="✅")
        else:
            mine = table[table["status"] == "matches our products"]
            st.warning(f"**{summary['new_entries']} new flaws** on the government's list since the data was "
                       f"loaded; **{summary['new_matching_us']}** touch Willowmere's software"
                       + (f" ({', '.join(sorted(set(mine['vendor'] + ' ' + mine['product'])))})" if len(mine) else "")
                       + ". They join the graph when the data is refreshed.", icon="🆕")
st.markdown('<p class="tg-note">The same refresh works for every source: the data pipeline can be re-run '
            "whenever MITRE or the government publishes a new release.</p>", unsafe_allow_html=True)

# ------------------------------------------------------------------ (c) progress over time
st.subheader("Progress over time")
dm = c.defense_model(DB)
model, funded, xs, ys = dm["model"], [], ["Today"], [dm["levels"]["on_system"]]
for cid in dm["plan"]["funded"]:
    funded.append(cid)
    xs.append("+ " + scenes.FIX_DEFENSES.get(cid, cid))
    ys.append(model.views(funded)["coverage_on_system"])
base = next(s for s in c.snapshots(DB) if s["id"] == "baseline")
fig = go.Figure()
fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines+markers+text", text=[f"{v:.1f}%" for v in ys],
                         textposition=["top center"] * (len(ys) - 1) + ["bottom center"], textfont={"size": 17},
                         line={"color": c.PALETTE["defense"], "width": 4, "dash": "dash"},
                         marker={"size": 13}, name="Plan, not measurement", hoverinfo="skip"))
fig.add_trace(go.Scatter(x=xs[:1], y=ys[:1], mode="markers", marker={"size": 18, "color": c.PALETTE["ink"]},
                         name=f"Measured from the graph ({base['date']})", hoverinfo="skip"))
fig.add_hline(y=dm["ceiling"], line={"dash": "dot", "color": c.PALETTE["muted"]},
              annotation_text=f"every planned defense: {dm['ceiling']:.1f}%", annotation_font_size=16,
              annotation_position="top left")
fig.update_layout(height=380, margin={"l": 60, "r": 30, "t": 50, "b": 10}, font={"size": 16},
                  title={"text": "Attack steps covered where it counts: <b>plan, not measurement</b>",
                         "font": {"size": 19}},
                  yaxis={"title": "", "range": [30, 62], "ticksuffix": "%", "tickfont": {"size": 15}},
                  xaxis={"tickfont": {"size": 16}},
                  legend={"orientation": "h", "y": -0.18}, plot_bgcolor="#ffffff", paper_bgcolor="#ffffff")
st.plotly_chart(fig, theme=None, config={"displayModeBar": False, "staticPlot": True})
st.markdown('<p class="tg-note">Only today\'s point is a measurement. The dashed line is the budget plan from '
            "chapter 7, step by step, with no dates promised. Each month the routine below adds a real "
            "point.</p>", unsafe_allow_html=True)

# ------------------------------------------------------------------ (d) the monthly routine
st.subheader("A monthly routine")
st.markdown("""<div class="tg-steps">
<div class="tg-step"><span class="n">1</span><br><b>Refresh the data</b>
<p>Press “Check for new warnings” and re-run the data pipeline when MITRE or the government publishes something new.</p></div>
<div class="tg-step"><span class="n">2</span><br><b>See what's new and who it affects</b>
<p>Follow each new warning through the graph to the systems and departments it reaches, like the VMware flaw above.</p></div>
<div class="tg-step"><span class="n">3</span><br><b>Track progress on fixes</b>
<p>Record which defenses are now in place, and add this month's measured point to the timeline.</p></div>
</div>""", unsafe_allow_html=True)

c.how_the_graph_found_this(
    f"The warning is a `Vulnerability` node from CISA's Known Exploited Vulnerabilities catalog (`{w['cve']}`, "
    f"added {w['date_added']}), joined to Willowmere's product `{w['product']}` by an explicit matching rule "
    f"when the data was loaded, and that product `RUNS` on `{w['system']}`. The patching control `C01` has a "
    "`GAP_ON` link to that system. Its reach is one variable-length pattern: every system that `DEPENDS_ON` it at "
    f"any distance ({len(w['systems_hit'])}) and every department those systems `SUPPORTS` "
    f"({len(w['departments_hit'])}), the same query as chapter 6. A new flaw needs no new analysis: once it is "
    "linked to a product, the existing connections answer the question. The check button compares CISA's live "
    "catalog with the loaded version using the loader's matching rules (`src/alerts/kev_feed.py`) and never "
    "writes. The timeline's plan points are the planner model's coverage after each funded control.",
    """
MATCH (v:Vulnerability {id: $cve})-[:AFFECTS]->(p:Product)<-[:RUNS]-(down:System)
OPTIONAL MATCH (s:System)-[:DEPENDS_ON*1..]->(down) WHERE s <> down
WITH down, collect(DISTINCT s) AS systems
UNWIND systems + [down] AS s
OPTIONAL MATCH (s)-[:SUPPORTS]->(c:ClinicalService)
RETURN [x IN systems | x.id] AS systems_reached, collect(DISTINCT c.id) AS departments_reached""")

c.chapter_nav(8)
