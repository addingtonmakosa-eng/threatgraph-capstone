"""Screen 4: Scorecard (Executive view). How protected are we, in one page?

KPIs from src/queries/scorecard.py (same functions as the notebook); the coverage chart reads the stored
(:Snapshot) nodes: the baseline (src/hospital/snapshot.py) and, once saved from the Budget planner, the plan
("after the planned budget", drawn pale: a plan, not a measurement). No history is invented.
"""
import json

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)

st.title("Scorecard")
st.caption("How protected are we, in one page? Numbers for the fictional hospital NJ-CH-250.")

k = c.scorecard(DB)
lv, gc = k["levels"], k["goal_counts"]

# ------------------------------------------------------------------ coverage three ways
st.subheader("How much of the hospital ransomware playbook do our defenses cover?")
st.markdown(f"Three honest ways to count, against the **{lv['profile_techniques']} attacker techniques** used by "
            "the ransomware that hits hospitals. Each is stricter than the one before.")
cols = st.columns(3)
cards = [
    ("On paper: compliance", lv["compliance"], c.COLORS["compliance"],
     "Techniques named under the HHS goals we meet (via NIST controls). What an audit would report."),
    ("Defenses we have", lv["mitigation"], c.COLORS["partial"],
     "Techniques that one of our implemented controls is designed to stop, somewhere in the hospital."),
    ("Where it counts: on the system", lv["on_system"], c.COLORS["covered"],
     "Techniques stopped on the system where they would run, by a control that is in place there. "
     "Our headline figure."),
]
for col, (label, value, color, why) in zip(cols, cards):
    with col.container(border=True):
        st.metric(label, f"{value}%")
        st.progress(value / 100)
        st.caption(why)
st.caption(f"The gap from {lv['compliance']}% to {lv['on_system']}% is the difference between passing an audit and "
           f"being protected. Even the on-the-system figure is partly **coverage on paper**: much of it comes from "
           "account controls that a flaw which skips login gets past (Exposure map, Example 1). With every partly "
           f"implemented control counted it is {lv['on_system_lenient']}%; the most any ATT&CK defense could reach "
           f"is {lv['on_system_ceiling']}%.")

# ------------------------------------------------------------------ other KPIs
st.subheader("At a glance")
m = st.columns(4)
ess, enh = gc["essential"], gc["enhanced"]
with m[0].container(border=True):
    st.metric("HHS essential goals met", f"{ess['met']} of {ess['total']}",
              help="HHS Cybersecurity Performance Goals: a goal is met when every control behind it is in place")
    st.caption(f"{ess['partial']} partly. Enhanced goals: **{enh['met']} of {enh['total']} met**, "
               f"{enh['partial']} partly, {enh['missing']} not started.")
with m[1].container(border=True):
    st.metric("Most exposed clinical service", "Pharmacy",
              help=k["top_service"] + ". From the five-factor exposure score (Exposure map)")
    st.caption(f"{k['top_service']}: in the top 3 under every weighting tried "
               f"({k['top_service_share']:.0f}% of 1,000 random ones). Both case-study attacks hit medication.")
with m[2].container(border=True):
    names = [c.short_name(n) for n in k["spof"]["system"]]
    st.metric("Single points of failure", len(names),
              help=f"Systems that all {k['n_services']} clinical services need, directly or through other systems")
    st.caption(f"{', '.join(names)}: every one of the {k['n_services']} clinical services stops without each. "
               "AD and virtualization also depend on each other (a recovery trap).")
with m[3].container(border=True):
    st.metric("New threats in the last 90 days", k["threat_new_90d"],
              help="Known-exploited flaws (CISA KEV) added in the last 90 days that likely apply to our products")
    st.caption(f"Known-exploited flaws in our products ({k['threat_new_90d_ransomware']} linked to ransomware), "
               f"plus {k['advisories']} CISA ransomware advisories for our strains. Details: Threat watch "
               "(Security view).")

# ------------------------------------------------------------------ coverage over time + recommendations
left, right = st.columns([1, 1.15])
with left:
    st.subheader("Coverage over time")
    snaps = k["snapshots"]
    fig = go.Figure()
    series = [("coverage_compliance", "On paper (compliance)", c.COLORS["compliance"]),
              ("coverage_mitigation", "Defenses we have", c.COLORS["partial"]),
              ("coverage_on_system", "On the system", c.COLORS["covered"])]
    planned = snaps[snaps["kind"] == "plan"]
    base_snaps = snaps[snaps["kind"] != "plan"]
    snaps = pd.concat([base_snaps, planned])          # the plan always last
    x = [f"{r['label'].split(':')[0]}<br>{r['date']}" for _, r in snaps.iterrows()]
    x_all = x if not planned.empty else x + ["After the planned budget<br>(Budget planner)"]
    for col, name, color in series:
        fig.add_bar(x=x, y=snaps[col], name=name, marker_color=color, text=snaps[col].map(lambda v: f"{v}%"),
                    textposition="inside", insidetextanchor="end",
                    textfont={"color": ["#222222" if kd == "plan" else "white" for kd in snaps["kind"]]},
                    marker_opacity=[0.45 if kd == "plan" else 1 for kd in snaps["kind"]],
                    marker_line={"color": color, "width": 2})
    fig.add_hline(y=lv["on_system_ceiling"], line_dash="dot", line_color=c.COLORS["neutral"],
                  annotation_text=f"Most any defense could reach on the system: {lv['on_system_ceiling']}%",
                  annotation_position="top right", annotation_font_size=11)
    if planned.empty:
        fig.add_annotation(x=x_all[-1], y=35, text="No plan saved yet", showarrow=False,
                           font={"color": c.COLORS["neutral"], "size": 13})
    fig.update_layout(barmode="group", height=380, margin={"t": 30, "b": 10, "l": 10, "r": 10},
                      yaxis={"range": [0, 100], "ticksuffix": "%", "title": None},
                      xaxis={"categoryorder": "array", "categoryarray": x_all, "type": "category"},
                      legend={"orientation": "h", "y": -0.18}, plot_bgcolor="white")
    fig.update_xaxes(range=[-0.5, len(x_all) - 0.5])
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
    if not base_snaps.empty:
        base = base_snaps.iloc[0]
        st.caption(f"Stored snapshot from {base['date']}: {int(base['controls_implemented'])} controls in place, "
                   f"{int(base['controls_partial'])} partly, {int(base['controls_missing'])} missing. "
                   f"{c.source_badge(base['source_type'])}. We have no past measurements, and none are made up.")
    if not planned.empty:
        pl_row = planned.iloc[0]
        funded = ", ".join(json.loads(pl_row["funded_controls"]))
        st.caption(f"Pale bars: a **plan, not a measurement**. {pl_row['label'].split(': ', 1)[1].capitalize()}; "
                   f"funds {funded}. Source: **{pl_row['source_type']}** (computed by the Budget planner from researched "
                   "cost ranges and the assumed controls). Change it in the Budget planner.")
    else:
        st.caption("No plan saved yet: choose a budget in the Budget planner and press "
                   "\"Show this plan on the Scorecard\".")

with right:
    st.subheader("What to do first")
    for i, r in k["recommendations"].iterrows():
        st.markdown(f"**{i + 1}. {r['recommendation']}**  \n{r['why']}")
    st.caption("From the hospital-layer analysis (FINDINGS_SUMMARY, Phase 2). The Budget planner prices them.")

with st.expander("The 20 HHS cybersecurity goals and our status"):
    g = (k["goals"].assign(_essential_first=lambda d: d["tier"] != "essential")
                   .sort_values(["_essential_first", "id"]).assign(tier=lambda d: d["tier"].str.capitalize()))
    st.dataframe(g[["id", "tier", "title", "status"]], hide_index=True, width="stretch", column_config={
        "id": st.column_config.TextColumn("Goal", width="small"), "tier": "Tier", "title": "Goal name",
        "status": st.column_config.TextColumn("Status", help="met = every control behind the goal is in place; "
                                                             "partial = some; missing = none")})
    st.caption("Goal names: HHS Cybersecurity Performance Goals (real). Which of our controls implement each goal, "
               "and their status, is assumed.")
