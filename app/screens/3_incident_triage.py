"""Screen 3: Incident triage (Security workspace).

The analyst picks the attacker techniques they have observed. The page answers:
who does this resemble (likely groups), what do they usually do next (likely, not certain),
which of our systems are at risk from those next steps, and what to do first.
All logic is in src/queries/triage.py; this file only draws the page.
"""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
from queries import triage as tr

st.title("Incident triage")
st.caption("We see these attacker steps: who does this resemble, what usually comes next, and what is at risk here?")

ref = c.triage_reference(DB)
info = ref["info"]


# ------------------------------------------------------------------ input
# Buttons change the selection through callbacks, which run before the widget is drawn again.
def load_demo(key):
    st.session_state["triage_observed"] = list(tr.DEMO_SCENARIOS[key]["techniques"])
    st.session_state["triage_demo"] = key


def clear():
    st.session_state["triage_observed"] = []
    st.session_state["triage_demo"] = None


with st.container(border=True):
    pick, buttons = st.columns([4, 1])
    observed = pick.multiselect(
        "What have you observed? Search by technique name or ATT&CK ID", options=list(info.index),
        format_func=lambda t: info.at[t, "label"], key="triage_observed",
        placeholder="e.g. T1566 Phishing, PowerShell, LSASS Memory…")
    buttons.button(tr.DEMO_SCENARIOS["black_basta"]["button"], on_click=load_demo, args=("black_basta",),
                   width="stretch", type="primary",
                   help="A Black Basta-style intrusion caught before lateral movement, from public reporting")
    buttons.button(tr.DEMO_SCENARIOS["akira"]["button"], on_click=load_demo, args=("akira",), width="stretch",
                   help="A second scenario, from CISA's Akira advisory: a check that the matching isn't circular")
    buttons.button("Clear", on_click=clear, width="stretch")

    demo = tr.DEMO_SCENARIOS.get(st.session_state.get("triage_demo") or "")
    if demo and set(observed) == set(demo["techniques"]):
        st.markdown(f"**Demo scenario: {demo['title']}** (simulated, built from public reporting; not an incident "
                    "at any real hospital)")
        st.markdown("\n".join(f"{i}. {story} (`{t}`)" for i, (t, story) in enumerate(demo["techniques"].items(), 1)))
        st.caption("Sources: " + " · ".join(f"[{name}]({url})" for name, url in demo["sources"]) + ". "
                   + demo["note"])

if not observed:
    st.info("Pick the techniques you have seen, or press **Load demo scenario**.", icon="👆")
    st.stop()

# ------------------------------------------------------------------ settings
s1, s2, s3 = st.columns([1.3, 1.3, 1])
rank_label = s1.radio("Rank groups by", ["Observed techniques matched", "Jaccard similarity"], horizontal=True,
                      help="Matched: how many of your observed techniques the group is known to use (Jaccard breaks "
                           "ties). Jaccard: matched ÷ everything either side has, the Phase 1 similarity measure. "
                           "Jaccard alone favours groups ATT&CK records few techniques for.")
rank_by = "matched" if rank_label.startswith("Observed") else "jaccard"
auto = tr.stage_reached(observed, info)
stages = [t for t in tr.TACTIC_ORDER if t not in tr.NOT_A_STAGE]
stage = s2.selectbox(
    "Furthest stage reached", stages, index=stages.index(auto) if auto else 0,
    format_func=lambda t: tr.TACTIC_NAMES[t] + (" (from what you observed)" if t == auto else ""),
    help="Worked out from the observed techniques in ATT&CK matrix order, ignoring Command and Control (it runs "
         "for the whole intrusion) and Impact (the end goal). Change it if you know better.")
min_groups = s3.slider(f"Next steps used by at least … of the top {tr.TOP_GROUPS} groups", 1, tr.TOP_GROUPS, 3)

r = c.triage(DB, tuple(sorted(observed)), rank_by, stage, min_groups)
top, steps, risk = r["top"], r["steps"], r["risk"]
if top.empty:
    st.warning("No ATT&CK group is known to use these techniques.")
    st.stop()

best = top.iloc[0]
life_critical = risk[(risk["uncovered"] > 0) & (risk["max_criticality"] == 5)]
m = st.columns(4)
m[0].metric("Observed techniques", len(observed))
m[1].metric("Closest match", best["name"])
m[1].caption(f"Known to use {best['matched']} of the {best['observed']} observed techniques"
             + (f"; known to deploy {', '.join(best['deploys'])}" if best["deploys"] else ""))
m[2].metric("Likely next steps shown", len(steps), help="Likely, not certain")
m[3].metric("Life-critical systems at risk", f"{len(life_critical)} of {len(risk)}",
            help="Systems at risk (a likely next step can run there with no implemented control covering it) that a "
                 "criticality-5 clinical service needs, directly or through dependencies")

# ------------------------------------------------------------------ 1. likely groups
left, right = st.columns([1, 1.1])
with left:
    st.subheader("1. Who does this resemble?")
    table = r["matches"].head(10).copy()
    table.insert(0, "#", range(1, len(table) + 1))
    table["matched"] = table["matched"].astype(str) + " of " + table["observed"].astype(str)
    table["deploys"] = table["deploys"].map(", ".join)
    table["name"] = table["name"] + table["in_profile"].map({True: " ★", False: ""})
    st.dataframe(table[["#", "name", "matched", "jaccard", "group_techniques", "deploys"]],
                 hide_index=True, width="stretch", column_config={
                     "#": st.column_config.NumberColumn(width=28),
                     "name": st.column_config.TextColumn("Group", width=125,
                                                         help="★ = in our healthcare threat profile"),
                     "matched": st.column_config.TextColumn("Matched", width=62),
                     "jaccard": st.column_config.NumberColumn("Jaccard", format="%.3f", width=58),
                     "group_techniques": st.column_config.NumberColumn(
                         "Known", width=52, help="Techniques ATT&CK records for the group, directly or through its "
                                                 "software (sub-techniques counted as their parent)"),
                     "deploys": st.column_config.TextColumn(
                         "Known to deploy", help="Ransomware from our threat profile that ATT&CK links to the group")})
    st.caption(f"★ = in our threat profile. Groups with fewer than {tr.MIN_GROUP_TECHNIQUES} known techniques are "
               "skipped (too little data). "
               "**A match means the pattern resembles what a group is known to do, not who is behind it.** Many "
               "groups share common techniques, and ATT&CK only knows what has been published. Computed in Python "
               "rather than GDS: your selection is not a node in the graph, and the app does not write to it.")
    st.caption("**Why this ranking:** triage compares a few observed steps with a group's whole playbook, so Jaccard "
               "(matched ÷ everything either side has) penalizes groups ATT&CK documents well. Ranking by steps "
               "matched leans the other way, toward heavily documented groups, which is why the Jaccard column stays "
               "visible (and the toggle above ranks by it).")
    top_names = ", ".join(top["name"])
    st.markdown(f"Next steps below come from the top {len(top)}: **{top_names}**.")

# ------------------------------------------------------------------ 2. next steps
with right:
    st.subheader("2. What they usually do next")
    st.warning("**Likely, not certain.** ATT&CK records which techniques a group uses, not the order. These are "
               f"techniques the top groups use in stages after **{tr.TACTIC_NAMES[r['stage']]}**, which you have "
               "not observed yet.", icon="⚠️")
    if steps.empty:
        st.info("No technique in a later stage is used by that many of the top groups. Lower the slider.")
    else:
        lines = []
        for stage_name, rows in steps.groupby("stage", sort=False):
            lines.append(f"\n**{stage_name}**\n")
            for _, v in rows.iterrows():
                if not v["can_run_on"]:
                    gap = "cannot run on our systems"
                elif v["uncovered_on"] == 0:
                    gap = f"covered on all {v['can_run_on']} systems where it can run"
                else:
                    gap = f"no control on **{v['uncovered_on']} of {v['can_run_on']}** systems"
                lines.append(f"- `{v['technique']}` {v['name']} · used by {v['n_groups']} of {len(top)} · {gap}")
        with st.container(height=470):
            st.markdown("\n".join(lines))
        st.caption("*Covered* = an implemented control is aligned with a mitigation for it on that system: covered on "
                   "paper, which does not mean it would stop it (see Example 1 on the Exposure map).")
    hidden = len(r["all_steps"]) - len(steps)
    if hidden:
        st.caption(f"{hidden} more later-stage techniques are used by fewer of the top groups (move the slider).")

# ------------------------------------------------------------------ 3. at risk here
st.subheader("3. At risk here")
if risk.empty:
    st.info("None of the likely next steps shown can run on our systems.")
else:
    never = steps[(steps["can_run_on"] > 0) & (steps["uncovered_on"] == steps["can_run_on"])]
    never = never.sort_values("tactic", key=lambda t: t != "impact", kind="stable")   # the end goal first
    st.markdown(f"**{len(never)} of the {len(steps)} likely next steps have no implemented control on any system "
                f"where they can run**, including: {', '.join(never['name'].head(6))}. Per system: how many of the "
                "next steps can run there (technique platforms vs the products it runs), how many no implemented "
                "control covers there, and the clinical services that need it (directly or through systems that "
                "depend on it).")
    st.dataframe(risk[["name", "can_run", "uncovered", "max_criticality", "services"]].reset_index(drop=True),
                 hide_index=True, width="stretch", height=36 * len(risk) + 40,
                 column_config={
        "name": st.column_config.TextColumn("System", width="medium"),
        "can_run": st.column_config.NumberColumn("Can run here", width="small"),
        "uncovered": st.column_config.ProgressColumn(
            "With no control in place", min_value=0, max_value=int(risk["can_run"].max()), format="%d",
            width="medium"),
        "services": st.column_config.ListColumn("Clinical services that need it", width="large"),
        "max_criticality": st.column_config.NumberColumn("Criticality", width="small",
                                                         help="Highest criticality of the services that need it: 1 (low) to 5 (life-critical); assumed")})
    st.caption(c.source_badge("assumed") + ": systems, products, controls and service criticality. Coverage counts "
               "implemented controls only (strict), as everywhere in the app.")

# ------------------------------------------------------------------ 4. first actions
st.subheader("4. First actions")
st.markdown("Triggered by what you observed and the likely next steps, with the state of our related controls.")
for i, a in enumerate(r["actions"], 1):
    with st.container(border=True):
        st.markdown(f"**{i}.** {a['action']}")
        st.caption("  \n".join(a["controls"]))
st.caption("Checklist rules are written out in src/queries/triage.py (FIRST_ACTION_RULES). They support the "
           "incident response plan (control C07); they do not replace it.")
