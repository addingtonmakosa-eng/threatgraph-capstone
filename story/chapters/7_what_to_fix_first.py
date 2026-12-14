"""Chapter 7: What to fix first. Defense switches (the budget planner's default plan) turn the attack steps
they cover green and fill the "where it counts" bar; then the three honest coverage levels and the ceiling.
Same coverage model as the planner and scorecard (src/queries/planner.py, scorecard.py). What-if only:
switching a defense on changes nothing in the database."""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
if not c.is_hand_built(DB):   # any other hospital: the same chapter, drawn by rule (story/any_hospital.py)
    import any_hospital
    any_hospital.chapter7(DB)
    st.stop()
import any_hospital
import scenes
from graph_anim import graph_animation
from queries import story as story_q

dm = c.defense_model(DB)
model, lv, plan = dm["model"], dm["levels"], dm["plan"]
ceiling = dm["ceiling"]
WHAT = {
    "C08": "Finish keeping a locked copy of backups away from the network (today only partly in place).",
    "C22": "Standard secure settings on servers and staff computers; only approved programs may run.",
    "C17": "Finish rolling out software that spots and stops harmful programs (today only partly in place).",
    "C20": "Collect the computers' activity logs in one place and watch them.",
}

c.chapter_header(7)
c.headline(f"Even with every planned defense, only about <b>{ceiling:.0f}%</b> of attack steps are covered "
           "where it counts. The rest needs detection.")

any_hospital.why([f"Coverage counts (system, attack step) pairs: {lv['system_technique_pairs']:,} pairs where an "
                  "attack step used against hospitals can run on one of Willowmere's systems.",
                  f"Every planned defense switched on covers {ceiling:.1f}% of them where they run; the rest are steps "
                  "that look like normal work (browsing files, checking system details).",
                  "Defense statuses are Willowmere's hand-built, **assumed** answers; costs are researched prices "
                  "with sources (low / likely / high)."])

# Restore the switches when coming back to this chapter (Streamlit forgets widgets on other pages).
shown = st.session_state.get("fix_shown", [])
for cid in scenes.FIX_DEFENSES:
    st.session_state.setdefault(f"fix_{cid}", cid in shown)


def all_on():
    for cid in scenes.FIX_DEFENSES:
        st.session_state[f"fix_{cid}"] = True


st.markdown("**Switch on a defense** to see which attack steps it covers, and how far the bar fills. These are "
            "the four the budget planner picks first. *Covered* means a defense in place deals with the step: "
            "some help block it, backups help you recover, and logging helps you spot it.")
cols = st.columns(4)
for col, (cid, name) in zip(cols, scenes.FIX_DEFENSES.items()):
    r = dm["ranges"][cid]
    col.toggle(name, key=f"fix_{cid}", help=WHAT[cid])
    col.caption(f"**{scenes.FIX_VERBS[cid].capitalize()}.** {r['hours_min']:,.0f}–{r['hours_max']:,.0f} staff "
                f"hours, {c.money(r['cash_min'])}–{c.money(r['cash_max'])} a year")
st.button("Switch on all four, one by one", on_click=all_on)

# From what was on screen last time to what is switched on now: one step per change, in the planner's order.
now = [cid for cid in scenes.FIX_DEFENSES if st.session_state[f"fix_{cid}"]]
funded, states = list(shown), []


def state(label):
    return {"label": label, "funded": list(funded), "coverage": model.views(funded)["coverage_on_system"],
            "shares": story_q.step_shares(model, scenes.FIX_STEPS, funded)}


states.append(state(""))
for cid in [x for x in shown if x not in now]:
    funded.remove(cid)
    states.append(state(f"{scenes.FIX_DEFENSES[cid]} off"))
for cid in [x for x in now if x not in shown]:
    funded.append(cid)
    states.append(state(f"{scenes.FIX_DEFENSES[cid]} on"))
st.session_state["fix_shown"] = now
graph_animation(**scenes.fix_first(states, ceiling))
st.markdown(f'<p class="tg-note">The picture shows {len(scenes.FIX_STEPS)} of the {lv["profile_techniques"]} '
            "attack steps used against hospitals: for each defense, the most important ones it covers, and the "
            "top ones that no planned defense covers. The bar counts all of them.</p>", unsafe_allow_html=True)

st.subheader("Three honest answers to “how covered are we?”")
c.bars([
    ("On paper", lv["compliance"], "#9aa7b0",
     "The hospital meets the government's security goals that are meant to cover the attack step."),
    ("Defenses we have", lv["mitigation"], c.PALETTE["system"],
     "A defense that is in place is meant to cover the step, somewhere in the hospital."),
    ("Where it counts", lv["on_system"], c.PALETTE["defense"],
     f"The defense is in place on the computer system where the step actually runs. The dashed line is every "
     f"planned defense: about {ceiling:.0f}%.", ceiling),
])
st.markdown(f"**The ceiling.** Even with every planned defense switched on, about {ceiling:.0f}% of attack steps "
            "are covered where they run. Many of the rest, like browsing files or checking system details, look "
            "like normal work and can't simply be blocked, so the hospital also needs better **detection**: "
            "spotting attackers at work.")
st.markdown(f"**Time, not money.** With {c.money(story_q.PLAN_CASH)} and {story_q.PLAN_HOURS:,} staff hours a "
            f"year, the four defenses above use up the staff hours while spending only about "
            f"{c.money(plan['cash_used'])} of the money: people's time is the limit more than money.")
st.markdown("**Is this the best plan?** We tried every possible combination of the defenses. At this budget the "
            "plan is **exactly** the best one, and so it is at all 12 budgets we tried, from $25k to $500k and "
            "500 to 2,000 hours.")

c.how_the_graph_found_this(
    "Coverage is counted on (system, attack step) pairs: every attack step in the hospital threat profile "
    f"({lv['profile_techniques']} techniques) on every system whose software can run it "
    f"({lv['system_technique_pairs']:,} pairs). A pair counts *where it counts* when a control that is fully in "
    "place `PROTECTS` that system and `ALIGNS_WITH` an ATT&CK mitigation that `MITIGATES` the technique: a "
    "four-hop pattern that only a graph makes easy. *On paper* follows met HHS goals → NIST controls → "
    "techniques (CTID mappings); *defenses we have* drops the system condition. The switches mark a control as "
    "implemented in memory (`planner.Model.views`), the same model as the budget planner, whose default plan "
    f"($250k, 1,000 hours, likely costs) funds `{'`, `'.join(plan['funded'])}` → "
    f"{plan['after']['coverage_on_system']}%; all 14 controls give {ceiling}%. Nothing is written.",
    """
MATCH (s:System)-[:RUNS]->(p:Product)
WITH s, collect(p.platforms) AS lists
WITH s, reduce(acc = [], l IN lists | acc + [x IN l WHERE NOT x IN acc]) AS platforms
MATCH (t:Technique) WHERE t.id IN $profile AND any(x IN t.platforms WHERE x IN platforms)
RETURN s.id AS system, t.id AS technique,
       EXISTS { MATCH (c:Control {status: 'implemented'})-[:PROTECTS]->(s),
                      (c)-[:ALIGNS_WITH]->(:Mitigation)-[:MITIGATES]->(t) } AS covered_where_it_counts""")

c.chapter_nav(7)
