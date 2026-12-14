"""Chapter bodies for every hospital other than Willowmere (docs/MULTI_HOSPITAL_PLAN.md 4).

Willowmere's chapters keep their hand-drawn pictures and words (gate G2). Each chapter file in story/chapters/
calls the matching function here when the session shows another hospital, then stops. Everything comes from
that hospital's database, the registry (names) and its compiled folder (costs, budget); nothing is fixed to a
hospital. Each empty case has its sentence (plan section 4 table), and "none found" never reads as "safe".
"""
from datetime import date

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import common as c
import scenes
import scenes_any
from graph_anim import graph_animation
from queries import story as story_q

NOT_SAFE = ("This does not mean {short} is safe: it means nothing matched with your answers and our product "
            "library. Products we can't match yet are listed in the health check.")


def why(lines):
    """The "Why this number?" expander under a headline: the chain of connections, the rules or answers that
    made them, and which facts are assumed and which are real."""
    with st.expander("Why this number?"):
        for line in lines:
            st.markdown(line)


def made_by_summary(rows):
    """'5 by rule R01, 3 by rule R05, ...' from derived_by values."""
    counts = pd.Series([r for r in rows]).value_counts()
    return ", ".join(f"{n} by {k.replace('rule:', 'rule ')}" for k, n in counts.items())


def info(DB):
    return c.hospital_info(DB)


# ---------------------------------------------------------------- 1
def chapter1(DB):
    short = info(DB)["short"]
    rows = c.department_systems(DB)
    scene, meta = scenes_any.meet_hospital(rows, short, DB)
    centre = c.system_label(DB, meta["centre"])
    c.chapter_header(1)
    c.headline(f"<b>{len(meta['needs'])} of {len(meta['departments'])}</b> departments can't work normally "
               f"without one system: {centre.lower()}.")
    why([f"Each department is linked to the systems it needs (`SUPPORTS`). {len(meta['needs'])} of the "
         f"{len(meta['departments'])} departments link to **{centre}**.",
         "These links come from the shared library (`data/library/system_departments.csv`): which kind of system "
         "a kind of department needs. All of them are **assumed** for a typical hospital, not measured."])
    graph_animation(**scene)
    st.markdown(f"Like every hospital, {short} runs on computers. Each department needs a few systems, and most need "
                "the same one. When ransomware locks that system, care slows down everywhere at once. That has "
                "already happened:")
    left, right = st.columns(2)
    left.markdown('<div class="tg-case"><b>Change Healthcare, February 2024.</b> Ransomware hit a company that '
                  "handles insurance claims and prescriptions for much of the country. Pharmacies struggled to "
                  "fill prescriptions, and many hospitals went weeks without payment.</div>", unsafe_allow_html=True)
    right.markdown('<div class="tg-case"><b>Ascension, May 2024.</b> Ransomware hit one of the largest US hospital '
                   "chains. Staff lost patient records, lab, surgery and medication systems for weeks and went "
                   "back to paper. Some ambulances were sent to other hospitals.</div>", unsafe_allow_html=True)
    left_out = ", ".join(f"`{s}`" for s in meta["left_out"]) or "none"
    c.how_the_graph_found_this(
        "Every department and every computer system is a dot; a connection means *this system supports this "
        f"department* (`SUPPORTS`). The middle dot is the system most departments need (`{meta['centre']}`). "
        f"Systems that serve four or more departments besides it are left out of the picture so it stays readable: "
        f"{left_out}. The ring order keeps each system's departments next to each other.",
        """
MATCH (s:System)-[:SUPPORTS]->(d:ClinicalService)
RETURN s.name AS system, count(d) AS departments, collect(d.name) AS which
ORDER BY departments DESC""")
    c.chapter_nav(1)
    c.footnote(c.fictional_line(DB))


# ---------------------------------------------------------------- 2
def chapter2(DB):
    short = info(DB)["short"]
    totals = c.source_totals(DB)
    rows, sub = c.slice_any(DB)
    scene = scenes_any.building_any(rows, totals, sub, DB, short)
    hidden = [r for r in rows if not r["exists"]]
    c.chapter_header(2)
    c.headline(f"The graph adds <b>{totals['joins']:,}</b> connections that link three separate sources together.")
    graph_animation(**scene)
    st.markdown(f"Three sources, made separately: **MITRE ATT&CK** (hacker groups and their attack steps), **{short}** "
                "(departments, systems and defenses, built from a short profile and a shared library) and **CISA**, "
                "the US government's cyber agency (warnings, and the list of flaws hackers are actively using). "
                "Matching them is what turns three lists into one graph.")
    if hidden:
        st.markdown(f'<p class="tg-note">{len(hidden)} connections of the usual example don\'t exist at {short}, '
                    "so they are left out of the picture.</p>", unsafe_allow_html=True)
    c.simple_table(["Source", "Dots", "Connections"],
                   [["MITRE ATT&CK", totals["nodes"]["MITRE ATT&CK"], totals["rels"].get("MITRE ATT&CK", 0)],
                    [short, totals["nodes"]["Willowmere"], totals["rels"].get("Willowmere", 0)],
                    ["Government", totals["nodes"]["Government"], totals["rels"].get("Government", 0)],
                    ["Connections joining the sources", None, totals["joins"]],
                    ["Whole graph", totals["total_nodes"], totals["total_rels"]]], strong_last=True)
    with st.expander("How the graph found this"):
        st.markdown("One query counts every connection by the types at its two ends; a connection whose ends come "
                    "from different sources is a *join*. The example slice uses the same groups and attack steps as "
                    "every hospital and this hospital's own route (chapter 3) in the flaw, product and system "
                    "slots. Connections not in this hospital's graph: "
                    + (", ".join(f"`{r['a']} {r['type']} {r['b']}`" for r in hidden) or "none") + ".")
    c.chapter_nav(2)


# ---------------------------------------------------------------- 3
def chapter3(DB):
    short = info(DB)["short"]
    path = c.best_route(DB)
    doors = c.door_routes(DB)
    c.chapter_header(3)
    options = (["From the internet (a known flaw)"] if path else []) + (["Through an outside party's access"] if doors else [])
    if not options:
        c.headline("No attack route found <b>with your answers and our product library</b>.")
        st.markdown(NOT_SAFE.format(short=short))
        c.chapter_nav(3)
        return
    choice = st.radio("Which route?", options, horizontal=True, key="route_any")
    if choice.startswith("From the internet"):
        ids, d = path["ids"], path["detail"]
        implemented = [x for x in path["defenses"] if x["status"] == "implemented"]
        entry, dept = c.system_label(DB, ids["entry"]).lower(), c.dept_label(ids["service"])[0]
        r = path["route"]
        if implemented and d["ctid_mapping"] == "kev_description":
            # the step comes from a route override: a person read CISA's description as a login bypass (Valid
            # Accounts), as for Willowmere's Fortinet flaw, so the account defenses count on paper only
            c.headline(f"A flaw hackers are using right now can reach <b>{dept}</b> in four steps. On paper, "
                       f"<b>{len(implemented)}</b> defenses fully in place cover it, but the flaw skips logging in, "
                       "so in reality none of them stop it.")
        else:
            c.headline(f"A flaw hackers are using right now can reach <b>{dept}</b> in four steps; "
                       f"{'no defense' if not implemented else f'{len(implemented)} defenses'} fully in place "
                       f"count{'s' if len(implemented) <= 1 else ''} against it.")
        why([f"Route: the flaw affects the **{path['product']['name']}**, which the **{c.system_label(DB, ids['entry'])}** runs; "
             f"that system needs the **{c.system_label(DB, ids['hub'])}**, which the **{c.system_label(DB, ids['system'])}** "
             f"also needs, and that supports **{dept}**.",
             "Picked by fixed rules, in order: usable from the internet (here: the government's description of the "
             "flaw), known use by ransomware gangs, not covered, the most critical department, then the newest flaw.",
             "The flaw and its ransomware use are **real** (CISA). The product, the systems and the links between them "
             f"are **assumed** answers in {short}'s profile; the matching rule for this product is **not reviewed yet**."])
        vendor = path["product"]["name"].split(" ")[0]
        graph_animation(**scenes_any.route_scene(path, DB, flaw_label=f"{vendor} login flaw",
                                                 product_label=f"{vendor} device"))
        used = ", and ransomware gangs have used it" if d["ransomware_use"] == "Known" else ""
        st.markdown(f"This flaw is on the government list of flaws hackers are actively using{used}. It is on the "
                    f"{vendor} device that runs {short}'s {entry}. From there an attacker follows connections that "
                    "already exist: systems that need the same sign-in, then the system the department works in.")
        c.how_the_graph_found_this(
            f"`{ids['cve']}` `AFFECTS` `{path['product']['id']}`, which `{ids['entry']}` `RUNS`; `{ids['entry']}` "
            f"`DEPENDS_ON` `{ids['hub']}`, which `{ids['system']}` also depends on; `{ids['system']}` `SUPPORTS` "
            f"`{ids['service']}`. "
            + (f"The step `{ids['technique']}` ({d['technique']}) comes from our route override "
               "(`kev_route_overrides.csv`, read from CISA's description, not reviewed yet), not from CTID. "
               if d["ctid_mapping"] == "kev_description" else
               f"CTID maps the flaw to `{ids['technique']}` ({d['technique']}) ({d['ctid_mapping'].replace('_', ' ')}). ")
            + f"Route ranking: internet evidence {r['internet_evidence']} "
            f"(2 = KEV description), ransomware {r['ransomware']}, covered {r['covered']}, criticality "
            f"{r['criticality']}. The network and the internet line are not used as hubs (every route passes them).",
            story_q.ROUTES_Q)
    else:
        labels = [f"{c.system_label(DB, x['door']).replace(' access', '')}" for x in doors]
        pick = st.radio("Which outside party?", labels, horizontal=True, key="door_any")
        door = doors[labels.index(pick)]
        dept = c.dept_label(door["service"])[0]
        mfa = "no multi-factor login" if door["mfa"] == "no" else "multi-factor login not confirmed"
        c.headline(f"<b>{len(doors)}</b> outside parties can connect in without confirmed multi-factor login; "
                   f"this one reaches {dept}.")
        why([f"The profile lists every outside party that can connect in, with its tool and whether it uses "
             f"multi-factor login. {len(doors)} answered *no* or *don't know*.",
             f"This one ({mfa}) reaches the **{c.system_label(DB, door['target'])}** (library: which systems each "
             f"kind of party supports), which supports **{dept}**. All of this is **assumed**."])
        graph_animation(**scenes_any.door_scene(door, DB))
        st.markdown(f"Outside companies connect in to support their systems. Without multi-factor login, a stolen "
                    f"password is enough to come in the same way. For rural hospitals with an outside IT company and "
                    f"several vendors, this is often the most realistic way in, and it needs no flaw at all.")
        c.how_the_graph_found_this(
            f"`{door['door']}` (`mfa: {door['mfa']}`) `CONNECTS_TO` `{door['target']}`, which supports "
            f"`{door['service']}` (directly, or through a system that needs it).", story_q.DOORS_Q)
    c.chapter_nav(3)


# ---------------------------------------------------------------- 6
def chapter6(DB):
    short = info(DB)["short"]
    wp = c.weak_point_any(DB)
    supports = c.department_systems(DB)
    _, depends = c.hospital_map(DB)
    services = pd.DataFrame(wp["services"])
    top = services.iloc[0]
    share = wp["top3_share"][top["service"]]
    centre_label = c.system_label(DB, wp["centre"])
    n_dept = len({r["service"] for r in supports})
    c.chapter_header(6)
    c.headline(f"If the <b>{centre_label.lower()}</b> goes down, {len(wp['systems_hit'])} systems stop and "
               f"{len(wp['departments_hit'])} of {n_dept} departments lose something.")
    chains = c.why_depends(DB, wp["centre"])
    real = sum(r["source_type"] == "real" for r in chains)
    why([f"The {centre_label.lower()} was picked by rule: the system whose failure stops the most departments "
         "(ties: the most systems, then the most systems that need it directly). The firewall and network are left "
         "out: every system needs them, so they would always win (see the note at the bottom).",
         f"Behind the ripple are {len(chains)} *needs* connections: {made_by_summary([r['made_by'] for r in chains])}. "
         f"{real} of them are real facts; the rest are **assumed** from the profile and the library's rules.",
         "The rules: " + "; ".join(sorted({f"{r['made_by'].replace('rule:', 'rule ')}: {r['why']}" for r in chains}))])
    notes = [f"Many systems need the {centre_label.lower()}", f"If the {centre_label.lower()} goes down…",
             f"…{len(wp['departments_hit'])} of {n_dept} departments lose something",
             f"Most exposed of all: {c.dept_label(top['service'])[0].lower()}"]
    scene, via, dist = scenes_any.ripple_scene(wp["centre"], centre_label, supports, depends, wp["systems_hit"],
                                               wp["departments_hit"], DB, notes, most_exposed=top["service"])
    graph_animation(**scene)
    st.markdown(f'<p class="tg-note">The picture shows one route to each department; a line from the middle means '
                f'"needs it, directly or through other systems". The counter counts all {len(wp["systems_hit"])} '
                "systems that stop.</p>", unsafe_allow_html=True)
    if wp["centre"] == "SYS-INET":
        st.markdown(f"{short}'s patient records, image archive and sign-in are hosted outside the hospital and reached "
                    "over **one internet line**. If that line goes down, those systems are out of reach, and everything "
                    "that signs in through them stops too. A second line from another provider removes this single "
                    "point of failure.")
    else:
        st.markdown(f"Many systems at {short} need the {centre_label.lower()}. If it goes down, "
                    f"{len(wp['systems_hit'])} systems stop.")
    st.markdown(f"**Most exposed department: {c.dept_label(top['service'])[0]}**, in the top 3 under "
                f"{'every one' if share == 100 else f'{share:.0f}%'} of 1,000 ways of weighing the risks.")

    st.subheader("The recovery trap")
    if wp["cycles"]:
        for cy in wp["cycles"]:
            st.markdown(f"The **{cy['a_name']}** and the **{cy['b_name']}** need each other: after an attack, neither "
                        "can be brought back first.")
    else:
        st.markdown(f"No recovery trap found with {short}'s answers: no two systems need each other. (A trap is two "
                    "systems that each need the other to start, like an on-site login system running on the virtual "
                    "servers it lets people into.)")
    with st.expander("How the graph found this"):
        st.markdown("**Ripple:** `(s:System)-[:DEPENDS_ON*1..]->(centre)`, then `SUPPORTS` to departments. "
                    "**Trap:** `DEPENDS_ON` in both directions between two systems. **Ranking:** the notebook's "
                    "weighted score, re-run with 1,000 random weightings.")
        st.code(story_q.CENTRE_Q.strip(), language="cypher")
        st.dataframe(pd.DataFrame(wp["ranking"]), hide_index=True, use_container_width=True)
        st.dataframe(pd.DataFrame(chains), hide_index=True, use_container_width=True)
    c.chapter_nav(6)
    if wp["network"]:
        c.footnote(f"Not counted as the centre: the firewall and network. Every system needs it, so it would always "
                   f"win: its failure stops {wp['network']['systems']} systems and {wp['network']['departments']} "
                   "departments.")


# ---------------------------------------------------------------- 7
def chapter7(DB):
    short = info(DB)["short"]
    dm = c.defense_model_any(DB)
    model, lv, plan, b = dm["model"], dm["levels"], dm["plan"], dm["budget"]
    lo, hi = dm["range_now"]
    alo, ahi = dm["range_after"]
    cols = {k: v for k, v in dm["columns"].items() if k != "none"}
    c.chapter_header(7)
    rng = (lambda a, z: f"{a:.0f}%" if round(a) == round(z) else f"{a:.0f}–{z:.0f}%")
    c.headline(f"With {c.money(b['cash'])} a year, the plan takes attack steps covered where it counts from "
               f"<b>{rng(lo, hi)}</b> to <b>{rng(alo, ahi)}</b>.")
    why([f"Coverage counts (system, attack step) pairs: {len(model.pairs):,} pairs where an attack step used "
         f"against hospitals can run on one of {short}'s systems. Pairs on systems the vendor runs count only for "
         "sign-in and access steps (the rest are the vendor's job).",
         f"A range, because {len(plan['verify_first'])} defenses have **unknown** answers: the low end counts them "
         "as missing, the high end as in place.",
         f"The defenses' answers are **assumed** (profile); their costs are research prices for a 250-bed community hospital, scaled "
         f"to {short}'s size where a cost grows with size (compile report)."])

    shown = st.session_state.get("fixany_shown", [])
    for cid in cols:
        st.session_state.setdefault(f"fixany_{cid}", cid in shown)

    def all_on():
        for cid in cols:
            st.session_state[f"fixany_{cid}"] = True
    st.markdown(f"**Switch on a defense** to see which attack steps it covers. These are the "
                f"{len(cols)} the budget planner picks first for {short}'s budget.")
    boxes = st.columns(max(len(cols), 1))
    for col, cid in zip(boxes, cols):
        r = dm["ranges"][cid]
        col.toggle(c.defense_label(cid), key=f"fixany_{cid}")
        col.caption(f"**{scenes_any.VERBS.get(cid, 'helps block it').capitalize()}.** {r['hours_min']:,.0f}–"
                    f"{r['hours_max']:,.0f} hours, {c.money(r['cash_min'])}–{c.money(r['cash_max'])} a year")
    st.button(f"Switch on all {len(cols)}, one by one", on_click=all_on)
    now = [cid for cid in cols if st.session_state[f"fixany_{cid}"]]
    funded, states = list(shown), []
    all_steps = [t for v in dm["columns"].values() for t in v]

    def state(label):
        return {"label": label, "funded": list(funded), "coverage": model.views(funded)["coverage_on_system"],
                "shares": story_q.step_shares(model, all_steps, funded)}
    states.append(state(""))
    for cid in [x for x in shown if x not in now]:
        funded.remove(cid)
        states.append(state(f"{c.defense_label(cid)} off"))
    for cid in [x for x in now if x not in shown]:
        funded.append(cid)
        states.append(state(f"{c.defense_label(cid)} on"))
    st.session_state["fixany_shown"] = now
    graph_animation(**scenes_any.fix_scene(dm["columns"], dm["step_names"], states, dm["ceiling"]))

    if plan["verify_first"]:
        st.subheader("Verify first")
        st.markdown("Nobody could say whether these defenses are in place. Checking costs no money, only a few hours "
                    f"of your own time ({b['verify_hours_each']} hours each, {plan['verify_hours']:.0f} in total), and "
                    "it can move coverage by several points either way, so the plan does it before buying anything:")
        for cid in plan["verify_first"]:
            st.markdown(f"- **{c.defense_label(cid)}**")

    st.subheader("Three honest answers to “how covered are we?”")
    c.bars([
        ("On paper", lv["compliance"], "#9aa7b0",
         "The hospital meets the government's security goals that are meant to cover the attack step."),
        ("Defenses we have", lv["mitigation"], c.PALETTE["system"],
         "A defense that is in place is meant to cover the step, somewhere in the hospital."),
        ("Where it counts", lo, c.PALETTE["defense"],
         f"The defense is in place on the system where the step runs ({rng(lo, hi)} with the unknown answers). "
         f"The dashed line is every defense in place: about {dm['ceiling']:.0f}%.", dm["ceiling"]),
    ])
    own, incl, bought = plan["own_hours_used"], plan["msp_included_hours_used"], plan["msp_bought_hours"]
    st.markdown(f"**Whose hours.** The plan needs {own:,.0f} hours of {short}'s own staff (of {b['own_hours']:,.0f}), "
                f"{incl:,.0f} hours already in the IT company's contract (of {b['msp_hours']:,.0f})"
                + (f", and {bought:,.0f} extra IT-company hours bought for about {c.money(plan['msp_cash'])} of the "
                   f"{c.money(b['cash'])}" if bought else "")
                + f". It spends {c.money(plan['cash_used'])} in all. For a small hospital, people's time is the limit, "
                "and buying it uses up most of the money.")
    pe = c.planner_vs_exact(DB)
    if pe["status"] != "skipped":
        gap = pe["gap_pp"]
        st.markdown(f'<p class="tg-note">The planner is a quick rule, not a guaranteed optimum. For {short}, trying '
                    f"every combination of the {len(pe['candidates'])} candidate defenses finds "
                    + ("the same coverage." if gap < 0.01 else f"a plan {gap:.2f} points better.") + "</p>",
                    unsafe_allow_html=True)
    c.how_the_graph_found_this(
        f"The budget planner's model (`planner.Model`), with {short}'s budget from its profile: "
        f"{c.money(b['cash'])} cash, {b['own_hours']:,.0f} own hours, {b['msp_hours']:,.0f} included IT-company "
        f"hours, extra hours at ${b['msp_rate'] or 0:,.2f}. Defenses with unknown answers "
        f"(`{'`, `'.join(plan['verify_first']) or 'none'}`) are verified, not bought. Funded in order: "
        f"`{'`, `'.join(plan['funded'])}`. Best case counts `GAP_ON {{answer: 'unknown'}}` as in place.",
        None)
    c.chapter_nav(7)


# ---------------------------------------------------------------- 8
def chapter8(DB):
    from alerts import kev_feed
    short = info(DB)["short"]
    w = c.newest_flaw(DB)
    supports, depends = c.hospital_map(DB)
    c.chapter_header(8)
    st.subheader("Something new arrives")
    if w is None:
        c.headline("Nothing new for your products this month <b>with our product library</b>.")
        st.markdown(NOT_SAFE.format(short=short))
    else:
        added = date.fromisoformat(w["date_added"])
        c.headline(f"When a new warning arrives, the graph shows in seconds that it reaches "
                   f"<b>{len(w['departments_hit'])}</b> departments.")
        why([f"The warning is the newest flaw on the government's list that matches a product {short} runs "
             f"(picked by query, not by hand): added {added.day} {added:%B %Y}, on the "
             f"**{c.system_label(DB, w['system'])}**.",
             f"Its reach: every system that needs that system, directly or not ({len(w['systems_hit'])}), and every "
             f"department those systems support ({len(w['departments_hit'])}).",
             "The flaw is **real** (CISA); the match to the product uses a rule that is **not reviewed yet**; the "
             "systems and links are **assumed** from the profile."])
        vendor = w["product_name"].split(" ")[0]
        notes = [f"{short}'s graph, as it is today", f"A new government warning about the {vendor} software arrives…",
                 f"…it reaches {len(w['departments_hit'])} departments, found in seconds"]
        scene, _, _ = scenes_any.ripple_scene(w["system"], c.system_label(DB, w["system"]), supports, depends,
                                              w["systems_hit"], w["departments_hit"], DB, notes,
                                              warning=f"{vendor} flaw")
        graph_animation(**scene)
        st.markdown(f"On {added.day} {added:%B %Y}, the government added a {vendor} flaw to its list of flaws hackers "
                    f"are actively using. It is the newest one that touches {short}'s software. **The graph answers "
                    "“does this affect us?” in seconds, because the connections already exist.**")

    st.subheader("Refresh in one click")
    with st.container(border=True):
        left, right = st.columns([2.2, 1])
        left.markdown(f"Ask the government's list for anything added since {short}'s data was loaded. Without "
                      "internet it says so and keeps working with the loaded data.")
        if right.button("Check for new warnings", type="primary", width="stretch", key="check_any"):
            try:
                with st.spinner("Asking the government's list…"):
                    st.session_state["warning_check_any"] = kev_feed.new_since_loaded(kev_feed.fetch_latest(timeout=5))
            except Exception as e:
                st.session_state["warning_check_any"] = e
        result = st.session_state.get("warning_check_any")
        loaded = kev_feed.loaded_catalog()
        if isinstance(result, Exception):
            st.info(f"No internet connection right now, so the app keeps using the list as loaded "
                    f"(released {loaded['dateReleased'][:10]}).", icon="📴")
        elif result is not None:
            summary, _ = result
            st.info(f"{summary['new_entries']} new flaws on the government's list since the data was loaded. "
                    "They join the graph when the data is refreshed.", icon="🆕")

    st.subheader("Progress over time")
    dm = c.defense_model_any(DB)
    model, funded, xs, ys = dm["model"], [], ["Today"], [dm["range_now"][0]]
    for cid in dm["plan"]["funded"]:
        if cid not in dm["columns"]:
            continue
        funded.append(cid)
        xs.append("+ " + c.defense_label(cid))
        ys.append(model.views(funded)["coverage_on_system"])
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=xs, y=ys, mode="lines+markers+text", text=[f"{v:.1f}%" for v in ys],
                             textposition="top center", textfont={"size": 17},
                             line={"color": c.PALETTE["defense"], "width": 4, "dash": "dash"}, marker={"size": 13},
                             name="Plan, not measurement", hoverinfo="skip"))
    fig.update_layout(height=360, margin={"l": 60, "r": 30, "t": 50, "b": 10}, font={"size": 16},
                      title={"text": "Attack steps covered where it counts (worst case): <b>plan, not measurement</b>",
                             "font": {"size": 19}},
                      yaxis={"ticksuffix": "%", "range": [min(ys) - 8, max(ys) + 8]}, showlegend=False,
                      plot_bgcolor="#ffffff", paper_bgcolor="#ffffff")
    st.plotly_chart(fig, theme=None, config={"displayModeBar": False, "staticPlot": True})
    st.markdown('<p class="tg-note">Only today\'s point is a measurement; the dashed line is chapter 7\'s plan.</p>',
                unsafe_allow_html=True)
    st.subheader("A monthly routine")
    st.markdown("""<div class="tg-steps">
<div class="tg-step"><span class="n">1</span><br><b>Refresh the data</b>
<p>Press “Check for new warnings” and rebuild the hospital when MITRE or the government publishes something new.</p></div>
<div class="tg-step"><span class="n">2</span><br><b>See what's new and who it affects</b>
<p>Follow each new warning through the graph to the systems and departments it reaches.</p></div>
<div class="tg-step"><span class="n">3</span><br><b>Answer the unknowns</b>
<p>Check one "don't know" answer a month and rebuild: the coverage range gets narrower.</p></div>
</div>""", unsafe_allow_html=True)
    c.how_the_graph_found_this("The warning is picked by query: the newest `Vulnerability` that `AFFECTS` a product "
                               "a system `RUNS` (ties: ransomware use, then reach). Its reach uses the same pattern "
                               "as chapter 6.", story_q.NEWEST_Q)
    c.chapter_nav(8)
