"""Screen 5: Budget planner (Executive view). What does a given budget buy?

Logic in src/queries/planner.py (greedy: most weighted risk reduction per dollar or per staff hour, whichever
covers more; only risk not yet covered; optional contractor hours bought with leftover cash),
costs in src/queries/costs.py (researched ranges, data/hospital/control_costs.csv). Two separate limits:
cash (the slider) and staff hours per year. Edited costs stay in this browser session; they can be
downloaded as CSV, never written to the source file. The only graph write: "Show this plan on the
Scorecard" stores a (:Snapshot {id: 'planned'}) in the hospital layer.
"""
import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)

st.title("Budget planner")
st.caption("What does a given budget buy? Costs are researched ranges for the fictional hospital NJ-CH-250, "
           "never quotes.")

model = c.planner_model(DB)
table = c.cost_table(DB)
names = table.set_index("control_id")["name"].to_dict()
conf = table.set_index("control_id")["confidence"].to_dict()
CONF_ICON = {"high": "🟢 high", "medium": "🟡 medium", "low": "🔴 low"}


def k(v):
    """Dollars as a rounded range-friendly label: $26k, $1.2M."""
    return f"${v / 1e6:,.1f}M" if v >= 1e6 else f"${v / 1000:,.0f}k" if v >= 1000 else f"${v:,.0f}"


# ------------------------------------------------------------------ settings
with st.container(border=True):
    s1, s2, s3 = st.columns([2, 1, 1])
    budget = s1.select_slider("Cash budget for the first year", options=list(range(0, 500_001, 5_000)), value=250_000,
                              format_func=k,
                       help="Cash only: licences, services, hardware, outside help. Staff time is the separate "
                            "limit on the right.")
    hours = s2.number_input("Staff hours available per year", 0, 10_000, 1_000, step=100,
                            help="Hours our own IT and security staff can give to new controls this year, on top "
                                 "of running what we have. 1,000 hours is about half a full-time person.")
    case = s3.radio("Cost case", ["low", "likely", "high"], index=1, horizontal=True,
                    help="Every cost is a range. 'likely' is our best estimate; low and high show how much "
                         "the plan depends on prices.")
    rate = c.pl.CONTRACTOR_RATE[case]
    contractors = st.toggle(
        f"Use unspent cash to buy contractor hours (about ${rate:,.0f}/h)",
        help=f"When our own staff hours run out, leftover cash pays an outside contractor or managed security "
             f"provider for the remaining work. Rate: {c.pl.CONTRACTOR_SOURCE[0]}: 25th percentile / median / 75th "
             f"percentile = ${c.pl.CONTRACTOR_RATE['low']:,.0f} / ${c.pl.CONTRACTOR_RATE['likely']:,.0f} / "
             f"${c.pl.CONTRACTOR_RATE['high']:,.0f} an hour for the low / likely / high cost case. Confidence: "
             f"{c.pl.CONTRACTOR_CONFIDENCE} (government source used as a proxy: ceiling prices for federal buyers, standing in for "
             "proxy for what a hospital would pay). Some work, such as planning clinical downtime, can't really "
             "be handed to a contractor.")
contractor_rate = rate if contractors else None

# ------------------------------------------------------------------ editable costs (session only)
edits = st.session_state.get("planner_edits", {}).get(case)
costs = c.pl.scenario_costs(table, case, edits)
edited = edits is not None
plan = model.plan(costs, budget, hours, contractor_rate=contractor_rate)
before, after = plan["before"], plan["after"]

# ------------------------------------------------------------------ the answer in one sentence
funded = plan["funded"]
cover_funded = funded[funded["why"] == "adds coverage"]
binding_text = {
    "staff hours": f"**Staff hours ran out first**: {plan['hours_used']:,.0f} of {hours:,} hours are used but "
                   f"only {k(plan['cash_used'])} of the {k(budget)} cash. More money alone buys nothing more; "
                   "more staff time (or managed services that save it) does.",
    "cash": f"**Cash ran out first**: {k(plan['cash_used'])} of {k(budget)} used"
            + (f", including {k(plan['contractor_cash'])} for {plan['contractor_hours']:,.0f} contractor hours."
               if plan["contractor_hours"] else f", with {plan['hours_left']:,.0f} staff hours to spare."),
    "both": f"**Both limits bind**: {k(plan['cash_used'])} of {k(budget)} cash and {plan['hours_used']:,.0f} of "
            f"{hours:,} staff hours used; the next controls need more of both.",
    "none": "**Neither limit binds**: every control that adds coverage is funded"
            + (f" ({plan['contractor_hours']:,.0f} contractor hours bought for {k(plan['contractor_cash'])})."
               if plan["contractor_hours"] else "."),
}[plan["binding"]]
st.subheader(f"A {k(budget)} budget with {hours:,} staff hours is best spent on…")
if funded.empty:
    st.info("Nothing fits within these limits.")
else:
    st.markdown("  \n".join(
        f"{i + 1}. **{r['control']} {names[r['control']]}**: about {k(r['cash'])} cash and {r['hours']:,.0f} h"
        + (f" (+ {r['contractor_hours']:,.0f} contractor hours, included in the cash)" if r["contractor_hours"] else "")
        + (f", covers {r['risk_gain']:.1f} points more of the weighted risk" if r["risk_gain"] >= 0.05
           else ", covers under 0.1 points more of the weighted risk" if r["risk_gain"] > 0
           else " (HHS goal; adds no ATT&CK coverage)")
        for i, r in funded.iterrows()))
st.markdown(binding_text)

m = st.columns(4)
bands = {cs: model.plan(c.pl.scenario_costs(table, cs, st.session_state.get("planner_edits", {}).get(cs)),
                        budget, hours, contractor_rate=c.pl.CONTRACTOR_RATE[cs] if contractors else None)["after"]
         for cs in ["low", "likely", "high"]}
band_txt = lambda key: f"Range across cost cases: {bands['high'][key]}% (high costs) to {bands['low'][key]}% (low costs)"
with m[0].container(border=True):
    st.metric("Coverage on the system", f"{after['coverage_on_system']}%",
              f"{after['coverage_on_system'] - before['coverage_on_system']:+.1f} points from {before['coverage_on_system']}%")
    st.caption("**The headline figure**, as on the Scorecard. " + band_txt("coverage_on_system") + ".")
with m[1].container(border=True):
    st.metric("Weighted risk covered", f"{after['risk_covered']}%",
              f"{after['risk_covered'] - before['risk_covered']:+.1f} points from {before['risk_covered']}%",
              help="Each (system, technique) pair weighted by how central the technique is to hospital "
                   "ransomware (Personalized PageRank) x how critical the system's clinical services are (1-5).")
    st.caption("**What the planner ranks by, not the headline.** " + band_txt("risk_covered") + ".")
with m[2].container(border=True):
    st.metric("Cash used", k(plan["cash_used"]))
    st.caption(f"Of {k(budget)}. {case.capitalize()} costs{' (with your edits)' if edited else ''}; first year, one-time + yearly.")
with m[3].container(border=True):
    st.metric("Staff hours used", f"{plan['hours_used']:,.0f}")
    st.caption(f"Of {hours:,}. Our own people's time, valued separately from cash."
               + (f" Plus {plan['contractor_hours']:,.0f} contractor hours." if plan["contractor_hours"] else ""))

st.caption("**Two different percentages.** *Coverage on the system* is the headline used on every screen: the "
           "share of (system, attacker technique) pairs where a control in place there stops the technique "
           f"(today {before['coverage_on_system']}%). *Weighted risk covered* counts the same pairs, but weights "
           "each by how central the technique is to hospital ransomware and how critical the system's clinical "
           f"services are (today {before['risk_covered']}%). The planner ranks controls by weighted risk; the "
           "headline is reported alongside.")

# ------------------------------------------------------------------ funded vs deferred
st.subheader("Funded and deferred")
show = lambda df, extra: df.assign(
    name=df["control"].map(names), confidence=df["control"].map(lambda x: CONF_ICON[conf[x]]))[
    ["control", "name", "cash", "hours"] + (["contractor_hours"] if "contractor_hours" in df and contractors else [])
    + ["risk_gain", "confidence", extra]]
colcfg = {"control": st.column_config.TextColumn("Control", width="small"),
          "name": st.column_config.TextColumn("What", width="medium"),
          "cash": st.column_config.NumberColumn("Cash, first year", format="$%,.0f"),
          "hours": st.column_config.NumberColumn("Staff hours", format="%,.0f"),
          "contractor_hours": st.column_config.NumberColumn("Contractor hours", format="%,.0f",
                                                            help="Bought with cash (included in the cash column)"),
          "risk_gain": st.column_config.NumberColumn("Risk covered (+ points)", format="%.1f",
                                                     help="Extra weighted risk covered, in the order funded"),
          "confidence": st.column_config.TextColumn(
              "Cost confidence", help="high = public price list or government source; medium = published survey, "
                                      "or a government source used as a proxy; "
                                      "low = vendor blog / vendor-affiliated estimate, or our assumption"),
          "why": st.column_config.TextColumn("Why", width="large")}
st.markdown(f"**Funded ({len(funded)})**, in the order chosen")
st.dataframe(show(funded, "why"), hide_index=True, width="stretch", column_config=colcfg)
st.markdown(f"**Deferred ({len(plan['deferred'])})**")
st.dataframe(show(plan["deferred"], "why"), hide_index=True, width="stretch", column_config=colcfg)
st.caption(f"Order: most extra weighted risk covered **{c.pl.RANK_NAMES[plan['rank']]}** (see \"How the planner "
           "chooses\" below), counting only risk not already covered. Controls that add no ATT&CK coverage are "
           "funded afterwards, cheapest first, if money and hours remain.")
st.info("**C19b medical-device access control adds nothing to these coverage figures**, and that is a limit of "
        "the model, not of the control: MITRE ATT&CK Enterprise doesn't model infusion pumps, monitors or imaging "
        "devices, so no technique here is stopped by it. The network zones themselves (C19a) do count. C12 asset "
        "inventory, C13–C15 and C21 also have no ATT&CK mitigation link; they serve the HHS goals.", icon="ℹ️")

# ------------------------------------------------------------------ tight vs fully funded
st.subheader("Tight, your budget, fully funded")
full_cash, full_hours = float(costs["cash"].sum()), float(costs["hours"].sum())
TIGHT = 25_000
compare = {f"Tight: {k(TIGHT)}, {hours:,} h": model.plan(costs, TIGHT, hours, contractor_rate=contractor_rate),
           f"Your budget: {k(budget)}, {hours:,} h": plan,
           f"Fully funded: {k(full_cash)}, {full_hours:,.0f} h": model.plan(costs, full_cash, full_hours)}
rows = {}
for label, p in compare.items():
    ids = list(p["funded"]["control"])
    rows[label] = {"Controls funded": f"{len(ids)}: {', '.join(ids) if ids else 'none'}",
                   "Cash used": k(p["cash_used"]), "Staff hours used": f"{p['hours_used']:,.0f}"
                   + (f" + {p['contractor_hours']:,.0f} contractor" if p["contractor_hours"] else ""),
                   "Coverage on the system (headline)": f"{p['after']['coverage_on_system']}%",
                   "Weighted risk covered (ranking)": f"{p['after']['risk_covered']}%",
                   "Compliance view": f"{p['after']['coverage_compliance']}%",
                   "Limit that bound": p["binding"]}
st.dataframe(pd.DataFrame(rows), width="stretch", column_config={"_index": st.column_config.TextColumn("")})
st.caption(f"Today: {before['coverage_on_system']}% on the system, {before['risk_covered']}% of the weighted risk. "
           f"Even fully funded, on-the-system coverage stops at {compare[list(compare)[-1]]['after']['coverage_on_system']}%: "
           f"the rest needs defenses none of our planned controls provide (the ATT&CK ceiling is "
           f"{c.scorecard(DB)['levels']['on_system_ceiling']}%).")

# ------------------------------------------------------------------ staff-hours sensitivity
st.subheader("Does the answer depend on the staff-hours guess?")
SENS_HOURS = [500, 1_000, 2_000]
sens = []
for h in SENS_HOURS:
    own, bought = model.plan(costs, budget, h), model.plan(costs, budget, h, contractor_rate=rate)
    sens.append({"Staff hours a year": f"{h:,}" + (" (yours)" if h == hours else ""),
                 "Controls funded": f"{len(own['funded'])}: {', '.join(own['funded']['control'])}",
                 "Cash spent": k(own["cash_used"]), "Coverage on the system": f"{own['after']['coverage_on_system']}%",
                 "Weighted risk covered": f"{own['after']['risk_covered']}%", "Limit that bound": own["binding"],
                 "With contractor hours": f"{bought['after']['coverage_on_system']}% coverage on the system; "
                                          f"{k(bought['cash_used'])} spent ({bought['contractor_hours']:,.0f} h bought)"})
sens = pd.DataFrame(sens)
st.dataframe(sens, hide_index=True, width="stretch", column_config={
    "Staff hours a year": st.column_config.TextColumn("Staff hours", width="small"),
    "Limit that bound": st.column_config.TextColumn("Limit", width="small"),
    "With contractor hours": st.column_config.TextColumn("With contractor hours", width="medium")})
own_plans = {h: model.plan(costs, budget, h) for h in SENS_HOURS}
bought_plans = {h: model.plan(costs, budget, h, contractor_rate=rate) for h in SENS_HOURS}
full_cov = model.plan(costs, float(costs["cash"].sum()), float(costs["hours"].sum()))["after"]["coverage_on_system"]
cov = " → ".join(f"{own_plans[h]['after']['coverage_on_system']}%" for h in SENS_HOURS)
cash_txt = " / ".join(k(own_plans[h]["cash_used"]) for h in SENS_HOURS)
st.caption(f"All at {k(budget)} cash and {case} costs. From 500 to 1,000 to 2,000 staff hours, on-the-system "
           f"coverage goes {cov}, while the cash actually spent stays at {cash_txt} of {k(budget)}: the money is "
           f"there; the people to use it are the limit (fully funded: {full_cov}%). Buying contractor hours with "
           f"leftover cash (about ${rate:,.0f}/h, GSA CALC+ median, confidence {c.pl.CONTRACTOR_CONFIDENCE}) "
           f"gives " + " / ".join(f"{bought_plans[h]['after']['coverage_on_system']}%" for h in SENS_HOURS)
           + ". Contractor cash also funds HHS-goal controls once coverage is maxed out.")

# ------------------------------------------------------------------ ranking rule
with st.expander("How the planner chooses (and why it is not a guaranteed best plan)"):
    rc = plan["rank_compare"]
    st.dataframe(pd.DataFrame([{"Ranking rule": c.pl.RANK_NAMES[r] + (" (used)" if r == plan["rank"] else ""),
                                "Controls funded": ", ".join(v["funded"]), "Cash used": k(v["cash_used"]),
                                "Weighted risk covered (decides)": f"{v['risk_covered']}%",
                                "Coverage on the system": f"{v['coverage_on_system']}%"} for r, v in rc.items()]),
                 hide_index=True, width="stretch")
    st.markdown(
        "The planner runs two greedy rules at your settings and keeps the one that covers more weighted risk "
        "(a tie goes to *risk per dollar*):\n"
        "- **risk per dollar**: extra weighted risk per dollar of first-year cost (cash plus staff time at BLS "
        "pay rates). Best when cash is the limit.\n"
        "- **risk per staff hour**: extra weighted risk per hour of our own people's time. Best when hours "
        "are the limit.\n\n"
        "With two limits at once, neither rule, nor the better of the two, is guaranteed to find the best "
        "possible plan: this is a **greedy heuristic with two limits, not a guaranteed optimum**. With 14 "
        "controls it stays easy to explain, which matters more here than squeezing out the last tenth of a point.")

# ------------------------------------------------------------------ diminishing returns
st.subheader("Where extra money stops helping")
budgets = np.unique(np.r_[np.arange(0, max(full_cash, budget) + 10_000, 10_000), budget])
limits = list(dict.fromkeys([hours, 2 * hours, int(full_hours)]))
fig = go.Figure()
shades = [c.COLORS["covered"], c.COLORS["partial"], c.COLORS["neutral"]]
for h, color in zip(limits, shades):
    cv = model.curve(costs, budgets, h, contractor_rate=contractor_rate)
    fig.add_scatter(x=cv["budget"], y=cv["risk_covered"], mode="lines", line={"shape": "hv", "color": color,
                    "width": 3 if h == hours else 2, "dash": "solid" if h == hours else "dot"},
                    name=f"{h:,} staff hours" + (" (yours)" if h == hours else " (every control)" if h == int(full_hours) else ""))
fig.add_vline(x=budget, line_dash="dash", line_color=c.COLORS["neutral"],
              annotation_text=f"your budget {k(budget)}", annotation_position="bottom right")
fig.add_hline(y=before["risk_covered"], line_dash="dot", line_color=c.COLORS["uncovered"],
              annotation_text=f"today {before['risk_covered']}%", annotation_position="top left")
fig.update_layout(height=380, margin={"t": 20, "b": 10, "l": 10, "r": 10}, plot_bgcolor="white",
                  xaxis={"title": "Cash budget, first year", "tickprefix": "$", "tickformat": "~s"},
                  yaxis={"title": "Weighted risk covered (not the headline)", "ticksuffix": "%"},
                  legend={"orientation": "h", "y": -0.25})
st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
st.caption("Each line is the best greedy plan at every cash budget, for a given number of staff hours. The "
           "steepest gains come from the first few tens of thousands of dollars (backups, configuration "
           "baselines, server EDR); after that each extra dollar buys less, and segmentation is the last, "
           "most expensive step. With few staff hours the line goes flat early: time, not money, is the limit.")

# ------------------------------------------------------------------ context
with st.container(border=True):
    a = c.pl.ASCENSION
    st.markdown(f"**For scale: what one attack cost.** {a['text']}")
    st.caption(a["caveat"] + " Sources: " + "; ".join(f"[{t}]({u})" for t, u in a["sources"]))
    st.markdown(f"Fully funding every control in this planner: about **{k(full_cash)} cash** in the first year "
                f"({case} costs), plus {full_hours:,.0f} staff hours.")

# ------------------------------------------------------------------ edit costs
with st.expander("Change the costs (e.g. type in a quote you received)"):
    st.caption(f"Editing the **{case}** case. Changes stay in this browser session and re-plan immediately; the "
               "researched figures in data/hospital/control_costs.csv are never changed. Sources: "
               "docs/COST_RESEARCH.md.")
    base = c.pl.scenario_costs(table, case)
    editor_df = costs[["cash", "hours"]].assign(name=lambda d: d.index.map(names),
                                                confidence=lambda d: d.index.map(lambda x: CONF_ICON[conf[x]]),
                                                researched_cash=base["cash"], researched_hours=base["hours"])
    new = st.data_editor(
        editor_df.reset_index()[["control", "name", "cash", "hours", "researched_cash", "researched_hours",
                                 "confidence"]],
        key=f"cost_editor_{case}", hide_index=True, width="stretch",
        disabled=["control", "name", "researched_cash", "researched_hours", "confidence"],
        column_config={**colcfg, "cash": st.column_config.NumberColumn("Cash, first year (edit)", min_value=0,
                                                                         format="$%,.0f"),
                       "hours": st.column_config.NumberColumn("Staff hours (edit)", min_value=0, format="%,.0f"),
                       "researched_cash": st.column_config.NumberColumn("Researched cash", format="$%,.0f"),
                       "researched_hours": st.column_config.NumberColumn("Researched hours", format="%,.0f")})
    new = new.set_index("control")[["cash", "hours"]].astype(float)
    if not new.equals(costs[["cash", "hours"]]):
        changed = new.ne(base[["cash", "hours"]]).any(axis=1)
        st.session_state.setdefault("planner_edits", {})[case] = new[changed] if changed.any() else None
        st.rerun()
    b1, b2 = st.columns(2)
    b1.download_button("Download these costs as CSV", new.join(editor_df[["name"]]).to_csv().encode(),
                       file_name=f"planner_costs_{case}.csv", mime="text/csv")
    if edited and b2.button("Reset to the researched costs"):
        st.session_state["planner_edits"].pop(case, None)
        st.session_state.pop(f"cost_editor_{case}", None)
        st.rerun()

# ------------------------------------------------------------------ save for the scorecard
st.divider()
saved = c.scorecard(DB)["snapshots"]
saved = saved[saved["id"] == "planned"]
if not saved.empty:
    st.caption(f"On the Scorecard now: {saved.iloc[0]['label']} (saved {saved.iloc[0]['date']}).")
if st.button("Show this plan on the Scorecard", type="primary",
             help="Stores this plan as the 'after the planned budget' bar (one (:Snapshot) node; saving again "
                  "replaces it)."):
    label = c.pl.save_plan(c.driver(), plan, budget, hours, case, edited, database=DB)
    c.scorecard.clear()
    st.success(f"Saved: {label}. Open the Scorecard to see it.")
