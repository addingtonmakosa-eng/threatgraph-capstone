"""Screen 1: Exposure map (Security workspace).

Where are we most exposed, and how could an attack get in? Every number comes from the same
functions as notebooks/Hospital_Layer.ipynb (src/queries/hospital.py, exposure.py, paths.py).
"""
import plotly.graph_objects as go
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)

FACTOR_LABELS = {
    "uncovered_techniques": "Uncovered techniques",
    "likely_kev": "Likely KEV flaws",
    "internet_facing": "Internet-facing",
    "dependencies": "Dependencies",
    "criticality": "Service criticality",
}
FACTOR_HELP = {
    "uncovered_techniques": "Threat-profile techniques that can run here and that no implemented control covers",
    "likely_kev": "Known-exploited flaws (CISA KEV) in products here that likely apply: potential exposure if unpatched",
    "internet_facing": "Reachable from the internet (1 = yes)",
    "dependencies": "Systems that depend on it, directly or indirectly",
    "criticality": "Highest criticality (1–5, assumed) of the clinical services that need it",
}
FACTOR_COLORS = dict(zip(FACTOR_LABELS, ["#1f4e79", "#cc0000", "#e69138", "#6aa84f", "#8e7cc3"]))

st.title("Exposure map")
st.caption("Where are we most exposed, and how could an attack get in?")

ex = c.exposure_tables(DB)
sys_scored, svc_scored = ex["sys_scored"], ex["svc_scored"]
doors = c.entry_doors(DB)
kev_paths = c.kev_paths(DB)

# ------------------------------------------------------------------ the two lists, side by side
short = lambda name: name.split(" (")[0]   # "Claims clearinghouse connection (third party)" -> without brackets
top3 = ex["sys_top3"].reindex(sys_scored.index).fillna(0)

left, right = st.columns([0.8, 1.2])
with left:
    st.subheader("Most exposed systems")
    st.markdown("Score 0–1 from five visible factors: uncovered techniques, likely KEV flaws, internet-facing, "
                "dependencies and service criticality (full breakdown below).")
    st.dataframe(
        sys_scored.head(8).assign(name=lambda d: d["name"].map(short), top3=top3)[["rank", "name", "score", "top3"]],
        hide_index=True,
        column_config={
            "rank": st.column_config.NumberColumn("#", width=35),
            "name": st.column_config.TextColumn("System", width=150),
            "score": st.column_config.ProgressColumn("Score", format="%.2f", min_value=0, max_value=1, width=100),
            "top3": st.column_config.NumberColumn(
                "Top-3 share", format="%.0f%%", width=85,
                help="Top 3 in this share of 1,000 random weightings of the five factors. "
                     "High = the rank doesn't depend on our choice of weights."),
        })
    ad = sys_scored.iloc[0]
    st.caption(f"**{short(ad['name'])}** is #1 and the robust result: top 3 in {top3.iloc[0]:.0f}% of random "
               "weightings. Below it, the order depends on the weights.")

with right:
    st.subheader("Entry doors")
    st.markdown("Internet-facing systems: where an attack from outside starts. The score rates systems one at a "
                "time, so a door with little behind it can rank low and still matter.")
    st.markdown("Known-exploited flaws likely to apply, **by where they can be used** (CTID's mapping of how each "
                "flaw is exploited), then the uncovered paths to critical care they start (**Paths**: internet / inside).")
    kev_help = ("Known-exploited flaws (CISA KEV) likely to apply: potential exposure if unpatched. ")
    st.dataframe(
        doors.assign(name=lambda d: d["name"].map(short),
                     paths=lambda d: d["paths_internet"].astype(str) + " / " + d["paths_inside"].astype(str))[
            ["name", "kev_internet", "kev_inside", "kev_unclassified", "paths"]],
        hide_index=True,
        column_config={
            "name": st.column_config.TextColumn("System", width=150),
            "kev_internet": st.column_config.NumberColumn(
                "From internet", width=80,
                help=kev_help + "Usable from the internet: CTID says the flaw is exploited through Exploit "
                                "Public-Facing Application (T1190) or External Remote Services (T1133)."),
            "kev_inside": st.column_config.NumberColumn(
                "Once inside", width=75,
                help=kev_help + "CTID maps the flaw, but it is exploited another way (privilege escalation, a valid "
                                "login, a user opening a file or link): it helps an attacker who already has a "
                                "foothold."),
            "kev_unclassified": st.column_config.NumberColumn(
                "Unclassified", width=80,
                help=kev_help + "CTID has no mapping for these yet (its mappings lag the KEV catalog), so we can't "
                                "say how they are used."),
            "paths": st.column_config.TextColumn(
                "Paths", width=70,
                help="Uncovered paths to critical care, split by the flaw they start with (usable from the internet / "
                     "once inside). A path is: ransomware-linked flaw → technique not covered here (strict) → shared "
                     "hub (e.g. AD) → a system supporting a criticality-5 service; counted as (flaw, technique, hub) "
                     "combinations."),
        })
    portal, vpn = doors.loc["SYS-PORTAL"], doors.loc["SYS-VPN"]
    vpn_rank = int(sys_scored.loc["SYS-VPN", "rank"])
    st.caption(
        f"Only flaws CTID has mapped can be classified ({int(doors['kev_unclassified'].sum())} of "
        f"{int(doors['likely_kev'].sum())} here are not yet). The **patient portal**'s flaws are mostly Windows Server "
        f"flaws that help **once inside** (like CLFS, Example 2): {portal['kev_internet']} usable from the internet, "
        f"and all {portal['paths_inside']} of its uncovered paths start once inside. The **VPN** (#{vpn_rank} on the "
        f"score) is the real door: {vpn['kev_internet']} flaws usable from the internet and both of its paths. "
        "Two Fortinet login bypasses, **CVE-2024-55591** (Example 1) and CVE-2020-12812, are counted as *from the "
        "internet* on the strength of CISA's KEV description, a documented exception: CTID maps them as privilege "
        "escalation (T1068) and authentication-process changes (T1556). For every other flaw the split follows CTID, "
        "so *From internet* is a lower bound.")

with st.expander("What makes up each system's score (all 16 systems, every factor)"):
    fig = go.Figure()
    ordered = sys_scored.iloc[::-1]
    for f, label in FACTOR_LABELS.items():
        fig.add_bar(y=ordered["name"].map(short), x=ordered[f"contrib_{f}"], name=label, orientation="h",
                    marker_color=FACTOR_COLORS[f], hovertemplate="%{y}<br>" + label + ": %{x:.3f}<extra></extra>")
    fig.update_layout(barmode="stack", height=520, margin=dict(l=10, r=10, t=10, b=10),
                      xaxis_title="exposure score (0–1)", legend=dict(orientation="h", y=-0.12))
    st.plotly_chart(fig, width="stretch")
    st.dataframe(
        sys_scored[["rank", "name", "score"] + list(FACTOR_LABELS)].assign(top3=top3), hide_index=True,
        column_config={
            "rank": "#", "name": "System", "score": st.column_config.NumberColumn("Score", format="%.3f"),
            **{f: st.column_config.NumberColumn(FACTOR_LABELS[f], help=FACTOR_HELP[f]) for f in FACTOR_LABELS},
            "top3": st.column_config.NumberColumn("Top 3 in random weightings", format="%.1f%%")})

# ------------------------------------------------------------------ one system in detail
st.divider()
st.subheader("Look at one system")
names = sys_scored["name"]
sid = st.selectbox("System", list(names.index), format_func=lambda i: f"#{sys_scored.loc[i, 'rank']}  {names[i]}",
                   key="exposure_system")
row, cov = sys_scored.loc[sid], ex["coverage"].loc[sid]
det = c.system_detail(DB, sid)
src = c.systems(DB).set_index("system").loc[sid, "source_type"]

m = st.columns(5)
m[0].metric("Exposure score", f"{row['score']:.2f}", help=f"Rank #{row['rank']} of {len(sys_scored)}")
if cov["applicable"]:
    m[1].metric("Coverage on this system", f"{cov['strict_pct']:.1f}%",
                help=f"{cov['strict']} of {cov['applicable']} profile techniques that can run on this system are "
                     "covered by an implemented control (strict, on paper).")
else:
    m[1].metric("Coverage on this system", "n/a",
                help="No ATT&CK Enterprise technique applies (medical devices are outside ATT&CK Enterprise).")
m[2].metric("Uncovered techniques", int(row["uncovered_techniques"]))
m[3].metric("Likely KEV flaws", int(row["likely_kev"]), help="Potential exposure if unpatched")
m[4].metric("Internet-facing", "yes" if row["internet_facing"] else "no")
hospital_wide = c.headline_coverage(DB)["strict"]
st.caption((f"Coverage on this system: **{cov['strict']} of {cov['applicable']}** applicable techniques covered "
            f"(hospital-wide: {hospital_wide}% of all technique-system pairs). " if cov["applicable"] else "")
           + c.source_badge(src) + ". Threat data (ATT&CK, KEV) is real.")

t1, t2, t3, t4 = st.tabs([f"Uncovered techniques ({len(det['uncovered'])})",
                          f"Known-exploited flaws ({len(det['kev'])})",
                          "Controls in place vs gaps",
                          f"Clinical services that need it ({len(det['services'])})"])
with t1:
    st.markdown("Threat-profile techniques that can run on this system and that **no implemented control** covers. "
                "Most-used by the healthcare profile first.")
    st.dataframe(det["uncovered"].reset_index(), hide_index=True, column_config={
        "technique": "ATT&CK ID", "name": "Technique", "tactics": "Tactic",
        "profile_users_direct": st.column_config.NumberColumn(
            "Used directly by (of 19)", help="Ransomware strains and groups in the healthcare profile using it directly"),
        "has_mitigation": st.column_config.CheckboxColumn("Any ATT&CK mitigation exists"),
        "lenient": st.column_config.CheckboxColumn("Covered by a partial control")})
with t2:
    st.markdown("**Potential exposure if unpatched.** CISA's catalog has no version numbers, so a match means "
                "the product is affected by a flaw attackers have used, not that ours is vulnerable.")
    st.dataframe(det["kev"], hide_index=True, column_config={
        "cve": "CVE", "flaw": "Flaw", "product": "Product", "kev_added": "Added to KEV",
        "ransomware_linked": st.column_config.CheckboxColumn("Used by ransomware"),
        "route": st.column_config.TextColumn(
            "Usable", help="From CTID's mapping of how the flaw is exploited: from the internet (T1190 / T1133), "
                           "once inside (anything else CTID maps), or not classified (no CTID mapping yet). "
                           "'(KEV description)' marks the two documented Fortinet exceptions, classified from "
                           "CISA's description instead of CTID."),
        "enables": st.column_config.ListColumn("Techniques it enables (CTID)"),
        "source_type": "Source"})
with t3:
    st.markdown("**In place here**: the control protects this system (`listed` = named for it; "
                "`org-wide scope rule` = an organization-wide control that reaches it). "
                "**Gap**: the control should apply here but is not in place.")
    st.dataframe(det["controls"], hide_index=True, column_config={
        "control": "ID", "name": "Control", "status": "Status overall", "here": "On this system",
        "basis": "Why it counts here", "why": "Scope rule", "mitigations": st.column_config.ListColumn(
            "ATT&CK mitigations it represents"), "source_type": "Source"})
with t4:
    st.markdown("Services that use this system directly, or use a system that depends on it.")
    st.dataframe(det["services"], hide_index=True, column_config={
        "service": "Clinical service", "criticality": st.column_config.NumberColumn("Criticality (1–5, assumed)"),
        "how": "Needs it", "through_systems": st.column_config.ListColumn("Through"), "source_type": "Source"})

# ------------------------------------------------------------------ worked paths
st.divider()
st.subheader("Two attack paths, step by step")
tab1, tab2 = st.tabs(["Example 1: Fortinet VPN flaw (covered on paper, not in reality)",
                      "Example 2: Windows CLFS flaw (after an attacker is already on the portal server)"])

with tab1:
    w = c.worked_example(DB, "fortinet")
    hops = w["hops"].set_index("id")
    vpn_controls = int(hops.loc["SYS-VPN", "implemented_controls_covering_it"])
    st.image(w["png"], width="stretch")
    st.markdown(f"""
**CVE-2024-55591** lets an attacker with **no login** become super-admin on the Fortinet appliance that runs our
firewall and VPN. CISA lists it as known-exploited and used by ransomware.

- **On paper, covered.** CTID maps the flaw's main effect to *Valid Accounts*. {vpn_controls} implemented account
  controls (training, joiner-mover-leaver, unique credentials, separate admin accounts) count against Valid Accounts
  on the VPN, so the coverage metric calls this step covered.
- **In reality, not.** Those controls protect how accounts are used. This flaw **skips login entirely**, and a
  super-admin can create accounts of their own. Only patching the appliance would close it, and patching is
  **not in place** on the firewall/VPN.
- **Why it reaches patient care.** VPN logins are Active Directory accounts; the EHR signs staff in through the same
  AD; the Emergency Department runs on the EHR.

**Lesson:** coverage counts whether a mapped defense exists, not whether it works against this specific flaw.""")
    with st.expander("The data behind the picture"):
        st.dataframe(w["hops"], hide_index=True)
        st.dataframe(w["mappings"], hide_index=True)

with tab2:
    w = c.worked_example(DB, "clfs")
    st.image(w["png"], width="stretch")
    st.markdown("""
**CVE-2023-28252** is a Windows CLFS **privilege escalation**, not a way in. An attacker who **already has a
foothold** on a Windows machine uses it to become SYSTEM (full control). It shows up here because the patient portal
runs Windows Server 2022.

How CTID maps it:
- **how it's exploited:** *Valid Accounts* (the attacker needs a login first);
- **main effect:** *Exploitation for Privilege Escalation* (SYSTEM rights);
- **follow-on steps:** *Data Encrypted for Impact*, credential dumping, lateral movement. These come from a reported
  **Black Basta** intrusion (the ransomware used at Ascension): what attackers did next, not what the flaw does.

So read the path as: **after an attacker is already on the portal server**, the flaw gives full control; with the
server's AD access, the attacker can reach the EHR and encrypt it. No implemented control covers encryption on any of
these systems; backups are only partial. The portal is patched monthly, so this matters if patching lags.""")
    with st.expander("The data behind the picture"):
        st.dataframe(w["hops"], hide_index=True)
        st.dataframe(w["mappings"], hide_index=True)

# ------------------------------------------------------------------ clinical services
st.divider()
st.subheader("Clinical services most exposed")
first, rest = svc_scored.iloc[0], svc_scored.iloc[1:6]
spread = rest["score"].max() - rest["score"].min()
st.markdown(f"**{first['name']}** is the most exposed service (score {first['score']:.2f}); it is in the top 3 in "
            f"{ex['svc_top3'].get(svc_scored.index[0], 0):.0f}% of random weightings. Both case studies hit it: "
            f"Ascension lost medication systems, and Change Healthcare disrupted prescriptions.")
st.info(f"**The order below {first['name'].split(' and ')[0]} is not meaningful:** the next five services score within "
        f"{spread:.2f} of each other ({rest['score'].min():.2f}–{rest['score'].max():.2f}), and their order depends on "
        "the assumed criticality.", icon="ℹ️")
fig = go.Figure()
ordered = svc_scored.iloc[::-1]
colors = [c.COLORS["uncovered"] if i == svc_scored.index[0] else c.COLORS["service"] for i in ordered.index]
fig.add_bar(y=ordered["name"], x=ordered["score"], orientation="h", marker_color=colors,
            text=ordered["score"].map("{:.2f}".format), textposition="outside",
            customdata=ordered[["uncovered_direct_only", "uncovered_techniques", "criticality"]],
            hovertemplate="%{y}<br>score %{x:.3f}<br>uncovered techniques: %{customdata[0]} from its own systems, "
                          "%{customdata[1]} with dependencies<br>criticality %{customdata[2]}<extra></extra>")
fig.update_layout(height=380, margin=dict(l=10, r=40, t=10, b=10), xaxis=dict(range=[0, 1.1], title="exposure score"))
st.plotly_chart(fig, width="stretch")
st.caption("Criticality is assumed (1–5). Uncovered techniques count every system a service needs, including "
           "shared infrastructure (AD, virtualization, firewall, EHR).")
