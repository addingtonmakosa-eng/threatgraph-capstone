"""Screen 2: Threat watch (Security workspace).

What is new that touches our products or our threat profile, why it matters to us, and what to do.
Works offline from the loaded data; "Check for updates" optionally asks CISA for newer KEV entries
(src/alerts/kev_feed.py) without changing the graph.
"""
from datetime import date, timedelta

import pandas as pd
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
from alerts import kev_feed

PERIODS = {"Last 90 days": 90, "Last 12 months": 365, "Everything loaded": None}
CARDS = 10   # flaws shown as cards; the rest in a table

st.title("Threat watch")
st.caption("What is new that touches our products or our threat profile, why it matters to us, and what to do.")

ov = c.overview(DB)
items = c.kev_items(DB)
today = pd.Timestamp(date.today())
recent = lambda days: items[items["date_added"] >= today - timedelta(days=days)]

st.markdown("**Known-exploited flaws (CISA KEV) added recently that affect our products**")
m = st.columns(5)
m[0].metric("Last 90 days", len(recent(90)))
m[1].metric("Last 12 months", len(recent(365)))
m[2].metric("…used by ransomware", int(recent(365)["ransomware_linked"].sum()),
            help="Of the last 12 months' flaws, those CISA flags as used in ransomware campaigns")
m[3].metric("…usable from internet", int((recent(365)["route"] == "usable from the internet").sum()),
            help="Of the last 12 months' flaws, those CTID maps to Exploit Public-Facing Application (T1190) or "
                 "External Remote Services (T1133), plus two documented Fortinet exceptions classified from CISA's KEV "
                 "description. Recent flaws are often not mapped yet, so this is a lower bound.")
m[4].metric("Advisories, our strains", ov["counts"].get("Advisory", 0),
            help="CISA #StopRansomware advisories for the ransomware strains in our threat profile")
catalog = ov["kev_ref"].split("; ", 1)[-1]
st.caption(f"Data as of {catalog}. Only flaws likely to apply are counted (older Windows flaws are flagged "
           "unlikely). A KEV match means **potential exposure if unpatched**: CISA's catalog has no version numbers.")

# ------------------------------------------------------------------ optional update check
with st.container(border=True):
    left, right = st.columns([3, 1])
    left.markdown("**Check for updates (optional, needs internet).** Asks CISA for its current catalog and lists "
                  "entries added since the loaded version. Nothing is written to the graph: new flaws join the "
                  "analysis when the KEV loader is re-run.")
    if right.button("Check CISA now", width="stretch"):
        try:
            with st.spinner("Downloading the current KEV catalog from CISA…"):
                st.session_state["kev_update"] = kev_feed.new_since_loaded(kev_feed.fetch_latest())
        except Exception as e:   # offline or CISA unreachable: keep working with the loaded data
            st.session_state["kev_update"] = e
    upd = st.session_state.get("kev_update")
    if isinstance(upd, Exception):
        st.info(f"Couldn't reach CISA ({type(upd).__name__}). Showing the loaded data "
                f"(catalog {kev_feed.loaded_catalog()['catalogVersion']}).", icon="📴")
    elif upd is not None:
        summary, table = upd
        if summary["new_entries"] == 0:
            st.success(f"Up to date: CISA's catalog is still version {summary['latest_version']} "
                       f"(released {summary['latest_released']}), the version loaded here.", icon="✅")
        else:
            st.warning(f"CISA's catalog is now version {summary['latest_version']}: **{summary['new_entries']} new "
                       f"entries** since {summary['loaded_version']}. **{summary['new_matching_us']} match our "
                       f"products**; {summary['new_needing_review']} are from our vendors but need a matching rule.",
                       icon="🆕")
            names = c.product_names(DB)
            st.dataframe(table.assign(product_id=table["product_id"].map(names).fillna("")), hide_index=True,
                         column_config={"cve": "CVE", "status": "Status", "product_id": "Our product",
                                        "likely_applies": "Likely applies", "vendor": "Vendor", "product": "KEV product",
                                        "name": "Flaw", "date_added": "Added", "due_date": "CISA deadline",
                                        "ransomware": st.column_config.CheckboxColumn("Used by ransomware")})

tab1, tab2 = st.tabs(["Known-exploited flaws in our products", "CISA ransomware advisories for our strains"])

# ------------------------------------------------------------------ KEV flaws
with tab1:
    f = st.columns([1.2, 1, 1.4])
    period = f[0].selectbox("Added to KEV", list(PERIODS), index=1)
    only_rw = f[1].toggle("Only used by ransomware")
    unlikely = f[2].toggle("Include older Windows flaws (flagged unlikely)")
    shown = c.kev_items(DB, include_unlikely=True) if unlikely else items
    if PERIODS[period]:
        shown = shown[shown["date_added"] >= today - timedelta(days=PERIODS[period])]
    if only_rw:
        shown = shown[shown["ransomware_linked"]]
    st.markdown(f"**{len(shown)} flaws**, newest first" + (f" (first {CARDS} as cards)" if len(shown) > CARDS else ""))

    for _, v in shown.head(CARDS).iterrows():
        with st.container(border=True):
            rw = "🔴 used by ransomware" if v["ransomware_linked"] else "ransomware use not known"
            st.markdown(f"**{v['cve']}** · {v['flaw']}  \n"
                        f"Added {v['date_added']:%Y-%m-%d} · CISA deadline for federal agencies {v['due_date']} · "
                        f"{rw} · usable: **{v['route_detail']}**"
                        + ("" if v["likely_applies"] else " · *older Windows flaw, unlikely to apply*"))
            why, what = st.columns(2)
            with why:
                doors = [s for s in v["systems"] if s in v["internet_facing_systems"]]
                st.markdown("**Why it matters to us**\n"
                            f"- **Product:** {', '.join(v['products'])}\n"
                            f"- **Our systems:** {', '.join(v['systems'])}"
                            + (f" (internet-facing: {', '.join(doors)})" if doors else "") + "\n"
                            f"- **Clinical services that need them:** {len(v['services'])}"
                            + (f", up to criticality {int(v['max_criticality'])}" if v["services"] else "") + "\n"
                            + (f"- **Threat-profile techniques it enables (CTID):** "
                               f"{', '.join(v['profile_techniques'])}" if v["profile_techniques"] else
                               "- CTID has not mapped this flaw to techniques yet"))
            with what:
                no_process = [p.split(":")[0] for p in v["patching"] if "NO patching" in p]
                in_place = [p.split(":")[0] for p in v["patching"] if "in place" in p]
                urgent = v["route"] == "usable from the internet" and doors
                st.markdown("**What to do**\n"
                            + ("- ⚠️ **First:** usable from the internet on an internet-facing system\n" if urgent else "")
                            + f"- Patch {', '.join(v['products'])} (or apply CISA's mitigations)\n"
                            + (f"- Patching process in place on {', '.join(in_place)} (control C01, partial overall): "
                               "check this flaw is in the next cycle\n" if in_place else "")
                            + (f"- **No patching process** on {', '.join(no_process)}: this flaw stays open until "
                               "control C01 (scanning and patching) covers them\n" if no_process else ""))
            route_note = ("Route classified from this KEV description (documented exception; CTID maps it otherwise). "
                          if v["route_source"] == "KEV description" else "")
            st.caption(f"CISA: {v['description']}  \n{route_note}{c.source_badge(v['source_type'])}. Our systems "
                       "and controls are assumed.")

    if len(shown) > CARDS:
        with st.expander(f"All {len(shown)} flaws as a table"):
            st.dataframe(shown[["date_added", "cve", "flaw", "products", "systems", "ransomware_linked", "route",
                                "due_date"]], hide_index=True,
                         column_config={"date_added": st.column_config.DateColumn("Added"), "cve": "CVE",
                                        "flaw": "Flaw", "products": st.column_config.ListColumn("Our product"),
                                        "systems": st.column_config.ListColumn("Our systems"),
                                        "ransomware_linked": st.column_config.CheckboxColumn("Ransomware"),
                                        "route_detail": "Usable", "due_date": "CISA deadline"})

# ------------------------------------------------------------------ advisories
with tab2:
    st.markdown("CISA #StopRansomware advisories for the ransomware strains in our threat profile, newest revision "
                "first. CISA builds their technique lists from incident response.")
    for a in c.advisories_with_actions(DB):
        with st.container(border=True):
            st.markdown(f"**[{a['id']}]({a['url']})** · {a['title']}  \nLast revised: {a['last_revised']} · "
                        f"Ransomware: {', '.join(a['strains'])} · "
                        + (f"Groups known to deploy it (ATT&CK): {', '.join(a['groups'])}" if a["groups"]
                           else "No group linked to it in ATT&CK"))
            why, what = st.columns(2)
            with why:
                st.markdown("**Why it matters to us**\n"
                            f"- Techniques CISA reports: **{a['reported']}**, of which {a['in_profile']} are already "
                            "in our threat profile\n"
                            f"- Can run on our systems: {a['land_on_our_systems']}\n"
                            f"- Not covered by any implemented control on at least one system: "
                            f"**{a['uncovered_somewhere']}**")
            with what:
                acts = a["actions"]
                if acts.empty:
                    st.markdown("**What to do**\n- Every technique it reports that can run here is covered by an "
                                "implemented control (on paper), or no missing control would add coverage. "
                                "Check that detection covers its techniques.")
                else:
                    st.markdown("**What to do:** fund or extend the controls that would cover the most of its "
                                "uncovered techniques\n"
                                + "".join(f"- **{r['control']}** {r['name']} ({r['status']}): covers "
                                          f"{r['techniques_it_would_cover']} of them\n" for _, r in acts.iterrows()))
            st.caption(c.source_badge(a["source_type"]) + ". Control status is assumed.")
