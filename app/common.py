"""Shared pieces for every app page: the database connection, cached data, the banner and colors.

Streamlit re-runs a page's script from top to bottom on every click. Two caches keep that fast:
- st.cache_resource keeps ONE database connection for the whole app;
- st.cache_data keeps query results, so each query runs once per app start (the data doesn't
  change while the app runs; the "refresh" actions planned for later steps clear the cache).

All queries go through src/queries/hospital.py, which always names the `hospital` database.
The app never reads NEO4J_DATABASE. Its only write: the budget planner can save its plan as a (:Snapshot)
(hospital layer only).
"""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
from queries import costs as cost_data  # noqa: E402
from queries import db  # noqa: E402
from queries import registry  # noqa: E402
from queries import exposure  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import paths  # noqa: E402
from queries import planner as pl  # noqa: E402
from queries import profile  # noqa: E402
from queries import scorecard as sc  # noqa: E402
from queries import threat_watch as tw  # noqa: E402
from queries import triage as tr  # noqa: E402

HOSPITAL = "NJ-CH-250"
ROLES = ["Security officer", "Executive"]

# One color per meaning, used by every chart on every page.
COLORS = {
    "covered": "#1f4e79",       # strict coverage (implemented controls)
    "partial": "#9fc5e8",       # lenient coverage (partial controls)
    "ceiling": "#dddddd",       # what any ATT&CK mitigation could cover
    "uncovered": "#cc0000",     # gaps
    "compliance": "#e69138",    # the compliance (paper) view
    "service": "#6aa84f",       # clinical services
    "neutral": "#555555",
}

# How sure we are about a piece of hospital data (every hospital node carries source_type).
SOURCE_TYPES = {
    "real": "taken from a public source (e.g. CISA, CMS, MITRE)",
    "assumed": "our assumption for a typical community hospital",
    "simulated": "made up for the demo (e.g. alerts)",
}


# ---------------------------------------------------------------- layout helpers
def banner():
    """The honesty banner shown at the top of every page."""
    st.warning(f"**Fictional hospital {HOSPITAL}: demonstration data.** "
               "Systems, controls and dependencies are assumed from national guidance; "
               "threat data (MITRE ATT&CK, CISA KEV, CISA advisories) is real.", icon="🏥")


def source_badge(source_type):
    """Short label for a source_type value, e.g. 'assumed' -> 'Source: assumed'."""
    return f"Source: **{source_type}** ({SOURCE_TYPES.get(source_type, 'unknown')})"


def coming_soon(step, what):
    """Placeholder body for pages that later build steps fill in."""
    st.info(f"This screen is built in **step {step}** of the app plan (docs/APP_PLAN.md).")
    st.markdown("**What it will show:**\n" + "\n".join(f"- {w}" for w in what))


# ---------------------------------------------------------------- data (cached)
def database():
    """The hospital database this session shows: st.session_state["database"], default 'hospital' (Willowmere).

    Checked by db.hospital_db, so it can never be 'neo4j'. Every cached function below takes this name as its
    first argument, so Streamlit's cache is keyed by hospital: switching hospitals can never reuse another
    hospital's results (docs/MULTI_HOSPITAL_PLAN.md, section 4).
    """
    return db.hospital_db(st.session_state.get("database", registry.DEFAULT_DATABASE))


@st.cache_resource(show_spinner="Connecting to the graph database…")
def driver():
    """One Neo4j connection for the whole app (login from the project .env file)."""
    return db.connect()


@st.cache_data(show_spinner="Loading the hospital overview…")
def overview(database):
    """Counts and data versions for the overview page."""
    d = driver()
    counts = hq.run(d, database, """
        MATCH (n) WHERE n:System OR n:ClinicalService OR n:Control OR n:Vulnerability OR n:Advisory
        RETURN labels(n)[0] AS label, count(*) AS n""").set_index("label")["n"].to_dict()
    meta = hq.run(d, database, "MATCH (m:Metadata {name: 'ThreatGraph'}) RETURN m.attack_version AS v")["v"][0]
    kev = hq.run(d, database, "MATCH (v:Vulnerability) RETURN v.source_ref AS ref, max(v.date_added) AS latest")
    hospital = hq.run(d, database, "MATCH (h:Hospital) RETURN properties(h) AS p")["p"][0]
    likely = hq.run(d, database, """MATCH (v:Vulnerability) WHERE EXISTS { (v)-[a:AFFECTS]->() WHERE a.likely_applies }
                           RETURN count(v) AS n""")["n"][0]
    return {"counts": counts, "kev_likely": int(likely), "attack_version": meta, "kev_ref": kev["ref"][0],
            "kev_latest": str(kev["latest"][0]), "hospital": hospital}


@st.cache_data(show_spinner="Rebuilding the healthcare threat profile…")
def profile_techniques(database):
    """The 292-technique healthcare threat profile (sorted list, so it caches cleanly)."""
    return sorted(hq.profile_techniques(driver(), database=database))


@st.cache_data(show_spinner="Checking control coverage on every system…")
def technique_pairs(database):
    """Every (system, technique) pair with strict / lenient / ceiling coverage flags."""
    return hq.technique_pairs(driver(), profile_techniques(database), database=database)


@st.cache_data(show_spinner=False)
def systems(database):
    return hq.systems(driver(), database=database)


def headline_coverage(database):
    """Per-system coverage across all technique-system pairs (the 38.5% headline), in %."""
    pairs = technique_pairs(database)
    return {c: round(100 * pairs[c].mean(), 1) for c in ["strict", "lenient", "ceiling"]} | {"pairs": len(pairs)}


def hospital_fields(h):
    """The hospital's profile as a small table, with each field's source (real vs assumed)."""
    labels = {"hospital_type": "Type", "ownership": "Ownership", "emergency_services": "Emergency services",
              "state": "State", "beds": "Beds", "it_staff": "IT staff", "security_staff": "Security staff"}
    rows = [{"field": label, "value": str(h.get(key)),
             "source_type": "real" if key in h.get("real_fields", []) else "assumed"}
            for key, label in labels.items()]
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- exposure (same pipeline as Hospital_Layer.ipynb)
@st.cache_data(show_spinner="Scoring exposure…")
def exposure_tables(database):
    """Scores, factors and the sensitivity check for systems and services, exactly as in the notebook.

    Returns a dict of DataFrames: sys_scored, svc_scored, sys_top3, svc_top3, coverage (per system).
    """
    d = driver()
    pairs, table = technique_pairs(database), systems(database)
    deps, reach = hq.dependencies(d, database=database), hq.service_reach(d, database=database)
    sys_f, svc_f = hq.build_factors(pairs, hq.kev_sets(likely_kev(database)), table, deps, reach)
    _, _, sys_top3 = exposure.sensitivity(sys_f)
    _, _, svc_top3 = exposure.sensitivity(svc_f[exposure.FACTORS])
    names = table.set_index("system")["name"]
    sys_scored = exposure.score(sys_f)
    sys_scored.insert(0, "name", names)
    svc_scored = exposure.score(svc_f[exposure.FACTORS])
    svc_scored.insert(0, "name", reach["service"])
    svc_scored = svc_scored.join(svc_f[["uncovered_direct_only"]])
    return {"sys_scored": sys_scored, "svc_scored": svc_scored, "sys_top3": sys_top3, "svc_top3": svc_top3,
            "coverage": hq.coverage_by_system(pairs, table)}


@st.cache_data(show_spinner=False)
def likely_kev(database):
    return hq.likely_kev(driver(), database=database)


@st.cache_data(show_spinner="Finding attack paths from known-exploited flaws…")
def kev_paths(database):
    return paths.kev_paths(driver(), profile_techniques(database), database=database)


@st.cache_data(show_spinner=False)
def kev_routes(database):
    return hq.kev_routes(driver(), database=database)


@st.cache_data(show_spinner=False)
def entry_doors(database):
    return hq.entry_doors(systems(database), likely_kev(database), exposure_tables(database)["coverage"], kev_paths(database), kev_routes(database))


@st.cache_data(show_spinner=False)
def technique_info(database):
    return hq.technique_info(driver(), profile_techniques(database), database=database)


@st.cache_data(show_spinner=False)
def system_detail(database, system_id):
    """Everything the 'look at one system' panel shows, for one system."""
    d = driver()
    pairs = technique_pairs(database)
    info = technique_info(database)
    unc = pairs[(pairs["system"] == system_id) & ~pairs["strict"]].set_index("technique")
    unc = info.loc[unc.index].assign(lenient=unc["lenient"]).sort_values(
        ["profile_users_direct", "name"], ascending=[False, True])
    routes = kev_routes(database)
    kev = hq.system_kev(d, system_id, database=database).join(routes.apply(hq.route_label, axis=1).rename("route"), on="cve")
    return {"uncovered": unc, "kev": kev,
            "controls": hq.system_controls(d, system_id, database=database), "services": hq.system_services(d, system_id, database=database)}


@st.cache_data(show_spinner="Drawing the worked example…")
def worked_example(database, key):
    """Detail tables and the picture (PNG bytes) for one worked example in paths.EXAMPLES."""
    import io

    import matplotlib
    matplotlib.use("Agg")   # draw off-screen; the app shows the PNG
    import matplotlib.pyplot as plt

    d, ex = driver(), paths.EXAMPLES[key]
    detail, hops = paths.example_detail(d, ex, database=database), paths.hop_coverage(d, ex, database=database)
    fig = paths.draw_path(ex, detail, hops)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=150, bbox_inches="tight")
    plt.close(fig)
    return {"png": buf.getvalue(), "detail": detail, "hops": hops,
            "mappings": paths.cve_mappings(d, ex["cve"], ex["entry"], profile_techniques(database), database=database)}


# ---------------------------------------------------------------- threat watch
@st.cache_data(show_spinner="Loading known-exploited flaws in our products…")
def kev_items(database, include_unlikely=False):
    return tw.kev_items(driver(), profile_techniques(database), include_unlikely, database=database)


@st.cache_data(show_spinner="Loading CISA advisories…")
def advisories_with_actions(database):
    """Each advisory plus how its techniques land on our systems and the controls that would help most."""
    d = driver()
    adv = tw.advisories(d, database=database)
    pairs = hq.technique_pairs(d, set(profile_techniques(database)) | hq.advisory_techniques(d, database=database), database=database)
    controls = tw.fixable_controls(d, database=database)
    out = []
    for _, a in adv.iterrows():
        summary, best = tw.advisory_actions(a["techniques"], pairs, controls, profile_techniques(database))
        out.append({**a.to_dict(), **summary, "actions": best})
    # newest revision first; advisories with no recorded date last
    out.sort(key=lambda a: a["last_revised"], reverse=True)
    out.sort(key=lambda a: a["last_revised"] == "not recorded")   # stable: keeps the date order
    return out


@st.cache_data(show_spinner=False)
def product_names(database):
    return hq.run(driver(), database, "MATCH (p:Product) RETURN p.id AS id, p.name AS name").set_index("id")["name"].to_dict()


# ---------------------------------------------------------------- incident triage
short_name = lambda name: name.split(" (")[0]   # "Claims clearinghouse connection (third party)" -> without brackets


@st.cache_data(show_spinner="Loading ATT&CK techniques and groups…")
def triage_reference(database):
    """Everything triage needs that doesn't depend on the analyst's selection."""
    d = driver()
    sys_table = systems(database)
    return {"info": tr.techniques(d, database=database), "groups": tr.group_techniques(d, database=database), "controls": tr.control_status(d, database=database),
            "reach": hq.service_reach(d, database=database), "systems": sys_table,
            "system_names": sys_table.set_index("system")["name"].map(short_name).to_dict()}


@st.cache_data(show_spinner=False)
def technique_pairs_for(database, techniques):
    """(system, technique) coverage pairs for any set of techniques (a tuple, so it can be cached)."""
    return hq.technique_pairs(driver(), list(techniques), database=database)


@st.cache_data(show_spinner="Matching what you observed…")
def triage(database, observed, rank_by="matched", stage=None, min_groups=3, top=tr.TOP_GROUPS):
    """Likely groups, their next steps (likely, not certain), systems at risk and first actions.

    observed    tuple of technique IDs; stage None = work it out from what was observed
    min_groups  keep next steps used by at least this many of the top groups
    """
    ref = triage_reference(database)
    info, groups = ref["info"], ref["groups"]
    matches = tr.match_groups(observed, groups, profile.PROFILE_SOFTWARE, rank_by=rank_by)
    matches["in_profile"] = matches["group"].isin(profile.GROUP_IDS)
    auto_stage = tr.stage_reached(observed, info)
    stage = stage or auto_stage
    top_groups = matches.head(top)
    all_steps = tr.next_steps(observed, top_groups, groups, info, stage)
    steps = all_steps[all_steps["n_groups"] >= min_groups].reset_index(drop=True)
    pairs = technique_pairs_for(database, tuple(sorted(steps["technique"])))
    steps = tr.step_coverage(steps, pairs)
    risk = tr.at_risk(steps, pairs, ref["systems"], ref["reach"])
    risk["name"] = risk["name"].map(short_name)
    actions = tr.first_actions(observed, info, steps, risk, ref["controls"], ref["system_names"])
    return {"matches": matches, "top": top_groups, "auto_stage": auto_stage, "stage": stage,
            "all_steps": all_steps, "steps": steps, "risk": risk, "actions": actions}


# ---------------------------------------------------------------- scorecard
@st.cache_data(show_spinner="Building the scorecard…")
def scorecard(database):
    """Every KPI on the scorecard, from the same functions as the notebook and the other screens."""
    d = driver()
    levels = sc.coverage_levels(d, profile_techniques(database), technique_pairs(database), database=database)
    goal_table = sc.goals(d, database=database)
    spof, n_services = sc.single_points_of_failure(d, database=database)
    exp = exposure_tables(database)
    svc = exp["svc_scored"].sort_values("rank")
    items = kev_items(database)
    recent = items[items["date_added"] >= pd.Timestamp.today().normalize() - pd.Timedelta(days=90)]
    return {"levels": levels, "goals": goal_table, "goal_counts": sc.goal_counts(goal_table),
            "spof": spof, "n_services": n_services, "top_service": svc.iloc[0]["name"],
            "top_service_share": float(exp["svc_top3"][svc.index[0]]),   # % of random weightings in the top 3
            "threat_new_90d": len(recent), "threat_new_90d_ransomware": int(recent["ransomware_linked"].sum()),
            "advisories": overview(database)["counts"].get("Advisory", 0),
            "snapshots": sc.snapshots(d, database=database), "recommendations": sc.recommendations(exp["coverage"], levels)}


# ---------------------------------------------------------------- budget planner
@st.cache_resource(show_spinner="Weighting every attacker technique on every system…")
def planner_model(database):
    """Risk weights and what each control would cover (budget-independent; cache_resource: holds arrays)."""
    d = driver()
    return pl.build_model(d, profile_techniques(database), profile.SEED_IDS, technique_pairs(database), hq.service_reach(d, database=database), database=database)


@st.cache_data(show_spinner=False)
def cost_table(database):
    """Researched first-year costs per control (low / likely / high), with names, status and confidence."""
    controls = hq.run(driver(), database, "MATCH (c:Control) RETURN c.id AS control_id, c.name AS name, c.status AS status")
    return cost_data.control_table(cost_data.components(registry.data_dir(database) / "control_costs.csv"), controls)
