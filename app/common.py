"""Shared pieces for every app page: the database connection, cached data, the banner and colors.

Streamlit re-runs a page's script from top to bottom on every click. Two caches keep that fast:
- st.cache_resource keeps ONE database connection for the whole app;
- st.cache_data keeps query results, so each query runs once per app start (the data doesn't
  change while the app runs; the "refresh" actions planned for later steps clear the cache).

All queries go through src/queries/hospital.py, which always names the `hospital` database.
The app never reads NEO4J_DATABASE and never writes to the graph in this step.
"""
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from queries import hospital as hq  # noqa: E402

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
@st.cache_resource(show_spinner="Connecting to the graph database…")
def driver():
    """One Neo4j connection for the whole app (login from the project .env file)."""
    return db.connect()


@st.cache_data(show_spinner="Loading the hospital overview…")
def overview():
    """Counts and data versions for the overview page."""
    d = driver()
    counts = hq.run(d, """
        MATCH (n) WHERE n:System OR n:ClinicalService OR n:Control OR n:Vulnerability OR n:Advisory
        RETURN labels(n)[0] AS label, count(*) AS n""").set_index("label")["n"].to_dict()
    meta = hq.run(d, "MATCH (m:Metadata {name: 'ThreatGraph'}) RETURN m.attack_version AS v")["v"][0]
    kev = hq.run(d, "MATCH (v:Vulnerability) RETURN v.source_ref AS ref, max(v.date_added) AS latest")
    hospital = hq.run(d, "MATCH (h:Hospital) RETURN properties(h) AS p")["p"][0]
    return {"counts": counts, "attack_version": meta, "kev_ref": kev["ref"][0],
            "kev_latest": str(kev["latest"][0]), "hospital": hospital}


@st.cache_data(show_spinner="Rebuilding the healthcare threat profile…")
def profile_techniques():
    """The 292-technique healthcare threat profile (sorted list, so it caches cleanly)."""
    return sorted(hq.profile_techniques(driver()))


@st.cache_data(show_spinner="Checking control coverage on every system…")
def technique_pairs():
    """Every (system, technique) pair with strict / lenient / ceiling coverage flags."""
    return hq.technique_pairs(driver(), profile_techniques())


@st.cache_data(show_spinner=False)
def systems():
    return hq.systems(driver())


def headline_coverage():
    """Per-system coverage across all technique-system pairs (the 38.5% headline), in %."""
    pairs = technique_pairs()
    return {c: round(100 * pairs[c].mean(), 1) for c in ["strict", "lenient", "ceiling"]} | {"pairs": len(pairs)}


def hospital_fields(h):
    """The hospital's profile as a small table, with each field's source (real vs assumed)."""
    labels = {"hospital_type": "Type", "ownership": "Ownership", "emergency_services": "Emergency services",
              "state": "State", "beds": "Beds", "it_staff": "IT staff", "security_staff": "Security staff"}
    rows = [{"field": label, "value": str(h.get(key)),
             "source_type": "real" if key in h.get("real_fields", []) else "assumed"}
            for key, label in labels.items()]
    return pd.DataFrame(rows)
