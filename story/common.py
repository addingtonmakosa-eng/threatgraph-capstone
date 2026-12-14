"""Shared pieces for every chapter of the story app: names, colors, style, navigation and plain words.

The story app (story/) tells ThreatGraph as 8 short chapters for the presentation (docs/STORY_APP_PLAN.md).
The full tool from Phases 3-4 stays in app/ (git tag full-version-app).

Safety rules (same as app/):
- every query goes through src/queries/, which names the `hospital` database explicitly;
- the story app never reads NEO4J_DATABASE and never writes to any database.
"""
import re
import sys
from pathlib import Path

import streamlit as st

STORY = Path(__file__).resolve().parent
PROJECT = STORY.parent
sys.path.insert(0, str(PROJECT / "src"))
from queries import db  # noqa: E402
from queries import registry  # noqa: E402
from queries import hospital as hq  # noqa: E402
from queries import story as story_q  # noqa: E402

HOSPITAL = "Willowmere Community Hospital"
SHORT = "Willowmere"
# Said once, on chapter 1 only (docs/STORY_APP_PLAN.md, "Name and honesty").
FICTIONAL_LINE = ("Willowmere is a fictional hospital modeled on a typical New Jersey community hospital. "
                  "All threat data is real (MITRE ATT&CK, CISA).")

# ---------------------------------------------------------------- the 8 chapters
# (file in story/chapters/, title shown in the sidebar, the question the chapter answers)
CHAPTERS = [
    ("chapters/1_meet_willowmere.py", "Meet Willowmere", "What does a community hospital run on?"),
    ("chapters/2_building_the_graph.py", "Building the graph", "How do separate sources become one picture?"),
    ("chapters/3_how_an_attack_travels.py", "How an attack travels", "How does one flaw reach the Emergency Department?"),
    ("chapters/4_what_matters_most.py", "What matters most", "Which attack steps matter most to a hospital?"),
    ("chapters/5_gangs_that_behave_alike.py", "Gangs that behave alike", "Which hacker groups use the same playbook?"),
    ("chapters/6_one_weak_point.py", "One weak point", "What happens if one system goes down?"),
    ("chapters/7_what_to_fix_first.py", "What to fix first", "Which defenses help the most?"),
    ("chapters/8_staying_ahead.py", "Staying ahead", "How does Willowmere use the graph every month?"),
]



def chapter_url(path):
    """'chapters/2_building_the_graph.py' -> 'building-the-graph'."""
    return Path(path).stem.split("_", 1)[1].replace("_", "-")


# ---------------------------------------------------------------- colors (calm, projector-friendly)
PALETTE = {
    "ink": "#1d2b36",          # text
    "muted": "#5b6b77",        # secondary text
    "paper": "#f6f9fa",        # page background
    "line": "#b8c4cc",         # connections at rest
    "department": "#2a8c82",   # hospital departments (teal)
    "system": "#3b6ea5",       # computer systems (blue)
    "core": "#24476b",         # shared core systems (dark blue)
    "defense": "#3d9a5b",      # defenses / covered (green)
    "group": "#7a5c99",        # hacker groups (purple)
    "step": "#8a95a0",         # attack steps (gray)
    "warning": "#d08a2b",      # government warnings (amber)
    "alert": "#c8453b",        # danger / affected (muted red, never flashing)
}

# ---------------------------------------------------------------- plain words
# Translations used on the main screens (docs/STORY_APP_PLAN.md, "Plain-language rules").
PLAIN_TERMS = {
    "technique": "attack step",
    "mitigation": "defense",
    "control": "defense",
    "tactic": "stage of an attack",
    "node": "dot",
    "relationship": "connection",
    "KEV": "government list of flaws hackers are actively using",
}
# Short everyday names for the hospital's departments and systems (the IDs stay in the data).
DEPARTMENTS = {
    "SVC-ED": ("Emergency", "🚑"), "SVC-PHARM": ("Pharmacy", "💊"), "SVC-SURG": ("Surgery", "🩺"),
    "SVC-LAB": ("Lab", "🧪"), "SVC-RAD": ("Imaging", "🩻"), "SVC-INPT": ("Inpatient", "🛏️"),
    "SVC-REG": ("Registration", "📋"), "SVC-BILL": ("Billing", "💳"), "SVC-COMMS": ("Phones and paging", "📞"),
    "SVC-PORTAL": ("Patient portal", "💻"),
}
# Names for other hospitals' departments and systems. Kept apart: Willowmere's pages count DEPARTMENTS and SYSTEMS.
MORE_DEPARTMENTS = {"SVC-CLINIC": ("Clinic", "🩹"), "SVC-SWING": ("Swing beds", "🛌")}   # data/library/departments.csv
SYSTEMS = {
    "SYS-AD": "Login system", "SYS-EHR": "Patient records", "SYS-VIRT": "Virtual servers",
    "SYS-FW": "Firewall and network", "SYS-VPN": "Remote access (VPN)", "SYS-WKS": "Staff computers",
    "SYS-MEDDEV": "Medical devices", "SYS-PACS": "Image archive", "SYS-LIS": "Lab system",
    "SYS-PHARM": "Pharmacy system", "SYS-SURG": "Surgery schedule", "SYS-PORTAL": "Portal website",
    "SYS-EMAIL": "Email", "SYS-COMMS": "Phone system", "SYS-BACKUP": "Backups",
    "SYS-CLEARING": "Claims connection",
}
MORE_SYSTEMS = {   # system types added for other hospitals (data/library/system_types.csv)
    "SYS-INET": "Internet line", "SYS-OA-MANAGEDIT": "IT company access", "SYS-OA-EHRVENDOR": "EHR vendor access",
    "SYS-OA-IMAGINGVENDOR": "Imaging vendor access", "SYS-OA-PHARMACYVENDOR": "Pharmacy vendor access",
    "SYS-OA-BIOMED": "Biomed access",
}
# Defenses (the hospital's controls) in everyday words.
DEFENSES = {
    "C03": "Multi-factor login", "C04": "Security training", "C06": "Removing old accounts",
    "C08": "Offsite backups", "C09": "No shared passwords", "C10": "Separate admin accounts",
}
MORE_DEFENSES = {   # the other defenses, for hospitals whose routes and plans use them
    "C01": "Patching", "C02": "Email filtering", "C05": "Encrypted connections", "C07": "Response plan",
    "C11": "Vendor contracts", "C12": "Device inventory", "C13": "Vendor flaw reports",
    "C14": "Vendor incident reports", "C15": "Break-in testing", "C16": "Fixing test findings",
    "C17": "Protective software", "C18": "Intrusion blocking", "C19a": "Network zones",
    "C19b": "Device access control", "C20": "Central logging", "C21": "Response drills",
    "C22": "Locked-down settings",
}
CORE_SYSTEMS = ["SYS-FW", "SYS-AD", "SYS-VIRT"]     # the three single points of failure (Hospital_Layer.ipynb)

# Codes that must not appear on a main screen (only inside "How the graph found this").
CODE_PATTERN = re.compile(
    r"\b(T[AS]?\d{4}(\.\d{3})?"        # ATT&CK techniques (T1486), tactics (TA0040)
    r"|CVE-\d{4}-\d+"                  # CVE IDs
    r"|[MGSC]\d{4}"                    # ATT&CK mitigations, groups, software, campaigns
    r"|C\d{1,2}[ab]?"                  # our control IDs (C19a)
    r"|(SYS|SVC|REQ|HHS)-[A-Z0-9-]+"   # hospital-layer IDs
    r"|NJ-CH-250|PA-CAH-25)\b")


def find_codes(text):
    """Every code in a piece of text (used by the smoke test to keep main screens plain)."""
    return [m.group(0) for m in CODE_PATTERN.finditer(text or "")]


# ---------------------------------------------------------------- style
STYLE = f"""
<style>
  /* Large, calm text for a projector */
  .stApp {{ background: {PALETTE['paper']}; color: {PALETTE['ink']}; }}
  .block-container {{ max-width: 1250px; padding-top: 2.2rem; }}
  .stMarkdown p, .stMarkdown li {{ font-size: 1.3rem; line-height: 1.55; }}
  h1 {{ font-size: 2.6rem !important; font-weight: 700 !important; }}
  .tg-kicker {{ color: {PALETTE['department']}; font-size: 1.05rem; font-weight: 600;
               letter-spacing: .08em; text-transform: uppercase; margin-bottom: -.6rem; }}
  .tg-question {{ color: {PALETTE['muted']}; font-size: 1.45rem; margin-top: -.4rem; }}
  .tg-headline {{ font-size: 1.6rem; font-weight: 600; }}
  .tg-headline b {{ color: {PALETTE['alert']}; }}
  .tg-note {{ color: {PALETTE['muted']}; font-size: 1.05rem; }}
  .tg-table {{ width: 100%; border-collapse: collapse; font-size: 1.15rem; margin: .4rem 0 1.2rem; }}
  .tg-table th {{ text-align: left; color: {PALETTE['muted']}; font-weight: 600; border-bottom: 2px solid #d5dde2;
                 padding: .35rem .6rem; }}
  .tg-table td {{ padding: .35rem .6rem; border-bottom: 1px solid #e6ecef; }}
  .tg-table .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .tg-table tr.total td {{ font-weight: 700; border-bottom: none; }}
  .tg-footnote {{ color: #8a959e; font-size: .9rem !important; margin-top: 1.5rem; }}
  .tg-case {{ border-left: 4px solid {PALETTE['alert']}; padding-left: .9rem; font-size: 1.12rem; margin-bottom: 1rem; }}
  [data-testid="stSidebarNav"] a span {{ font-size: 1.1rem; }}
  [data-testid="stSidebarUserContent"] .stMarkdown p {{ font-size: 1rem; color: {PALETTE['muted']}; }}
  .stButton button[kind="primary"], .stButton button[kind="primary"] p {{ color: #ffffff; }}
  [data-testid="stExpander"] summary p {{ font-size: 1.1rem; color: {PALETTE['muted']}; }}
  [data-testid="stExpander"] .stMarkdown p {{ font-size: 1.05rem; }}
  .stRadio label p, .stRadio [role="radiogroup"] p {{ font-size: 1.2rem; }}
  .stCheckbox label p, [data-testid="stWidgetLabel"] p {{ font-size: 1.15rem; }}
  .tg-bars {{ margin: .4rem 0 1rem; }}
  .tg-bar {{ display: grid; grid-template-columns: 13rem 1fr 5rem; align-items: center; gap: .8rem;
            margin: .55rem 0 .1rem; font-size: 1.2rem; }}
  .tg-bar .track {{ position: relative; height: 1.4rem; background: #e3e9ec; border-radius: .7rem; }}
  .tg-bar .fill {{ position: absolute; left: 0; top: 0; bottom: 0; border-radius: .7rem; }}
  .tg-bar .mark {{ position: absolute; top: -.35rem; bottom: -.35rem; border-left: 3px dashed {PALETTE['ink']}; }}
  .tg-bar .val {{ font-weight: 700; text-align: right; font-variant-numeric: tabular-nums; }}
  .tg-bar-why {{ color: {PALETTE['muted']}; font-size: 1.02rem; margin-left: 13.8rem; }}
  .tg-steps {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin: .6rem 0 1rem; }}
  .tg-step {{ background: #ffffff; border: 1px solid #e1e8ec; border-radius: 12px; padding: .9rem 1.1rem; }}
  .tg-step .n {{ display: inline-block; width: 2rem; height: 2rem; line-height: 2rem; text-align: center;
                border-radius: 50%; background: {PALETTE['department']}; color: #fff; font-weight: 700;
                margin-bottom: .4rem; }}
  .tg-step b {{ font-size: 1.2rem; }}
  .tg-step p {{ font-size: 1.08rem; margin: .3rem 0 0; color: {PALETTE['muted']}; }}
  .stButton button {{ padding: .45rem 1.4rem; }}
  .stButton button p {{ font-size: 1.15rem; }}
</style>
"""


def style():
    st.markdown(STYLE, unsafe_allow_html=True)


def hospital_info(database):
    """Name, short name and the fictional-hospital line of one registered hospital (profiles/registry.yaml)."""
    return registry.entry(database)


def is_hand_built(database):
    """Willowmere (`hospital`) keeps its hand-drawn pictures; every other hospital gets the drawn-by-rule ones."""
    return database == registry.DEFAULT_DATABASE


def chapters(database):
    """The 8 chapters with this hospital's name in the titles (Willowmere: exactly CHAPTERS)."""
    if is_hand_built(database):
        return CHAPTERS
    short = hospital_info(database)["short"]
    out = list(CHAPTERS)
    out[0] = (CHAPTERS[0][0], f"Meet {short}", "What does a hospital run on?")
    out[7] = (CHAPTERS[7][0], CHAPTERS[7][1], f"How does {short} use the graph every month?")
    return out


def fictional_line(database):
    if is_hand_built(database):
        return FICTIONAL_LINE
    return hospital_info(database)["fictional_line"] + " All threat data is real (MITRE ATT&CK, CISA)."


def chapter_header(n):
    """Kicker ('Chapter 3 of 8'), title and the chapter's question."""
    _, title, question = chapters(database())[n - 1]
    st.markdown(f'<div class="tg-kicker">Chapter {n} of {len(CHAPTERS)}</div>', unsafe_allow_html=True)
    st.title(title)
    st.markdown(f'<div class="tg-question">{question}</div>', unsafe_allow_html=True)


def headline(html):
    """The chapter's one headline sentence (at most one per chapter); wrap the number in <b>."""
    st.markdown(f'<p class="tg-headline">{html}</p>', unsafe_allow_html=True)


def how_the_graph_found_this(sentences, code=None, language="cypher"):
    """The collapsed detail section: 3-5 plain sentences on the graph method, then the query.
    Codes (technique IDs, CVEs) are allowed only here."""
    with st.expander("How the graph found this"):
        st.markdown(sentences)
        if code:
            st.code(code.strip(), language=language)


def chapter_nav(n):
    """Back / Next buttons at the bottom of chapter n (1-based)."""
    st.write("")
    # Short labels so they never get cut off; the chapter they lead to is in the tooltip.
    left, mid, right = st.columns([1, 3, 1])
    if n > 1 and left.button("← Back", key="back", help=f"Chapter {n - 1}: {CHAPTERS[n - 2][1]}",
                             use_container_width=True):
        st.switch_page(CHAPTERS[n - 2][0])
    nxt = f"Up next: {CHAPTERS[n][1]}" if n < len(CHAPTERS) else "The end"
    mid.markdown(f'<p class="tg-note" style="text-align:center">Chapter {n} of {len(CHAPTERS)} · {nxt}</p>',
                 unsafe_allow_html=True)
    if n < len(CHAPTERS) and right.button("Next →", key="next", type="primary",
                                          help=f"Chapter {n + 1}: {CHAPTERS[n][1]}", use_container_width=True):
        st.switch_page(CHAPTERS[n][0])


def money(v):
    """Dollars rounded for a range: $0, $8k, $173k, $1.2M."""
    return "$0" if v < 500 else f"${v / 1e6:,.1f}M" if v >= 1e6 else f"${v / 1000:,.0f}k"


def bars(rows):
    """Horizontal % bars. rows: (label, value, color, one-line explanation, optional dashed mark at %)."""
    html = []
    for label, value, color, why, *mark in rows:
        m = f'<span class="mark" style="left:{mark[0]}%"></span>' if mark and mark[0] is not None else ""
        html.append(f'<div class="tg-bar"><span>{label}</span><span class="track"><span class="fill" '
                    f'style="width:{value}%;background:{color}"></span>{m}</span>'
                    f'<span class="val">{value:.1f}%</span></div><div class="tg-bar-why">{why}</div>')
    st.markdown('<div class="tg-bars">' + "".join(html) + "</div>", unsafe_allow_html=True)


def simple_table(header, rows, strong_last=False):
    """A plain, large-text table (numbers right-aligned, blanks for None)."""
    def cell(v, tag="td"):
        if v is None:
            return f"<{tag}></{tag}>"
        if isinstance(v, (int, float)):
            return f'<{tag} class="num">{v:,}</{tag}>'
        return f"<{tag}>{v}</{tag}>"
    body = "".join("<tr" + (' class="total"' if strong_last and i == len(rows) - 1 else "") + ">"
                   + "".join(cell(v) for v in r) + "</tr>" for i, r in enumerate(rows))
    st.markdown(f'<table class="tg-table"><tr>{"".join(cell(h, "th") for h in header)}</tr>{body}</table>',
                unsafe_allow_html=True)


def footnote(text):
    """Small grey line at the very bottom of a chapter."""
    st.markdown(f'<p class="tg-footnote">{text}</p>', unsafe_allow_html=True)


def coming_in(step, what):
    """Placeholder body for chapters that later build steps fill in."""
    st.info(f"This chapter is built in step {step}. It will show: {what}")


# ---------------------------------------------------------------- data (read-only, hospital database)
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


@st.cache_data(show_spinner=False)
def department_systems(database):
    """Chapter 1: (system, department) pairs, System -[:SUPPORTS]-> ClinicalService."""
    return story_q.department_systems(driver(), database=database).to_dict("records")


@st.cache_data(show_spinner=False)
def source_totals(database):
    """Chapter 2: dots and connections per source and the joins between sources."""
    t = story_q.source_totals(driver(), database=database)
    return t | {"join_types": t["join_types"].to_dict("records")}


@st.cache_data(show_spinner=False)
def slice_graph(database):
    """Chapter 2: the representative slice, every connection checked against the graph."""
    return story_q.slice_graph(driver(), database=database).to_dict("records")


@st.cache_data(show_spinner=False)
def attack_path(database, key):
    """Chapter 3: one worked example ('fortinet' or 'clfs'), every hop from the graph."""
    return story_q.attack_path(driver(), key, database=database)


@st.cache_data(show_spinner="Working out what depends on what…")
def weak_point(database):
    """Chapter 6: what stops if the login system goes down, the mutual dependency, and the department
    exposure ranking (same scoring as notebooks/Hospital_Layer.ipynb)."""
    d = driver()
    systems_hit, departments_hit = story_q.impact(d, "SYS-AD", database=database)
    cycles = story_q.mutual_dependencies(d, database=database).to_dict("records")
    _, services, top3 = story_q.exposure_ranking(d, database=database)
    return {"systems_hit": systems_hit, "departments_hit": departments_hit, "cycles": cycles,
            "services": services.reset_index()[["service", "name", "score", "rank"]].to_dict("records"),
            "top3_share": top3.to_dict()}


@st.cache_data(show_spinner="Ranking attack steps with PageRank…")
def technique_rankings(database):
    """Chapter 4: PageRank and Personalized PageRank for every attack step (graded notebook settings)."""
    return story_q.technique_rankings(driver(), database=database).to_dict("index")


@st.cache_data(show_spinner="Grouping hacker groups by playbook…")
def group_families(database):
    """Chapter 5: Louvain families on the Node Similarity graph (graded notebook settings)."""
    members, links = story_q.group_families(driver(), database=database)
    return members.to_dict("records"), links.to_dict("records")


@st.cache_data(show_spinner="Arranging the families…")
def gangs_scene(database):
    """Chapter 5's picture (arranging the lines without crossings takes a moment, so it is kept)."""
    import scenes
    return scenes.gangs_alike(*group_families(database))


@st.cache_resource(show_spinner="Working out what each defense covers…")
def defense_model(database):
    """Chapter 7: the planner's coverage model (cache_resource: it holds arrays), levels, plan and ceiling."""
    return story_q.defense_model(driver(), database=database)


@st.cache_data(show_spinner=False)
def new_warning(database):
    """Chapter 8: the VMware login flaw, its product and system, and what it reaches."""
    return story_q.new_warning(driver(), database=database)


@st.cache_data(show_spinner=False)
def snapshots(database):
    """Chapter 8: the stored coverage snapshots (baseline measured; plan simulated)."""
    from queries import scorecard
    return scorecard.snapshots(driver(), database=database).to_dict("records")


@st.cache_data(show_spinner=False)
def hospital_map(database):
    """Departments, systems and the connections between them, from the hospital database.
    Returns plain lists, so they cache cleanly and feed the graph-animation component."""
    d = driver()
    supports = hq.run(d, database, "MATCH (s:System)-[:SUPPORTS]->(c:ClinicalService) RETURN s.id AS system, c.id AS service")
    depends = hq.run(d, database, "MATCH (a:System)-[:DEPENDS_ON]->(b:System) RETURN a.id AS system, b.id AS needs")
    return supports.to_dict("records"), depends.to_dict("records")


# ---------------------------------------------------------------- any hospital (drawn by rule; plan section 4)
@st.cache_data(show_spinner="Finding the most likely attack route…")
def best_route(database):
    """Chapter 3: the route the rules pick (src/queries/story.py best_route), with every hop; None if none."""
    r = story_q.best_route(driver(), database=database)
    return None if r is None else story_q.route_path(driver(), r, database=database)


@st.cache_data(show_spinner=False)
def door_routes(database):
    """Chapter 3: outside parties that connect in without (known) MFA, and where each door leads."""
    return story_q.door_routes(driver(), database=database).to_dict("records")


@st.cache_data(show_spinner="Working out what depends on what…")
def weak_point_any(database):
    """Chapter 6 for any hospital: the centre by rule, what stops, loops, the exposure ranking."""
    d = driver()
    centre, network = story_q.weak_point_centre(d, database=database)
    systems_hit, departments_hit = story_q.impact(d, centre, database=database)
    cycles = story_q.mutual_dependencies(d, database=database).to_dict("records")
    _, services, top3 = story_q.exposure_ranking(d, database=database)
    return {"centre": centre, "network": network, "systems_hit": systems_hit, "departments_hit": departments_hit,
            "cycles": cycles, "services": services.reset_index()[["service", "name", "score", "rank"]].to_dict("records"),
            "top3_share": top3.to_dict(), "ranking": story_q.failure_ranking(d, database=database).to_dict("records")}


@st.cache_data(show_spinner=False)
def newest_flaw(database):
    """Chapter 8 for any hospital: the newest matching flaw, picked by query; None if none."""
    return story_q.newest_flaw(driver(), database=database)


@st.cache_resource(show_spinner="Working out what each defense covers…")
def defense_model_any(database):
    """Chapter 7 for any hospital: this hospital's own budget, unknown answers as a range and verify-first."""
    return story_q.defense_model_any(driver(), database=database)


@st.cache_data(show_spinner=False)
def system_names(database):
    """{system id: name in the database} (for systems without a short everyday name)."""
    return hq.run(driver(), database, "MATCH (s:System) RETURN s.id AS id, s.name AS name").set_index("id")["name"].to_dict()


def system_label(database, sid):
    return SYSTEMS.get(sid) or MORE_SYSTEMS.get(sid) or system_names(database).get(sid, sid)


def dept_label(sid):
    return DEPARTMENTS.get(sid) or MORE_DEPARTMENTS.get(sid, (sid, "🏥"))


def defense_label(cid, fallback=None):
    return DEFENSES.get(cid) or MORE_DEFENSES.get(cid) or fallback or cid


@st.cache_data(show_spinner=False)
def slice_any(database):
    """Chapter 2 for any hospital: the slice with this hospital's route in the flaw, product, entry and hub slots;
    each connection marked whether it exists (missing ones are hidden, not an error)."""
    import scenes_any
    route = story_q.best_route(driver(), database=database)
    links, sub = scenes_any.slice_links(route)
    rows = hq.run(driver(), database, story_q.SLICE_CHECK_Q, links=[list(l) for l in links])
    rows["a_source"], rows["b_source"] = rows["a_label"].map(story_q.SOURCE_OF), rows["b_label"].map(story_q.SOURCE_OF)
    rows["join"] = rows["a_source"] != rows["b_source"]
    return rows.to_dict("records"), sub


@st.cache_data(show_spinner=False)
def why_depends(database, centre):
    return story_q.why_depends(driver(), centre, database=database).to_dict("records")


@st.cache_data(show_spinner="Trying every combination of defenses…")
def planner_vs_exact(database):
    from queries import checks
    return checks.planner_vs_exact(driver(), database=database)


def hospital_switcher():
    """Sidebar choice of hospital, from profiles/registry.yaml. Sets st.session_state["database"], which every
    cached query takes as its first argument, so switching never shows another hospital's cached results."""
    rows = registry.entries()
    names = {r["database"]: r["name"] for r in rows}
    # a link may name the hospital to start with (?hospital=hospital-juniper); only registered names are accepted
    asked = st.query_params.get("hospital")
    if asked in names and "database" not in st.session_state:
        st.session_state["database"] = asked
    current = st.session_state.get("database", registry.DEFAULT_DATABASE)
    if current not in names:          # e.g. a hospital removed from the registry since this session started
        current = registry.DEFAULT_DATABASE
    choice = st.selectbox("Hospital", list(names), index=list(names).index(current), format_func=names.get,
                          key="hospital_pick", help="Every hospital here is fictional.")
    st.session_state["database"] = db.hospital_db(choice)
    return choice


@st.cache_data(show_spinner=False)
def system_exposure(database):
    """Systems ranked by the exposure score (chapter 6's five factors), most exposed first."""
    systems, _, _ = story_q.exposure_ranking(driver(), database=database)
    return list(systems.sort_values("rank").index)


@st.cache_data(show_spinner=False)
def structure_facts(database):
    """Plain sentences on what makes this hospital's structure differ (Compare hospitals, board summary)."""
    d = driver()
    q = lambda cypher: hq.run(d, database, cypher)
    out = []
    vendor = q("MATCH (s:System {vendor_runs: true}) RETURN s.id AS id")
    if len(vendor):
        pairs = q("MATCH (s:System {vendor_runs: true})<-[:APPLIES_TO]-(t:Technique) RETURN count(*) AS n")["n"][0]
        out.append(f"{len(vendor)} systems are run by vendors (hosted records, cloud email and sign-in...), so most "
                   "attack steps on them are the vendor's job; only sign-in and access steps count for the hospital.")
    ident = q("MATCH (s:System {id: 'SYS-AD'}) RETURN s.hosting AS h")
    if len(ident) and ident["h"][0] == "SaaS":
        out.append("Sign-in is cloud only: there is no on-site login server for attackers to take over, and no "
                   "login-server / virtual-server recovery trap.")
    doors = q("MATCH (s:System {system_type: 'outside_access'}) WHERE s.mfa <> 'yes' RETURN count(s) AS n")["n"][0]
    if doors:
        out.append(f"{doors} outside parties connect in without confirmed multi-factor login: a way in that needs no flaw.")
    if len(q("MATCH (s:System {id: 'SYS-INET'}) RETURN s.id AS id")):
        out.append("One internet line: hosted systems stop when it goes down.")
    return out


@st.cache_data(show_spinner="Re-ranking under 1,000 weightings…")
def system_top3_share(database):
    """For each system: % of 1,000 random weightings of the five factors that keep it in the top 3 (fixed seed)."""
    from queries import checks
    return checks.ranking_stability(driver(), database=database)["systems_top3_share"].to_dict()
