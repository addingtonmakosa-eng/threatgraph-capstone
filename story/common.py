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
from queries import hospital as hq  # noqa: E402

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
SYSTEMS = {
    "SYS-AD": "Login system", "SYS-EHR": "Patient records", "SYS-VIRT": "Virtual servers",
    "SYS-FW": "Firewall and network", "SYS-VPN": "Remote access (VPN)", "SYS-WKS": "Staff computers",
    "SYS-MEDDEV": "Medical devices", "SYS-PACS": "Image archive", "SYS-LIS": "Lab system",
    "SYS-PHARM": "Pharmacy system", "SYS-SURG": "Surgery schedule", "SYS-PORTAL": "Portal website",
    "SYS-EMAIL": "Email", "SYS-COMMS": "Phone system", "SYS-BACKUP": "Backups",
    "SYS-CLEARING": "Claims connection",
}
CORE_SYSTEMS = ["SYS-FW", "SYS-AD", "SYS-VIRT"]     # the three single points of failure (Hospital_Layer.ipynb)

# Codes that must not appear on a main screen (only inside "How the graph found this").
CODE_PATTERN = re.compile(
    r"\b(T[AS]?\d{4}(\.\d{3})?"        # ATT&CK techniques (T1486), tactics (TA0040)
    r"|CVE-\d{4}-\d+"                  # CVE IDs
    r"|[MGSC]\d{4}"                    # ATT&CK mitigations, groups, software, campaigns
    r"|C\d{1,2}[ab]?"                  # our control IDs (C19a)
    r"|(SYS|SVC|REQ|HHS)-[A-Z0-9-]+"   # hospital-layer IDs
    r"|NJ-CH-250)\b")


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
  [data-testid="stSidebarNav"] a span {{ font-size: 1.1rem; }}
  [data-testid="stSidebarUserContent"] .stMarkdown p {{ font-size: 1rem; color: {PALETTE['muted']}; }}
  .stButton button[kind="primary"], .stButton button[kind="primary"] p {{ color: #ffffff; }}
  [data-testid="stExpander"] summary p {{ font-size: 1.1rem; color: {PALETTE['muted']}; }}
  [data-testid="stExpander"] .stMarkdown p {{ font-size: 1.05rem; }}
  .stButton button {{ padding: .45rem 1.4rem; }}
  .stButton button p {{ font-size: 1.15rem; }}
</style>
"""


def style():
    st.markdown(STYLE, unsafe_allow_html=True)


def chapter_header(n):
    """Kicker ('Chapter 3 of 8'), title and the chapter's question."""
    _, title, question = CHAPTERS[n - 1]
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
    left, mid, right = st.columns([1, 3, 1])
    if n > 1 and left.button(f"← {CHAPTERS[n - 2][1]}", key="back", use_container_width=True):
        st.switch_page(CHAPTERS[n - 2][0])
    mid.markdown(f'<p class="tg-note" style="text-align:center">Chapter {n} of {len(CHAPTERS)}</p>',
                 unsafe_allow_html=True)
    if n < len(CHAPTERS) and right.button(f"{CHAPTERS[n][1]} →", key="next", type="primary",
                                          use_container_width=True):
        st.switch_page(CHAPTERS[n][0])


def coming_in(step, what):
    """Placeholder body for chapters that later build steps fill in."""
    st.info(f"This chapter is built in step {step}. It will show: {what}")


# ---------------------------------------------------------------- data (read-only, hospital database)
@st.cache_resource(show_spinner="Connecting to the graph database…")
def driver():
    """One Neo4j connection for the whole app (login from the project .env file)."""
    return db.connect()


@st.cache_data(show_spinner=False)
def hospital_map():
    """Departments, systems and the connections between them, from the hospital database.
    Returns plain lists, so they cache cleanly and feed the graph-animation component."""
    d = driver()
    supports = hq.run(d, "MATCH (s:System)-[:SUPPORTS]->(c:ClinicalService) RETURN s.id AS system, c.id AS service")
    depends = hq.run(d, "MATCH (a:System)-[:DEPENDS_ON]->(b:System) RETURN a.id AS system, b.id AS needs")
    return supports.to_dict("records"), depends.to_dict("records")
