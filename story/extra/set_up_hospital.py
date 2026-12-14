"""Set up a hospital: the thin wizard (docs/MULTI_HOSPITAL_PLAN.md section 5).

One page, pre-filled from a template profile. Every question can be answered "don't know" (kept as an unknown, so
the story shows a range, never a guess). Build writes profiles/private/<slug>/profile.yaml (gitignored), runs the
builder (compile -> new database hospital-<slug> -> register -> health check) and shows the health check.

The builder only ever creates or replaces a `hospital-<slug>` database: never `hospital` (Willowmere) or `neo4j`.
What the wizard doesn't ask is copied from the template, and the compile report lists it.
"""
import copy
import re
import subprocess
import sys
from pathlib import Path

import pandas as pd
import streamlit as st
import yaml

import common as c
from queries import registry

PROJECT = Path(__file__).resolve().parents[2]
PRIVATE = PROJECT / "profiles" / "private"
CMS_LOCAL = PROJECT / "data" / "external" / "cms" / "Hospital_General_Information.csv"   # optional, not shipped
CMS_URL = "https://data.cms.gov/provider-data/dataset/xubh-q36u"
DK = "don't know"
TEMPLATES = {"Community hospital, on-site EHR (like Willowmere)": "willowmere",
             "Rural critical access hospital, hosted EHR, outside IT company (like Juniper Ridge)": "juniper"}
PARTIES = pd.read_csv(PROJECT / "data" / "library" / "outside_parties.csv").set_index("party")["party_name"].to_dict()
TOOLS = {"screenconnect": "ScreenConnect", "teamviewer": "TeamViewer", "vendor_vpn": "The vendor's own VPN"}
DEPTS = pd.read_csv(PROJECT / "data" / "library" / "departments.csv")


def hint(text):
    st.caption("Where to find this: " + text)


st.title("Set up a hospital")
st.markdown('<div class="tg-question">Describe a hospital in about 30 answers; the graph does the rest.</div>',
            unsafe_allow_html=True)
st.warning("**Your answers are sensitive.** They describe where a hospital is weak. The file is saved on this "
           "computer only, in `profiles/private/<name>/profile.yaml`, which is never committed to git. The app "
           "only opens on this computer (localhost). Every hospital in this project is fictional.")

choice = st.selectbox("Start from", list(TEMPLATES))
base = yaml.safe_load((PROJECT / "profiles" / TEMPLATES[choice] / "profile.yaml").read_text())
p = copy.deepcopy(base)
tpl = TEMPLATES[choice]
K = lambda name: f"wiz_{tpl}_{name}"   # every widget key names the template, so switching templates resets every answer
p.pop("note", None)
h = p["hospital"]
unknowns = []          # answers given as "don't know": kept from the template and listed after the build

with st.expander("1. About the hospital", expanded=True):
    name = st.text_input("Hospital name (made up)", "Example Valley Community Hospital", key=K("hospital_name_made_up"))
    short = st.text_input("Short name", "Example Valley", key=K("short_name"))
    slug = st.text_input("Database name: hospital-…", re.sub(r"[^a-z0-9]", "", short.lower())[:20] or "example",
                         help="Lowercase letters and digits only.", key=K("database_name_hospital"))
    c1, c2, c3 = st.columns(3)
    h["state"] = c1.text_input("State (two letters)", h.get("state", "PA"), key=K("state_two_letters"))
    types = {"Acute care": "acute_care", "Critical access": "critical_access"}   # shown label -> profile value
    h["type"] = types[c2.selectbox("Type", list(types), index=list(types.values()).index(h["type"]), key=K("type"))]
    h["beds"] = int(c3.number_input("Beds", 1, 2000, int(h.get("beds", 25)), key=K("beds")))
    hint("your state hospital licence or the CMS cost report.")
    c1, c2, c3 = st.columns(3)
    h["staff"] = int(c1.number_input("Staff", 1, 20000, int(h.get("staff", 200)), key=K("staff")))
    h["workstations"] = int(c2.number_input("Workstations", 1, 20000, int(h.get("workstations", 150)), key=K("workstations")))
    h["servers"] = int(c3.number_input("Servers (physical + virtual)", 1, 5000, int(h.get("servers", 10)), key=K("servers_physical_virtual")))
    hint("your IT company's management console, or the cyber insurance application.")
    names = dict(zip(DEPTS["dept"], DEPTS["name"]))
    shown = {f"{v} ({k})": k for k, v in names.items()}                     # shown label -> profile value
    picked = st.multiselect("Departments", list(shown), default=[l for l, k in shown.items() if k in p["departments"]], key=K("departments"))
    p["departments"] = [shown[l] for l in picked]

with st.expander("2. Main systems"):
    ehr = p["systems"]["ehr"]
    a = st.radio("Who runs the patient records system (EHR)?", ["on site", "the vendor hosts it", DK],
                 index=1 if ehr.get("hosting") == "vendor_hosted" else 0, horizontal=True, key=K("who_runs_the_patient_rec"))
    hint("your EHR contract (look for 'hosted', 'remote hosting' or 'cloud').")
    if a == DK:
        unknowns.append("EHR hosting")
    else:
        ehr["hosting"] = "vendor_hosted" if a.startswith("the vendor") else "on_prem"
    if "pacs" in p["systems"]:
        pacs = p["systems"]["pacs"]
        a = st.radio("Who runs the image archive (PACS)?", ["on site", "the vendor hosts it", DK],
                     index=1 if pacs.get("hosting") == "vendor_hosted" else 0, horizontal=True, key=K("who_runs_the_image_archi"))
        if a == DK:
            unknowns.append("PACS hosting")
        else:
            pacs["hosting"] = "vendor_hosted" if a.startswith("the vendor") else "on_prem"

with st.expander("3. Sign-in, network, backups"):
    ident = p["systems"]["identity"]
    a = st.radio("How do staff sign in?", ["on-site server and cloud (hybrid)", "cloud only", DK],
                 index=1 if ident.get("mode") == "cloud_only" else 0, horizontal=True, key=K("how_do_staff_sign_in"))
    hint("ask: 'is there a domain controller in our server room?'")
    if a == DK:
        unknowns.append("sign-in")
    elif a == "cloud only":
        p["systems"]["identity"] = {"product": "entra_id", "mode": "cloud_only", "hosting": "saas",
                                    "name": "Microsoft Entra ID / sign-in (cloud only)"}
    else:
        p["systems"]["identity"] = {"product": ["active_directory", "entra_id"], "mode": "hybrid",
                                    "name": "Active Directory / identity"}
    lines = st.radio("Internet lines", ["1", "2"], index=(p.get("internet") or {}).get("lines", 1) - 1, horizontal=True,
                     help="Two lines from different providers: no single point of failure.", key=K("internet_lines"))
    p["internet"] = {"lines": int(lines)}
    hint("your phone/internet bill, or the firewall's settings page.")
    if "backups" in p["systems"]:
        b = p["systems"]["backups"]
        for key, q in [("offsite", "Is there a copy of the backups off site?"),
                       ("immutable", "Is that copy locked against deletion (immutable)?")]:
            cur = b.get(key)
            a = st.radio(q, ["yes", "no", DK], index={True: 0, False: 1}.get(cur, 2), horizontal=True, key=K(f"b_{key}"))
            b[key] = {"yes": True, "no": False}.get(a, "unknown")
        hint("your backup product's console, or your IT company.")

with st.expander("4. Who can connect in from outside"):
    current = {o["party"]: o for o in p.get("outside_access") or []}
    out = []
    for party, label in PARTIES.items():
        cols = st.columns([2, 2, 2])
        on = cols[0].checkbox(label, value=party in current, key=K(f"oa_{party}"))
        if not on:
            continue
        o = current.get(party, {"party": party, "tool": "vendor_vpn", "mfa": "unknown"})
        shown = {v: k for k, v in TOOLS.items()}                               # shown label -> profile value
        tool = shown[cols[1].selectbox("Tool", list(shown), index=list(TOOLS).index(o.get("tool", "vendor_vpn")),
                                       key=K(f"tool_{party}"))]
        mfa = cols[2].selectbox("Multi-factor login?", ["yes", "no", DK],
                                index={"yes": 0, "no": 1}.get(str(o.get("mfa")), 2), key=K(f"mfa_{party}"))
        row = {"party": party, "tool": tool, "mfa": {DK: "unknown"}.get(mfa, mfa)}
        if party == "managed_it":
            row["management_tool"] = st.checkbox("The IT company uses one management tool for all its clients",
                                                 value=bool(o.get("management_tool", True)), key=K("oa_mgmt"))
        out.append(row)
    p["outside_access"] = out
    hint("vendor contracts and business associate agreements; your firewall's VPN user list.")

with st.expander("5. Defenses"):
    st.caption("'Partly' keeps the template's detail of where it is missing. 'Don't know' is never guessed: the "
               "planner asks you to check it first, and coverage is shown as a range.")
    for cid, ans in p["defenses"].items():
        opts = ["yes", "no"] + (["partly (as in the template)"] if ans["answer"] == "partly" else []) + [DK]
        cur = {"yes": "yes", "no": "no", "partly": "partly (as in the template)", "unknown": DK}[ans["answer"]]
        a = st.radio(c.defense_label(cid), opts, index=opts.index(cur), horizontal=True, key=K(f"d_{cid}"))
        new = {DK: "unknown"}.get(a, a)
        if not a.startswith("partly") and new != ans["answer"]:      # changed: the template's reason no longer applies
            p["defenses"][cid] = {"answer": new, "why": "Answered in the setup wizard"}
    hint("the cyber insurance application (it asks most of these), or the HHS health-sector goals checklist.")

with st.expander("6. Budget"):
    bud = p["budget"]
    c1, c2, c3 = st.columns(3)
    bud["cash_per_year"] = int(c1.number_input("Cash per year ($)", 0, 10_000_000, int(bud["cash_per_year"]), step=5000, key=K("cash_per_year")))
    bud["own_hours_per_year"] = int(c2.number_input("Your own staff hours", 0, 20_000, int(bud["own_hours_per_year"]), step=50, key=K("your_own_staff_hours")))
    bud["msp_hours_per_year"] = int(c3.number_input("IT company hours in the contract", 0, 20_000,
                                                    int(bud.get("msp_hours_per_year") or 0), step=25, key=K("it_company_hours_in_the_")))
    if bud["msp_hours_per_year"] or p["outside_access"]:
        rate = st.number_input("IT company's rate for extra hours ($; 0 = use the government default)", 0.0, 1000.0,
                               0.0 if bud.get("msp_rate") in (None, "assumed") else float(bud["msp_rate"]))
        bud["msp_rate"] = float(rate) if rate else "assumed"
    hint("this year's IT budget and your IT company's contract.")

h.update({"name": name, "short": short, "slug": slug, "fictional": True,
          "fictional_line": f"{short} is fictional, set up in the ThreatGraph wizard.",
          "codename": f"{h['state']}-{'CAH' if h['type'] == 'critical_access' else 'CH'}-{h['beds']}"})
p["overrides"] = {"dependencies_add": [], "dependencies_remove": []}

with st.expander("Preview the profile file"):
    st.code(yaml.safe_dump(p, sort_keys=False, allow_unicode=True), language="yaml")

st.subheader("Build")
database = f"hospital-{slug}"
problems = []
if not re.fullmatch(r"[a-z0-9]{2,20}", slug or ""):
    problems.append("The database name must be 2–20 lowercase letters or digits.")
if database in registry.databases():
    problems.append(f"`{database}` already exists. Pick another name (the wizard never replaces a hospital).")
if CMS_LOCAL.exists():
    real = pd.read_csv(CMS_LOCAL, usecols=["Facility Name"])["Facility Name"].str.upper()
    hits = sorted(real[real.str.contains(re.escape(short.upper()))].unique())[:5]
    if hits:
        problems.append(f"Real hospitals have this name ({', '.join(hits)}). Choose a made-up name.")
    st.caption(f"Name checked against the local CMS list ({len(real):,} hospitals): "
               + ("no match." if not hits else "match found."))
else:
    checked = st.checkbox(f"I checked \"{name}\" against the CMS Hospital General Information list ({CMS_URL}) "
                          "and no real hospital has this name.")
    if not checked:
        problems.append("Check the name against the CMS list first (every hospital here must be fictional).")
for msg in problems:
    st.error(msg)
if unknowns:
    st.info("Answered \"don't know\" (template answer kept, listed in the compile report): " + ", ".join(unknowns))

if st.button("Build this hospital", type="primary", disabled=bool(problems)):
    folder = PRIVATE / slug
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "profile.yaml").write_text(f"# Written by the setup wizard (template: {TEMPLATES[choice]}). SENSITIVE: "
                                         "never commit.\n" + yaml.safe_dump(p, sort_keys=False, allow_unicode=True))
    with st.spinner(f"Building {database} (compile, load, health check)…"):
        run = subprocess.run([sys.executable, str(PROJECT / "src" / "hospital" / "build_hospital.py"),
                              "--database", database, "--profile", str(folder)],
                             cwd=PROJECT, capture_output=True, text=True, timeout=600)
    if run.returncode:
        st.error("The build stopped. Nothing was registered. The last lines:")
        st.code((run.stdout + run.stderr)[-3000:])
    else:
        st.success(f"Built and registered `{database}`. Choose **{name}** under *Hospital* in the sidebar.")
        health = PROJECT / "outputs" / "builds" / database / "health.md"
        if health.exists():
            with st.expander("Health check", expanded=True):
                st.markdown(health.read_text())
        st.caption(f"Profile: `{folder / 'profile.yaml'}`. Compile report: `{folder / 'compiled' / 'compile_report.md'}`.")
