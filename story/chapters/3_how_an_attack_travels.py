"""Chapter 3: How an attack travels. A red pulse along a real path from a known-exploited flaw to the
Emergency Department (the worked examples of notebooks/Hospital_Layer.ipynb), with an optional second route."""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
if not c.is_hand_built(DB):   # any other hospital: the same chapter, drawn by rule (story/any_hospital.py)
    import any_hospital
    any_hospital.chapter3(DB)
    st.stop()
import any_hospital
import scenes
from graph_anim import graph_animation

ROUTES = {"From the internet": "fortinet", "Already inside": "clfs"}

c.chapter_header(3)
choice = st.radio("Which route?", list(ROUTES), horizontal=True, key="route",
                  help="The second route starts after an attacker already has a foothold inside.")
key = ROUTES[choice]
path = c.attack_path(DB, key)
d = path["detail"]
implemented = [x for x in path["defenses"] if x["status"] == "implemented"]
partial = [x for x in path["defenses"] if x["status"] != "implemented"]

if key == "fortinet":
    c.headline(f"On paper, <b>{len(implemented)}</b> login defenses cover this route, but the flaw skips "
               "logging in, so in reality none of them stop it.")
else:
    c.headline(f"Once an attacker is inside, <b>{'no' if not implemented else len(implemented)}</b> "
               "defense that is fully in place covers this route.")
any_hospital.why(["Route: the flaw affects the product the remote-access system runs; that system needs the login "
                  "system, which the patient records system also needs, and that supports the Emergency Department."
                  if key == "fortinet" else
                  "Route: the flaw is on the Windows server software the patient portal runs; the portal's server "
                  "signs in through the login system, which patient records also need, and that supports the ED.",
                  "The same fixed rules that pick a route for any hospital pick this one at Willowmere (usable from "
                  "the internet, ransomware use, not covered, most critical department, newest flaw)."
                  if key == "fortinet" else "This second route starts inside, so the internet rule doesn't apply.",
                  "The flaw and its ransomware use are **real** (CISA); the systems and links are Willowmere's "
                  "hand-built, **assumed** data; the product match uses a **reviewed** rule."])
graph_animation(**scenes.attack_travels(path, key))

used = ", and ransomware gangs have used it" if d["ransomware_use"] == "Known" else ""
if key == "fortinet":
    st.markdown(f"This flaw is on the government list of flaws hackers are actively using{used}. It lets someone "
                "take over Willowmere's Fortinet device, which runs remote access, without a password. Remote "
                "access accounts live in the login system, the patient records system trusts the login system, "
                "and the Emergency Department runs on patient records. Every step is a real connection in the graph.")
else:
    st.markdown(f"This Windows flaw is on the same government list{used}. It doesn't let anyone in by itself: it "
                "turns a foothold, for example from a stolen password, into full control of the patient portal's "
                "server. From there, the server's own access to the login system leads to patient records and "
                "the Emergency Department.")

codes = ", ".join(f"`{x['id']}`" for x in implemented) or "none"
partial_txt = ", ".join(f"`{x['id']}` {x['name']}" for x in partial) or "none"
c.how_the_graph_found_this(
    f"The route is one chain of connections, found with a single `MATCH`: the flaw `{d['cve']}` `AFFECTS` a "
    f"product that `{path['ids']['entry']}` `RUNS`; that system `DEPENDS_ON` `{path['ids']['hub']}`, which "
    f"`{path['ids']['system']}` also depends on; and it `SUPPORTS` `{path['ids']['service']}`. CTID's mapping says "
    f"the flaw enables `{path['ids']['technique']}` ({d['technique']}). Defenses fully in place that count against "
    f"that step on the entry system: {codes}; only partly in place: {partial_txt}. "
    + ("The strict coverage rule therefore marks the step covered, but the flaw is a login bypass, so it is "
       "covered on paper only. " if key == "fortinet" else "")
    + "In a table database each hop would be another join; in the graph the path is the query.",
    """
MATCH (v:Vulnerability {id: $cve})-[:AFFECTS]->(p:Product)<-[:RUNS]-(entry:System {id: $entry})
MATCH (v)-[e:ENABLES]->(t:Technique {id: $technique})-[:APPLIES_TO]->(entry)
MATCH (entry)-[:DEPENDS_ON]->(hub:System {id: $hub})<-[:DEPENDS_ON]-(sys:System {id: $system})
MATCH (sys)-[:SUPPORTS]->(svc:ClinicalService {id: $service})
RETURN v.name, e.mapping_type, t.name, entry.name, hub.name, sys.name, svc.name""")

c.chapter_nav(3)
