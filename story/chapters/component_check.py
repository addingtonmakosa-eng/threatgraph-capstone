"""Builder's check for the graph-animation component (step S1). Not in the chapter list: open /component_check.

Uses the real hospital map (departments, systems and their connections from the `hospital` database)
and every kind of step the component offers, so one look shows it all works, offline.
"""
import streamlit as st

import common as c
DB = c.database()   # the hospital database this session shows (cache key for every query)
from graph_anim import graph_animation

P = c.PALETTE
st.title("Component check")
st.markdown("Every animation step on real Willowmere data: dots appear, connections draw, a counter ticks up, "
            "a pulse travels a path, a ripple spreads, dots resize and glide. Press **Replay** to run it again.")

supports, depends = c.hospital_map(DB)
deps = list(c.DEPARTMENTS)
others = [s for s in c.SYSTEMS if s not in c.CORE_SYSTEMS]

# Departments on top, their systems in the middle, the shared core at the bottom. Middle systems sit
# under the departments they serve (fewer crossing lines), alternating between two rows so labels fit.
row = lambda ids, y: {i: ((k + 0.5) / len(ids), y) for k, i in enumerate(ids)}
pos = row(deps, 0.0) | row(c.CORE_SYSTEMS, 1.0)
served = {s: [pos[r["service"]][0] for r in supports if r["system"] == s] for s in others}
others.sort(key=lambda s: sum(served[s]) / len(served[s]) if served[s] else 0.5)
pos |= {s: ((k + 0.5) / len(others), 0.38 if k % 2 == 0 else 0.62) for k, s in enumerate(others)}
nodes = ([{"id": d, "label": c.DEPARTMENTS[d][0], "icon": c.DEPARTMENTS[d][1], "group": "department", "r": 24,
           "x": pos[d][0], "y": pos[d][1]} for d in deps]
         + [{"id": s, "label": c.SYSTEMS[s], "group": "core" if s in c.CORE_SYSTEMS else "system",
             "r": 22 if s in c.CORE_SYSTEMS else 15, "x": pos[s][0], "y": pos[s][1]} for s in c.SYSTEMS]
         + [{"id": "internet", "label": "Internet", "icon": "🌐", "group": "outside", "r": 18, "x": 0.0, "y": 0.82}])
# Connections point the way trouble spreads: from what is needed to what needs it.
links = ([[r["needs"], r["system"]] for r in depends] + [[r["system"], r["service"]] for r in supports]
         + [["internet", "SYS-VPN"]])

steps = [
    {"t": 0.0, "do": "note", "text": "Willowmere's departments…"},
    {"t": 0.2, "do": "show", "nodes": deps},
    {"t": 0.4, "do": "counter", "label": "departments", "to": len(deps), "dur": 0.8},
    {"t": 1.3, "do": "note", "text": "…the computer systems they depend on…"},
    {"t": 1.4, "do": "show", "nodes": list(c.SYSTEMS) + ["internet"]},
    {"t": 1.5, "do": "counter", "label": "systems", "to": len(c.SYSTEMS), "dur": 0.8},
    {"t": 2.4, "do": "draw", "touching": deps, "dur": 1.2},
    {"t": 3.4, "do": "draw", "links": [l for l in links if l[1] not in c.DEPARTMENTS], "dur": 1.2},
    {"t": 3.5, "do": "counter", "label": "connections", "to": len(links), "dur": 1.0},
    {"t": 4.8, "do": "note", "text": "A pulse travels a path; then a ripple spreads from the login system."},
    {"t": 5.0, "do": "pulse", "path": ["internet", "SYS-VPN", "SYS-AD", "SYS-EHR", "SVC-ED"],
     "color": P["alert"], "hop": 0.8},
    {"t": 8.6, "do": "ripple", "from": "SYS-AD", "color": P["alert"], "hop": 0.7},
    {"t": 11.2, "do": "resize", "sizes": {"SYS-AD": 34, "SYS-VIRT": 30}, "dur": 1.2},
    {"t": 12.6, "do": "move", "positions": {"internet": [0.0, 0.55]}, "dur": 1.2},
    {"t": 12.6, "do": "note", "text": "Dots can also grow, shrink and glide to new places."},
]
colors = {"department": P["department"], "system": P["system"], "core": P["core"], "outside": P["muted"]}
legend = [("Department", P["department"]), ("Computer system", P["system"]), ("Shared core system", P["core"]),
          ("Affected", P["alert"])]
spec = graph_animation(nodes, links, steps, colors, height=620, legend=legend)
st.caption(f"{len(nodes)} dots, {len(links)} connections, {len(spec['steps'])} steps, "
           f"about {spec['length']:.0f} seconds. D3 is bundled in story/vendor (no internet needed).")
