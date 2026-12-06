"""The animated pictures, one function per chapter: data in, (dots, connections, timed steps) out.

Kept apart from the chapter pages so the smoke test can check every picture against the readability rule
(at most 30 dots, no crossing straight connections) without opening a browser.
Each function returns the keyword arguments for graph_anim.graph_animation().
"""
import math

import common as c

P = c.PALETTE


# ---------------------------------------------------------------- chapter 1: Meet Willowmere
# Departments around a ring, ordered so that every system serving two departments sits between
# neighbours. The patient records system, needed by 8 of the 10, sits in the middle.
RING = ["SVC-COMMS", "SVC-ED", "SVC-INPT", "SVC-SURG", "SVC-RAD", "SVC-LAB", "SVC-PORTAL", "SVC-REG",
        "SVC-BILL", "SVC-PHARM"]
CENTER = "SYS-EHR"
LABEL_SIDE = {"SVC-INPT": "below", "SVC-LAB": "right", "SVC-RAD": "right", "SVC-PORTAL": "left"}
# Staff computers serve four departments on opposite sides of the ring; drawing them would tangle the
# picture, so chapter 1 leaves them out and says so in "How the graph found this".
LEFT_OUT = ["SYS-WKS"]


def meet_willowmere(supports):
    """supports: rows with system, service (System -[:SUPPORTS]-> ClinicalService)."""
    rows = [r for r in supports if r["system"] not in LEFT_OUT]
    assert set(RING) == {r["service"] for r in rows}, "ring must list every department"
    step = 2 * math.pi / len(RING)
    # half a step off the top, so no department sits straight above or below the middle
    angle = {d: -math.pi / 2 - step / 2 + step * k for k, d in enumerate(RING)}

    def at(a, rx, ry):
        return 0.5 + rx * math.cos(a), 0.5 + ry * math.sin(a)

    nodes = []
    for d in RING:
        x, y = at(angle[d], 0.25, 0.30)
        name, icon = c.DEPARTMENTS[d]
        nodes.append({"id": d, "label": name, "icon": icon, "group": "department", "r": 25, "x": x, "y": y,
                      "labelPos": LABEL_SIDE.get(d, "auto")})
    # eight connections leave the middle dot in every direction, so its name goes inside it
    nodes.append({"id": CENTER, "label": "Patient records", "group": "core", "r": 40, "x": 0.5, "y": 0.5,
                  "labelPos": "center"})
    # every other system on an outer ring, at the mean angle of the departments it serves
    served = {}
    for r in rows:
        if r["system"] != CENTER:
            served.setdefault(r["system"], []).append(angle[r["service"]])
    placed = []
    for s, angles in served.items():
        a = math.atan2(sum(map(math.sin, angles)), sum(map(math.cos, angles)))
        placed.append((a, s))
    for a, s in sorted(placed):
        x, y = at(a, 0.47, 0.50)
        nodes.append({"id": s, "label": c.SYSTEMS[s], "group": "system", "r": 15, "x": x, "y": y})
    _spread_close(nodes, [s for _, s in placed])

    spokes = [[CENTER, r["service"]] for r in rows if r["system"] == CENTER]
    own = [[r["system"], r["service"]] for r in rows if r["system"] != CENTER]
    needs_center = [l[1] for l in spokes]
    systems = [s for _, s in sorted(placed)]
    steps = [
        {"t": 0.0, "do": "note", "text": "Willowmere's ten departments"},
        {"t": 0.2, "do": "show", "nodes": RING, "stagger": 0.1, "dur": 0.6},
        {"t": 1.9, "do": "note", "text": "Each one depends on computer systems"},
        {"t": 2.0, "do": "show", "nodes": [CENTER], "dur": 0.7},
        {"t": 2.4, "do": "draw", "links": spokes, "stagger": 0.08, "dur": 0.6},
        {"t": 3.6, "do": "show", "nodes": systems, "stagger": 0.08, "dur": 0.5},
        {"t": 3.8, "do": "draw", "links": own, "stagger": 0.06, "dur": 0.6},
        {"t": 5.6, "do": "note", "text": "8 of 10 departments need the patient records system"},
        {"t": 5.7, "do": "dim", "keep": [CENTER] + needs_center, "dur": 0.9},
        {"t": 5.7, "do": "color", "links": spokes, "color": P["core"], "dur": 0.9},
    ]
    return {"nodes": nodes, "links": spokes + own, "steps": steps, "directed": False, "height": 640,
            "colors": {"department": P["department"], "core": P["core"], "system": P["system"]},
            "legend": [("Department", P["department"]), ("Computer system", P["system"]),
                       ("Patient records system", P["core"])],
            "pad": {"top": 80, "bottom": 100, "left": 150, "right": 150}}


def _spread_close(nodes, ids, min_gap=0.13):
    """Nudge outer-ring systems apart sideways when two sit too close for their labels."""
    pts = sorted((n for n in nodes if n["id"] in ids), key=lambda n: (round(n["y"], 1), n["x"]))
    for a, b in zip(pts, pts[1:]):
        if abs(a["y"] - b["y"]) < 0.12 and abs(a["x"] - b["x"]) < min_gap:
            shift = (min_gap - abs(a["x"] - b["x"])) / 2
            left, right = (a, b) if a["x"] <= b["x"] else (b, a)
            left["x"] -= shift
            right["x"] += shift


# ---------------------------------------------------------------- chapter 2: Building the graph
# Plain names and places for the slice (src/queries/story.py, SLICE_LINKS). x, y in 0..1.
SLICE_NODES = {
    # MITRE ATT&CK (left): groups -> their ransomware -> attack steps -> MITRE's advice
    "G1046": ("Storm-1811", 0.00, 0.30, "attack"),
    "G1015": ("Scattered Spider", 0.00, 0.80, "attack"),
    "S1070": ("Black Basta ransomware", 0.16, 0.30, "attack"),
    "S1068": ("BlackCat ransomware", 0.16, 0.80, "attack"),
    "T1566": ("Phishing emails", 0.37, 0.08, "attack"),
    "T1078": ("Using stolen logins", 0.37, 0.30, "attack"),
    "T1490": ("Deleting backups", 0.37, 0.60, "attack"),
    "T1486": ("Encrypting files", 0.37, 0.80, "attack"),
    "M1032": ("Advice: multi-factor login", 0.52, 0.30, "attack"),
    "M1053": ("Advice: keep backups", 0.52, 0.80, "attack"),
    # Willowmere (right): defenses -> systems -> departments
    "C03": ("Multi-factor login", 0.68, 0.30, "willowmere"),
    "C08": ("Offsite backups", 0.68, 0.80, "willowmere"),
    "P-FGT": ("Fortinet device", 0.84, 0.00, "willowmere"),
    "SYS-VPN": ("Remote access (VPN)", 0.84, 0.20, "willowmere"),
    "SYS-AD": ("Login system", 0.84, 0.50, "willowmere"),
    "SYS-EHR": ("Patient records", 0.84, 0.80, "willowmere"),
    "SVC-ED": ("Emergency", 1.00, 0.62, "willowmere"),
    "SVC-PHARM": ("Pharmacy", 1.00, 0.97, "willowmere"),
    # Government warnings (CISA)
    "AA24-131A": ("CISA warning: Black Basta", 0.16, 0.00, "government"),
    "AA23-353A": ("CISA warning: BlackCat", 0.16, 1.02, "government"),
    "CVE-2024-55591": ("Fortinet login flaw", 0.62, 0.00, "government"),
}
# Overrides of the automatic label side (groups' labels would otherwise leave the frame on the left; the
# backup row's labels go above, clear of the curved join beneath it).
LABEL_POS = {"G1046": "below", "G1015": "below", "S1070": "right", "T1078": "below", "M1053": "above", "C08": "above", "AA23-353A": "right"}
# Joins that would run along other connections bend around them.
CURVES = {("T1486", "SYS-EHR"): 0.13}
LAYERS = [
    ("MITRE ATT&CK", "1. MITRE ATT&CK: hacker groups, their ransomware and attack steps"),
    ("Willowmere", "2. Willowmere: departments, computer systems and defenses"),
    ("Government", "3. Government warnings: CISA advisories and actively exploited flaws"),
]
JOIN_COLOR = "#b5651d"


def building_the_graph(slice_rows, totals):
    """slice_rows: src/queries/story.py slice_graph() as records; totals: source_totals()."""
    used = {r["a"] for r in slice_rows} | {r["b"] for r in slice_rows}
    assert used == set(SLICE_NODES), f"slice dots and places differ: {used ^ set(SLICE_NODES)}"
    source = {r["a"]: r["a_source"] for r in slice_rows} | {r["b"]: r["b_source"] for r in slice_rows}
    nodes = [{"id": i, "label": label, "group": group, "r": 15, "x": x, "y": y,
              "labelPos": LABEL_POS.get(i, "auto")} for i, (label, x, y, group) in SLICE_NODES.items()]

    links, joins, inside = [], [], {}
    for r in slice_rows:
        a, b = r["a"], r["b"]
        opts = {"curve": CURVES[(a, b)]} if (a, b) in CURVES else {}
        if r["join"]:
            links.append([a, b, {**opts, "color": JOIN_COLOR, "width": 3}])
            joins.append([a, b])
        else:
            links.append([a, b, opts] if opts else [a, b])
            inside.setdefault(r["a_source"], []).append([a, b])

    steps, t, dots, conns = [], 0.0, 0, 0
    for src, text in LAYERS:
        ids = [i for i in SLICE_NODES if source[i] == src]
        dots += totals["nodes"][src]
        conns += totals["rels"].get(src, 0)
        steps += [{"t": t, "do": "note", "text": text},
                  {"t": t + 0.2, "do": "show", "nodes": ids, "stagger": 0.06, "dur": 0.5},
                  {"t": t + 0.3, "do": "counter", "label": "dots", "to": dots, "dur": 1.4},
                  {"t": t + 0.3, "do": "counter", "label": "connections", "to": conns, "dur": 1.4}]
        if inside.get(src):
            steps.append({"t": t + 1.0, "do": "draw", "links": inside[src], "stagger": 0.05, "dur": 0.6})
        t += 2.1
    steps += [{"t": t, "do": "note", "text": "4. The graph joins them: these connections didn't exist before"},
              {"t": t + 0.3, "do": "draw", "links": joins, "stagger": 0.12, "dur": 0.8},
              {"t": t + 0.3, "do": "counter", "label": "connections", "to": totals["total_rels"], "dur": 1.8}]
    assert dots == totals["total_nodes"], "the dot counter must end at the true total"
    return {"nodes": nodes, "links": links, "steps": steps, "directed": False, "height": 640,
            "colors": {"attack": P["group"], "willowmere": P["department"], "government": P["warning"]},
            "legend": [("MITRE ATT&CK", P["group"]), ("Willowmere", P["department"]),
                       ("Government warnings", P["warning"]), ("Joining connection", JOIN_COLOR, "line")],
            "pad": {"top": 120, "bottom": 100, "left": 80, "right": 110}}
