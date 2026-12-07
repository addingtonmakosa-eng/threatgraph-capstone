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
LABEL_POS = {"G1046": "below", "G1015": "below", "S1070": "right", "T1078": "below", "T1490": "right", "M1032": "below", "M1053": "above", "C08": "above", "AA23-353A": "right"}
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


# ---------------------------------------------------------------- chapter 3: How an attack travels
BYPASSED = "#c3cbd1"   # a defense that didn't stop the attack
PATH_TEXT = {
    "fortinet": {
        "start": ("internet", "Internet", "🌐"),
        "flaw": "Fortinet login flaw", "product": "Fortinet device",
        "notes": ["The route: from the internet, through remote access, to the Emergency Department",
                  "On paper, {n} login defenses protect remote access",
                  "But this flaw skips logging in entirely",
                  "Covered on paper, not in reality"],
    },
    "clfs": {
        "start": ("inside", "Attacker already inside", "🕵️"),
        "flaw": "Windows takeover flaw", "product": "Windows server software",
        "notes": ["Already inside: an attacker has a foothold on the patient portal's server",
                  "Only {n} defense applies here, and it is only partly in place",
                  "A Windows flaw turns the foothold into full control",
                  "Nothing fully in place covers this route"],
    },
}


def attack_travels(path, key):
    """path: src/queries/story.py attack_path() for one example ('fortinet' or 'clfs')."""
    ids, text = path["ids"], PATH_TEXT[key]
    start, start_label, start_icon = text["start"]
    hops = [start, ids["entry"], ids["hub"], ids["system"], ids["service"]]
    names = {ids["entry"]: c.SYSTEMS.get(ids["entry"]).replace(" (VPN)", ""), ids["hub"]: c.SYSTEMS[ids["hub"]],
             ids["system"]: c.SYSTEMS[ids["system"]], ids["service"]: c.DEPARTMENTS[ids["service"]][0]}
    if ids["entry"] == "SYS-PORTAL":
        names[ids["entry"]] = "Portal server"
    # implemented defenses if any count against the step ("on paper"); otherwise the partial ones
    implemented = [d for d in path["defenses"] if d["status"] == "implemented"]
    shown = implemented or path["defenses"]
    nodes = [{"id": start, "label": start_label, "icon": start_icon, "group": "outside", "r": 22, "x": 0.0, "y": 0.42}]
    nodes[0]["labelPos"] = "below"
    for k, h in enumerate(hops[1:], start=1):
        dept = h.startswith("SVC")
        nodes.append({"id": h, "label": names[h], "group": "department" if dept else "system",
                      "r": 26 if dept else 38, "x": k / 4, "y": 0.42, "labelPos": "below" if dept else "center",
                      **({"icon": c.DEPARTMENTS[h][1]} if dept else {})})
    nodes += [{"id": ids["cve"], "label": text["flaw"], "group": "flaw", "r": 18, "x": 0.02, "y": 0.0,
               "labelPos": "above"},
              {"id": path["product"]["id"], "label": text["product"], "group": "system", "r": 15, "x": 0.25, "y": 0.0}]
    xs = [0.25] if len(shown) == 1 else [0.03 + 0.15 * k for k in range(len(shown))]
    nodes += [{"id": d["id"], "label": c.DEFENSES[d["id"]],
               "group": "defense", "r": 15, "x": x, "y": 0.95, "labelPos": "below"} for d, x in zip(shown, xs)]

    route = [[a, b] for a, b in zip(hops, hops[1:])]
    color_defense = P["defense"] if implemented else P["warning"]
    defense_links = [[d["id"], ids["entry"], {"color": color_defense}] for d in shown]
    flaw_links = [[ids["cve"], path["product"]["id"]], [ids["entry"], path["product"]["id"]]]
    n = len(shown)
    notes = [t.format(n=n) for t in text["notes"]]
    hop = 0.75
    steps = [
        {"t": 0.0, "do": "note", "text": notes[0]},
        {"t": 0.1, "do": "show", "nodes": hops, "stagger": 0.15, "dur": 0.5},
        {"t": 0.5, "do": "draw", "links": route, "stagger": 0.15, "dur": 0.5},
        {"t": 1.6, "do": "note", "text": notes[1]},
        {"t": 1.7, "do": "show", "nodes": [d["id"] for d in shown], "stagger": 0.1, "dur": 0.5},
        {"t": 2.0, "do": "draw", "links": defense_links, "stagger": 0.1, "dur": 0.5},
        {"t": 3.1, "do": "note", "text": notes[2]},
        {"t": 3.2, "do": "show", "nodes": [ids["cve"], path["product"]["id"]], "stagger": 0.15, "dur": 0.5},
        {"t": 3.5, "do": "draw", "links": flaw_links, "dur": 0.5},
        {"t": 4.3, "do": "pulse", "path": hops, "color": P["alert"], "hop": hop},
        # the moment the pulse passes the entry system, its defenses turn grey: they were gone around
        {"t": 4.3 + hop, "do": "color", "nodes": [d["id"] for d in shown], "links": [l[:2] for l in defense_links],
         "color": BYPASSED, "dur": 0.6},
        {"t": 4.3 + 4 * hop + 0.2, "do": "note", "text": notes[3]},
    ]
    return {"nodes": nodes, "links": route + defense_links + flaw_links, "steps": steps, "directed": False,
            "height": 600,
            "colors": {"outside": P["muted"], "system": P["system"], "department": P["department"],
                       "flaw": P["warning"], "defense": P["defense"] if implemented else P["warning"]},
            "legend": [("Attack route", P["alert"], "line"),
                       ("Defense" if implemented else "Defense, only partly in place", color_defense),
                       ("Didn't stop it", BYPASSED), ("Flaw", P["warning"])],
            "pad": {"top": 95, "bottom": 125, "left": 90, "right": 90}}


# ---------------------------------------------------------------- chapter 6: One weak point
# One path from the login system to each department (the ripple's route), chosen so lines never cross:
# each department hangs off one system that supports it, around the same ring as chapter 1.
RIPPLE_VIA = {"SVC-COMMS": "SYS-COMMS", "SVC-ED": "SYS-EHR", "SVC-INPT": "SYS-EHR", "SVC-SURG": "SYS-SURG",
              "SVC-RAD": "SYS-PACS", "SVC-LAB": "SYS-LIS", "SVC-PORTAL": "SYS-PORTAL", "SVC-REG": "SYS-WKS",
              "SVC-BILL": "SYS-WKS", "SVC-PHARM": "SYS-PHARM"}
HUB = "SYS-AD"


def one_weak_point(supports, depends, systems_hit, departments_hit, most_exposed):
    """supports / depends: SUPPORTS and DEPENDS_ON rows; *_hit: what stops if the login system goes down
    (src/queries/story.py impact()); most_exposed: the top-ranked department id."""
    sup = {(r["system"], r["service"]) for r in supports}
    dep = {(r["system"], r["needs"]) for r in depends}
    for d, s in RIPPLE_VIA.items():   # every connection drawn must exist in the graph
        assert (s, d) in sup and (s, HUB) in dep, f"{s} -> {d} is not a real route from the login system"
    assert set(RIPPLE_VIA) == set(departments_hit), "the ripple must reach exactly the departments hit"
    step = 2 * math.pi / len(RING)
    angle = {d: -math.pi / 2 - step / 2 + step * k for k, d in enumerate(RING)}
    via = {}
    for d in RING:
        via.setdefault(RIPPLE_VIA[d], []).append(angle[d])

    def at(a, rx, ry):
        return 0.5 + rx * math.cos(a), 0.5 + ry * math.sin(a)

    nodes = [{"id": HUB, "label": "Login system", "group": "core", "r": 40, "x": 0.5, "y": 0.5, "labelPos": "center"}]
    for s, angles in via.items():
        a = math.atan2(sum(map(math.sin, angles)), sum(map(math.cos, angles)))
        x, y = at(a, 0.29, 0.32)
        # names inside the dots: connections leave these dots on both sides, so there is no free side
        nodes.append({"id": s, "label": c.SYSTEMS[s], "group": "system", "r": 38, "x": x, "y": y,
                      "labelPos": "center", "fontSize": 12})
    for d in RING:
        x, y = at(angle[d], 0.47, 0.5)
        name, icon = c.DEPARTMENTS[d]
        nodes.append({"id": d, "label": name, "icon": icon, "group": "department", "r": 24, "x": x, "y": y})
    links = [[HUB, s] for s in via] + [[RIPPLE_VIA[d], d] for d in RING]
    hop = 0.9
    steps = [
        {"t": 0.0, "do": "note", "text": "Almost every system signs in through the login system"},
        {"t": 0.1, "do": "show", "nodes": [HUB] + list(via) + RING, "stagger": 0.03, "dur": 0.5},
        {"t": 0.4, "do": "draw", "links": links, "stagger": 0.03, "dur": 0.5},
        {"t": 2.2, "do": "note", "text": "If the login system goes down…"},
        {"t": 2.6, "do": "ripple", "from": HUB, "color": P["alert"], "hop": hop},
        {"t": 2.6 + hop, "do": "counter", "label": "systems stop", "to": len(systems_hit), "dur": 0.8},
        {"t": 2.6 + 2 * hop, "do": "counter", "label": "departments affected", "to": len(departments_hit), "dur": 0.8},
        {"t": 2.6 + 2 * hop + 0.3, "do": "note", "text": f"…all {len(departments_hit)} departments lose something"},
        {"t": 6.4, "do": "note", "text": "Most exposed of all: the pharmacy"},
        {"t": 6.4, "do": "dim", "keep": [HUB, RIPPLE_VIA[most_exposed], most_exposed], "dur": 0.8},
        {"t": 6.6, "do": "resize", "sizes": {most_exposed: 34}, "dur": 0.9},
    ]
    return {"nodes": nodes, "links": links, "steps": steps, "directed": False, "height": 640,
            "colors": {"core": P["core"], "system": P["system"], "department": P["department"]},
            "legend": [("Department", P["department"]), ("Computer system", P["system"]),
                       ("Stopped", P["alert"])],
            "pad": {"top": 95, "bottom": 100, "left": 110, "right": 110}}


def recovery_trap(depends, cycle):
    """The login system and the virtual servers depend on each other; the backup server needs the login
    system too. depends: DEPENDS_ON rows; cycle: (a, b) from src/queries/story.py mutual_dependencies()."""
    a, b = cycle
    dep = {(r["system"], r["needs"]) for r in depends}
    assert (a, b) in dep and (b, a) in dep and ("SYS-BACKUP", HUB) in dep
    nodes = [{"id": HUB, "label": "Login system", "group": "core", "r": 34, "x": 0.25, "y": 0.35, "labelPos": "center"},
             {"id": "SYS-VIRT", "label": "Virtual servers", "group": "core", "r": 34, "x": 0.75, "y": 0.35,
              "labelPos": "center"},
             {"id": "SYS-BACKUP", "label": "Backups", "group": "system", "r": 22, "x": 0.5, "y": 1.0}]
    # arrows read "needs"
    links = [[HUB, "SYS-VIRT", {"curve": -0.22}], ["SYS-VIRT", HUB, {"curve": -0.22}], ["SYS-BACKUP", HUB]]
    steps = [
        {"t": 0.0, "do": "show", "nodes": [HUB, "SYS-VIRT"], "dur": 0.6},
        {"t": 0.2, "do": "note", "text": "The login system runs on the virtual servers…"},
        {"t": 0.6, "do": "draw", "links": [[HUB, "SYS-VIRT"]], "dur": 0.8},
        {"t": 2.0, "do": "note", "text": "…and the virtual servers need the login system to let anyone in"},
        {"t": 2.4, "do": "draw", "links": [["SYS-VIRT", HUB]], "dur": 0.8},
        {"t": 4.0, "do": "note", "text": "Even the backups sign in through the login system"},
        {"t": 4.1, "do": "show", "nodes": ["SYS-BACKUP"], "dur": 0.5},
        {"t": 4.4, "do": "draw", "links": [["SYS-BACKUP", HUB]], "dur": 0.6},
        {"t": 5.8, "do": "note", "text": "If both go down, you can't restore one without the other"},
        {"t": 5.9, "do": "pulse", "path": [HUB, "SYS-VIRT", HUB], "color": P["alert"], "hop": 0.9},
        {"t": 5.9, "do": "color", "nodes": ["SYS-BACKUP"], "links": [["SYS-BACKUP", HUB]], "color": P["alert"], "dur": 0.8},
    ]
    return {"nodes": nodes, "links": links, "steps": steps, "directed": True, "height": 420,
            "colors": {"core": P["core"], "system": P["system"]},
            "legend": [("Arrow = needs", P["line"], "line")],
            "pad": {"top": 80, "bottom": 105, "left": 120, "right": 120}}


# ---------------------------------------------------------------- chapter 4: What matters most
# 15 attack steps: the healthcare top 10 (Personalized PageRank) and the 5 general top-10 steps that drop out of it.
STEPS = {
    "T1486": "Encrypting files", "T1083": "Browsing files and folders", "T1490": "Deleting backups",
    "T1489": "Stopping services", "T1082": "Checking system details", "T1059.001": "Running PowerShell scripts",
    "T1059.003": "Running command-line commands", "T1135": "Finding shared folders",
    "T1057": "Listing running programs", "T1047": "Using Windows admin tools", "T1105": "Downloading more tools",
    "T1071.001": "Hiding in web traffic", "T1140": "Unpacking hidden code", "T1016": "Checking network settings",
    "T1070.004": "Deleting files to hide tracks",
}
WATCH = ["T1486", "T1490", "T1489"]   # the steps that jump (plan: encrypting files, deleting backups, stopping services)


def ranked_order(rankings, column):
    return sorted(STEPS, key=lambda i: rankings[i][column])


def what_matters_most(rankings):
    """rankings: {technique id: {pagerank, pagerank_rank, ppr, ppr_rank}} (src/queries/story.py technique_rankings)."""
    general, hospital = ranked_order(rankings, "pagerank_rank"), ranked_order(rankings, "ppr_rank")
    row = lambda order: {i: k / (len(order) - 1) for k, i in enumerate(order)}
    g_row, h_row = row(general), row(hospital)

    def radius(col):   # area follows the score among these 15
        top = max(rankings[i][col] for i in STEPS)
        return {i: round(5 + 13 * math.sqrt(rankings[i][col] / top), 1) for i in STEPS}
    r_general, r_hospital = radius("pagerank"), radius("ppr")
    label = lambda i, col: f"#{rankings[i][col]}  {STEPS[i]}"
    nodes = [{"id": i, "label": label(i, "pagerank_rank"), "group": "step", "r": r_general[i], "x": 0.38,
              "y": g_row[i], "labelPos": "right", "wrap": 40} for i in general]
    steps = [
        {"t": 0.0, "do": "note", "text": "Important in general: across all of MITRE's hacker groups and tools"},
        {"t": 0.1, "do": "show", "nodes": general, "stagger": 0.07, "dur": 0.5},
        {"t": 2.0, "do": "note", "text": "Watch encrypting files, deleting backups and stopping services"},
        {"t": 2.1, "do": "color", "nodes": WATCH, "color": P["alert"], "dur": 0.7},
        {"t": 3.6, "do": "note", "text": "Now seen from the ransomware that hits hospitals…"},
        {"t": 3.8, "do": "move", "positions": {i: [0.38, h_row[i]] for i in STEPS}, "dur": 2.2},
        {"t": 3.8, "do": "resize", "sizes": r_hospital, "dur": 2.2},
        {"t": 3.8, "do": "relabel", "labels": {i: label(i, "ppr_rank") for i in STEPS}, "dur": 0.8},
        {"t": 6.4, "do": "note", "text": f"Encrypting files: #{rankings['T1486']['pagerank_rank']} in general, "
                                          f"#{rankings['T1486']['ppr_rank']} for hospital ransomware"},
    ]
    return {"nodes": nodes, "links": [], "steps": steps, "directed": False, "height": 700,
            "colors": {"step": P["system"]},
            "legend": [("Attack step (bigger = more important)", P["system"]), ("Jumps up", P["alert"])],
            "pad": {"top": 80, "bottom": 95, "left": 60, "right": 60}}


# ---------------------------------------------------------------- chapter 5: Gangs that behave alike
FAMILIES = {   # Louvain communities lettered by size, as in the graded notebook
    "A": ("Spies who start with phishing emails", "#3b6ea5", 7, (0.20, 0.22)),
    "B": ("Break-in experts using internet-facing systems", "#d08a2b", 6, (0.80, 0.22)),
    "C": ("Ransomware and money crime", "#c8453b", 7, (0.80, 0.74)),
    "D": ("Big, well-documented groups", "#7a5c99", 5, (0.20, 0.74)),
}
RANSOMWARE_GANGS = ["G1024", "G1032", "G1040", "G1051"]      # Akira, INC Ransom, Play, Medusa Group
CASE_STUDY_GROUPS = {"G1046": "Storm-1811", "G1015": "Scattered Spider"}   # Black Basta (Ascension), BlackCat (Change Healthcare)


def pick_groups(members):
    """About 25 groups: in each family the named groups first, then the most connected members (most similarity links)."""
    named = set(RANSOMWARE_GANGS) | set(CASE_STUDY_GROUPS)
    chosen = {}
    for fam, (_, _, n, _) in FAMILIES.items():
        m = [r for r in members if r["community"] == fam]
        m.sort(key=lambda r: (r["id"] not in named, r["id"] != "G1036", -r["similar_links"], r["name"]))
        chosen[fam] = m[:n]
    return chosen


def strongest_links(members, links):
    """Each shown group's single strongest similarity link to another shown group (Node Similarity's
    Jaccard score), as a set of (a, b) pairs. links: rows a, b, jaccard (src/queries/story.py group_families)."""
    shown = {r["id"] for rows in pick_groups(members).values() for r in rows}
    best = {}
    for l in links:
        if l["a"] in shown and l["b"] in shown:
            for g in (l["a"], l["b"]):
                if g not in best or l["jaccard"] > best[g][1]:
                    best[g] = (tuple(sorted((l["a"], l["b"]))), l["jaccard"])
    return sorted({pair for pair, _ in best.values()})


def _segments_cross(p, q, r, s):
    ccw = lambda a, b, c: (c[1] - a[1]) * (b[0] - a[0]) - (b[1] - a[1]) * (c[0] - a[0])
    return ccw(p, q, r) * ccw(p, q, s) < 0 and ccw(r, s, p) * ccw(r, s, q) < 0


RING_SIZE = {"C": (0.11, 0.17)}   # the ransomware family has the most names, so its circle is bigger


def _ring_positions(chosen, order):
    pos = {}
    for fam, (_, _, _, (cx, cy)) in FAMILIES.items():
        rx, ry = RING_SIZE.get(fam, (0.085, 0.13))
        for k, gid in enumerate(order[fam]):
            a = -math.pi / 2 + 2 * math.pi * k / len(order[fam])
            pos[gid] = (cx + rx * math.cos(a), cy + ry * math.sin(a))
    return pos


def _arrange_rings(chosen, lines):
    """Order the dots around each family's ring so the lines don't cross: try every order of one family
    while the others stay put, keep the best (fewest crossings, then shortest lines), repeat."""
    from itertools import permutations
    order = {f: [r["id"] for r in chosen[f]] for f in FAMILIES}

    def cost(pos):
        segs = [(pos[a], pos[b], {a, b}) for a, b in lines]
        crossings = sum(_segments_cross(*s1[:2], *s2[:2]) for i, s1 in enumerate(segs) for s2 in segs[i + 1:]
                        if not s1[2] & s2[2])
        length = sum(math.dist((p[0] * 1.9, p[1]), (q[0] * 1.9, q[1])) for p, q, _ in segs)
        return crossings, round(length, 4)

    for _ in range(2):
        for fam in FAMILIES:
            touching = [l for l in lines if set(l) & set(order[fam])]
            if not touching:
                continue
            best = None
            for perm in permutations(order[fam]):
                trial = order | {fam: list(perm)}
                pos = _ring_positions(chosen, trial)
                cst = cost(pos)
                if best is None or cst < best[0]:
                    best = (cst, list(perm))
            order[fam] = best[1]
    return order


def _clearest_side(gid, name, preferred, pos, lines, size=(720, 480), r=14):
    """The label side (right, left, above, below) whose text box touches the fewest lines and dots, judged on
    the picture's pixel size on the smaller (1280-wide) screen; ties go to the preferred side."""
    W, H = size
    px = {g: (x * W, y * H) for g, (x, y) in pos.items()}
    X, Y = px[gid]
    rows = []
    for word in name.split():               # the player's wrapping: up to 14 characters a line
        if rows and len(rows[-1] + " " + word) <= 14:
            rows[-1] += " " + word
        else:
            rows.append(word)
    w, h = 8.8 * max(len(t) for t in rows), 17 * len(rows)
    boxes = {"right": (X + r + 6, Y - h / 2, X + r + 8 + w, Y + h / 2),
             "left": (X - r - 8 - w, Y - h / 2, X - r - 6, Y + h / 2),
             "above": (X - w / 2, Y - r - 9 - h, X + w / 2, Y - r - 7),
             "below": (X - w / 2, Y + r + 4, X + w / 2, Y + r + 6 + h)}

    def hits(box):
        x0, y0, x1, y1 = box
        n = sum(x0 - 10 < qx < x1 + 10 and y0 - 10 < qy < y1 + 10 for g, (qx, qy) in px.items() if g != gid)
        for a, b in lines:
            (ax, ay), (bx, by) = px[a], px[b]
            n += any(x0 < ax + (bx - ax) * k / 30 < x1 and y0 < ay + (by - ay) * k / 30 < y1 for k in range(31))
        return n
    order = [preferred] + [k for k in boxes if k != preferred]
    return min(order, key=lambda k: hits(boxes[k]))


def _tint(hex_color, amount=0.55):
    """The color mixed with white (for faint lines in a family's color)."""
    rgb = [int(hex_color[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(v + (255 - v) * amount):02x}" for v in rgb)


BETWEEN = "#c3cbd1"   # lines between two families


def gangs_alike(members, links):
    """members: rows id, name, community, similar_links; links: rows a, b, jaccard (the similarity links
    Louvain used). Faint lines: each shown group's strongest link to another shown group."""
    import random
    chosen = pick_groups(members)
    family = {r["id"]: f for f, rows in chosen.items() for r in rows}
    lines = strongest_links(members, links)
    order = _arrange_rings(chosen, lines)
    final = {g: [round(x, 3), round(y, 3)] for g, (x, y) in _ring_positions(chosen, order).items()}

    rnd = random.Random(7)                       # a fixed shuffle, so the "mixed" picture is always the same
    cells = [(0.04 + 0.23 * (k % 5), 0.05 + 0.24 * (k // 5)) for k in range(25)]
    rnd.shuffle(cells)
    labelled = set(RANSOMWARE_GANGS) | set(CASE_STUDY_GROUPS)
    names = {r["id"]: r["name"] for r in members}
    nodes = []
    for gid, (x, y) in zip([g for f in FAMILIES for g in order[f]], cells):
        fx, fy = final[gid]
        cx, cy = FAMILIES[family[gid]][3]
        outward = "right" if fx - cx > 0.03 else "left" if fx - cx < -0.03 else ("above" if fy < cy else "below")
        side = _clearest_side(gid, names[gid], outward, final, lines) if gid in labelled else outward
        nodes.append({"id": gid, "label": names[gid] if gid in labelled else "", "group": "mixed",
                      "r": 14 if gid in labelled else 10, "x": x, "y": y, "labelPos": side})
    for fam, (title, color, n, (cx, cy)) in FAMILIES.items():
        nodes.append({"id": f"family-{fam}", "label": title, "group": fam, "text": True, "r": 0,
                      "x": cx, "y": cy - 0.27 if cy < 0.5 else cy + 0.27, "labelPos": "center", "wrap": 30})
    link_rows = [[a, b, {"color": _tint(FAMILIES[family[a]][1]) if family[a] == family[b] else BETWEEN,
                         "width": 2}] for a, b in lines]
    steps = [
        {"t": 0.0, "do": "note", "text": "Hacker groups, mixed together"},
        {"t": 0.1, "do": "show", "nodes": [n["id"] for n in nodes if not n.get("text")], "stagger": 0.04, "dur": 0.5},
        {"t": 1.9, "do": "note", "text": "Groups that use many of the same attack steps pull together…"},
        {"t": 2.2, "do": "move", "positions": final, "dur": 2.6},
        {"t": 2.6, "do": "draw", "links": [l[:2] for l in link_rows], "dur": 2.2},
    ]
    for fam, (title, color, n, _) in FAMILIES.items():
        steps.append({"t": 2.2, "do": "color", "nodes": order[fam], "color": color, "dur": 2.6})
    steps += [
        {"t": 5.0, "do": "show", "nodes": [f"family-{f}" for f in FAMILIES], "stagger": 0.25, "dur": 0.6},
        {"t": 5.0, "do": "note", "text": "…into 4 families"},
        {"t": 6.6, "do": "note", "text": "Ransomware gangs form one family; the case-study groups sit in others"},
    ]
    colors = {"mixed": P["step"]} | {fam: color for fam, (_, color, _, _) in FAMILIES.items()}
    return {"nodes": nodes, "links": link_rows, "steps": steps, "directed": False, "height": 700,
            "colors": colors, "legend": [("Line = a group's closest match", "#9aa7b0", "line")],
            "pad": {"top": 100, "bottom": 120, "left": 70, "right": 70}}


# ---------------------------------------------------------------- chapter 7: What to fix first
# The planner's default plan ($250k, 1,000 staff hours, likely costs) funds these four, in this order.
FIX_DEFENSES = {"C08": "Offsite backups", "C22": "Locked-down settings", "C17": "Protective software",
                "C20": "Central logging"}
NOTHING = "none"   # the column of steps no planned defense covers
# What each defense really does for a step it covers (backups don't stop encryption, logging doesn't stop
# an attack): shown under its name, so "covered" never reads as "blocked".
FIX_VERBS = {"C08": "helps you recover", "C22": "helps block it", "C17": "helps block it",
             "C20": "helps you spot it"}
FIX_COLUMNS = {    # per defense: the most important attack steps (healthcare ranking) it newly covers
    "C08": ["T1486", "T1491.001", "T1561.001"],
    "C22": ["T1059.003", "T1135", "T1106", "T1087.002", "T1219"],
    "C17": ["T1027.013", "T1027.002", "T1055.001"],
    "C20": ["T1685", "T1548.002", "T1560.001", "T1482"],
    NOTHING: ["T1083", "T1082", "T1057", "T1018"],
}
FIX_STEP_NAMES = {
    "T1486": "Encrypting files", "T1491.001": "Defacing internal screens", "T1561.001": "Wiping disks",
    "T1059.003": "Running command-line commands", "T1135": "Finding shared folders",
    "T1106": "Calling Windows directly", "T1087.002": "Listing network accounts",
    "T1219": "Installing remote-control tools", "T1027.013": "Hiding code in encrypted files",
    "T1027.002": "Packing malware to hide it", "T1055.001": "Injecting code into programs",
    "T1685": "Turning off security tools", "T1548.002": "Skipping admin prompts",
    "T1560.001": "Zipping data to steal", "T1482": "Mapping trusted networks",
    "T1083": "Browsing files and folders", "T1082": "Checking system details",
    "T1057": "Listing running programs", "T1018": "Finding other computers",
}
FIX_STEPS = [t for col in FIX_COLUMNS.values() for t in col]
MOST = 0.9   # covered on at least 90% of the systems where the step can run = "almost everywhere"
TIER_COLOR = {"none": P["step"], "some": _tint(P["defense"], 0.55), "most": P["defense"]}


def tier(share):
    return "none" if share == 0 else "most" if share >= MOST else "some"


def fix_first(states, ceiling):
    """states: the starting state, then one per defense switched (in order); each a dict with
    `label` (e.g. "Offsite backups on"), `shares` ({step: share of its systems where it's covered})
    and `coverage` (% where it counts). ceiling: % with every planned defense."""
    nodes = []
    for k, (col, steps) in enumerate(FIX_COLUMNS.items()):
        x = 0.24 * k
        title = FIX_DEFENSES.get(col, "Nothing planned covers these")
        nodes.append({"id": f"col-{col}", "label": title, "group": "title", "text": True, "r": 0,
                      "x": x + 0.075, "y": -0.04, "labelPos": "center", "wrap": 16})
        if col in FIX_VERBS:
            nodes.append({"id": f"verb-{col}", "label": FIX_VERBS[col], "group": "verb", "text": True, "r": 0,
                          "x": x + 0.075, "y": 0.075, "labelPos": "center", "wrap": 20, "fontSize": 16})
        for j, t in enumerate(steps):
            nodes.append({"id": t, "label": FIX_STEP_NAMES[t], "group": tier(states[0]["shares"][t]), "r": 12,
                          "x": x, "y": 0.22 + 0.19 * j, "labelPos": "right", "wrap": 13})
    first = states[0]
    steps = [
        {"t": 0.0, "do": "bar", "label": "Where it counts", "from": first["coverage"], "to": first["coverage"],
         "mark": ceiling, "markLabel": "dashed line = every planned defense", "dur": 0.01},
        {"t": 0.0, "do": "show", "nodes": [n["id"] for n in nodes], "stagger": 0.02, "dur": 0.4},
    ]
    t = 1.0
    for before, after in zip(states, states[1:]):
        changed = [s for s in FIX_STEPS if tier(after["shares"][s]) != tier(before["shares"][s])]
        grown = [s for s in FIX_STEPS if after["shares"][s] != before["shares"][s]]
        steps.append({"t": t, "do": "note", "text": after["label"]})
        for name, color in TIER_COLOR.items():
            ids = [s for s in changed if tier(after["shares"][s]) == name]
            if ids:
                steps.append({"t": t + 0.2, "do": "color", "nodes": ids, "color": color, "dur": 0.8})
        if grown:
            steps.append({"t": t + 0.2, "do": "resize", "sizes": {s: 17 for s in grown}, "dur": 0.4})
            steps.append({"t": t + 0.8, "do": "resize", "sizes": {s: 12 for s in grown}, "dur": 0.4})
        steps.append({"t": t + 0.2, "do": "bar", "label": "Where it counts", "to": after["coverage"], "dur": 1.2})
        t += 2.2
    last = states[-1]
    if set(FIX_DEFENSES) <= set(last.get("funded", ())):
        steps.append({"t": t, "do": "note", "text": f"Every planned defense: about {ceiling:.0f}% covered. "
                                                    "The rest needs detection"})
    elif len(states) == 1 and not last["funded"]:
        steps.append({"t": 0.6, "do": "note", "text": "Switch on a defense above to see what it covers"})
    return {"nodes": nodes, "links": [], "steps": steps, "directed": False, "height": 660,
            "colors": {"title": P["ink"], "verb": P["muted"]} | TIER_COLOR,
            "legend": [("Not covered", TIER_COLOR["none"]), ("Covered on some systems", TIER_COLOR["some"]),
                       ("Covered almost everywhere", TIER_COLOR["most"])],
            "pad": {"top": 150, "bottom": 110, "left": 40, "right": 130}}


# ---------------------------------------------------------------- chapter 8: a new warning arrives
# Top to bottom: the warning, the product it affects, the system running it, the systems that run on that
# system, and one route to each department. The login system sits a little higher, because staff computers
# (and so Registration and Billing) reach the virtual servers through it.
WARN_ROW = ["SYS-COMMS", "SYS-EHR", "SYS-SURG", "SYS-PACS", "SYS-LIS", "SYS-PORTAL", "SYS-PHARM", "SYS-WKS"]
WARN_VIA = {"SYS-COMMS": ["SVC-COMMS"], "SYS-EHR": ["SVC-ED", "SVC-INPT"], "SYS-SURG": ["SVC-SURG"],
            "SYS-PACS": ["SVC-RAD"], "SYS-LIS": ["SVC-LAB"], "SYS-PORTAL": ["SVC-PORTAL"],
            "SYS-PHARM": ["SVC-PHARM"], "SYS-WKS": ["SVC-REG", "SVC-BILL"]}
WARN_SYSTEM, WARN_HUB = "SYS-VIRT", "SYS-AD"


def new_warning(warning, supports, depends):
    """warning: src/queries/story.py new_warning() (the flaw, its product and system, what it reaches)."""
    sup = {(r["system"], r["service"]) for r in supports}
    dep = {(r["system"], r["needs"]) for r in depends}
    assert warning["system"] == WARN_SYSTEM
    for s, depts in WARN_VIA.items():       # every connection drawn must exist in the graph
        needs = WARN_HUB if s == "SYS-WKS" else WARN_SYSTEM
        assert (s, needs) in dep, f"{s} does not need {needs}"
        for d in depts:
            assert (s, d) in sup, f"{s} does not support {d}"
    assert (WARN_HUB, WARN_SYSTEM) in dep
    assert {d for ds in WARN_VIA.values() for d in ds} == set(warning["departments_hit"])

    depts = [d for s in WARN_ROW for d in WARN_VIA[s]]
    gaps = [1.3 if d == "SVC-REG" else 1.0 for d in depts[1:]]   # Pharmacy and Registration: long names
    at = [0.0]
    for g in gaps:
        at.append(at[-1] + g)
    dx = {d: a / at[-1] for d, a in zip(depts, at)}
    nodes = [
        {"id": "warning", "label": "VMware login flaw", "icon": "⚠️", "group": "alert", "r": 26,
         "x": 0.3, "y": -0.45, "labelPos": "left"},
        {"id": "product", "label": "VMware software", "group": "product", "r": 20, "x": 0.5, "y": 0.0,
         "labelPos": "right"},
        {"id": WARN_SYSTEM, "label": c.SYSTEMS[WARN_SYSTEM], "group": "core", "r": 38, "x": 0.5, "y": 0.27,
         "labelPos": "center"},
        {"id": WARN_HUB, "label": c.SYSTEMS[WARN_HUB], "group": "core", "r": 34, "x": 0.86, "y": 0.4,
         "labelPos": "center"},
    ]
    for s in WARN_ROW:
        x = sum(dx[d] for d in WARN_VIA[s]) / len(WARN_VIA[s])
        # a little bigger, with slightly smaller text, so "Staff computers" fits with room to spare
        nodes.append({"id": s, "label": c.SYSTEMS[s], "group": "system", "r": 38, "x": round(x, 3),
                      "y": 0.62, "labelPos": "center", "fontSize": 12})
    for d in depts:
        name, icon = c.DEPARTMENTS[d]
        nodes.append({"id": d, "label": name, "icon": icon, "group": "department", "r": 22, "x": dx[d],
                      "y": 0.94, "labelPos": "below", "wrap": 7 if d == "SVC-COMMS" else 10})
    links = [["warning", "product"], ["product", WARN_SYSTEM], [WARN_SYSTEM, WARN_HUB], [WARN_HUB, "SYS-WKS"]]
    links += [[WARN_SYSTEM, s] for s in WARN_ROW if s != "SYS-WKS"]
    links += [[s, d] for s in WARN_ROW for d in WARN_VIA[s]]
    hop = 0.7
    steps = [
        {"t": 0.0, "do": "note", "text": "Willowmere's graph, as it is today"},
        {"t": 0.1, "do": "show", "nodes": [n["id"] for n in nodes if n["id"] != "warning"], "stagger": 0.03,
         "dur": 0.5},
        {"t": 0.3, "do": "draw", "links": [l for l in links if "warning" not in l], "stagger": 0.02, "dur": 0.5},
        {"t": 2.0, "do": "note", "text": "A new government warning arrives…"},
        {"t": 2.1, "do": "show", "nodes": ["warning"], "dur": 0.3},
        {"t": 2.1, "do": "move", "positions": {"warning": [0.3, 0.0]}, "dur": 1.0},
        {"t": 3.1, "do": "draw", "links": [["warning", "product"]], "dur": 0.5},
        {"t": 3.6, "do": "note", "text": "…it connects to software Willowmere runs"},
        {"t": 4.0, "do": "ripple", "from": "warning", "color": P["alert"], "hop": hop},
        {"t": 4.0 + 2 * hop, "do": "counter", "label": "systems reached", "to": len(warning["systems_hit"]),
         "dur": 0.8},
        {"t": 4.0 + 3 * hop, "do": "counter", "label": "departments reached",
         "to": len(warning["departments_hit"]), "dur": 0.8},
        {"t": 4.0 + 5 * hop, "do": "note", "text": f"Does it affect us? Yes: all {len(warning['departments_hit'])} "
                                                   "departments, found in seconds"},
    ]
    return {"nodes": nodes, "links": links, "steps": steps, "directed": True, "height": 700,
            "colors": {"alert": P["alert"], "product": P["muted"], "core": P["core"], "system": P["system"],
                       "department": P["department"]},
            "legend": [("New warning", P["alert"]), ("Computer system", P["system"]),
                       ("Department", P["department"])],
            "pad": {"top": 110, "bottom": 130, "left": 45, "right": 45}}
