"""Pictures for any hospital, laid out by rule (docs/MULTI_HOSPITAL_PLAN.md 4). Willowmere keeps its hand-drawn
pictures in scenes.py; these functions draw the same kinds of pictures from any hospital's data.

Same readability rule as scenes.py: at most 30 dots and no crossing straight connections (checked by
story/smoke_any.py); every connection drawn is a real connection in the graph, except where a note says a line
stands for "needs, directly or through other systems".
"""
import itertools
import math

import common as c
import scenes

P = c.PALETTE


def _angles(order):
    step = 2 * math.pi / len(order)
    # half a step off the top, so no department sits straight above or below the middle (as in scenes.py)
    return {d: -math.pi / 2 - step / 2 + step * k for k, d in enumerate(order)}


def _at(a, rx, ry):
    return 0.5 + rx * math.cos(a), 0.5 + ry * math.sin(a)


def _sideways(a):
    """Label side along the ring (not outward), for rings whose dots have connections arriving from outside."""
    cx, cy = math.cos(a), math.sin(a)
    if abs(cy) >= abs(cx):          # top or bottom of the ring: write to the side away from the middle line
        return "right" if cx >= 0 else "left"
    return "below" if cy >= 0 else "above"


def _clear_label_sides(nodes, links, ids):
    """For each dot in ids, write its name on the side (left, right, above, below) farthest from every
    connection leaving that dot, so no line runs through a name. Screen y grows downwards."""
    at = {n["id"]: (n["x"], n["y"]) for n in nodes}
    sides = {"right": 0.0, "below": math.pi / 2, "left": math.pi, "above": -math.pi / 2}
    gap = lambda u, v: abs((u - v + math.pi) % (2 * math.pi) - math.pi)
    for n in nodes:
        if n["id"] not in ids:
            continue
        x, y = at[n["id"]]
        dirs = [math.atan2(at[o][1] - y, at[o][0] - x) for a_, b_ in links for o in [b_ if a_ == n["id"] else a_]
                if n["id"] in (a_, b_)]
        # left/right names are wider than tall, so they need a bit more angular room (the 0.9 weight)
        n["labelPos"] = max(sides, key=lambda k: min((gap(sides[k], d) for d in dirs), default=math.pi)
                            * (0.9 if k in ("left", "right") else 1.0))


def _outward(a):
    """Label side pointing away from the ring's middle, so neighbouring departments' names don't meet."""
    cx, cy = math.cos(a), math.sin(a)
    return "right" if cx > 0.35 else "left" if cx < -0.35 else ("below" if cy > 0 else "above")


# Shorter names for names written inside a dot (the dot is only so wide)
INSIDE = {"SYS-VPN": "Remote access", "SYS-CLEARING": "Claims link", "SYS-OA-PHARMACYVENDOR": "Pharmacy vendor",
          "SYS-OA-IMAGINGVENDOR": "Imaging vendor", "SYS-OA-EHRVENDOR": "EHR vendor", "SYS-OA-MANAGEDIT": "IT company"}


def inside_label(database, sid):
    return INSIDE.get(sid) or c.system_label(database, sid)


def ring_order(depts, groups):
    """Order departments around a ring so each group (the departments one system serves) sits together:
    the order with the smallest total spread, tried exhaustively (9 departments: 40,320 orders)."""
    depts = sorted(depts)
    if len(depts) <= 2:
        return depts
    first, rest = depts[0], depts[1:]
    groups = [g for g in groups if len(g) > 1]
    best, best_cost = None, None
    for perm in itertools.permutations(rest):
        order = (first,) + perm
        pos = {d: k for k, d in enumerate(order)}
        n = len(order)
        cost = 0
        for g in groups:
            idx = sorted(pos[d] for d in g)
            gaps = [(idx[(i + 1) % len(idx)] - idx[i]) % n for i in range(len(idx))]
            cost += n - max(gaps)          # the shortest arc covering the group
        if best_cost is None or cost < best_cost:
            best, best_cost = list(order), cost
    return best


# ---------------------------------------------------------------- chapter 1
def meet_hospital(supports, short, database):
    """Departments around a ring, the system most of them need in the middle, other systems outside.
    Systems serving 4 or more departments besides the middle one are left out (the page says so)."""
    per_sys = {}
    for r in supports:
        per_sys.setdefault(r["system"], set()).add(r["service"])
    depts = sorted({r["service"] for r in supports})
    centre = sorted(per_sys, key=lambda s: (-len(per_sys[s]), s))[0]
    left_out = sorted(s for s, ds in per_sys.items() if s != centre and len(ds) >= 4)
    rows = [r for r in supports if r["system"] not in left_out]
    others = {s: ds for s, ds in per_sys.items() if s != centre and s not in left_out}
    order = ring_order(depts, list(others.values()))
    angle = _angles(order)
    nodes = []
    for d in order:
        x, y = _at(angle[d], 0.30, 0.33)
        name, icon = c.dept_label(d)
        nodes.append({"id": d, "label": name, "icon": icon, "group": "department", "r": 25, "x": x, "y": y,
                      "labelPos": _sideways(angle[d])})
    nodes.append({"id": centre, "label": inside_label(database, centre), "group": "core", "r": 40,
                  "x": 0.5, "y": 0.5, "labelPos": "center"})
    placed = []
    for s, ds in others.items():
        angles = [angle[d] for d in ds]
        placed.append((math.atan2(sum(map(math.sin, angles)), sum(map(math.cos, angles))), s))
    for a, s in sorted(placed):
        x, y = _at(a, 0.47, 0.50)
        nodes.append({"id": s, "label": c.system_label(database, s), "group": "system", "r": 15, "x": x, "y": y})
    scenes._spread_close(nodes, [s for _, s in placed])
    spokes = [[centre, r["service"]] for r in rows if r["system"] == centre]
    own = [[r["system"], r["service"]] for r in rows if r["system"] != centre]
    _clear_label_sides(nodes, spokes + own, order)
    needs = [l[1] for l in spokes]
    centre_name = c.system_label(database, centre).lower()
    steps = [
        {"t": 0.0, "do": "note", "text": f"{short}'s {len(order)} departments"},
        {"t": 0.2, "do": "show", "nodes": order, "stagger": 0.1, "dur": 0.6},
        {"t": 1.9, "do": "note", "text": "Each one depends on computer systems"},
        {"t": 2.0, "do": "show", "nodes": [centre], "dur": 0.7},
        {"t": 2.4, "do": "draw", "links": spokes, "stagger": 0.08, "dur": 0.6},
        {"t": 3.6, "do": "show", "nodes": [s for _, s in sorted(placed)], "stagger": 0.08, "dur": 0.5},
        {"t": 3.8, "do": "draw", "links": own, "stagger": 0.06, "dur": 0.6},
        {"t": 5.6, "do": "note", "text": f"{len(needs)} of {len(order)} departments need the {centre_name}"},
        {"t": 5.7, "do": "dim", "keep": [centre] + needs, "dur": 0.9},
        {"t": 5.7, "do": "color", "links": spokes, "color": P["core"], "dur": 0.9},
    ]
    spec = {"nodes": nodes, "links": spokes + own, "steps": steps, "directed": False, "height": 640,
            "colors": {"department": P["department"], "core": P["core"], "system": P["system"]},
            "legend": [("Department", P["department"]), ("Computer system", P["system"]),
                       (c.system_label(database, centre), P["core"])],
            "pad": {"top": 80, "bottom": 100, "left": 150, "right": 150}}
    return spec, {"centre": centre, "needs": needs, "departments": order, "left_out": left_out}


# ---------------------------------------------------------------- chapter 3
def route_scene(path, database, start=("internet", "Internet", "🌐"), flaw_label=None, product_label=None):
    """The red pulse along a found route: start -> entry -> hub -> system -> department, the defenses that count
    against the enabled step on the entry system, and the flaw on the entry's product."""
    ids = path["ids"]
    hops = [start[0], ids["entry"], ids["hub"], ids["system"], ids["service"]]
    names = {h: inside_label(database, h) for h in hops[1:4]} | {ids["service"]: c.dept_label(ids["service"])[0]}
    implemented = [d for d in path["defenses"] if d["status"] == "implemented"]
    shown = (implemented or path["defenses"])[:4]
    nodes = [{"id": start[0], "label": start[1], "icon": start[2], "group": "outside", "r": 22, "x": 0.0, "y": 0.42,
              "labelPos": "below"}]
    for k, h in enumerate(hops[1:], start=1):
        dept = h.startswith("SVC")
        nodes.append({"id": h, "label": names[h], "group": "department" if dept else "system",
                      "r": 26 if dept else 38, "x": k / 4, "y": 0.42, "labelPos": "below" if dept else "center",
                      **({"icon": c.dept_label(h)[1]} if dept else {})})
    nodes += [{"id": ids["cve"], "label": flaw_label, "group": "flaw", "r": 18, "x": 0.02, "y": 0.0, "labelPos": "above"},
              {"id": path["product"]["id"], "label": product_label, "group": "system", "r": 15, "x": 0.25, "y": 0.0}]
    xs = [0.25] if len(shown) == 1 else [0.03 + 0.15 * k for k in range(len(shown))]
    nodes += [{"id": d["id"], "label": c.defense_label(d["id"], d["name"]), "group": "defense", "r": 15, "x": x,
               "y": 0.95, "labelPos": "below"} for d, x in zip(shown, xs)]
    route = [[a, b] for a, b in zip(hops, hops[1:])]
    color_defense = P["defense"] if implemented else P["warning"]
    defense_links = [[d["id"], ids["entry"], {"color": color_defense}] for d in shown]
    flaw_links = [[ids["cve"], path["product"]["id"]], [ids["entry"], path["product"]["id"]]]
    entry = names[ids["entry"]].lower()
    if not shown:
        defense_note = f"No defense counts against this step on the {entry}"
    elif implemented:
        defense_note = f"{len(shown)} defense{'s' if len(shown) > 1 else ''} in place count{'' if len(shown) > 1 else 's'} against this step"
    else:
        defense_note = f"{len(shown)} defense{'s' if len(shown) > 1 else ''} only partly in place"
    hop = 0.75
    steps = [
        {"t": 0.0, "do": "note", "text": f"The route: from the internet, through the {entry}, to {names[ids['service']]}"},
        {"t": 0.1, "do": "show", "nodes": hops, "stagger": 0.15, "dur": 0.5},
        {"t": 0.5, "do": "draw", "links": route, "stagger": 0.15, "dur": 0.5},
        {"t": 1.6, "do": "note", "text": defense_note},
    ]
    if shown:
        steps += [{"t": 1.7, "do": "show", "nodes": [d["id"] for d in shown], "stagger": 0.1, "dur": 0.5},
                  {"t": 2.0, "do": "draw", "links": defense_links, "stagger": 0.1, "dur": 0.5}]
    steps += [
        {"t": 3.1, "do": "note", "text": f"A known flaw in the {product_label} opens the door"},
        {"t": 3.2, "do": "show", "nodes": [ids["cve"], path["product"]["id"]], "stagger": 0.15, "dur": 0.5},
        {"t": 3.5, "do": "draw", "links": flaw_links, "dur": 0.5},
        {"t": 4.3, "do": "pulse", "path": hops, "color": P["alert"], "hop": hop},
        {"t": 4.3 + 4 * hop + 0.2, "do": "note", "text": f"One flaw, four steps, and {names[ids['service']]} loses its systems"},
    ]
    if shown:
        steps.insert(-1, {"t": 4.3 + hop, "do": "color", "nodes": [d["id"] for d in shown],
                          "links": [l[:2] for l in defense_links], "color": scenes.BYPASSED, "dur": 0.6})
    return {"nodes": nodes, "links": route + defense_links + flaw_links, "steps": steps, "directed": False,
            "height": 600,
            "colors": {"outside": P["muted"], "system": P["system"], "department": P["department"],
                       "flaw": P["warning"], "defense": color_defense},
            "legend": [("Attack route", P["alert"], "line")] + ([("Defense", color_defense)] if shown else [])
                      + [("Flaw", P["warning"])],
            "pad": {"top": 95, "bottom": 125, "left": 90, "right": 90}}


def door_scene(door, database):
    """An outside party connecting in without (known) MFA: party -> its access -> the system it reaches
    (-> the system that needs it) -> the department."""
    hops = ["party", door["door"], door["target"]] + ([door["system"]] if door["system"] != door["target"] else []) \
           + [door["service"]]
    party = c.system_label(database, door["door"]).replace(" access", "")
    nodes = [{"id": "party", "label": party, "icon": "🧑‍💻", "group": "outside", "r": 22, "x": 0.0, "y": 0.45,
              "labelPos": "below"}]
    for k, h in enumerate(hops[1:], start=1):
        dept = h.startswith("SVC")
        nodes.append({"id": h, "label": c.dept_label(h)[0] if dept else inside_label(database, h),
                      "group": "department" if dept else ("door" if k == 1 else "system"),
                      "r": 26 if dept else 36, "x": k / (len(hops) - 1), "y": 0.45,
                      "labelPos": "below" if dept else "center", **({"icon": c.dept_label(h)[1]} if dept else {})})
    route = [[a, b] for a, b in zip(hops, hops[1:])]
    mfa = "no multi-factor login" if door["mfa"] == "no" else "multi-factor login not confirmed"
    hop = 0.8
    steps = [{"t": 0.0, "do": "note", "text": f"{party} connects in from outside: {mfa}"},
             {"t": 0.1, "do": "show", "nodes": hops, "stagger": 0.15, "dur": 0.5},
             {"t": 0.5, "do": "draw", "links": route, "stagger": 0.15, "dur": 0.5},
             {"t": 2.0, "do": "note", "text": "A stolen password is enough to come in the same way"},
             {"t": 2.4, "do": "pulse", "path": hops, "color": P["alert"], "hop": hop}]
    return {"nodes": nodes, "links": route, "steps": steps, "directed": False, "height": 380,
            "colors": {"outside": P["muted"], "door": P["warning"], "system": P["system"],
                       "department": P["department"]},
            "legend": [("Attack route", P["alert"], "line"), ("Way in from outside", P["warning"])],
            "pad": {"top": 80, "bottom": 110, "left": 90, "right": 90}}


# ---------------------------------------------------------------- chapters 6 and 8: the ripple
def ripple_vias(centre, supports, depends, departments_hit, systems_hit):
    """For each department hit: the system through which the ripple reaches it, preferring the most specific
    system (serving the fewest departments), then the shortest chain of 'needs' to the centre."""
    sup = {}
    for r in supports:
        sup.setdefault(r["service"], []).append(r["system"])
    serves = {}
    for r in supports:
        serves.setdefault(r["system"], set()).add(r["service"])
    needs = {}
    for r in depends:
        needs.setdefault(r["system"], set()).add(r["needs"])

    def distance(s):                       # hops of DEPENDS_ON from s to the centre (0 = the centre itself)
        seen, frontier, k = {s}, {s}, 0
        while frontier:
            if centre in frontier:
                return k
            frontier = {n for f in frontier for n in needs.get(f, ())} - seen
            seen |= frontier
            k += 1
        return 99
    hit = set(systems_hit) | {centre}
    via = {}
    for d in departments_hit:
        cands = [s for s in sup.get(d, []) if s in hit]
        via[d] = sorted(cands, key=lambda s: (len(serves[s]), distance(s), s))[0]
    return via, {s: distance(s) for s in set(via.values())}


def ripple_scene(centre, centre_label, supports, depends, systems_hit, departments_hit, database, notes,
                 most_exposed=None, warning=None):
    """The centre in the middle, the systems the ripple passes on an inner ring and the departments outside.
    A line from the centre means 'needs it, directly or through other systems' (the expander lists the chains)."""
    via, dist = ripple_vias(centre, supports, depends, departments_hit, systems_hit)
    groups = {}
    for d, s in via.items():
        groups.setdefault(s, set()).add(d)
    order = ring_order(list(via), [g for s, g in groups.items() if s != centre])
    angle = _angles(order)
    nodes = [{"id": centre, "label": centre_label, "group": "core", "r": 40, "x": 0.5, "y": 0.5, "labelPos": "center"}]
    inner = [s for s in groups if s != centre]
    for s in inner:
        angles = [angle[d] for d in groups[s]]
        a = math.atan2(sum(map(math.sin, angles)), sum(map(math.cos, angles)))
        x, y = _at(a, 0.29, 0.32)
        nodes.append({"id": s, "label": inside_label(database, s), "group": "system", "r": 38, "x": x, "y": y,
                      "labelPos": "center", "fontSize": 12})
    for d in order:
        x, y = _at(angle[d], 0.47, 0.5)
        name, icon = c.dept_label(d)
        nodes.append({"id": d, "label": name, "icon": icon, "group": "department", "r": 24, "x": x, "y": y,
                      "labelPos": _outward(angle[d])})
    links = [[centre, s] for s in inner] + [[via[d], d] for d in order]
    keep = [centre]
    hop = 0.9
    start = centre      # chapter 8: the warning is named in the notes; the ripple starts at the system it hits
    steps = [
        {"t": 0.0, "do": "note", "text": notes[0]},
        {"t": 0.1, "do": "show", "nodes": [n["id"] for n in nodes if n["id"] != "warning"], "stagger": 0.03, "dur": 0.5},
        {"t": 0.4, "do": "draw", "links": [l for l in links if "warning" not in l], "stagger": 0.03, "dur": 0.5},
        {"t": 2.2, "do": "note", "text": notes[1]},
    ]
    steps += [
        {"t": 2.8, "do": "ripple", "from": start, "color": P["alert"], "hop": hop},
        {"t": 2.8 + hop, "do": "counter", "label": "systems stop" if not warning else "systems reached",
         "to": len(systems_hit), "dur": 0.8},
        {"t": 2.8 + 2 * hop, "do": "counter", "label": "departments affected" if not warning else "departments reached",
         "to": len(departments_hit), "dur": 0.8},
        {"t": 2.8 + 2 * hop + 0.3, "do": "note", "text": notes[2]},
    ]
    if most_exposed and most_exposed in via:
        steps += [{"t": 6.6, "do": "note", "text": notes[3]},
                  {"t": 6.6, "do": "dim", "keep": keep + [via[most_exposed], most_exposed], "dur": 0.8},
                  {"t": 6.8, "do": "resize", "sizes": {most_exposed: 34}, "dur": 0.9}]
    return {"nodes": nodes, "links": links, "steps": steps, "directed": False, "height": 640,
            "colors": {"core": P["core"], "system": P["system"], "department": P["department"], "alert": P["alert"]},
            "legend": [("Department", P["department"]), ("Computer system", P["system"]), ("Stopped", P["alert"])],
            "pad": {"top": 95, "bottom": 100, "left": 110, "right": 110}}, via, dist


# ---------------------------------------------------------------- chapter 7
VERBS = {"C08": "helps you recover", "C20": "helps you spot it", "C21": "helps you respond", "C07": "helps you respond"}


def step_name(t, names):
    return scenes.FIX_STEP_NAMES.get(t) or scenes.STEPS.get(t) or names.get(t, t)


def fix_scene(columns, names, states, ceiling):
    """The four planned defenses' columns of attack steps (plus the steps nothing planned covers), turning green
    as defenses are switched on; the bar fills. Same picture as scenes.fix_first, columns from the data."""
    nodes, all_steps = [], [t for col in columns.values() for t in col]
    for k, (col, steps_) in enumerate(columns.items()):
        x = 0.24 * k
        title = c.defense_label(col) if col != "none" else "Nothing planned covers these"
        nodes.append({"id": f"col-{col}", "label": title, "group": "title", "text": True, "r": 0,
                      "x": x + 0.075, "y": -0.04, "labelPos": "center", "wrap": 16})
        if col != "none":
            nodes.append({"id": f"verb-{col}", "label": VERBS.get(col, "helps block it"), "group": "verb", "text": True,
                          "r": 0, "x": x + 0.075, "y": 0.075, "labelPos": "center", "wrap": 20, "fontSize": 16})
        for j, t in enumerate(steps_):
            nodes.append({"id": t, "label": step_name(t, names), "group": scenes.tier(states[0]["shares"].get(t, 0)),
                          "r": 12, "x": x, "y": 0.22 + 0.19 * j, "labelPos": "right", "wrap": 13})
    first = states[0]
    steps = [{"t": 0.0, "do": "bar", "label": "Where it counts", "from": first["coverage"], "to": first["coverage"],
              "mark": ceiling, "markLabel": "dashed line = every defense in place", "dur": 0.01},
             {"t": 0.0, "do": "show", "nodes": [n["id"] for n in nodes], "stagger": 0.02, "dur": 0.4}]
    t = 1.0
    for before, after in zip(states, states[1:]):
        changed = [s for s in all_steps if scenes.tier(after["shares"].get(s, 0)) != scenes.tier(before["shares"].get(s, 0))]
        steps.append({"t": t, "do": "note", "text": after["label"]})
        for name, color in scenes.TIER_COLOR.items():
            ids = [s for s in changed if scenes.tier(after["shares"].get(s, 0)) == name]
            if ids:
                steps.append({"t": t + 0.2, "do": "color", "nodes": ids, "color": color, "dur": 0.8})
        steps.append({"t": t + 0.2, "do": "bar", "label": "Where it counts", "to": after["coverage"], "dur": 1.2})
        t += 2.2
    if len(states) == 1 and not states[-1]["funded"]:
        steps.append({"t": 0.6, "do": "note", "text": "Switch on a defense above to see what it covers"})
    return {"nodes": nodes, "links": [], "steps": steps, "directed": False, "height": 660,
            "colors": {"title": P["ink"], "verb": P["muted"]} | scenes.TIER_COLOR,
            "legend": [("Not covered", scenes.TIER_COLOR["none"]), ("Covered on some systems", scenes.TIER_COLOR["some"]),
                       ("Covered almost everywhere", scenes.TIER_COLOR["most"])],
            "pad": {"top": 150, "bottom": 110, "left": 40, "right": 130}}


# ---------------------------------------------------------------- chapter 2
def slice_links(route):
    """Chapter 2's slice for any hospital: Willowmere's slots, with the hospital's own route in the flaw, product,
    entry and hub slots. Connections that don't exist in this hospital are hidden (plan: empty slot -> hide)."""
    sub = {}
    if route:
        sub = {"CVE-2024-55591": route["cve"], "P-FGT": route["product"], "SYS-VPN": route["entry"],
               "SYS-AD": route["hub"]}
    from queries import story as story_q
    return [tuple(sub.get(x, x) for x in link) for link in story_q.SLICE_LINKS], sub


def building_any(slice_rows, totals, sub, database, short):
    """scenes.building_the_graph with the hospital's own dots in the hospital slots; missing connections hidden."""
    back = {v: k for k, v in sub.items()}
    rows = [r for r in slice_rows if r["exists"]]
    used = {r["a"] for r in rows} | {r["b"] for r in rows}
    source = {r["a"]: r["a_source"] for r in rows} | {r["b"]: r["b_source"] for r in rows}
    nodes = []
    for i in used:
        label, x, y, group = scenes.SLICE_NODES[back.get(i, i)]
        if i.startswith("SYS-"):
            label = c.system_label(database, i)
        elif i in sub.values() and i.startswith("CVE"):
            label = "Known flaw"
        elif i in sub.values():
            label = next(r["a_name"] if r["a"] == i else r["b_name"] for r in rows if i in (r["a"], r["b"]))[:26]
        nodes.append({"id": i, "label": label, "group": group, "r": 15, "x": x, "y": y,
                      "labelPos": scenes.LABEL_POS.get(back.get(i, i), "auto")})
    links, joins, inside = [], [], {}
    for r in rows:
        a, b = r["a"], r["b"]
        opts = {"curve": scenes.CURVES[(back.get(a, a), back.get(b, b))]} if (back.get(a, a), back.get(b, b)) in scenes.CURVES else {}
        if r["join"]:
            links.append([a, b, {**opts, "color": scenes.JOIN_COLOR, "width": 3}])
            joins.append([a, b])
        else:
            links.append([a, b, opts] if opts else [a, b])
            inside.setdefault(r["a_source"], []).append([a, b])
    # "Willowmere" is the internal key of story.SOURCES for every hospital's own layer; the words use the name
    layers = [("MITRE ATT&CK", scenes.LAYERS[0][1]), ("Willowmere", f"2. {short}: departments, computer systems and defenses"),
              ("Government", scenes.LAYERS[2][1])]
    steps, t, dots, conns = [], 0.0, 0, 0
    for src, text in layers:
        ids = [n["id"] for n in nodes if source[n["id"]] == src]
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
            "legend": [("MITRE ATT&CK", P["group"]), (short, P["department"]),
                       ("Government warnings", P["warning"]), ("Joining connection", scenes.JOIN_COLOR, "line")],
            "pad": {"top": 120, "bottom": 100, "left": 80, "right": 110}}
