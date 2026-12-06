"""One reusable graph-animation component for every chapter of the story app.

How it works, in plain terms:
- Python describes the picture: the dots (nodes), the connections (links) and a short script of
  timed steps ("at 1.5 s, draw these connections", "at 3 s, send a red pulse along this path").
- graph_animation() turns that into one self-contained HTML page: the bundled D3 library
  (story/vendor/d3/d3.min.js), the player (story/graph_anim.js) and the data, all inlined.
  Nothing is loaded from the internet, so it works offline in the presentation room.
- Streamlit shows the page with st.iframe. The picture plays once on load and has a
  Replay button. Every animation is a smooth fade, grow or move (nothing flashes).

Steps (each a dict with "t" = start time in seconds):
    {"t": 0,   "do": "show",   "nodes": [ids]}                     fade and grow dots in
    {"t": 1,   "do": "draw",   "links": [[a, b], ...]}             draw connections (or "touching": [ids])
    {"t": 2,   "do": "color",  "nodes": [ids], "color": "#hex"}    recolor dots (optional "links")
    {"t": 3,   "do": "pulse",  "path": [ids], "color": "#hex"}     a dot travels the path, lighting each stop
    {"t": 4,   "do": "ripple", "from": id, "color": "#hex"}        spread hop by hop along links (direction "out")
    {"t": 5,   "do": "resize", "sizes": {id: radius}}               grow or shrink dots
    {"t": 6,   "do": "move",   "positions": {id: [x, y]}}           glide dots to new places (0..1 coordinates)
    {"t": 7,   "do": "dim",    "keep": [ids]}                       fade everything except these
    {"t": 0,   "do": "counter","label": "dots", "to": 1842}         count a number up in the corner panel
    {"t": 0,   "do": "note",   "text": "plain sentence"}            caption at the bottom of the picture
Optional keys: "dur" (seconds a step's own animation takes), "hop" (seconds per hop for pulse / ripple).

Node fields: id, label, group (color key), x and y in 0..1 (optional: missing ones are placed by a
force layout that is computed before anything is drawn, so nothing jiggles), r (radius), icon (emoji).
"""
import json
from functools import lru_cache
from pathlib import Path

import streamlit as st

HERE = Path(__file__).resolve().parent
D3 = HERE / "vendor" / "d3" / "d3.min.js"
PLAYER = HERE / "graph_anim.js"
ACTIONS = {"show", "draw", "color", "pulse", "ripple", "resize", "move", "dim", "counter", "note"}


def _asset(path):
    # cached per modification time, so an edited player is picked up without restarting the app
    return _read(str(path), Path(path).stat().st_mtime)


@lru_cache(maxsize=8)
def _read(path, mtime):
    return Path(path).read_text(encoding="utf-8")


def _link_key(a, b):
    return f"{a}->{b}"


def compile_spec(nodes, links, steps, colors, legend=None, directed=True, pad=None):
    """Check the description and turn high-level steps into simple ones the player understands.

    Ripples are worked out here (breadth-first over the links), so the browser only has to recolor
    dots and connections at the right moments. Unknown IDs raise an error instead of failing silently.
    """
    ids = {n["id"] for n in nodes}
    assert len(ids) == len(nodes), "duplicate node ids"
    link_keys = []
    for a, b in links:
        assert a in ids and b in ids, f"link {a} -> {b} uses an unknown node"
        link_keys.append(_link_key(a, b))

    def check(node_ids):
        bad = [i for i in node_ids if i not in ids]
        assert not bad, f"unknown node ids in a step: {bad}"
        return list(node_ids)

    out, hidden_nodes, hidden_links = [], set(), set()
    for s in sorted(steps, key=lambda s: s["t"]):
        s = dict(s)
        assert s.get("do") in ACTIONS, f"unknown step: {s.get('do')}"
        if s["do"] == "show":
            hidden_nodes.update(check(s["nodes"]))
        elif s["do"] == "draw":
            if "touching" in s:
                touch = set(check(s.pop("touching")))
                s["links"] = [[a, b] for a, b in links if a in touch or b in touch]
            s["links"] = [_link_key(a, b) for a, b in s["links"]]
            assert set(s["links"]) <= set(link_keys), "draw step names a link that doesn't exist"
            hidden_links.update(s["links"])
        elif s["do"] in ("color", "dim"):
            check(s.get("nodes", []) + s.get("keep", []))
            s["links"] = [_link_key(a, b) for a, b in s.get("links", [])]
        elif s["do"] == "pulse":
            path = check(s["path"])
            s["links"] = [_link_key(a, b) if _link_key(a, b) in link_keys else _link_key(b, a)
                          for a, b in zip(path, path[1:])]
        elif s["do"] == "ripple":
            out.extend(_ripple(s, links, check))
            continue
        elif s["do"] in ("resize", "move"):
            check(list(s.get("sizes", s.get("positions", {}))))
        out.append(s)

    return {
        "nodes": nodes,
        "links": [{"key": k, "source": a, "target": b, "hidden": k in hidden_links}
                  for k, (a, b) in zip(link_keys, links)],
        "hidden": sorted(hidden_nodes),
        "steps": out,
        "colors": colors,
        "legend": legend or [],
        "directed": directed,
        "pad": pad or {},
        "length": max([s["t"] + s.get("dur", 1.0) for s in out] + [0]),
    }


def _ripple(step, links, check):
    """Breadth-first spread from one node: one color step per hop, at t, t + hop, t + 2 hop, ..."""
    start, hop = check([step["from"]])[0], step.get("hop", 0.7)
    direction = step.get("direction", "out")
    nxt = {}
    for a, b in links:
        if direction in ("out", "both"):
            nxt.setdefault(a, []).append((b, (a, b)))
        if direction in ("in", "both"):
            nxt.setdefault(b, []).append((a, (a, b)))
    seen, frontier, level, steps = {start}, [start], 0, []
    steps.append({"t": step["t"], "do": "color", "nodes": [start], "links": [], "color": step["color"],
                  "dur": hop * 0.8})
    while frontier:
        level += 1
        new_nodes, new_links = [], []
        for n in frontier:
            for m, (a, b) in nxt.get(n, []):
                new_links.append(_link_key(a, b))
                if m not in seen:
                    seen.add(m)
                    new_nodes.append(m)
        if not new_nodes:
            break
        steps.append({"t": step["t"] + level * hop, "do": "color", "nodes": new_nodes,
                      "links": sorted(set(new_links)), "color": step["color"], "dur": hop * 0.8})
        frontier = new_nodes
    return steps


def build_html(spec, height):
    """The self-contained page: D3 and the player inlined, then the data."""
    data = json.dumps(spec).replace("</", "<\\/")      # keep the JSON from closing the script tag
    return f"""<!doctype html>
<html><head><meta charset="utf-8">
<style>
  body {{ margin: 0; font-family: "Source Sans Pro", "Segoe UI", Helvetica, Arial, sans-serif; color: #1d2b36; }}
  #wrap {{ position: relative; width: 100%; height: {height}px; background: #ffffff;
          border: 1px solid #e1e8ec; border-radius: 12px; overflow: hidden; }}
  svg {{ width: 100%; height: 100%; display: block; }}
  #top {{ position: absolute; left: 16px; right: 16px; top: 12px; display: flex; flex-wrap: wrap;
         justify-content: space-between; gap: 6px 24px; font-size: 16px; pointer-events: none; }}
  #panel > div, #legend > div {{ display: inline-block; margin-right: 18px; }}
  #panel .num {{ font-weight: 700; font-size: 22px; font-variant-numeric: tabular-nums; }}
  #legend > div {{ margin: 0 0 0 16px; }}
  #legend span.dot {{ display: inline-block; width: 13px; height: 13px; border-radius: 50%;
                      margin-right: 6px; vertical-align: -1px; }}
  #note {{ position: absolute; left: 0; right: 0; bottom: 14px; text-align: center; font-size: 20px;
          padding: 0 120px; opacity: 0; transition: opacity .6s; }}
  #replay {{ position: absolute; right: 14px; bottom: 12px; font-size: 16px; padding: 6px 14px;
            border: 1px solid #b8c4cc; border-radius: 8px; background: #fff; cursor: pointer; color: #1d2b36; }}
  #replay:hover {{ background: #eef3f5; }}
</style></head>
<body><div id="wrap"><svg id="graph"></svg><div id="top"><div id="panel"></div><div id="legend"></div></div>
<div id="note"></div><button id="replay" title="Play the animation again">↻ Replay</button></div>
<script>{_asset(D3)}</script>
<script>const SPEC = {data};</script>
<script>{_asset(PLAYER)}</script>
</body></html>"""


def graph_animation(nodes, links, steps, colors, *, height=560, legend=None, directed=True, pad=None):
    """Draw an animated graph in the page. See the module docstring for the step types.

    colors: {group name: "#hex"}, used for each node's group.
    legend: [(label, "#hex"), ...] shown top right.
    pad: margins in pixels, e.g. {"top": 60} (defaults leave room for counters, legend and caption).
    Returns the compiled spec (handy for tests)."""
    spec = compile_spec(nodes, links, steps, colors, legend, directed, pad)
    # st.iframe shows the page in a sandboxed frame. Its content is our own template; data reaches it only as
    # escaped JSON, and D3 writes labels as plain text (never as HTML).
    st.iframe(build_html(spec, height), height=height + 8)
    return spec
