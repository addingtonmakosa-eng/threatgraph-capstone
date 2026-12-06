// Player for story/graph_anim.py: draws SPEC (nodes, links, timed steps) with D3 and plays it.
// Everything is a smooth transition (fade, grow, move, recolor); nothing flashes.
(function () {
  const wrap = document.getElementById("wrap");
  const svg = d3.select("#graph");
  const panel = d3.select("#panel");
  const note = document.getElementById("note");
  const PAD = Object.assign({ top: 95, right: 70, bottom: 95, left: 70 }, SPEC.pad || {});
  const DEFAULT_R = 16;
  let timers = [];

  // ---------------------------------------------------------------- layout
  function layout() {
    const W = wrap.clientWidth, H = wrap.clientHeight;
    const iw = W - PAD.left - PAD.right, ih = H - PAD.top - PAD.bottom;
    const nodes = SPEC.nodes.map(n => Object.assign({ r: DEFAULT_R }, n));
    const fixed = n => n.x !== undefined && n.y !== undefined;
    nodes.forEach(n => {
      if (fixed(n)) { n.fx = PAD.left + n.x * iw; n.fy = PAD.top + n.y * ih; }
    });
    if (nodes.some(n => !fixed(n))) {
      // Force layout computed up front (not animated), so the picture never jiggles.
      const byId = new Map(nodes.map(n => [n.id, n]));
      const links = SPEC.links.map(l => ({ source: byId.get(l.source), target: byId.get(l.target) }));
      d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).distance(70).strength(0.4))
        .force("charge", d3.forceManyBody().strength(-160))
        .force("x", d3.forceX(PAD.left + iw / 2).strength(0.05))
        .force("y", d3.forceY(PAD.top + ih / 2).strength(0.08))
        .force("collide", d3.forceCollide(n => n.r + 10))
        .stop().tick(300);
      nodes.forEach(n => {  // keep free nodes inside the frame
        n.x = Math.max(PAD.left, Math.min(W - PAD.right, n.x));
        n.y = Math.max(PAD.top, Math.min(H - PAD.bottom, n.y));
      });
    }
    nodes.forEach(n => { if (fixed(n)) { n.x = n.fx; n.y = n.fy; } });
    return { nodes, byId: new Map(nodes.map(n => [n.id, n])), iw, ih };
  }

  // Line from the edge of circle a to the edge of circle b (so arrowheads stay visible).
  function ends(a, b) {
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const ux = dx / len, uy = dy / len;
    return { x1: a.x + ux * a.r, y1: a.y + uy * a.r,
             x2: b.x - ux * (b.r + (SPEC.directed ? 3 : 0)), y2: b.y - uy * (b.r + (SPEC.directed ? 3 : 0)) };
  }

  function wrapLabel(text, max = 14) {
    const lines = [];
    text.split(/\s+/).forEach(w => {
      const last = lines[lines.length - 1];
      if (last !== undefined && (last + " " + w).length <= max) lines[lines.length - 1] = last + " " + w;
      else lines.push(w);
    });
    return lines;
  }

  // ---------------------------------------------------------------- drawing
  let G;  // current layout and selections
  function draw() {
    svg.selectAll("*").interrupt().remove();
    panel.html("");
    note.style.opacity = 0;
    const L = layout();
    const hidden = new Set(SPEC.hidden);
    const color = g => SPEC.colors[g] || "#8a95a0";

    const defs = svg.append("defs");
    const arrow = (id, fill) => defs.append("marker").attr("id", id).attr("viewBox", "0 0 10 10")
      .attr("refX", 9).attr("refY", 5).attr("markerUnits", "userSpaceOnUse").attr("markerWidth", 11).attr("markerHeight", 11).attr("orient", "auto")
      .append("path").attr("d", "M0,0 L10,5 L0,10 z").attr("fill", fill);
    arrow("arrow", "#b8c4cc");

    const linkSel = svg.append("g").selectAll("line").data(SPEC.links, d => d.key).join("line")
      .attr("stroke", "#b8c4cc").attr("stroke-width", 2).attr("stroke-linecap", "round")
      .each(function (d) {
        const e = ends(L.byId.get(d.source), L.byId.get(d.target));
        d3.select(this).attr("x1", e.x1).attr("y1", e.y1).attr("x2", e.x2).attr("y2", e.y2);
        d.length = Math.hypot(e.x2 - e.x1, e.y2 - e.y1);
      })
      .attr("marker-end", d => (SPEC.directed && !d.hidden) ? "url(#arrow)" : null)
      .attr("stroke-dasharray", d => d.hidden ? `${d.length} ${d.length}` : null)
      .attr("stroke-dashoffset", d => d.hidden ? d.length : 0);

    const nodeSel = svg.append("g").selectAll("g").data(L.nodes, d => d.id).join("g")
      .attr("transform", d => `translate(${d.x},${d.y})`)
      .attr("opacity", d => hidden.has(d.id) ? 0 : 1);
    nodeSel.append("circle")
      .attr("r", d => hidden.has(d.id) ? 0 : d.r)
      .attr("fill", d => color(d.group)).attr("stroke", "#ffffff").attr("stroke-width", 2.5);
    nodeSel.filter(d => d.icon).append("text").attr("class", "icon")
      .attr("text-anchor", "middle").attr("dominant-baseline", "central")
      .attr("font-size", d => d.r * 1.05).text(d => d.icon);
    nodeSel.append("text").attr("class", "label")
      .attr("text-anchor", "middle").attr("y", d => d.r + 18)
      .attr("font-size", 15).attr("font-weight", 600).attr("fill", "#1d2b36")
      .attr("stroke", "#ffffff").attr("stroke-width", 4).attr("paint-order", "stroke")
      .each(function (d) {  // wrap long labels onto two or three short lines
        const lines = wrapLabel(d.label || "");
        d3.select(this).selectAll("tspan").data(lines).join("tspan")
          .attr("x", 0).attr("dy", (_, i) => i === 0 ? 0 : 17).text(t => t);
      });

    const legend = d3.select("#legend").html("");
    SPEC.legend.forEach(([label, c]) => legend.append("div")
      .html(`<span class="dot" style="background:${c}"></span>${label}`));

    G = { L, linkSel, nodeSel, pulses: svg.append("g") };
  }

  function updateLinks() {
    G.linkSel.each(function (d) {
      const e = ends(G.L.byId.get(d.source), G.L.byId.get(d.target));
      d3.select(this).attr("x1", e.x1).attr("y1", e.y1).attr("x2", e.x2).attr("y2", e.y2);
    });
  }

  // ---------------------------------------------------------------- steps
  const ms = s => s * 1000;
  const ACT = {
    show(s) {
      const ids = new Set(s.nodes), dur = ms(s.dur ?? 0.8);
      const sel = G.nodeSel.filter(d => ids.has(d.id));
      sel.transition().duration(dur).attr("opacity", 1);
      sel.select("circle").transition().duration(dur).ease(d3.easeBackOut.overshoot(1.2)).attr("r", d => d.r);
    },
    draw(s) {
      const keys = new Set(s.links), dur = ms(s.dur ?? 1.0);
      G.linkSel.filter(d => keys.has(d.key)).transition().duration(dur).ease(d3.easeCubicInOut)
        .attr("stroke-dashoffset", 0)
        .on("end", function () {
          d3.select(this).attr("stroke-dasharray", null).attr("marker-end", SPEC.directed ? "url(#arrow)" : null);
        });
    },
    color(s) {
      const ids = new Set(s.nodes || []), keys = new Set(s.links || []), dur = ms(s.dur ?? 0.8);
      G.nodeSel.filter(d => ids.has(d.id)).select("circle").transition().duration(dur).attr("fill", s.color);
      G.linkSel.filter(d => keys.has(d.key)).transition().duration(dur)
        .attr("stroke", s.color).attr("stroke-width", 3.5).attr("opacity", 1);
    },
    pulse(s) {
      const hop = s.hop ?? 0.9, path = s.path.map(id => G.L.byId.get(id));
      ACT.color({ nodes: [s.path[0]], color: s.color, dur: 0.5 });
      path.slice(1).forEach((b, i) => {
        const a = path[i];
        later(i * hop, () => {
          const dot = G.pulses.append("circle").attr("r", 9).attr("fill", s.color)
            .attr("cx", a.x).attr("cy", a.y).attr("opacity", 0.95);
          dot.transition().duration(ms(hop * 0.85)).ease(d3.easeCubicInOut).attr("cx", b.x).attr("cy", b.y)
            .on("end", () => {
              dot.transition().duration(300).attr("opacity", 0).remove();
              ACT.color({ nodes: [b.id], links: [s.links[i]], color: s.color, dur: 0.5 });
            });
        });
      });
    },
    resize(s) {
      const dur = ms(s.dur ?? 1.5);
      G.L.nodes.forEach(n => { if (s.sizes[n.id] !== undefined) n.r = s.sizes[n.id]; });
      const ids = new Set(Object.keys(s.sizes));
      const sel = G.nodeSel.filter(d => ids.has(d.id));
      sel.select("circle").transition().duration(dur).ease(d3.easeCubicInOut).attr("r", d => d.r);
      sel.select("text.label").transition().duration(dur).attr("y", d => d.r + 18);
      sel.select("text.icon").transition().duration(dur).attr("font-size", d => d.r * 1.05);
      later((s.dur ?? 1.5) * 0.5, updateLinks); later(s.dur ?? 1.5, updateLinks);
    },
    move(s) {
      const dur = ms(s.dur ?? 2.0), iw = G.L.iw, ih = G.L.ih;
      const moves = Object.entries(s.positions).map(([id, [x, y]]) => {
        const n = G.L.byId.get(id);
        return { n, ix: d3.interpolate(n.x, PAD.left + x * iw), iy: d3.interpolate(n.y, PAD.top + y * ih) };
      });
      svg.transition().duration(dur).ease(d3.easeCubicInOut).tween("move", () => t => {
        moves.forEach(m => { m.n.x = m.ix(t); m.n.y = m.iy(t); });
        G.nodeSel.attr("transform", d => `translate(${d.x},${d.y})`);
        updateLinks();
      });
    },
    dim(s) {
      const keep = new Set(s.keep), dur = ms(s.dur ?? 0.8);
      G.nodeSel.transition().duration(dur).attr("opacity", d => keep.has(d.id) ? 1 : 0.15);
      G.linkSel.transition().duration(dur)
        .attr("opacity", d => keep.has(d.source) && keep.has(d.target) ? 1 : 0.08);
    },
    counter(s) {
      const id = "c-" + s.label.replace(/\W+/g, "-");
      let row = panel.select("#" + id);
      if (row.empty()) {
        row = panel.append("div").attr("id", id);
        row.append("span").attr("class", "num").text("0");
        row.append("span").text(" " + s.label);
      }
      const num = row.select(".num"), from = +num.text().replace(/,/g, "") || 0;
      num.transition().duration(ms(s.dur ?? 1.5)).tween("text", () => {
        const i = d3.interpolateRound(from, s.to);
        return t => num.text(d3.format(",")(i(t)));
      });
    },
    note(s) {
      note.style.opacity = 0;
      later(0.35, () => { note.textContent = s.text; note.style.opacity = 1; });
    },
  };

  function later(seconds, fn) { timers.push(setTimeout(fn, ms(seconds))); }

  function play() {
    timers.forEach(clearTimeout);
    timers = [];
    draw();
    SPEC.steps.forEach(s => later(s.t, () => ACT[s.do](s)));
  }

  document.getElementById("replay").addEventListener("click", play);
  play();
})();
