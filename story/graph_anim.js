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

  // Path from the edge of circle a to the edge of circle b (so arrowheads stay visible).
  // curve = how far the middle bends sideways, as a share of the link's length (0 = straight).
  function linkPath(d) {
    const a = G.L.byId.get(d.source), b = G.L.byId.get(d.target);
    const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1;
    const bend = (d.curve || 0) * len;
    const cx = (a.x + b.x) / 2 - (dy / len) * bend, cy = (a.y + b.y) / 2 + (dx / len) * bend;
    const unit = (x, y) => { const l = Math.hypot(x, y) || 1; return [x / l, y / l]; };
    const [sx, sy] = unit(cx - a.x, cy - a.y), [ex, ey] = unit(b.x - cx, b.y - cy);
    const gap = b.r + (SPEC.directed ? 3 : 0);
    const x1 = a.x + sx * a.r, y1 = a.y + sy * a.r, x2 = b.x - ex * gap, y2 = b.y - ey * gap;
    return d.curve ? `M${x1},${y1} Q${cx},${cy} ${x2},${y2}` : `M${x1},${y1} L${x2},${y2}`;
  }

  // Label placement: below (default), above, left or right of the dot.
  function placeLabel(sel) {
    sel.attr("text-anchor", d => ({ left: "end", right: "start" })[d.labelPos] || "middle")
      .each(function (d) {
        const n = this.childNodes.length, pos = d.labelPos || "below";
        const first = pos === "center" ? (d.text ? 6 - (n - 1) * 10 : 5 - (n - 1) * 8.5)
                    : pos === "above" ? -(d.r + 9) - (n - 1) * 17
                    : pos === "below" ? d.r + 18
                    : 5 - (n - 1) * 8.5;
        const x = pos === "left" ? -(d.r + 8) : pos === "right" ? d.r + 8 : 0;
        const lh = d.text ? 21 : 17;
        d3.select(this).selectAll("tspan").attr("x", x).attr("y", (_, i) => first + i * lh);
        if (d.text) d3.select(this).attr("fill", SPEC.colors[d.group] || "#1d2b36")
          .attr("font-size", d.fontSize || 19).attr("font-weight", d.fontSize ? 500 : 600);
        else if (pos === "center") d3.select(this).attr("fill", "#ffffff").attr("stroke", "none")
          .attr("font-size", d.fontSize || (d.r < 38 ? 13 : 15));
      });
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

    G = { L, defs: svg.append("defs"), markers: new Map() };

    const linkSel = svg.append("g").selectAll("path").data(SPEC.links, d => d.key).join("path")
      .attr("fill", "none").attr("stroke", d => d.color || "#b8c4cc").attr("stroke-width", d => d.width || 2)
      .attr("stroke-linecap", "round")
      .attr("d", linkPath)
      .each(function (d) { d.length = this.getTotalLength(); })
      .attr("marker-end", d => (SPEC.directed && !d.hidden) ? arrowFor(d.color || "#b8c4cc") : null)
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
      .attr("font-size", 15).attr("font-weight", 600).attr("fill", "#1d2b36")
      .attr("stroke", "#ffffff").attr("stroke-width", 4).attr("paint-order", "stroke")
      .each(function (d) {  // wrap long labels onto two or three short lines
        const lines = wrapLabel(d.label || "", d.wrap || (d.text ? 24 : d.labelPos === "center" ? 8 : 14));
        d3.select(this).selectAll("tspan").data(lines).join("tspan").text(t => t);
      })
      .call(placeLabel);

    const legend = d3.select("#legend").html("");
    SPEC.legend.forEach(([label, c, kind]) => legend.append("div")      // kind "line" = a connection type
      .html(`<span class="${kind === "line" ? "line" : "dot"}" style="background:${c}"></span>${label}`));

    Object.assign(G, { linkSel, nodeSel, pulses: svg.append("g") });
  }

  // One arrowhead per line color, made on first use.
  function arrowFor(color) {
    if (!G.markers.has(color)) {
      const id = "arrow-" + G.markers.size;
      G.defs.append("marker").attr("id", id).attr("viewBox", "0 0 10 10").attr("refX", 9).attr("refY", 5)
        .attr("markerUnits", "userSpaceOnUse").attr("markerWidth", 11).attr("markerHeight", 11)
        .attr("orient", "auto").append("path").attr("d", "M0,0 L10,5 L0,10 z").attr("fill", color);
      G.markers.set(color, `url(#${id})`);
    }
    return G.markers.get(color);
  }

  function updateLinks() {
    G.linkSel.attr("d", linkPath);
  }

  // ---------------------------------------------------------------- steps
  const ms = s => s * 1000;
  const ACT = {
    show(s) {
      const order = new Map(s.nodes.map((id, i) => [id, i])), dur = ms(s.dur ?? 0.8);
      const delay = d => ms((s.stagger || 0) * order.get(d.id));   // one after another, in the given order
      const sel = G.nodeSel.filter(d => order.has(d.id));
      sel.transition("show").delay(delay).duration(dur).attr("opacity", 1);
      sel.select("circle").transition("show").delay(delay).duration(dur).ease(d3.easeBackOut.overshoot(1.2))
        .attr("r", d => d.r);
    },
    draw(s) {
      const keys = new Set(s.links), dur = ms(s.dur ?? 1.0);
      G.linkSel.filter(d => keys.has(d.key)).transition("draw").delay((d, i) => ms((s.stagger || 0) * i))
        .duration(dur).ease(d3.easeCubicInOut)
        .attr("stroke-dashoffset", 0)
        .on("end", function () {
          d3.select(this).attr("stroke-dasharray", null)
            .attr("marker-end", d => SPEC.directed ? arrowFor(d3.select(this).attr("stroke")) : null);
        });
    },
    color(s) {
      const ids = new Set(s.nodes || []), keys = new Set(s.links || []), dur = ms(s.dur ?? 0.8);
      G.nodeSel.filter(d => ids.has(d.id)).select("circle").transition("color").duration(dur).attr("fill", s.color);
      G.linkSel.filter(d => keys.has(d.key)).transition("color").duration(dur)
        .attr("stroke", s.color).attr("stroke-width", d => Math.max(3.5, d.width || 0))
        .on("start", function (d) {   // arrowheads take the new color too (only once the line is drawn)
          if (SPEC.directed && d3.select(this).attr("stroke-dasharray") === null)
            d3.select(this).attr("marker-end", arrowFor(s.color));
        });
    },
    pulse(s) {
      const hop = s.hop ?? 0.9, path = s.path.map(id => G.L.byId.get(id));
      ACT.color({ nodes: [s.path[0]], color: s.color, dur: 0.5 });
      path.slice(1).forEach((b, i) => {
        const a = path[i];
        later(i * hop, () => {
          const line = G.linkSel.filter(d => d.key === s.links[i]).node();
          const forward = line && line.__data__.source === a.id;
          const at = t => {
            if (!line) return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
            const L = line.getTotalLength();
            return line.getPointAtLength((forward ? t : 1 - t) * L);
          };
          const dot = G.pulses.append("circle").attr("r", 9).attr("fill", s.color)
            .attr("cx", at(0).x).attr("cy", at(0).y).attr("opacity", 0.95);
          dot.transition().duration(ms(hop * 0.85)).ease(d3.easeCubicInOut)
            .tween("follow", () => t => { const p = at(t); dot.attr("cx", p.x).attr("cy", p.y); })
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
      sel.select("circle").transition("size").duration(dur).ease(d3.easeCubicInOut).attr("r", d => d.r);
      later((s.dur ?? 1.5), () => sel.select("text.label").call(placeLabel));
      sel.select("text.icon").transition("size").duration(dur).attr("font-size", d => d.r * 1.05);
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
      G.nodeSel.transition("dim").duration(dur).attr("opacity", d => keep.has(d.id) ? 1 : 0.15);
      G.linkSel.transition("dim").duration(dur)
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
    bar(s) {   // a coverage bar in the top panel: fills to s.to (0-100), with an optional "ceiling" mark
      const id = "b-" + s.label.replace(/\W+/g, "-"), pct = v => d3.format(".1f")(v) + "%";
      let row = panel.select("#" + id);
      if (row.empty()) {
        row = panel.append("div").attr("id", id).attr("class", "bar");
        row.append("span").attr("class", "blabel").text(s.label);
        const track = row.append("span").attr("class", "track");
        track.append("span").attr("class", "fill").style("width", (s.from ?? 0) + "%")
          .style("background", s.color || "#3f8f5a");
        if (s.mark != null) track.append("span").attr("class", "mark").style("left", s.mark + "%");
        row.append("span").attr("class", "num").text(pct(s.from ?? 0));
        if (s.markLabel) row.append("span").attr("class", "mlabel").text(s.markLabel);
      }
      const num = row.select(".num"), from = parseFloat(num.text()) || 0, dur = ms(s.dur ?? 1.2);
      row.select(".fill").transition("bar").duration(dur).ease(d3.easeCubicInOut).style("width", s.to + "%");
      num.transition("bar").duration(dur).tween("text", () => {
        const i = d3.interpolate(from, s.to);
        return t => num.text(pct(i(t)));
      });
    },
    relabel(s) {   // change label text: fade out, swap, fade in
      const ids = new Set(Object.keys(s.labels)), dur = ms(s.dur ?? 0.8);
      const sel = G.nodeSel.filter(d => ids.has(d.id)).select("text.label");
      sel.transition("relabel").duration(dur / 2).attr("opacity", 0).on("end", function (d) {
        d.label = s.labels[d.id];
        const lines = wrapLabel(d.label, d.wrap || 14);
        d3.select(this).selectAll("tspan").data(lines).join("tspan").text(t => t);
        d3.select(this).call(placeLabel).transition("relabel").duration(dur / 2).attr("opacity", 1);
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
    window.tgDone = false;
    SPEC.steps.forEach(s => later(s.t, () => ACT[s.do](s)));
    later(SPEC.length + 0.6, () => { window.tgDone = true; });
  }

  document.getElementById("replay").addEventListener("click", play);
  play();
})();
