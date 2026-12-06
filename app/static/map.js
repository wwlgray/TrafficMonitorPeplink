/* ThreatMap map engine: flat (zoom/pan) + 3D globe (drag/spin/zoom), packet particles, comets, radar.
   Usage: TMMap.init(...).then(() => { TMMap.setHome(h); TMMap.setLayer(layer); TMMap.live(kind, from, to); }) */
(() => {
  const STATIC = (window.TM && window.TM.static) || "/static";
  const M = {
    view: (() => { try { return localStorage.getItem("tm.view") || "flat"; } catch { return "flat"; } })(),
    k: 1, home: null, layer: { points: [], arcs: [], shade: null, labels: [] },
    particles: [], comets: [], lastInteract: 0, dragging: false, hooks: {},
  };
  let svg, wrap, root, gAtmo, gSphere, gLand, gGrat, gStatic, gParticles, gPts, gLabels, gLive, gComets, gHome, zoom;
  let pktNodes = [];
  let W = 1000, H = 500, proj, path, baseScale = 250, num2a2 = {}, feat50, feat110, countryPaths;

  /* ------------------------------------------------------------------ setup */
  function defs() {
    const d = svg.append("defs");
    const glow = (id, sd) => {
      const f = d.append("filter").attr("id", id).attr("x", "-50%").attr("y", "-50%").attr("width", "200%").attr("height", "200%");
      f.append("feGaussianBlur").attr("stdDeviation", sd).attr("result", "b");
      const m = f.append("feMerge"); m.append("feMergeNode").attr("in", "b"); m.append("feMergeNode").attr("in", "SourceGraphic");
    };
    glow("glow", 2.2); glow("glow-strong", 4);
    const lin = (id, a, b) => { const g = d.append("linearGradient").attr("id", id); g.append("stop").attr("offset", "0%").attr("stop-color", a); g.append("stop").attr("offset", "100%").attr("stop-color", b); };
    lin("arcGrad", "#ff2d55", "#ff9db0"); lin("arcGradT", "#7beeff", "#2a7cff");
    const rad = (id, stops) => { const g = d.append("radialGradient").attr("id", id); stops.forEach(([o, c, a]) => g.append("stop").attr("offset", o).attr("stop-color", c).attr("stop-opacity", a)); };
    rad("ocean", [["0%", "#123077", 1], ["70%", "#0a1a4d", 1], ["100%", "#060f33", 1]]);
    rad("atmo", [["78%", "#22e3ff", 0], ["86%", "#22e3ff", 0.28], ["93%", "#2a7cff", 0.12], ["100%", "#2a7cff", 0]]);
    const rg = d.append("linearGradient").attr("id", "radar").attr("x1", "0").attr("y1", "0").attr("x2", "1").attr("y2", "0");
    rg.append("stop").attr("offset", "0%").attr("stop-color", "#22e3ff").attr("stop-opacity", 0);
    rg.append("stop").attr("offset", "100%").attr("stop-color", "#22e3ff").attr("stop-opacity", 0.55);
  }

  M.init = async (svgSel, wrapSel, hooks = {}) => {
    M.hooks = hooks;
    svg = d3.select(svgSel); wrap = document.querySelector(wrapSel);
    const [t50, t110, iso] = await Promise.all([
      fetch(STATIC + "/vendor/countries-50m.json").then(r => r.json()),
      fetch(STATIC + "/vendor/countries-110m.json").then(r => r.json()),
      fetch(STATIC + "/vendor/iso-num2a2.json").then(r => r.json()),
    ]);
    num2a2 = iso;
    feat50 = topojson.feature(t50, t50.objects.countries).features.filter(f => f.id !== "010");
    feat110 = topojson.feature(t110, t110.objects.countries).features.filter(f => f.id !== "010");
    defs();
    gAtmo = svg.append("g");
    root = svg.append("g");
    gSphere = root.append("g"); gGrat = root.append("g"); gLand = root.append("g"); gStatic = root.append("g");
    gParticles = root.append("g").attr("class", "g-pkts").attr("filter", "url(#glow)");
    gPts = root.append("g"); gLabels = root.append("g");
    gLive = root.append("g"); gComets = gLive.append("g").attr("filter", "url(#glow)");
    gHome = root.append("g");

    zoom = d3.zoom().scaleExtent([1, 14])
      .filter(ev => !ev.button && (M.view === "flat" || ev.type === "wheel" || ev.type === "dblclick" || ev.type.startsWith("touch")))
      .on("zoom", onZoom);
    svg.call(zoom);
    svg.call(d3.drag().filter(ev => M.view === "globe" && !ev.button)
      .on("start", () => { M.dragging = true; wrap.classList.add("grabbing"); })
      .on("drag", ev => {
        const r = proj.rotate(), s = 75 / (baseScale * M.k);
        proj.rotate([r[0] + ev.dx * s * 3, Math.max(-75, Math.min(75, r[1] - ev.dy * s * 3)), r[2]]);
        M.lastInteract = performance.now(); renderGeo(); render();
      })
      .on("end", () => { M.dragging = false; M.lastInteract = performance.now(); wrap.classList.remove("grabbing"); }));
    layout(true);
    new ResizeObserver(() => { layout(false); }).observe(wrap);
    requestAnimationFrame(loop);
  };

  function onZoom(ev) {
    M.k = ev.transform.k;
    M.lastInteract = performance.now();
    if (M.view === "flat") {
      root.attr("transform", ev.transform);
      scaleMarks();
      positionStatic(); // keep arc widths/labels legible (non-scaling stroke handles width)
    } else {
      root.attr("transform", null);
      proj.scale(baseScale * M.k);
      renderGeo(); render();
    }
    M.hooks.onZoom?.(M.k);
  }

  function layout(first) {
    const box = wrap.getBoundingClientRect();
    W = Math.max(400, box.width); H = Math.max(220, box.height);
    svg.attr("viewBox", `0 0 ${W} ${H}`);
    const prevRot = proj && M.view === "globe" && proj.rotate ? proj.rotate() : null;
    if (M.view === "flat") {
      proj = d3.geoNaturalEarth1().fitExtent([[8, 10], [W - 8, H - 4]], { type: "FeatureCollection", features: feat50 });
      zoom.translateExtent([[0, 0], [W, H]]).extent([[0, 0], [W, H]]);
    } else {
      baseScale = Math.min(W, H) / 2.25;
      const rot = prevRot || (M.home ? [-M.home.lon - 25, -Math.max(-40, Math.min(40, M.home.lat)) * 0.7, 0] : [70, -20, 0]);
      proj = d3.geoOrthographic().scale(baseScale * M.k).translate([W / 2, H / 2]).clipAngle(90).rotate(rot).precision(0.6);
      zoom.translateExtent([[-Infinity, -Infinity], [Infinity, Infinity]]);
    }
    path = d3.geoPath(proj);
    const feats = M.view === "flat" ? feat50 : feat110;
    countryPaths = gLand.selectAll("path.country").data(feats, f => f.id).join("path").attr("class", "country")
      .on("click", (ev, f) => { if (!ev.defaultPrevented && num2a2[f.id]) M.hooks.onCountryClick?.(num2a2[f.id], ev); });
    applyShade();
    renderGeo();
    render();
    if (first) M.lastInteract = performance.now() - 2000;
  }

  function renderGeo() {
    gGrat.selectAll("path").data([0]).join("path").attr("class", "graticule").attr("d", path(d3.geoGraticule10()));
    countryPaths.attr("d", path);
    if (M.view === "globe") {
      const [cx, cy] = proj.translate(), r = proj.scale();
      gAtmo.selectAll("circle").data([0]).join("circle").attr("cx", cx).attr("cy", cy).attr("r", r * 1.14).attr("fill", "url(#atmo)");
      gSphere.selectAll("path").data([0]).join("path").attr("class", "sphere-fill").attr("d", path({ type: "Sphere" }));
    } else {
      gAtmo.selectAll("*").remove(); gSphere.selectAll("*").remove();
    }
  }

  /* ------------------------------------------------------------------ geometry helpers */
  const center = () => { const r = proj.rotate(); return [-r[0], -r[1]]; };
  function visible(lonlat) { return M.view === "flat" || d3.geoDistance(lonlat, center()) < Math.PI / 2 - 0.03; }
  function P(lonlat) { if (!visible(lonlat)) return null; return proj(lonlat); }
  function ctrl(a, b) {
    const dx = b[0] - a[0], dy = b[1] - a[1], d = Math.hypot(dx, dy) || 1, k = Math.min(0.35, 40 / (d + 1) + 0.18);
    let nx = -dy / d, ny = dx / d; if (ny > 0) { nx = -nx; ny = -ny; }
    return [(a[0] + b[0]) / 2 + nx * d * k, (a[1] + b[1]) / 2 + ny * d * k];
  }
  // a geo arc. flat: screen-space quadratic bezier. globe: great circle lifted off the surface.
  function makeArc(from, to) {
    const arc = { from, to, interp: d3.geoInterpolate(from, to), dist: d3.geoDistance(from, to) };
    return arc;
  }
  function arcPoint(arc, t) {
    if (M.view === "flat") {
      if (!arc.scr) { const p0 = proj(arc.from), p1 = proj(arc.to); arc.scr = { p0, p1, c: ctrl(p0, p1) }; }
      const { p0, c, p1 } = arc.scr, u = 1 - t;
      return [u * u * p0[0] + 2 * u * t * c[0] + t * t * p1[0], u * u * p0[1] + 2 * u * t * c[1] + t * t * p1[1]];
    }
    const g = arc.interp(t);
    if (!visible(g)) return null;
    const p = proj(g), [cx, cy] = proj.translate();
    const lift = 1 + Math.sin(Math.PI * t) * Math.min(0.22, 0.05 + arc.dist * 0.12);  // altitude
    return [cx + (p[0] - cx) * lift, cy + (p[1] - cy) * lift];
  }
  function arcD(arc) {
    if (M.view === "flat") {
      const p0 = proj(arc.from), p1 = proj(arc.to), c = ctrl(p0, p1);
      arc.scr = { p0, p1, c };
      return `M${p0[0]},${p0[1]} Q${c[0]},${c[1]} ${p1[0]},${p1[1]}`;
    }
    // sample the lifted great circle; break where it goes behind the globe
    let d = "", pen = false;
    const n = Math.max(12, Math.ceil(arc.dist * 40));
    for (let i = 0; i <= n; i++) {
      const p = arcPoint(arc, i / n);
      if (!p) { pen = false; continue; }
      d += (pen ? "L" : "M") + p[0].toFixed(1) + "," + p[1].toFixed(1); pen = true;
    }
    return d || null;
  }

  /* ------------------------------------------------------------------ data */
  M.setHome = h => {
    const changed = !M.home || !h || M.home.lat !== h.lat || M.home.lon !== h.lon;
    M.home = h;
    if (changed && proj) { if (M.view === "globe") layout(false); else render(); }
  };

  M.setLayer = layer => {
    M.layer = layer;
    M.layer.arcs.forEach(a => Object.assign(a, makeArc(a.from, a.to)));
    // packet particles: more and faster where more data flows
    M.particles = [];
    for (const a of M.layer.arcs.slice(0, 60)) {
      const n = 1 + Math.round(a.w * 4);
      for (let i = 0; i < n; i++) M.particles.push({ arc: a, t: Math.random(), v: 0.08 + 0.22 * a.w + Math.random() * 0.05, cls: a.cls });
    }
    pktNodes = gParticles.selectAll("circle").data(M.particles).join("circle")
      .attr("class", p => "pkt " + (p.cls || "")).nodes();
    applyShade();
    render();
  };

  // Countries blocked for every device (from the monitor's Block button) are drawn red over any shading.
  M.blocked = new Set();
  M.setBlocked = ccs => { M.blocked = new Set(ccs || []); applyShade(); };
  const blk = f => M.blocked.has(num2a2[f.id]) ? " blk" : "";
  function applyShade() {
    if (!countryPaths) return;
    const sh = M.layer && M.layer.shade;
    if (!sh) { countryPaths.attr("class", f => "country" + blk(f)).style("fill", null); return; }
    const max = d3.max(Object.values(sh.by)) || 1, col = d3.scaleSqrt().domain([0, max]).range([0.3, 1]);
    countryPaths.attr("class", f => "country" + (sh.by[num2a2[f.id]] ? " hot " + (sh.cls || "") : "") + blk(f))
      .style("fill", f => { const n = sh.by[num2a2[f.id]]; return n ? d3.interpolateRgb(sh.from, sh.to)(col(n)) : null; });
  }

  /* ------------------------------------------------------------------ rendering */
  const markScale = () => M.view === "flat" ? 1 / Math.pow(M.k, 0.8) : Math.pow(M.k, 0.25);

  function render() {
    if (!proj) return;
    positionStatic();
    renderHome();
  }

  function positionStatic() {
    const L = M.layer, s = markScale();
    gStatic.selectAll("path").data(L.arcs.slice(0, 90)).join("path")
      .attr("class", a => "arc static " + (a.cls || ""))
      .attr("d", a => arcD(a))
      .style("stroke-opacity", a => 0.1 + 0.45 * Math.sqrt(a.w))
      .style("stroke-width", a => 0.6 + 2.2 * Math.sqrt(a.w));
    const pts = L.points.map(p => ({ p, xy: P([p.lon, p.lat]) }));
    gPts.selectAll("circle").data(pts, d => d.p.key).join("circle")
      .attr("class", d => d.p.cls)
      .attr("cx", d => d.xy ? d.xy[0] : -99).attr("cy", d => d.xy ? d.xy[1] : -99)
      .attr("r", d => d.p.r * s).style("display", d => d.xy ? null : "none")
      .on("mousemove", (ev, d) => M.hooks.onPointHover?.(ev, d.p))
      .on("mouseleave", () => M.hooks.onPointLeave?.())
      .on("click", (ev, d) => M.hooks.onPointClick?.(d.p));
    // labels: greedy placement in screen space, skipping any that would overlap a placed label or home
    const placed = [], homeXY = M.home ? P([M.home.lon, M.home.lat]) : null;
    const zk = M.view === "flat" ? M.k : 1;   // flat labels live inside the zoom group
    const offsets = [[14, -18, "start"], [14, 18, "start"], [-14, -18, "end"], [-14, 18, "end"]];
    const labs = [];
    for (const l of (L.labels || [])) {
      const xy = P([l.lon, l.lat]); if (!xy) continue;
      const w = Math.max(l.text.length * 6.6, (l.sub || "").length * 6) + 8, h = 26;
      for (const [dx, dy, anchor] of offsets) {
        const sx = xy[0] * zk + dx, sy = xy[1] * zk + dy;
        const box = { x: anchor === "start" ? sx : sx - w, y: sy - 12, w, h };
        const hit = placed.some(q => box.x < q.x + q.w && box.x + box.w > q.x && box.y < q.y + q.h && box.y + box.h > q.y)
          || (homeXY && Math.hypot(homeXY[0] * zk - (box.x + w / 2), homeXY[1] * zk - (box.y + h / 2)) < 44);
        if (!hit) { placed.push(box); labs.push({ l, xy, dx, dy, anchor }); break; }
      }
    }
    // inside the zoom group a label must be scaled by 1/k to keep a constant on-screen size
    const ls = M.view === "flat" ? 1 / M.k : 1;
    gLabels.selectAll("g.lab").data(labs, d => d.l.key).join(enter => {
      const g = enter.append("g").attr("class", "lab");
      g.append("line"); g.append("text").attr("class", "t1"); g.append("text").attr("class", "t2");
      return g;
    }).attr("transform", d => `translate(${d.xy[0]},${d.xy[1]}) scale(${ls})`)
      .each(function (d) {
        const g = d3.select(this);
        g.select("line").attr("x1", 0).attr("y1", 0).attr("x2", d.dx * 0.8).attr("y2", d.dy * 0.8);
        g.select(".t1").attr("x", d.dx).attr("y", d.dy - 1).attr("text-anchor", d.anchor).text(d.l.text);
        g.select(".t2").attr("x", d.dx).attr("y", d.dy + 10).attr("text-anchor", d.anchor).text(d.l.sub || "");
      });
  }

  function renderHome() {
    const h = M.home;
    const xy = h ? P([h.lon, h.lat]) : null;
    if (!xy) { gHome.selectAll("*").remove(); return; }
    let g = gHome.select("g.home");
    if (g.empty()) {
      g = gHome.append("g").attr("class", "home");
      const rad = g.append("g").attr("class", "radar");
      for (let i = 0; i < 6; i++) rad.append("path").attr("class", "wedge")
        .attr("d", d3.arc()({ innerRadius: 0, outerRadius: 46, startAngle: i * 0.12, endAngle: (i + 1) * 0.12 + 0.01 }))
        .style("fill-opacity", 0.03 + i * 0.045);
      rad.append("line").attr("class", "edge").attr("x1", 0).attr("y1", 0)
        .attr("x2", 46 * Math.sin(0.73)).attr("y2", -46 * Math.cos(0.73));
      g.append("circle").attr("class", "radar-ring").attr("r", 46);
      g.append("circle").attr("class", "home-ring").attr("r", 5);
      g.append("circle").attr("class", "home-ring r2").attr("r", 5);
      g.append("circle").attr("class", "home-dot").attr("r", 4.5);
      g.append("text").attr("class", "home-lab").attr("x", 9).attr("y", -9).text("HOME");
    }
    g.attr("transform", `translate(${xy[0]},${xy[1]}) scale(${markScale()})`);
  }

  /* ------------------------------------------------------------------ live events */
  // kind: "flow" (home -> remote, cyan), "in" (attacker -> home, red), "out" (LAN -> blocked remote, amber)
  M.live = (kind, from, to) => {
    if (!proj || document.hidden || M.comets.length > 40) return;
    const arc = makeArc(from, to);
    const c = { arc, t: 0, v: 0.55 + Math.random() * 0.2, kind, trail: [] };
    // A blocked outgoing connection never arrives: a missile from home catches it part-way and blows it up.
    if (kind === "out" && M.missile !== false) { c.v = 0.42 + Math.random() * 0.1; c.hit = 0.5 + Math.random() * 0.2; c.launch = 0.12 + Math.random() * 0.08; }
    M.comets.push(c);
    const a = arcPoint(arc, 0); if (a) ping(a, kind === "flow" ? "#7beeff" : kind === "out" ? "#ffb020" : kind === "inb" ? "#5dff9a" : "#ff2d55");
  };
  function explode([x, y]) {
    const s = markScale(), g = gLive.append("g").attr("class", "boom").attr("transform", `translate(${x},${y})`);
    g.append("circle").attr("class", "flash").attr("r", 2 * s)
      .transition().duration(260).ease(d3.easeCubicOut).attr("r", 11 * s).style("opacity", 0);
    g.append("circle").attr("class", "shock").attr("r", 3 * s)
      .transition().duration(750).ease(d3.easeCubicOut).attr("r", 26 * s).style("opacity", 0);
    for (let i = 0; i < 9; i++) {
      const a = Math.random() * Math.PI * 2, r1 = (9 + Math.random() * 14) * s;
      g.append("line").attr("class", "spark").attr("x1", 0).attr("y1", 0).attr("x2", Math.cos(a) * 3 * s).attr("y2", Math.sin(a) * 3 * s)
        .transition().duration(450 + Math.random() * 350).ease(d3.easeCubicOut)
        .attr("x1", Math.cos(a) * r1 * 0.7).attr("y1", Math.sin(a) * r1 * 0.7 + 3 * s)
        .attr("x2", Math.cos(a) * r1).attr("y2", Math.sin(a) * r1 + 4 * s).style("opacity", 0);
    }
    g.transition().delay(850).remove();
  }
  // Draws the interceptor for a blocked comet; returns true once it has hit.
  function intercept(c, s) {
    const target = arcPoint(c.arc, c.hit), base = arcPoint(c.arc, 0);
    if (c.t >= c.hit) { if (target) explode(target); c.missile?.remove(); return true; }
    if (c.t < c.launch || !target || !base) { c.missile?.attr("opacity", 0); return false; }
    if (!c.missile) {
      c.missile = gComets.append("g").attr("class", "missile");
      c.missile.append("line").attr("class", "flame");
      c.missile.append("path").attr("class", "body");
    }
    const m = (c.t - c.launch) / (c.hit - c.launch), e = m * m * (3 - 2 * m);      // ease in and out
    // fly a shallow curve bowed the other way from the packet's arc, so the two paths visibly converge
    const mid = arcPoint(c.arc, c.hit / 2) || base, cx = base[0] + target[0] - mid[0], cy = base[1] + target[1] - mid[1], u = 1 - e;
    const x = u * u * base[0] + 2 * u * e * cx + e * e * target[0], y = u * u * base[1] + 2 * u * e * cy + e * e * target[1];
    const dx = 2 * u * (cx - base[0]) + 2 * e * (target[0] - cx), dy = 2 * u * (cy - base[1]) + 2 * e * (target[1] - cy);
    c.missile.attr("opacity", 1).attr("transform", `translate(${x.toFixed(1)},${y.toFixed(1)}) rotate(${(Math.atan2(dy, dx) * 180 / Math.PI).toFixed(1)}) scale(${(s * 1.8).toFixed(2)})`);
    c.missile.select(".flame").attr("x1", -4).attr("x2", -9 - Math.random() * 5);
    c.missile.select(".body").attr("d", "M5,0 L-3,-2.6 L-1.5,0 L-3,2.6 Z");
    return false;
  }
  function ping([x, y], color) {
    gLive.append("circle").attr("class", "ping").attr("cx", x).attr("cy", y).attr("r", 2).style("stroke", color)
      .transition().duration(1100).ease(d3.easeCubicOut).attr("r", 18 * markScale()).style("opacity", 0).remove();
  }

  /* ------------------------------------------------------------------ animation loop */
  let last = performance.now(), geoAcc = 0;
  function loop(now) {
    const dt = Math.min(0.1, (now - last) / 1000); last = now;
    if (!document.hidden && proj) {
      // globe auto-spin when idle
      if (M.view === "globe" && !M.dragging && now - M.lastInteract > 4000) {
        const r = proj.rotate(); proj.rotate([r[0] + dt * 4, r[1], r[2]]);
        geoAcc += dt;
        if (geoAcc > 1 / 30) { geoAcc = 0; renderGeo(); render(); }
      }
      // packet particles (nodes are created once in setLayer; only positions change per frame)
      const s = markScale(), r = (1.6 * s).toFixed(2);
      for (let i = 0; i < M.particles.length; i++) {
        const p = M.particles[i], n = pktNodes[i]; if (!n) continue;
        p.t += p.v * dt; if (p.t > 1) p.t -= 1;
        const xy = arcPoint(p.arc, p.t);
        if (!xy) { n.setAttribute("r", 0); continue; }
        n.setAttribute("cx", xy[0].toFixed(1)); n.setAttribute("cy", xy[1].toFixed(1)); n.setAttribute("r", r);
        n.setAttribute("opacity", (Math.sin(Math.PI * p.t) * 0.9 + 0.1).toFixed(2));
      }
      // comets with trails
      const done = [];
      for (const c of M.comets) {
        c.t += c.v * dt;
        const xy = arcPoint(c.arc, Math.min(1, c.t));
        c.trail.unshift(xy); if (c.trail.length > 14) c.trail.pop();
        if (c.hit && intercept(c, s)) { done.push(c); continue; }
        if (c.t >= 1) { done.push(c); const end = arcPoint(c.arc, 1); if (end) ping(end, "#22e3ff"); }
        if (!c.node) {
          c.node = gComets.append("g").attr("class", "comet " + c.kind);
          c.tail = c.node.append("path").attr("class", "tail").node();
          c.head = c.node.append("circle").attr("class", "head").node();
        }
        const pts = c.trail.filter(Boolean);
        c.tail.setAttribute("d", pts.length > 1 ? "M" + pts.map(p => p[0].toFixed(1) + "," + p[1].toFixed(1)).join("L") : "");
        c.tail.style.strokeWidth = 2.4 * s;
        if (pts[0]) { c.head.setAttribute("cx", pts[0][0].toFixed(1)); c.head.setAttribute("cy", pts[0][1].toFixed(1)); c.head.setAttribute("r", (2.6 * s).toFixed(2)); }
        else c.head.setAttribute("r", 0);
      }
      if (done.length) { done.forEach(c => { c.node?.remove(); c.missile?.remove(); }); M.comets = M.comets.filter(c => !done.includes(c)); }
    }
    requestAnimationFrame(loop);
  }

  function scaleMarks() { render(); }

  /* ------------------------------------------------------------------ controls */
  M.setView = v => {
    M.view = v; try { localStorage.setItem("tm.view", v); } catch { }
    M.k = 1; svg.call(zoom.transform, d3.zoomIdentity); root.attr("transform", null);
    M.comets.forEach(c => { c.node?.remove(); c.missile?.remove(); }); M.comets = []; gLive.selectAll(".ping,.boom").remove();
    M.layer.arcs.forEach(a => { delete a.scr; });
    proj = null; wrap.classList.toggle("globe", v === "globe");
    layout(true);
  };
  M.zoomBy = f => svg.transition().duration(350).call(zoom.scaleBy, f);
  M.reset = () => {
    svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
    if (M.view === "globe" && M.home) { proj.rotate([-M.home.lon - 25, -M.home.lat * 0.7, 0]); renderGeo(); render(); }
  };
  M.flyTo = (lon, lat) => {
    if (M.view === "globe") {
      const r0 = proj.rotate(), r1 = [-lon, -lat * 0.8, 0], i = d3.interpolate(r0, r1);
      M.lastInteract = performance.now() + 4000;
      d3.transition().duration(900).tween("rot", () => t => { proj.rotate(i(t)); renderGeo(); render(); });
    } else {
      const [x, y] = proj([lon, lat]), k = Math.max(M.k, 3);
      svg.transition().duration(800).call(zoom.transform, d3.zoomIdentity.translate(W / 2 - k * x, H / 2 - k * y).scale(k));
    }
  };
  window.TMMap = M;
})();
