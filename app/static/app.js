/* ThreatMap dashboard: traffic (NetFlow/IPFIX) + attacks (firewall syslog) */
(() => {
  // Same files run on the dashboard at home and on the website under /network; window.TM
  // (set by the website's page) supplies the paths, live transport and antiforgery token.
  const CFG = Object.assign({ base: "", static: "/static", sse: false, csrf: null, csrfHeader: "X-CSRF-TOKEN" }, window.TM || {});
  const $ = (s, r = document) => r.querySelector(s);
  const fmt = d3.format(",");
  const store = {
    get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { } },
  };
  const S = {
    window: store.get("tm.window", "1h"), mode: store.get("tm.mode", "traffic"), lan: null,
    stats: null, traffic: null, home: null, num2a2: {}, features: null, proj: null, path: null,
    throughput: [], feedInit: false, flowRate: [],
  };

  const WIN_LABEL = { "15m": "last 15 minutes", "1h": "last hour", "24h": "last 24 hours", "7d": "last 7 days" };
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const flag = cc => cc ? `<img class="flag" src="${CFG.static}/flags/${esc(cc.toLowerCase())}.svg" alt="${esc(cc)}" width="18" height="13">` : `<span class="flag">·</span>`;
  // A missing flag falls back to its country code. One listener instead of inline onerror
  // handlers, so the page works under a strict Content-Security-Policy.
  document.addEventListener("error", e => {
    const img = e.target;
    if (img instanceof HTMLImageElement && img.classList.contains("flag")) img.replaceWith(document.createTextNode(img.alt + " "));
  }, true);
  const hhmmss = ts => new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  const ago = ts => { const s = Date.now() / 1000 - ts; if (s < 60) return `${Math.max(0, s | 0)}s ago`; if (s < 3600) return `${(s / 60) | 0}m ago`; if (s < 86400) return `${(s / 3600) | 0}h ago`; return `${(s / 86400) | 0}d ago`; };
  const place = e => [e.city, e.country].filter(Boolean).join(", ") || "Unknown";
  const kb = v => v >= 1000 ? `${(v / 1000).toFixed(v >= 10000 ? 0 : 1)} Mbps` : `${Math.round(v)} kbps`;
  const bytes = b => { b = +b || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; } return `${b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)} ${u[i]}`; };
  const bps = v => { const u = ["bps", "kbps", "Mbps", "Gbps"]; let i = 0; while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; } return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`; };
  const devName = (ip, name) => name || ip;

  /* ---------------------------------------------------------------- clock + status */
  function setStatus(id, ts, okAge = 300) {
    const el = $(`#st-${id}`), t = $(`#st-${id}-t`);
    if (!ts) { el.className = "dot warn"; t.textContent = "no data yet"; return; }
    const age = Date.now() / 1000 - ts; el.className = "dot " + (age < okAge ? "ok" : age < 3600 ? "warn" : "bad"); t.textContent = ago(ts);
  }
  function tick() {
    const d = new Date();
    $("#clock").textContent = d.toLocaleTimeString([], { hour12: false });
    $("#date").textContent = d.toLocaleDateString([], { weekday: "long", month: "long", day: "numeric", year: "numeric" });
    setStatus("syslog", S.stats?.last_syslog?.ts, 3600);
    setStatus("flow", S.lastFlowTs || S.traffic?.last_flow?.ts, 180);
  }
  setInterval(tick, 1000);

  /* ---------------------------------------------------------------- map (engine in map.js) */
  const initMap = () => TMMap.init("#worldmap", "#map-wrap", {
    onPointHover: (ev, p) => tip(ev, p.tip, p.color),
    onPointLeave: () => { $("#tooltip").hidden = true; },
    onPointClick: p => { if (p.ip) showIp(p.ip); else TMMap.flyTo(p.lon, p.lat); },
    onZoom: k => { $("#zoom-k").textContent = k > 1.05 ? `${k.toFixed(1)}×` : ""; },
  });
  const homeLL = () => S.home ? [S.home.lon, S.home.lat] : null;
  const shortOrg = o => (o || "").replace(/,? (Inc|LLC|Ltd|Limited|Corporation|Corp|PBC|B\.V|S\.A|GmbH|PTE\. LTD|Pte Ltd)\.?$/i, "").replace(/ (Streaming Services|Technologies|Communications|Computer Systems Company Limited)$/i, "").slice(0, 26);

  function drawMap() {
    if (!window.TMMap || !S.mapReady) return;
    TMMap.setHome(S.home);
    const h = homeLL();
    if (S.mode === "traffic") {
      const tr = S.traffic; if (!tr) return;
      const by = {}; for (const c of tr.countries) by[c.cc] = c.up + c.down;
      const pts = tr.points.filter(p => p.lat != null);
      const max = d3.max(pts, p => p.up + p.down) || 1;
      const r = d3.scaleSqrt().domain([0, max]).range([2, 10]);
      TMMap.setLayer({
        shade: { by, from: "#173d8f", to: "#19c6e6", cls: "tr" },
        points: pts.map(p => ({ lon: p.lon, lat: p.lat, r: r(p.up + p.down), cls: "dst", key: p.lat + "," + p.lon, color: "cyan",
          tip: `${flag(p.cc)}<b>${esc(place(p))}</b><br><span class="muted">${esc(p.orgs.join(", "))}</span><br>
                <span class="cyan">↓ ${bytes(p.down)}</span> · <span class="magenta">↑ ${bytes(p.up)}</span> · ${p.remotes} host${p.remotes > 1 ? "s" : ""}` })),
        arcs: h ? pts.slice(0, 90).map(p => ({ from: h, to: [p.lon, p.lat], w: Math.sqrt((p.up + p.down) / max), cls: "tr" })) : [],
        labels: pts.slice(0, 6).map(p => ({ lon: p.lon, lat: p.lat, key: p.lat + "," + p.lon, text: shortOrg(p.orgs[0]) || p.city || "", sub: `${p.city || p.country || ""} · ${bytes(p.up + p.down)}` })),
      });
    } else {
      const st = S.stats; if (!st) return;
      const by = Object.fromEntries((st.countries || []).map(c => [c.cc, c.n]));
      for (const p of st.points || []) if (p.cc && !(p.cc in by)) by[p.cc] = p.n;
      const pts = (st.points || []).filter(p => p.lat != null);
      const max = d3.max(pts, p => p.n) || 1;
      const r = d3.scaleSqrt().domain([1, max]).range([2.2, 9]);
      TMMap.setLayer({
        shade: { by, from: "#3b1a6e", to: "#e3134d", cls: "" },
        points: pts.map(p => ({ lon: p.lon, lat: p.lat, r: r(p.n), cls: "src", key: p.ip, ip: p.ip, color: "red",
          tip: `<b class="red" style="font-family:var(--mono)">${esc(p.ip)}</b><br>${flag(p.cc)}${esc(place(p))}<br><span class="muted">${esc(p.org || "")}</span><br>${fmt(p.n)} block${p.n > 1 ? "s" : ""} · ${ago(p.last)}` })),
        arcs: h ? pts.slice(0, 80).map(p => ({ from: [p.lon, p.lat], to: h, w: Math.sqrt(p.n / max), cls: "atk" })) : [],
        labels: pts.slice(0, 5).map(p => ({ lon: p.lon, lat: p.lat, key: p.ip, text: p.ip, sub: `${p.country || ""} · ${fmt(p.n)} blocks` })),
      });
    }
  }

  function tip(ev, html, color) {
    const t = $("#tooltip"), box = $("#map-wrap").getBoundingClientRect();
    t.innerHTML = html; t.hidden = false; t.style.borderColor = color === "cyan" ? "var(--cyan)" : "var(--red)";
    let x = ev.clientX - box.left + 14, y = ev.clientY - box.top + 14;
    if (x + t.offsetWidth > box.width - 8) x -= t.offsetWidth + 28;
    if (y + t.offsetHeight > box.height - 8) y -= t.offsetHeight + 28;
    t.style.left = x + "px"; t.style.top = y + "px";
  }


  /* ---------------------------------------------------------------- count-up + sparklines */
  function countTo(el, value, format) {
    const from = el._v ?? 0; el._v = value;
    if (from === value) { el.textContent = format(value); return; }
    d3.select(el).interrupt().transition().duration(900).ease(d3.easeCubicOut)
      .tween("text", () => { const i = d3.interpolateNumber(from, value); return t => { el.textContent = format(i(t)); }; });
  }
  function spark(id, values, color) {
    const el = d3.select(id), node = el.node(); if (!node) return;
    const box = node.getBoundingClientRect(), w = box.width, h = box.height;
    el.selectAll("*").remove(); if (!w || values.length < 2) return;
    el.attr("viewBox", `0 0 ${w} ${h}`);
    const x = d3.scaleLinear().domain([0, values.length - 1]).range([0, w]);
    const y = d3.scaleLinear().domain([0, d3.max(values) || 1]).range([h - 2, 2]);
    const gid = id.slice(1) + "-g";
    const g = el.append("defs").append("linearGradient").attr("id", gid).attr("x1", 0).attr("x2", 0).attr("y1", 0).attr("y2", 1);
    g.append("stop").attr("offset", "0%").attr("stop-color", color).attr("stop-opacity", .35);
    g.append("stop").attr("offset", "100%").attr("stop-color", color).attr("stop-opacity", 0);
    el.append("path").attr("class", "a").attr("fill", `url(#${gid})`).attr("d", d3.area().x((d, i) => x(i)).y0(h).y1(d => y(d)).curve(d3.curveMonotoneX)(values));
    el.append("path").attr("class", "l").attr("stroke", color).attr("d", d3.line().x((d, i) => x(i)).y(d => y(d)).curve(d3.curveMonotoneX)(values));
  }
  S.rateHist = [];
  setInterval(() => { S.rateHist.push(liveBps()); if (S.rateHist.length > 90) S.rateHist.shift(); spark("#sp-rate", S.rateHist, "#2bff88"); }, 2000);

  /* ---------------------------------------------------------------- ticker */
  const TK = { items: [], x: 0, queue: [], last: 0 };
  function tickerPush(f) {
    TK.queue.push(`<span class="tk"><span class="sv">${esc(f.service || (f.proto === 17 ? "UDP " : "TCP ") + f.rport)}</span><b>${esc(devName(f.lan, f.name))}</b> → ${flag(f.cc)}${esc(shortOrg(f.org) || f.remote)} <span class="by">${bytes(f.up + f.down)}</span></span>`);
    if (TK.queue.length > 30) TK.queue.splice(0, TK.queue.length - 30);
  }
  function tickerPushAttack(e) {
    TK.queue.push(`<span class="tk atk"><span class="sv">BLOCK ${esc(e.dpt ?? "")}</span>${flag(e.cc)}<b>${esc(e.src)}</b> ${esc(e.country || "")}</span>`);
  }
  (function tickerLoop(now) {
    const track = $("#ticker"), win = track?.parentElement;
    if (track && !document.hidden) {
      const dt = Math.min(0.1, (now - (TK.lastT || now)) / 1000);
      // keep the strip filled: add queued items when the tail is on screen
      const tailRight = TK.x + track.scrollWidth;
      if (TK.queue.length && tailRight < win.clientWidth + 40) {
        track.insertAdjacentHTML("beforeend", TK.queue.shift());
      }
      if (track.scrollWidth > 0) TK.x -= dt * 55;
      // drop items that scrolled out on the left
      const first = track.firstElementChild;
      if (first && TK.x + first.offsetWidth < 0) { TK.x += first.offsetWidth; first.remove(); }
      if (!track.firstElementChild) TK.x = win.clientWidth;
      track.style.transform = `translateX(${TK.x}px)`;
    }
    TK.lastT = now;
    requestAnimationFrame(tickerLoop);
  })(performance.now());

  /* ---------------------------------------------------------------- overlays / mode */
  function renderOverlay() {
    const ov = $("#ov"), th = $("#threat"), lg = $("#legend");
    if (S.mode === "traffic") {
      const t = S.traffic?.totals || {};
      ov.innerHTML = `<div><b class="cyan">${fmt((S.traffic?.points || []).length)}</b> locations on the map</div>
        <div><b class="cyan">${bytes(t.down)}</b> down · <b class="magenta">${bytes(t.up)}</b> up</div>
        <div><b class="amber">${fmt(t.devices || 0)}</b> devices · <b class="red">${fmt(t.remotes || 0)}</b> hosts</div>`;
      th.className = "map-overlay tr threat TRAFFIC";
      $("#threat-label").textContent = "LIVE THROUGHPUT";
      $("#threat-val").textContent = bps(liveBps());
      $("#threat-sub").textContent = S.lan ? `${devName(S.lan, S.traffic?.lan_name)} only` : "all devices · last minute";
      lg.innerHTML = `<span><i class="lg home"></i>Home</span><span><i class="lg" style="background:var(--cyan);box-shadow:0 0 6px var(--cyan)"></i>Where your traffic goes</span><span><i class="lg blocked"></i>Blocked attack</span>`;
      $("#map-title").textContent = "Network traffic";
    } else {
      const k = S.stats?.kpi || {};
      ov.innerHTML = `<div><b class="red">${fmt((S.stats?.points || []).length)}</b> IPs on the map</div>
        <div><b class="red">${fmt(k.blocked_1h || 0)}</b> blocks · 1 h</div><div><b class="red">${fmt(k.blocked_24h || 0)}</b> blocks · 24 h</div>`;
      th.className = "map-overlay tr threat " + (k.level || "QUIET");
      $("#threat-label").textContent = "THREAT LEVEL";
      $("#threat-val").textContent = k.level || "—";
      $("#threat-sub").textContent = k.baseline_per_hour ? `${k.ratio}× the 7-day hourly average` : "no inbound blocks yet";
      lg.innerHTML = `<span><i class="lg home"></i>Home</span><span><i class="lg blocked"></i>Blocked inbound</span><span><i class="lg out"></i>Blocked outbound (LAN)</span>`;
      $("#map-title").textContent = "Attacks on home";
    }
    const chip = $("#filter-chip");
    if (S.lan) { chip.hidden = false; chip.innerHTML = `Focus: <b>${esc(devName(S.lan, S.traffic?.lan_name))}</b> ✕`; }
    else chip.hidden = true;
  }
  function liveBps() {
    const cutoff = Date.now() - 60000;
    S.flowRate = S.flowRate.filter(x => x.t > cutoff);
    const local = S.flowRate.reduce((a, x) => a + x.b, 0) * 8 / 60;
    return Math.max(local, S.traffic?.live_bps || 0);
  }

  /* ---------------------------------------------------------------- timeline */
  function renderTimeline() {
    const el = d3.select("#timeline"); el.selectAll("*").remove();
    const box = $("#timeline").getBoundingClientRect(); const w = box.width, h = box.height; if (!w) return;
    el.attr("viewBox", `0 0 ${w} ${h}`);
    const defs = el.append("defs");
    const grad = (id, c) => { const g = defs.append("linearGradient").attr("id", id).attr("x1", 0).attr("x2", 0).attr("y1", 0).attr("y2", 1); g.append("stop").attr("offset", "0%").attr("stop-color", c).attr("stop-opacity", .45); g.append("stop").attr("offset", "100%").attr("stop-color", c).attr("stop-opacity", 0); };
    grad("tlGrad", "#ff2d55"); grad("tlGradD", "#22e3ff"); grad("tlGradU", "#ff3ea5");
    const src = S.mode === "traffic" ? S.traffic : S.stats; if (!src) return;
    const end = src.now, start = end - src.window_s, b = src.bucket;
    const x = d3.scaleTime().domain([new Date(start * 1000), new Date(end * 1000)]).range([70, w - 6]);
    let series;
    if (S.mode === "traffic") {
      const m = new Map(src.timeline.map(d => [d.t, d]));
      const data = []; for (let t = Math.floor(start / b) * b; t <= end; t += b) { const d = m.get(t); data.push({ t, dn: d ? d.down * 8 / b : 0, up: d ? d.up * 8 / b : 0 }); }
      series = [["dn", data.map(d => ({ t: d.t, v: d.dn }))], ["up", data.map(d => ({ t: d.t, v: d.up }))]];
    } else {
      const m = new Map(src.timeline.map(d => [d.t, d.n]));
      const data = []; for (let t = Math.floor(start / b) * b; t <= end; t += b) data.push({ t, v: m.get(t) || 0 });
      series = [["", data]];
    }
    const y = d3.scaleLinear().domain([0, d3.max(series.flatMap(s => s[1]), d => d.v) || 1]).nice(3).range([h - 16, 4]);
    for (const [cls, data] of series) {
      const X = d => x(new Date(d.t * 1000));
      el.append("path").datum(data).attr("class", "tl-area " + cls).attr("d", d3.area().x(X).y0(h - 16).y1(d => y(d.v)).curve(d3.curveMonotoneX));
      el.append("path").datum(data).attr("class", "tl-line " + cls).attr("d", d3.line().x(X).y(d => y(d.v)).curve(d3.curveMonotoneX));
    }
    el.append("g").attr("class", "tl-axis").attr("transform", `translate(0,${h - 16})`).call(d3.axisBottom(x).ticks(w / 110).tickSizeOuter(0));
    el.append("g").attr("class", "tl-axis").attr("transform", "translate(70,0)")
      .call(d3.axisLeft(y).ticks(3).tickFormat(S.mode === "traffic" ? bps : d3.format("~s")).tickSize(-w + 76))
      .call(g => g.select(".domain").remove()).call(g => g.selectAll("line").attr("stroke-opacity", .25));
  }

  /* ---------------------------------------------------------------- traffic panels */
  function dualBars(el, rows, label, opts = {}) {
    const max = d3.max(rows, r => r.up + r.down) || 1;
    el.innerHTML = rows.length ? rows.map((r, i) => `
      <div class="row${opts.click ? " click" : ""}${opts.sel && opts.sel(r) ? " sel" : ""}" data-i="${i}">
        <div class="lbl">${label(r)}</div>
        <div class="bar" title="↓ ${bytes(r.down)} · ↑ ${bytes(r.up)}"><i class="dn" style="width:${(100 * r.down / max).toFixed(1)}%"></i><i class="upb" style="width:${(100 * r.up / max).toFixed(1)}%"></i></div>
        <div class="n">${bytes(r.up + r.down)}</div></div>`).join("") : `<div class="muted">${opts.empty || "No traffic in this window yet."}</div>`;
  }

  function renderTraffic(tr) {
    S.traffic = tr;
    const t = tr.totals;
    countTo($("#k-down"), t.down, bytes); countTo($("#k-up"), t.up, bytes);
    spark("#sp-down", tr.timeline.map(d => d.down), "#22e3ff"); spark("#sp-up", tr.timeline.map(d => d.up), "#ff3ea5");
    $("#k-down-s").textContent = $("#k-up-s").textContent = WIN_LABEL[tr.window] + (S.lan ? " · focused device" : "");
    countTo($("#k-dev"), t.devices, v => fmt(Math.round(v))); countTo($("#k-rem"), t.remotes, v => fmt(Math.round(v)));
    $("#k-rem-s").textContent = `${fmt(t.flows)} flows`;
    $("#k-rate").textContent = bps(liveBps());
    $("#traffic-window").textContent = WIN_LABEL[tr.window]; $("#hosts-window").textContent = WIN_LABEL[tr.window];

    // devices always shows all devices (fetch without filter) so you can switch focus
    const devs = S.allDevices || tr.devices;
    dualBars($("#devices"), devs.slice(0, 14), d => `<span class="dname">${esc(devName(d.lan, d.name))}</span>${d.name ? `<span class="ip">${esc(d.lan)}</span>` : ""}<span class="ed" data-ip="${esc(d.lan)}" title="Name this device">✎</span>`,
      { click: true, sel: d => d.lan === S.lan });
    $("#devices").querySelectorAll(".row").forEach((row, i) => {
      row.onclick = ev => {
        const d = devs[i];
        if (ev.target.classList.contains("ed")) { editName(row, d); return; }
        if (ev.target.tagName === "INPUT") return;
        setFocus(S.lan === d.lan ? null : d.lan);
      };
    });
    dualBars($("#orgs"), tr.orgs.slice(0, 12), o => `${o.cc ? flag(o.cc) : `<span class="flag" title="${o.ncc} countries">🌐</span>`}${esc(o.org)} <small class="muted">${o.remotes} host${o.remotes > 1 ? "s" : ""}</small>`);
    const fe = $("#flowfeed");
    if (!S.flowFeedInit && tr.recent_flows?.length) {
      fe.innerHTML = ""; tr.recent_flows.forEach(f => { const it = flowItem(f); it.classList.remove("new"); fe.appendChild(it); });
      S.flowFeedInit = true;
    }
    dualBars($("#tcountries"), tr.countries.slice(0, 12), c => `${flag(c.cc)}${esc(c.country || c.cc)} <small class="muted">${c.remotes}</small>`);
    dualBars($("#services"), tr.services.slice(0, 10), s => `<b style="font-family:var(--mono)">${s.proto === 1 ? "ICMP" : esc(s.rport) + "/" + esc(s.pname.toLowerCase())}</b> <small class="muted">${esc(s.service || "")} · ${s.devices} device${s.devices > 1 ? "s" : ""}</small>`);

    $("#host-table tbody").innerHTML = tr.remotes.map(r => `
      <tr><td class="ipc" style="color:var(--cyan)">${esc(r.ip)}</td>
      <td class="org" title="${esc(r.org || "")}">${esc(r.org || "—")}</td>
      <td>${flag(r.cc)}${esc([r.city, r.country].filter(Boolean).join(", ") || "Unknown")}</td>
      <td>${r.lans.map(l => `<span class="dev-chip">${esc(devName(l.ip, l.name))}</span>`).join("")}</td>
      <td>${r.ports.slice(0, 4).map(p => `<span class="port-chip">${esc(p)}</span>`).join("")}</td>
      <td class="num cyan">${bytes(r.down)}</td><td class="num magenta">${bytes(r.up)}</td>
      <td><a class="chk" href="https://www.abuseipdb.com/check/${encodeURIComponent(r.ip)}" target="_blank" rel="noopener">AbuseIPDB ↗</a><a class="chk" href="https://ipinfo.io/${encodeURIComponent(r.ip)}" target="_blank" rel="noopener">ipinfo ↗</a></td></tr>`).join("")
      || `<tr><td colspan="8" class="muted">No flows yet. Turn on NetFlow on the Peplink (see README).</td></tr>`;
  }

  function editName(row, d) {
    const lbl = row.querySelector(".lbl");
    lbl.innerHTML = `<input value="${esc(d.name || "")}" placeholder="${esc(d.lan)}" maxlength="60">`;
    const inp = lbl.querySelector("input"); inp.focus(); inp.select();
    const original = inp.value;
    const save = async () => {
      if (inp.dataset.done) return; inp.dataset.done = 1;
      if (inp.value.trim() === original.trim()) { loadAll(); return; }  // unchanged: don't pin a derived name
      const headers = { "Content-Type": "application/json" };
      if (CFG.csrf) headers[CFG.csrfHeader || "X-CSRF-TOKEN"] = CFG.csrf;
      const r = await fetch(`${CFG.base}/api/name`, { method: "POST", headers, body: JSON.stringify({ ip: d.lan, name: inp.value }) });
      if (!r.ok) setOffline(r.status === 503 ? "Home is offline, so the name could not be saved. Try again when it reconnects." : `Saving the name failed (${r.status}).`);
      loadAll();
    };
    inp.onkeydown = e => { if (e.key === "Enter") save(); if (e.key === "Escape") { inp.dataset.done = 1; loadAll(); } };
    inp.onblur = save;
  }

  function setFocus(lan) {
    S.lan = lan; S.flowFeedInit = false;
    loadAll();
  }

  function flowItem(f) {
    const div = document.createElement("div");
    div.className = "it new";
    div.innerHTML = `<time>${hhmmss(f.ts)}</time><span class="pill flow">${esc(f.service || (f.proto === 17 ? "UDP " : "TCP ") + f.rport)}</span>
      <span class="d" title="${esc(f.lan)} → ${esc(f.remote)}"><b>${esc(devName(f.lan, f.name))}</b> → ${flag(f.cc)}${esc(f.org || f.remote)} <span class="muted">↓${bytes(f.down)} ↑${bytes(f.up)}</span></span>`;
    return div;
  }

  /* ---------------------------------------------------------------- attack panels */
  async function showIp(ip) {
    const card = $("#infocard");
    card.hidden = false; card.innerHTML = `<div class="muted">Loading ${esc(ip)}…</div>`;
    try {
      const d = (await getJSON(`/api/ip/${encodeURIComponent(ip)}`)).data;
      const g = d.geo || {};
      const ports = d3.rollups(d.events, v => v.length, e => e.dpt).sort((a, b) => b[1] - a[1]).slice(0, 6);
      card.innerHTML = `
        <div class="ic-h">${flag(g.cc)}<span>${esc([g.city, g.region, g.country].filter(Boolean).join(", ") || "Unknown")}</span><span class="ic-x" title="Close">✕</span></div>
        <div class="ic-ip">${esc(ip)}</div>
        <div class="muted">${esc(g.org || "")}${g.asn ? " · AS" + esc(g.asn) : ""}</div>
        <div style="margin-top:4px">${fmt(d.total ?? d.events.length)} block(s) in 7 days · top ports ${ports.map(([p, n]) => `<span class="port-chip">${esc(p ?? "—")}×${n}</span>`).join("")}</div>
        <ul>${d.events.slice(0, 12).map(e => `<li>${hhmmss(e.ts)} ${esc(e.proto || "")} → ${esc(e.dpt ?? "")} ${esc(e.service || "")}</li>`).join("")}</ul>
        <a href="https://www.abuseipdb.com/check/${encodeURIComponent(ip)}" target="_blank" rel="noopener">Check on AbuseIPDB ↗</a> ·
        <a href="https://www.shodan.io/host/${encodeURIComponent(ip)}" target="_blank" rel="noopener">Shodan ↗</a>`;
      $(".ic-x", card).onclick = () => card.hidden = true;
    } catch { card.innerHTML = `<div class="muted">Could not load ${esc(ip)}</div>`; }
  }

  function renderBars(el, rows, label, max, empty) {
    el.innerHTML = rows.length ? rows.map(r => `
      <div class="row"><div class="lbl">${label(r)}</div>
      <div class="bar"><i style="width:${(100 * r.n / max).toFixed(1)}%"></i></div>
      <div class="n">${fmt(r.n)}</div></div>`).join("") : `<div class="muted">${empty || "Nothing blocked in this window."}</div>`;
  }

  function feedItem(e, isNew) {
    const dir = e.dir === "out" ? "out" : e.action === "Allowed" ? "ok" : "in";
    const label = e.dir === "out" ? "OUT" : e.action === "Allowed" ? "ALLOW" : "BLOCK";
    const port = e.dpt != null ? `${e.proto || ""} ${e.dpt}${e.service ? " (" + e.service + ")" : ""}` : (e.proto || "");
    const div = document.createElement("div");
    div.className = "it" + (isNew ? " new" : "");
    div.innerHTML = `<time>${hhmmss(e.ts)}</time><span class="pill ${dir}">${label}</span>
      <span class="d" title="${esc(e.src)} → ${esc(e.dst)}">${esc(port)} · ${e.dir === "in" ? flag(e.cc) + esc(e.country || "") + ` <span class="muted">${esc(e.src)}</span>` : `${esc(e.src)} → <b>${esc(e.dst)}</b>`}</span>`;
    return div;
  }

  function renderStats(st) {
    S.stats = st;
    if (st.home) S.home = st.home;
    $("#demo-badge").hidden = !st.demo;
    const k = st.kpi;
    $("#k-1h").textContent = fmt(k.blocked_1h); $("#k-ips").textContent = fmt(k.ips_1h);
    $("#k-24h").textContent = fmt(k.blocked_24h); $("#k-out").textContent = fmt(k.outbound_denied_24h);
    $("#detail-window").textContent = WIN_LABEL[st.window];
    const note = $("#cgnat-note");
    const cgnat = ip => { const m = /^100\.(\d+)\./.exec(ip || ""); return !!m && +m[1] >= 64 && +m[1] <= 127; };
    const behindCgnat = (st.peplink?.wan || []).some(w => w.led === "green" && cgnat(w.ip)) || st.home?.source === "public IP lookup";
    if (!k.blocked_24h && behindCgnat) {
      note.hidden = false;
      note.innerHTML = `<b>No inbound attacks are reaching the router.</b> Your ISP uses carrier-grade NAT (the Peplink's WAN address is not public), so internet scans stop at the ISP's equipment. Anything blocked by your own outbound deny rules still shows up here.`;
    } else note.hidden = true;
    renderBars($("#countries"), st.countries.slice(0, 10), c => `${flag(c.cc)}${esc(c.country || c.cc)} <small>${c.ips} IP${c.ips > 1 ? "s" : ""}</small>`, d3.max(st.countries, c => c.n) || 1);
    renderBars($("#ports"), st.ports.slice(0, 10), p => `<b style="font-family:var(--mono)">${esc(p.dpt)}</b>${p.proto === "UDP" ? "/udp" : ""} <small>${esc(p.service || "")}</small>`, d3.max(st.ports, p => p.n) || 1);
    if (!S.feedInit) {
      const f = $("#feed"); f.innerHTML = "";
      st.recent.slice(0, 40).forEach(e => f.appendChild(feedItem(e, false)));
      if (!st.recent.length) f.innerHTML = `<div class="muted">No firewall events yet.</div>`;
      S.feedInit = true;
    }
    $("#ip-table tbody").innerHTML = st.ips.map(i => `
      <tr><td class="ipc" data-ip="${esc(i.ip)}">${esc(i.ip)}</td>
      <td>${flag(i.cc)}${esc([i.city, i.country].filter(Boolean).join(", ") || "Unknown")}</td>
      <td class="org" title="${esc(i.org || "")}">${esc(i.org || "—")}${i.asn ? ` <span class="muted">AS${esc(i.asn)}</span>` : ""}</td>
      <td>${i.port_list.slice(0, 5).map(p => `<span class="port-chip">${esc(p)}</span>`).join("")}${i.ports > 5 ? `<span class="muted">+${i.ports - 5}</span>` : ""}</td>
      <td class="num red">${fmt(i.n)}</td><td class="muted">${ago(i.last)}</td>
      <td><a class="chk" href="https://www.abuseipdb.com/check/${encodeURIComponent(i.ip)}" target="_blank" rel="noopener">AbuseIPDB ↗</a><a class="chk" href="https://www.shodan.io/host/${encodeURIComponent(i.ip)}" target="_blank" rel="noopener">Shodan ↗</a></td></tr>`).join("")
      || `<tr><td colspan="7" class="muted">No inbound blocks in this window.</td></tr>`;
    $("#events").innerHTML = st.events.map(e => `<div><time>${new Date(e.ts * 1000).toLocaleString()}</time><span>${esc(e.msg)}</span></div>`).join("")
      || `<div class="muted" style="display:block">No router events yet.</div>`;
    renderPeplink(st.peplink);
  }

  /* ---------------------------------------------------------------- loading */
  // Fetch a dashboard API path. On the website an answer served from cache (home offline)
  // carries X-Threatmap-Stale with the time it was taken; a 503 means nothing is cached yet.
  async function getJSON(path) {
    const r = await fetch(CFG.base + path, { cache: "no-store" });
    if (r.status === 503) return { data: null, offline: true };
    if (!r.ok) throw new Error(`${path}: ${r.status}`);
    const staleAt = +r.headers.get("X-Threatmap-Stale") || 0;
    return { data: await r.json(), stale: staleAt || 0 };
  }
  function setOffline(msg) {
    const b = $("#offline-banner"); if (!b) return;
    b.hidden = !msg; if (msg) b.textContent = "⚠ " + msg;
  }

  async function loadAll() {
    try {
      const q = `window=${S.window}`;
      const [stR, trR, allR] = await Promise.all([
        getJSON(`/api/stats?${q}`),
        getJSON(`/api/traffic?${q}${S.lan ? "&lan=" + encodeURIComponent(S.lan) : ""}`),
        S.lan ? getJSON(`/api/traffic?${q}`) : Promise.resolve({ data: null }),
      ]);
      const stale = stR.stale || trR.stale;
      setOffline(stale ? `Home is offline. Showing data from ${ago(stale)}.` : null);
      const st = stR.data, tr = trR.data, all = allR.data;
      if (!st || !tr) { setOffline("Home is offline and there is no recent data to show yet. It reconnects on its own."); return; }
      S.allDevices = all ? all.devices : null;
      renderStats(st);
      renderTraffic(tr);
      renderOverlay();
      drawMap();
      renderTimeline();
      tick();
    } catch (e) { console.warn("load failed", e); }
  }

  /* ---------------------------------------------------------------- peplink api */
  function renderPeplink(p) {
    const api = $("#st-api"), t = $("#st-api-t");
    if (!p || !p.enabled) { api.className = "dot"; t.textContent = "not set"; $("#net-off").hidden = false; $("#net-on").hidden = true; return; }
    api.className = "dot " + (p.ok ? "ok" : p.ok === false ? "bad" : "warn");
    t.textContent = p.ok ? "connected" : p.ok === false ? "error" : "starting";
    if (!p.ok && !p.wan?.length) { $("#net-off").hidden = false; $("#net-on").hidden = true; $("#net-err").textContent = p.error ? "Last error: " + p.error : ""; return; }
    $("#net-off").hidden = true; $("#net-on").hidden = false;
    $("#net-updated").textContent = p.updated ? "updated " + ago(p.updated) : "";
    $("#wans").innerHTML = p.wan.map(w => {
      const c = w.led === "green" ? "ok" : (w.led === "yellow" || w.led === "flash") ? "warn" : w.enable ? "bad" : "";
      return `<div class="wan"><div class="nm"><span class="dot ${c}"></span>${esc(w.name || "WAN " + w.id)}<span class="muted" style="margin-left:auto">${esc(w.type || "")}</span></div>
        <div class="meta">${[w.status, w.ip].filter(Boolean).map(esc).join(" · ")}</div>
        <div class="meta">${[w.uptime != null ? "up " + d3.format(".1f")(w.uptime / 3600) + " h" : "", w.priority != null ? "priority " + esc(w.priority) : ""].filter(Boolean).join(" · ") || "&nbsp;"}</div></div>`;
    }).join("");
    const cl = p.clients || [];
    $("#cl-count").textContent = `${cl.length} active`;
    $("#client-table tbody").innerHTML = cl.slice(0, 60).map(c => `<tr><td>${esc(c.name || c.mac || "—")}</td><td style="font-family:var(--mono)">${esc(c.ip || "")}</td><td class="muted">${esc(c.type || "")}${c.essid ? " · " + esc(c.essid) : ""}</td><td class="num cyan">${kb(c.down_kbps)}</td><td class="num magenta">${kb(c.up_kbps)}</td></tr>`).join("");
  }

  function pushThroughput(p) {
    if (!p?.throughput) return;
    S.throughput.push({ t: Date.now(), d: p.throughput.down_kbps, u: p.throughput.up_kbps });
    if (S.throughput.length > 240) S.throughput.shift();
    $("#tp-now").textContent = `↓ ${kb(p.throughput.down_kbps)} · ↑ ${kb(p.throughput.up_kbps)}`;
    const el = d3.select("#tp-chart"); el.selectAll("*").remove();
    const box = $("#tp-chart").getBoundingClientRect(); if (!box.width) return;
    const w = box.width, h = box.height, data = S.throughput;
    el.attr("viewBox", `0 0 ${w} ${h}`);
    const x = d3.scaleTime().domain(d3.extent(data, d => d.t)).range([66, w - 8]);
    const y = d3.scaleLinear().domain([0, d3.max(data, d => Math.max(d.d, d.u)) || 1]).nice().range([h - 18, 6]);
    el.append("g").attr("class", "tl-axis").attr("transform", `translate(0,${h - 18})`).call(d3.axisBottom(x).ticks(4).tickSizeOuter(0));
    el.append("g").attr("class", "tl-axis").attr("transform", "translate(66,0)").call(d3.axisLeft(y).ticks(4).tickFormat(v => bps(v * 1000)).tickSize(-w + 74)).call(g => g.select(".domain").remove()).call(g => g.selectAll("line").attr("stroke-opacity", .2));
    el.append("path").datum(data).attr("class", "tp-down").attr("d", d3.line().x(d => x(d.t)).y(d => y(d.d)).curve(d3.curveMonotoneX));
    el.append("path").datum(data).attr("class", "tp-up").attr("d", d3.line().x(d => x(d.t)).y(d => y(d.u)).curve(d3.curveMonotoneX));
  }

  /* ---------------------------------------------------------------- websocket */
  function onMessage(msg) {
    if (msg.type !== "agent" && S.wasOffline !== false) {
      // Live data is arriving, so home is connected (on the website, status events only come when it's quiet).
      if (CFG.sse) { $("#st-ws").className = "dot ok"; $("#st-ws-t").textContent = "home connected"; }
      if (S.wasOffline) { setOffline(null); loadAll(); }
      S.wasOffline = false;
    }
    if (msg.type === "fw") onFw(msg.e);
    else if (msg.type === "flow") onFlow(msg.f);
    else if (msg.type === "event") onEvent(msg.e);
    else if (msg.type === "peplink") { renderPeplink(msg.p); pushThroughput(msg.p); }
    else if (msg.type === "agent") {
      $("#st-ws").className = "dot " + (msg.online ? "ok" : "bad");
      $("#st-ws-t").textContent = msg.online ? "home connected" : "home offline";
      if (!msg.online) setOffline(msg.last ? `Home is offline (last seen ${ago(msg.last)}). Showing the most recent data.` : "Home has not connected yet.");
      else if (S.wasOffline) { setOffline(null); loadAll(); }
      S.wasOffline = !msg.online;
    }
  }

  function connect() {
    if (CFG.sse) {
      const es = new EventSource(`${CFG.base}/events`);
      es.onopen = () => { $("#st-ws").className = "dot ok"; $("#st-ws-t").textContent = "live"; };
      es.onerror = () => { $("#st-ws").className = "dot warn"; $("#st-ws-t").textContent = "reconnecting"; };
      es.onmessage = m => { try { onMessage(JSON.parse(m.data)); } catch (e) { console.warn(e); } };
      return;
    }
    const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
    ws.onopen = () => { $("#st-ws").className = "dot ok"; $("#st-ws-t").textContent = "live"; };
    ws.onclose = () => { $("#st-ws").className = "dot bad"; $("#st-ws-t").textContent = "reconnecting"; setTimeout(connect, 3000); };
    ws.onmessage = m => onMessage(JSON.parse(m.data));
  }

  function onFlow(f) {
    S.lastFlowTs = f.ts;
    S.flowRate.push({ t: Date.now(), b: f.up + f.down });
    if (S.lan && f.lan !== S.lan) return;
    if (S.mode === "traffic" && S.home && f.lat != null) TMMap.live("flow", homeLL(), [f.lon, f.lat]);
    tickerPush(f);
    const fe = $("#flowfeed");
    if (fe.firstElementChild?.classList.contains("muted")) fe.innerHTML = "";
    fe.insertBefore(flowItem(f), fe.firstChild);
    while (fe.children.length > 60) fe.lastChild.remove();
  }
  setInterval(() => { if (S.mode === "traffic") { const v = bps(liveBps()); $("#threat-val").textContent = v; $("#k-rate").textContent = v; } }, 2000);

  function onFw(e) {
    if (S.home) {
      if (e.dir === "in" && e.lat != null) TMMap.live("in", [e.lon, e.lat], homeLL());
      else if (e.dir === "out" && e.dst_lat != null) TMMap.live("out", homeLL(), [e.dst_lon, e.dst_lat]);
    }
    if (e.dir === "in") tickerPushAttack(e);
    const f = $("#feed");
    if (f.firstElementChild?.classList.contains("muted")) f.innerHTML = "";
    f.insertBefore(feedItem(e, true), f.firstChild);
    while (f.children.length > 80) f.lastChild.remove();
  }
  function onEvent(e) {
    const el = $("#events");
    if (el.firstElementChild?.classList.contains("muted")) el.innerHTML = "";
    const d = document.createElement("div");
    d.innerHTML = `<time>${new Date(e.ts * 1000).toLocaleString()}</time><span>${esc(e.msg)}</span>`;
    el.insertBefore(d, el.firstChild);
  }

  /* ---------------------------------------------------------------- controls */
  function segInit(sel, key, attr, onChange) {
    document.querySelectorAll(`${sel} button`).forEach(b => {
      b.classList.toggle("on", b.dataset[attr] === S[key]);
      b.onclick = () => {
        S[key] = b.dataset[attr]; store.set("tm." + key, S[key]);
        document.querySelectorAll(`${sel} button`).forEach(x => x.classList.toggle("on", x === b));
        onChange();
      };
    });
  }
  segInit("#window-seg", "window", "w", loadAll);
  segInit("#mode-seg", "mode", "m", () => { $("#infocard").hidden = true; renderOverlay(); drawMap(); renderTimeline(); });
  $("#filter-chip").onclick = () => setFocus(null);
  const setHint = () => { $("#map-hint").textContent = TMMap.view === "globe" ? "drag to spin · scroll to zoom · click a dot to fly there" : "scroll to zoom · drag to pan · click a dot to fly there"; };
  document.querySelectorAll("#view-seg button").forEach(b => {
    b.classList.toggle("on", b.dataset.v === TMMap.view);
    b.onclick = () => {
      document.querySelectorAll("#view-seg button").forEach(x => x.classList.toggle("on", x === b));
      TMMap.setView(b.dataset.v); drawMap(); setHint();
    };
  });
  setHint();
  $("#z-in").onclick = () => TMMap.zoomBy(1.6);
  $("#z-out").onclick = () => TMMap.zoomBy(1 / 1.6);
  $("#z-reset").onclick = () => TMMap.reset();
  $("#btn-fs").onclick = () => { const c = $("#map"); document.fullscreenElement ? document.exitFullscreen() : c.requestFullscreen?.(); };
  $("#ip-table").addEventListener("click", ev => { const td = ev.target.closest(".ipc"); if (td) { if (S.mode !== "attacks") $("#mode-seg button[data-m=attacks]").click(); showIp(td.dataset.ip); $("#map").scrollIntoView({ behavior: "smooth" }); } });
  const navs = [...document.querySelectorAll("[data-nav]")];
  const sections = ["map", "traffic", "hosts", "attacks", "network", "routerlog"].map(id => document.getElementById(id));
  function syncNav() {
    const line = innerHeight * 0.4; let cur = sections[0];
    for (const s of sections) if (s.getBoundingClientRect().top <= line) cur = s;
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) cur = sections[sections.length - 1];
    navs.forEach(a => a.classList.toggle("active", a.getAttribute("href") === "#" + cur.id));
  }
  addEventListener("scroll", () => requestAnimationFrame(syncNav), { passive: true });
  addEventListener("resize", syncNav);

  /* ---------------------------------------------------------------- boot */
  $("#flowfeed").innerHTML = `<div class="muted">Waiting for flow records…</div>`;
  tick();
  initMap().then(() => { S.mapReady = true; }).then(loadAll).then(() => { connect(); syncNav(); });
  setInterval(loadAll, 15000);
})();
