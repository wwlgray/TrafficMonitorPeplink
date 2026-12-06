/* ThreatMap settings page: router choice, feature switches, data sources. */
(() => {
  const BASE = (window.TM && window.TM.base) || "";
  const $ = s => document.querySelector(s);
  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const CAP_WHY = { inbound: "this router does not report incoming connections", blocking: "the monitor cannot create firewall rules on this router",
    block_help: "there are no step-by-step instructions for this router yet", flows_api: "this router has no connection-records API, so NetFlow and syslog are used" };
  let D = null;
  // What to enter on the router itself. {host} and {port} are this monitor's address and UDP port.
  const ON_ROUTER = {
    peplink: [
      ["System → Event Log → Remote Syslog", "Enable; Remote Syslog Host", "{host}, port {port}"],
      ["https://<router>/cgi-bin/MANGA/support.cgi → NetFlow", "Enable; Protocol; Server IP / Port", "IPFIX (else v9); {host} / {port}"],
      ["same page", "Active / Inactive Flow Timeout", "1 minute / 15 seconds"],
      ["Network → Firewall → Access Rules", "Inbound rule: Any / Any / Any, Action Deny, Event Logging", "Enable, below your Allow rules"],
      ["System → Admin Security", "Read-only user (for the login above)", "any name and password"],
    ],
    unifi: [
      ["Settings → Admins & Users", "New admin: Restrict to local access only; Network role", "on; View Only (for the login above)"],
      ["Settings → CyberSecure → Traffic Logging → NetFlow", "Enable; Version; Server / Port", "IPFIX (v10); {host} / {port}"],
      ["same page", "Sampling Mode; Active / Inactive timeout", "Off; 60 s / 15 s"],
      ["… → Activity Logging (Syslog)", "Destination; Server / Port", "SIEM Server; {host} / {port}"],
      ["Policy Engine → your block policies", "Syslog Logging", "on, to see them live"],
      ["Settings → Admins & Users", "Second local admin, only for the Block button: Network role", "Site Admin"],
    ],
    none: [
      ["Your router's remote syslog", "Server / Port (UDP)", "{host} / {port}"],
      ["Your router's NetFlow / IPFIX export", "Server / Port; timeouts", "{host} / {port}; active 60 s, inactive 15 s"],
    ],
  };
  function onRouter() {
    const host = /^(localhost|127\.|\[?::1)/.test(location.hostname) || BASE ? "this monitor's LAN IP" : location.hostname;
    const fill = s => esc(s).replace("{host}", `<b>${esc(host)}</b>`).replace("{port}", `<b>${esc(D.config.syslog_port || 5514)}</b>`);
    $("#on-router").innerHTML = `<table class="tbl"><thead><tr><th>Where on the router</th><th>Setting</th><th>Value</th></tr></thead><tbody>${
      (ON_ROUTER[routerNow()] || []).map(r => `<tr><td>${esc(r[0])}</td><td>${esc(r[1])}</td><td>${fill(r[2])}</td></tr>`).join("")}</tbody></table>`;
  }

  const api = async (path, body) => {
    const r = await fetch(BASE + path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
    return r.json();
  };
  const msg = (text, cls) => { const m = $("#set-msg"); m.textContent = text; m.className = "set-msg " + (cls || ""); };
  const routerNow = () => (document.getElementById("f-router") || {}).value || D.config.router;
  const capsNow = () => (D.routers.find(r => r.id === routerNow()) || { caps: {} }).caps;

  function field(it) {
    const id = "f-" + it.key, env = it.from_env ? `<span class="env">from .env</span>` : "";
    if (it.type === "bool") return `<span class="sw"><input type="checkbox" id="${id}" ${it.value ? "checked" : ""}><span></span></span>${env}`;
    if (it.type === "choice") {
      const names = it.key === "router" ? Object.fromEntries(D.routers.map(r => [r.id, r.label])) : {};
      return `<select id="${id}">${it.choices.map(c => `<option value="${esc(c)}" ${c === it.value ? "selected" : ""}>${esc(names[c] || c)}</option>`).join("")}</select>${env}`;
    }
    if (it.type === "secret") return `<input type="password" id="${id}" autocomplete="new-password" placeholder="${it.set ? "stored (leave empty to keep)" : "not set"}">`;
    return `<input type="text" id="${id}" value="${esc(it.value)}" spellcheck="false">${env}`;
  }

  function render() {
    const groups = [];
    for (const it of D.items) { let g = groups.find(x => x.name === it.group); if (!g) groups.push(g = { name: it.group, items: [] }); g.items.push(it); }
    $("#set-groups").innerHTML = groups.map(g => `<div class="set-card" data-group="${esc(g.name)}"><h2>${esc(g.name)}</h2>${g.items.map(it =>
      `<div class="set-row" data-key="${esc(it.key)}" ${it.router ? `data-router="${esc(it.router)}"` : ""} ${it.cap ? `data-cap="${esc(it.cap)}"` : ""}>
        <label for="f-${esc(it.key)}">${esc(it.label)}</label><div>${field(it)}</div>
        <div class="help">${esc(it.help)}<span class="why"></span></div></div>`).join("")}</div>`).join("");
    document.getElementById("f-router").addEventListener("change", sync);
    const ro = !D.config.pin_set;
    $("#set-note").hidden = !ro && !D.locked;
    if (ro) $("#set-note").innerHTML = `<b>Read-only.</b> This page has no login, so changes need an admin PIN. Add <code>ADMIN_PIN=…</code> to the collector's <code>.env</code> file and restart it, then come back.`;
    else if (D.locked) $("#set-note").textContent = `Too many wrong PINs. Changes are locked for ${Math.ceil(D.locked / 60)} more minute(s).`;
    document.querySelectorAll("#set-form input, #set-form select, #set-form button").forEach(el => { el.disabled = ro; });
    sync();
  }

  // Show the chosen router's own fields; grey out what that router can't do, and say why.
  function sync() {
    const r = routerNow(), caps = capsNow(), label = (D.routers.find(x => x.id === r) || {}).label || r;
    document.querySelectorAll(".set-card[data-group]").forEach(card => {
      const rows = [...card.querySelectorAll(".set-row")];
      rows.forEach(row => { if (row.dataset.router) row.hidden = row.dataset.router !== r; });
      card.hidden = rows.every(row => row.hidden);
    });
    document.querySelectorAll(".set-row[data-cap]").forEach(row => {
      const ok = !!caps[row.dataset.cap], box = row.querySelector("input, select");
      row.classList.toggle("off", !ok);
      if (D.config.pin_set) box.disabled = !ok;
      row.querySelector(".why").textContent = ok ? "" : r === "none" ? " Not available: no router API is selected." : ` Not available with ${label.split(" (")[0]}: ${CAP_WHY[row.dataset.cap] || "not supported"}.`;
    });
    const relay = document.querySelector('.set-row[data-key="feat_relay"]');
    if (relay && !D.config.relay_configured) { relay.classList.add("off"); relay.querySelector(".why").textContent = " Not available: SITE_URL and SITE_AGENT_KEY are not set in .env."; }
    $("#set-test").hidden = r === "none";
    onRouter();
  }

  function values() {
    const v = {};
    for (const it of D.items) {
      const el = document.getElementById("f-" + it.key);
      if (!el) continue;
      if (it.type === "bool") v[it.key] = el.checked;
      else if (it.type === "secret") { if (el.value) v[it.key] = el.value; }
      else v[it.key] = el.value;
    }
    return v;
  }

  async function send(path, okText) {
    const pin = $("#set-pin").value;
    if (!pin) { msg("Enter the admin PIN.", "bad"); $("#set-pin").focus(); return; }
    msg(path.endsWith("/test") ? "Trying the router…" : "Saving…");
    try {
      const j = await api(path, { pin, values: values() });
      if (!j.ok) { msg(j.error || "Refused.", "bad"); return; }
      if (j.items) { D = j; render(); }
      msg(j.result || okText(j), "ok");
    } catch (e) { msg("The collector did not answer: " + e.message, "bad"); }
  }

  $("#set-form").addEventListener("submit", ev => { ev.preventDefault(); send("/api/settings", j => j.changed.length ? `Saved and applied (${j.changed.length} changed).` : "Saved. Nothing was different."); });
  $("#set-test").addEventListener("click", () => send("/api/settings/test", () => "OK"));
  api("/api/settings").then(j => { D = j; render(); }).catch(e => { $("#set-groups").innerHTML = `<div class="note">Could not load the settings: ${esc(e.message)}</div>`; });
})();
