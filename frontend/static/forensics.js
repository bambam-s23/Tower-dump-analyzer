/* ==========================================================================
   Forensic Suite (v2.8)
   Multi-tower intersection, IMEI/SIM swap, co-traveler detection, call patterns,
   sector wedges + playback + geofence on the map, KML/KMZ export, protected share
   links and lookup tables. Loaded after app.js and location.js; reuses their
   globals: $, api, esc, toast, navigate, PAGE_CMDS.
   ========================================================================== */
(function () {
  "use strict";
  const host = $("page-gps") && $("page-gps").parentElement;
  if (!host || window.__fxLoaded) return;
  window.__fxLoaded = true;

  const st = { sets: [], mask: true, last: {}, map: null, towers: [], towerMarkers: {}, events: [], idx: 0, timer: null, draw: null, zone: null, cases: [], opened: false };
  const J = body => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const qs = o => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v !== null && v !== undefined && v !== false)).toString();
  const when = iso => { try { return iso ? new Date(iso).toLocaleString() : "—"; } catch { return iso || "—"; } };
  const maskNum = s => {
    s = String(s == null ? "" : s);
    const pos = [...s].map((c, i) => (/\d/.test(c) ? i : -1)).filter(i => i >= 0);
    if (pos.length <= 4) return "X".repeat(s.length);
    const hide = new Set(pos.slice(2, pos.length - 2));
    return [...s].map((c, i) => (hide.has(i) ? "X" : c)).join("");
  };
  const maskImei = s => (String(s || "").length > 8 ? String(s).slice(0, 8) + "X".repeat(String(s).length - 8) : s);
  const num = n => esc(st.mask ? maskNum(n) : n);
  const imei = n => esc(st.mask ? maskImei(n) : n);
  const imsi = n => esc(st.mask ? "X".repeat(String(n).length) : n);

  async function download(path, name, opts) {
    const blob = await api(path, opts);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
  const say = (id, text, bad) => { const el = $(id); if (el) { el.textContent = text || ""; el.className = bad ? "fx-warn" : "fx-note"; el.style.display = text ? "" : "none"; } };
  const busy = (btn, on) => { if (btn) { btn.disabled = on; btn.dataset.t = btn.dataset.t || btn.textContent; btn.textContent = on ? "Working…" : btn.dataset.t; } };
  const table = (head, rows, empty) => rows.length
    ? `<table class="data-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`
    : `<div class="fx-empty">${esc(empty || "Nothing found.")}</div>`;
  const opBadge = (op, circle, country) => {
    if (!op) return `<span class="fx-badge">${esc(country || "—")}</span>`;
    const l = op.toLowerCase();
    const cls = l.includes("jio") ? "op-jio" : l.includes("airtel") ? "op-airtel" : /\bvi\b|vodafone|idea/.test(l) ? "op-vi" : l.includes("bsnl") ? "op-bsnl" : "";
    return `<span class="fx-badge ${cls}">${esc(op)}</span> <small>${esc(circle || "")}</small>`;
  };
  const selIds = () => [...document.querySelectorAll("#fx-sets input:checked")].map(i => i.value);

  // ------------------------------------------------------------------ page + nav
  host.insertAdjacentHTML("beforeend", `
  <section id="page-fsuite" class="page hidden">
    <div class="page-intro">
      <p class="eyebrow">AUTHORIZED RECORDS ONLY</p>
      <h1>Forensic suite</h1>
      <p>Analysis tools for the tower dumps and CDR files you uploaded. Results are investigative leads, not proof.</p>
    </div>
    <div class="panel">
      <div class="fx-bar">
        <label class="fx-note">Case filter <select id="fx-case"><option value="">All files</option></select></label>
        <label class="fx-set" title="Show phone numbers with the middle digits hidden"><input type="checkbox" id="fx-mask" checked> Mask numbers on screen</label>
        <button class="ghost" id="fx-reload" type="button">↻ Refresh files</button>
        <span class="tag" id="fx-status">Loading…</span>
      </div>
      <div class="fx-note">Files to analyse (tick the dumps you want included):</div>
      <div class="fx-sets" id="fx-sets"></div>
    </div>
    <div class="fx-tabs" role="tablist">
      <button type="button" data-fx="inter" class="active">Intersection</button>
      <button type="button" data-fx="swap">IMEI / SIM swap</button>
      <button type="button" data-fx="convoy">Co-travelers</button>
      <button type="button" data-fx="pattern">Call patterns</button>
      <button type="button" data-fx="map">Sector map · Playback · Geofence</button>
      <button type="button" data-fx="share">Protected share · Court report</button>
      <button type="button" data-fx="lookup">Lookup tables</button>
    </div>

    <div class="fx-pane active panel" id="fx-pane-inter">
      <div class="panel-head"><div><h3>Multi-tower intersection</h3><p>Numbers that appear in several dumps (different crime scenes or time windows).</p></div></div>
      <div class="fx-row">
        <label>Which side of the call<select id="fx-i-party"><option value="caller">Calling number (subscriber)</option><option value="either">Either number</option><option value="receiver">Called number</option></select></label>
        <label>Must appear in<select id="fx-i-min"><option value="0">All ticked files</option><option value="2">At least 2 files</option><option value="3">At least 3 files</option></select></label>
        <button class="primary" id="fx-i-go" type="button">Find common numbers</button>
        <button class="ghost" id="fx-i-csv" type="button">Export CSV</button>
      </div>
      <div id="fx-i-msg"></div><div class="table-wrap" id="fx-i-out"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-swap">
      <div class="panel-head"><div><h3>IMEI / SIM swap detection</h3><p>One handset with many numbers, or one number with many handsets or SIMs: a common sign of burner phones or SIM swapping.</p></div></div>
      <div class="fx-row"><button class="primary" id="fx-s-go" type="button">Scan ticked files</button></div>
      <div id="fx-s-msg"></div><div class="table-wrap" id="fx-s-out"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-convoy">
      <div class="panel-head"><div><h3>Co-traveler (convoy) detection</h3><p>Numbers that keep appearing on the same sequence of towers within a short time of each other.</p></div></div>
      <div class="fx-row">
        <label>Time window (minutes)<input id="fx-c-win" type="number" min="1" max="240" value="10"></label>
        <label>Minimum shared towers<input id="fx-c-min" type="number" min="2" max="50" value="3"></label>
        <label title="Meetings further apart than this are treated as separate trips">Max gap between stops (min)<input id="fx-c-gap" type="number" min="1" max="1440" value="120"></label>
        <label>Look at<select id="fx-c-party"><option value="either">Either number</option><option value="caller">Calling number</option><option value="receiver">Called number</option></select></label>
        <label>Only pairs with (optional)<input id="fx-c-tgt" type="text" placeholder="number, number"></label>
        <button class="primary" id="fx-c-go" type="button">Find co-travelers</button>
      </div>
      <div id="fx-c-msg"></div><div class="table-wrap" id="fx-c-out"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-pattern">
      <div class="panel-head"><div><h3>Timeline &amp; call-pattern heatmap</h3><p>Peak hours, voice vs SMS, call lengths, late-night and burst activity. Leave the number empty to look at all numbers.</p></div></div>
      <div class="fx-row">
        <label>Mobile number (optional)<input id="fx-p-num" type="text" placeholder="e.g. 9000000003"></label>
        <button class="primary" id="fx-p-go" type="button">Analyse pattern</button>
      </div>
      <div id="fx-p-msg"></div><div id="fx-p-out"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-map">
      <div class="panel-head"><div><h3>Sector map, playback and geofence</h3><p>Towers with directional wedges (when the file has an azimuth column), animated movement of one number, and a drawn zone that filters the records.</p></div></div>
      <div class="fx-row">
        <button class="primary" id="fx-m-load" type="button">Load towers</button>
        <label class="fx-set"><input type="checkbox" id="fx-m-wedge" checked> Sector wedges</label>
        <label>Wedge length <span id="fx-m-kmv">1.5 km</span><input id="fx-m-km" type="range" min="0.3" max="10" step="0.1" value="1.5"></label>
        <button class="secondary" id="fx-kml" type="button">⬇ KML (towers)</button>
        <button class="secondary" id="fx-kmz" type="button">⬇ KMZ (towers)</button>
      </div>
      <div class="fx-row">
        <label>Number to replay<input id="fx-m-num" type="text" placeholder="e.g. 9000000001"></label>
        <button class="primary" id="fx-m-path" type="button">Load movement</button>
        <button class="secondary" id="fx-kml-path" type="button">⬇ KML (path)</button>
      </div>
      <div class="fx-play">
        <button class="icon-btn" id="fx-back" type="button" title="Step back">⏮</button>
        <button class="icon-btn" id="fx-play" type="button" title="Play / pause">▶ Play</button>
        <button class="icon-btn" id="fx-fwd" type="button" title="Step forward">⏭</button>
        <select id="fx-speed"><option value="0.5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option></select>
        <input id="fx-slider" type="range" min="0" max="0" value="0" disabled>
        <span class="tag" id="fx-frame">NO MOVEMENT LOADED</span>
      </div>
      <div class="fx-row">
        <span class="fx-note">Geofence:</span>
        <button class="secondary" id="fx-z-circle" type="button">○ Draw circle</button>
        <button class="secondary" id="fx-z-poly" type="button">⬠ Draw polygon</button>
        <button class="secondary hidden" id="fx-z-finish" type="button">Finish polygon</button>
        <button class="ghost" id="fx-z-clear" type="button">Clear zone</button>
        <button class="secondary" id="fx-z-csv" type="button">⬇ Export zone records (CSV)</button>
      </div>
      <div id="fx-m-msg"></div>
      <div style="position:relative"><div id="fx-map"></div><div class="fx-hint hidden" id="fx-hint"></div></div>
      <div id="fx-z-out" style="margin-top:12px"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-share">
      <div class="panel-head"><div><h3>Protected share link</h3><p>A read-only snapshot of a case that you can send to a prosecutor, supervisor or colleague. Password, expiry and number masking are optional.</p></div></div>
      <div class="fx-row">
        <label>Case<select id="fx-sh-case"></select></label>
        <label>Link expires after<select id="fx-sh-exp"><option value="1">1 hour</option><option value="6">6 hours</option><option value="24" selected>24 hours</option><option value="72">3 days</option><option value="168">7 days</option><option value="720">30 days</option></select></label>
        <label>Password (optional, 8+ characters)<input id="fx-sh-pw" type="password" autocomplete="new-password"></label>
      </div>
      <div class="fx-row">
        <label class="fx-set"><input type="checkbox" id="fx-sh-mask" checked> Hide middle digits of phone numbers (PII masking)</label>
        <label class="fx-set"><input type="checkbox" id="fx-sh-notes"> Include analyst notes</label>
        <label>Keep these numbers visible (targets)<input id="fx-sh-keep" type="text" placeholder="number, number"></label>
        <button class="primary" id="fx-sh-go" type="button">Create share link</button>
      </div>
      <div id="fx-sh-msg"></div><div id="fx-sh-out"></div>
      <div class="panel-head" style="margin-top:18px"><div><h3>Court-ready PDF report</h3><p>Evidence hashes, audit-chain anchor, intersections, swaps, co-travelers, tower plot and notes for the selected case.</p></div></div>
      <div class="fx-row"><button class="secondary" id="fx-pdf-m" type="button">⬇ PDF (numbers masked)</button><button class="secondary" id="fx-pdf-f" type="button">⬇ PDF (full numbers)</button></div>
      <div class="panel-head" style="margin-top:18px"><div><h3>Your share links</h3><p>Revoke a link at any time.</p></div><button class="ghost" id="fx-sh-reload" type="button">↻ Refresh</button></div>
      <div class="table-wrap" id="fx-sh-list"></div>
    </div>

    <div class="fx-pane panel" id="fx-pane-lookup">
      <div class="panel-head"><div><h3>Device and operator lookup</h3><p>Offline tables. IMEI → phone model (first 8 digits = TAC). Number prefix → operator and circle.</p></div></div>
      <div class="fx-row">
        <label>IMEI<input id="fx-l-imei" type="text" placeholder="15 digits"></label>
        <label>Mobile number<input id="fx-l-msisdn" type="text" placeholder="+91 …"></label>
        <button class="primary" id="fx-l-go" type="button">Look up</button>
      </div>
      <div id="fx-l-out"></div>
      <div class="fx-warn">No device or operator data is shipped with the app on purpose: a wrong model or operator is worse than none. Prefix lookups are also approximate because customers can keep their number when they change operator. Administrators can import their own verified tables below.</div>
      <div class="fx-row">
        <label>TAC table (tac,brand,model)<input id="fx-l-tacf" type="file" accept=".csv"></label><button class="secondary" id="fx-l-tac" type="button">Import TAC table</button>
        <label>Prefix table (prefix,operator,circle)<input id="fx-l-pref" type="file" accept=".csv"></label><button class="secondary" id="fx-l-prefix" type="button">Import prefix table</button>
      </div>
      <div id="fx-l-msg"></div>
    </div>
  </section>`);

  const label = [...document.querySelectorAll(".nav-label")].find(p => p.textContent.trim() === "FORENSICS");
  if (label) label.insertAdjacentHTML("beforebegin", `<p class="nav-label">FORENSIC SUITE</p>
    <a href="#fsuite" class="nav-link" data-page="fsuite"><span class="nav-icon">⚑</span><span>Forensic Suite</span></a>`);
  const navLink = document.querySelector('.nav-link[data-page="fsuite"]');
  if (navLink) navLink.onclick = () => window.navigate("fsuite");
  if (typeof PAGE_CMDS !== "undefined") PAGE_CMDS.push(["fsuite", "Forensic suite", "⚑"]);

  const baseNavigate = window.navigate;
  window.navigate = function (page) {
    baseNavigate(page);
    if (page === "fsuite") {
      if ($("page-title")) $("page-title").textContent = "Forensic Suite";
      if ($("crumb")) $("crumb").textContent = "FORENSIC SUITE";
      onOpen();
    } else stopPlay();
  };

  // ------------------------------------------------------------------ data + tabs
  async function loadSets() {
    try {
      const [d, c] = await Promise.all([api("/api/datasets"), api("/api/cases")]);
      st.sets = d.datasets; st.cases = c.cases;
      const keep = $("fx-case").value;
      $("fx-case").innerHTML = '<option value="">All files</option>' + st.cases.map(x => `<option value="${esc(x.id)}">${esc(x.title)}</option>`).join("");
      $("fx-case").value = keep;
      const shCase = $("fx-sh-case"), keepSh = shCase.value;
      shCase.innerHTML = st.cases.length ? st.cases.map(x => `<option value="${esc(x.id)}">${esc(x.title)}</option>`).join("") : '<option value="">(create a case first)</option>';
      if (keepSh) shCase.value = keepSh;
      drawSets();
      try {
        const o = await api("/api/forensics/overview");
        $("fx-status").textContent = `${o.records} records · IMEI ${o.imei_columns ? "yes" : "no"} · sectors ${o.sector_towers} · lookup rows ${o.lookup.tac + o.lookup.prefix}`;
      } catch { $("fx-status").textContent = `${st.sets.length} files`; }
    } catch (e) { $("fx-status").textContent = "Could not load: " + e.message; }
  }
  function drawSets() {
    const cid = $("fx-case").value;
    const prev = new Set(selIds());
    const list = st.sets.filter(d => !cid || d.case_id === cid);
    $("fx-sets").innerHTML = list.length
      ? list.map(d => `<label class="fx-set" title="${esc(d.sha256 || "")}"><input type="checkbox" value="${esc(d.id)}" ${(!prev.size || prev.has(d.id)) ? "checked" : ""}> ${esc(d.filename)} <small>(${esc(d.rows_count)} rows)</small></label>`).join("")
      : '<span class="fx-note">No files yet. Upload CSV files in the Data import page first.</span>';
  }
  function onOpen() { loadSets(); if (!st.opened) { st.opened = true; refreshShares(); } if (st.map) setTimeout(() => st.map.invalidateSize(), 80); }
  $("fx-case").onchange = drawSets;
  $("fx-reload").onclick = loadSets;
  $("fx-mask").onchange = async () => {
    st.mask = $("fx-mask").checked;
    if (!st.mask) { try { await api("/api/forensics/audit-note", J({ action: "unmask_numbers" })); } catch { /* logging is best effort */ } toast("Numbers are now shown in full on screen. This was written to the audit log.", "info"); }
    renderInter(); renderSwap(); renderConvoy(); renderZone();
  };
  document.querySelectorAll(".fx-tabs button").forEach(b => (b.onclick = () => {
    document.querySelectorAll(".fx-tabs button").forEach(x => x.classList.toggle("active", x === b));
    document.querySelectorAll(".fx-pane").forEach(p => p.classList.toggle("active", p.id === "fx-pane-" + b.dataset.fx));
    if (b.dataset.fx === "map") { initMap(); setTimeout(() => st.map && st.map.invalidateSize(), 80); }
    if (b.dataset.fx === "share") refreshShares();
  }));

  // ------------------------------------------------------------------ 1. intersection
  $("fx-i-go").onclick = async () => {
    const ids = selIds();
    if (ids.length < 2) { say("fx-i-msg", "Tick at least two files above.", true); return; }
    busy($("fx-i-go"), true); say("fx-i-msg", "");
    try { st.last.inter = await api("/api/forensics/intersection?" + qs({ dataset_ids: ids.join(","), party: $("fx-i-party").value, min_sets: $("fx-i-min").value })); renderInter(); }
    catch (e) { say("fx-i-msg", e.message, true); }
    busy($("fx-i-go"), false);
  };
  function renderInter() {
    const d = st.last.inter; if (!d) return;
    say("fx-i-msg", `${d.count} number(s) found in ${d.required === d.selected ? "all " + d.selected : "at least " + d.required + " of " + d.selected} files. Presence on a tower is a lead, not proof.`);
    $("fx-i-out").innerHTML = table(["Number", "Operator", "Files", "Records", "Towers", "Handset / IMEI", "First seen", "Last seen"],
      d.results.map(r => [`<b>${num(r.number)}</b>`, opBadge(r.operator, r.circle, r.country),
        `<span class="fx-chip ${r.flag === "COMMON_ALL" ? "red" : "yellow"}">${r.datasets}/${d.selected}</span>`, r.records, r.towers,
        esc(r.devices.join(", ")) || r.imeis.slice(0, 2).map(imei).join(", ") || "—", when(r.first_seen), when(r.last_seen)]), "No number appears in that many files.");
  }
  $("fx-i-csv").onclick = () => {
    const d = st.last.inter; if (!d || !d.results.length) { toast("Run the search first.", "error"); return; }
    const lines = [["number", "operator", "circle", "files", "records", "towers", "devices", "imeis", "first_seen", "last_seen"].join(",")].concat(d.results.map(r =>
      [st.mask ? maskNum(r.number) : r.number, r.operator, r.circle, r.datasets, r.records, r.towers, r.devices.join(" / "), r.imeis.map(x => (st.mask ? maskImei(x) : x)).join(" / "), r.first_seen, r.last_seen].map(v => `"${String(v == null ? "" : v).replace(/"/g, '""')}"`).join(",")));
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" })); a.download = "intersection.csv"; a.click();
  };

  // ------------------------------------------------------------------ 2. IMEI / SIM swap
  $("fx-s-go").onclick = async () => {
    busy($("fx-s-go"), true); say("fx-s-msg", "");
    try { st.last.swap = await api("/api/forensics/imei-swaps?" + qs({ dataset_ids: selIds().join(",") })); renderSwap(); }
    catch (e) { say("fx-s-msg", e.message, true); }
    busy($("fx-s-go"), false);
  };
  function swapKey(f, v, isKey) {
    const t = f.type, keyImei = t.startsWith("IMEI_MULTI"), keyImsi = t.startsWith("IMSI_MULTI"), relImei = t === "NUMBER_MULTI_IMEI", relImsi = t === "NUMBER_MULTI_IMSI";
    if (isKey) return keyImei ? imei(v) : keyImsi ? imsi(v) : num(v);
    return relImei ? imei(v) : relImsi ? imsi(v) : num(v);
  }
  function renderSwap() {
    const d = st.last.swap; if (!d) return;
    say("fx-s-msg", d.message || `${d.count} indicator(s). A swap is only an indicator: families share phones and people replace handsets.`, !!d.message);
    $("fx-s-out").innerHTML = table(["Level", "What was seen", "Key", "Related (first seen)", "Records", "Period"],
      d.findings.map(f => [`<span class="fx-chip ${f.severity}">${f.severity.toUpperCase()}</span>`, esc(f.title), `<b>${swapKey(f, f.key, true)}</b>${f.device ? "<br><small>" + esc(f.device) + "</small>" : ""}${f.luhn_valid === false ? "<br><small>IMEI check digit invalid</small>" : ""}`,
        `<div class="fx-related">${f.related.map(r => `${swapKey(f, r.value, false)} <small>(${esc(when(r.first_seen).split(",")[0])})</small>`).join("<br>")}</div>`, f.records, `${esc(when(f.first_seen))} → ${esc(when(f.last_seen))}`]),
      d.message ? "" : "No swap indicators found in the ticked files.");
  }

  // ------------------------------------------------------------------ 3. co-travelers
  $("fx-c-go").onclick = async () => {
    busy($("fx-c-go"), true); say("fx-c-msg", "");
    try { st.last.convoy = await api("/api/forensics/convoy?" + qs({ window_min: $("fx-c-win").value, min_shared: $("fx-c-min").value, max_gap_min: $("fx-c-gap").value, party: $("fx-c-party").value, targets: $("fx-c-tgt").value.replace(/\s+/g, ""), dataset_ids: selIds().join(",") })); renderConvoy(); }
    catch (e) { say("fx-c-msg", e.message, true); }
    busy($("fx-c-go"), false);
  };
  function renderConvoy() {
    const d = st.last.convoy; if (!d) return;
    say("fx-c-msg", (d.notes || []).join(" "));
    $("fx-c-out").innerHTML = table(["Number A", "Number B", "Match", "Shared towers", "Same order", "Est. speed", "Towers", "First", "Last", ""],
      d.results.map((r, i) => [`<b>${num(r.a)}</b>`, `<b>${num(r.b)}</b>`, `<span class="fx-chip ${r.match_pct >= 70 ? "red" : r.match_pct >= 40 ? "orange" : "yellow"}">${r.match_pct}%</span>`, r.shared_towers,
        r.same_order_pct + "%", r.est_speed_kmh == null ? "—" : r.est_speed_kmh + " km/h", esc(r.tower_ids.slice(0, 5).join(", ")), when(r.first), when(r.last),
        `<button class="ghost" data-pair="${i}" type="button">Show on map</button>`]), "No pairs found. Try a longer time window or fewer shared towers.");
    document.querySelectorAll("#fx-c-out [data-pair]").forEach(b => (b.onclick = () => showPair(d.results[+b.dataset.pair])));
  }
  async function showPair(r) {
    document.querySelector('.fx-tabs [data-fx="map"]').click();
    if (!st.map) return;
    clearLayer("pair");
    try {
      const out = await Promise.all([r.a, r.b].map(n => api("/api/forensics/playback?" + qs({ number: n, dataset_ids: selIds().join(",") }))));
      const g = L.layerGroup().addTo(st.map); st.layers.pair = g; const all = [];
      out.forEach((p, i) => {
        const ll = p.events.map(e => [e.latitude, e.longitude]); all.push(...ll);
        if (ll.length > 1) L.polyline(ll, { color: i ? "#e11d48" : "#2563eb", weight: 3, opacity: .8, dashArray: i ? "2 8" : null }).addTo(g).bindTooltip(num(i ? r.b : r.a));
      });
      if (all.length) st.map.fitBounds(all, { padding: [30, 30] });
      say("fx-m-msg", `Blue = ${st.mask ? maskNum(r.a) : r.a}, red dotted = ${st.mask ? maskNum(r.b) : r.b}.`);
    } catch (e) { say("fx-m-msg", e.message, true); }
  }

  // ------------------------------------------------------------------ 4. call patterns
  $("fx-p-go").onclick = async () => {
    busy($("fx-p-go"), true); say("fx-p-msg", "");
    try { renderPattern(await api("/api/forensics/pattern?" + qs({ number: $("fx-p-num").value.trim(), dataset_ids: selIds().join(",") }))); }
    catch (e) { say("fx-p-msg", e.message, true); }
    busy($("fx-p-go"), false);
  };
  function renderPattern(d) {
    if (!d.total) { $("fx-p-out").innerHTML = '<div class="fx-empty">No timed records for that selection.</div>'; return; }
    const g = d.grid, mx = Math.max(1, ...d.hours);
    const row = (name, arr, rgb) => `<b>${name}</b>${arr.map((v, h) => `<i title="${String(h).padStart(2, "0")}:00 · ${v}" style="${v ? `background:rgba(${rgb},${(.18 + .82 * v / mx).toFixed(2)})` : ""}"></i>`).join("")}`;
    const b = d.durations.buckets;
    $("fx-p-out").innerHTML = `
      <div class="metrics compact">
        ${[["Events", d.total], ["Voice", d.voice], ["SMS", d.sms], ["SMS : voice", d.sms_to_voice == null ? "—" : d.sms_to_voice], ["Late night 00–06", d.late_night_pct + "%"], ["Avg call", d.durations.avg_s + " s"]]
          .map(([k, v]) => `<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join("")}
      </div>
      <div class="fx-grid"><span></span>${Array.from({ length: 24 }, (_, h) => `<span style="text-align:center;color:var(--muted)">${String(h).padStart(2, "0")}</span>`).join("")}
        ${row("Voice", g.voice, "20,184,166")}${row("SMS", g.sms, "59,130,246")}${row("Other", g.other, "245,158,11")}</div>
      <p class="fx-note">Peak hours: ${d.peak_hours.map(h => String(h).padStart(2, "0") + ":00").join(", ")} · ${esc(when(d.first))} → ${esc(when(d.last))}</p>
      ${d.flags.map(f => `<div class="fx-warn">⚠ ${esc(f)}</div>`).join("")}
      <div class="fx-bars">${[["Under 30 s", b.under_30s], ["30 s – 2 min", b["30s_to_2m"]], ["2 – 10 min", b["2m_to_10m"]], ["Over 10 min", b.over_10m]].map(([k, v]) => `<div><strong>${v}</strong>${k}</div>`).join("")}</div>
      ${d.bursts.length ? `<h4>Burst windows (15 minutes)</h4>${table(["Starts", "Events"], d.bursts.map(x => [esc(when(x.start)), x.events]))}` : ""}`;
  }

  // ------------------------------------------------------------------ 5. map: sectors, playback, geofence
  const destPoint = (lat, lon, brg, km) => {
    const R = 6371.0088, d = km / R, b = brg * Math.PI / 180, p1 = lat * Math.PI / 180, l1 = lon * Math.PI / 180;
    const p2 = Math.asin(Math.sin(p1) * Math.cos(d) + Math.cos(p1) * Math.sin(d) * Math.cos(b));
    const l2 = l1 + Math.atan2(Math.sin(b) * Math.sin(d) * Math.cos(p1), Math.cos(d) - Math.sin(p1) * Math.sin(p2));
    return [p2 * 180 / Math.PI, ((l2 * 180 / Math.PI) + 540) % 360 - 180];
  };
  const wedge = (lat, lon, az, bw, km) => { const pts = [[lat, lon]]; for (let i = 0; i <= 14; i++) pts.push(destPoint(lat, lon, az - bw / 2 + bw * i / 14, km)); pts.push([lat, lon]); return pts; };
  const clearLayer = k => { if (st.layers && st.layers[k]) { st.map.removeLayer(st.layers[k]); delete st.layers[k]; } };
  st.layers = {};

  function initMap() {
    if (st.map) return true;
    if (typeof L === "undefined") { say("fx-m-msg", "Map library could not load (internet access is needed for Leaflet and map tiles).", true); return false; }
    st.map = L.map("fx-map").setView([22.5, 80], 5);
    window.createTdaBaseTiles(st.map, msg => say("fx-m-msg", msg, true));
    st.map.on("click", onMapClick);
    st.map.on("mousemove", onMapMove);
    return true;
  }
  const hint = t => { const h = $("fx-hint"); h.textContent = t || ""; h.classList.toggle("hidden", !t); };

  async function loadTowers() {
    if (!initMap()) return;
    busy($("fx-m-load"), true);
    try {
      const d = await api("/api/forensics/sectors?" + qs({ dataset_ids: selIds().join(",") }));
      st.towers = d.towers.filter(t => t.latitude != null);
      drawTowers();
      say("fx-m-msg", `${st.towers.length} tower(s) with coordinates · ${d.with_azimuth} with azimuth. ` + (d.with_azimuth ? "" : "No azimuth column found, so only tower points are drawn. " ) + d.note);
      if (st.towers.length) st.map.fitBounds(st.towers.map(t => [t.latitude, t.longitude]), { padding: [40, 40], maxZoom: 14 });
    } catch (e) { say("fx-m-msg", e.message, true); }
    busy($("fx-m-load"), false);
  }
  function drawTowers() {
    if (!st.map) return;
    clearLayer("towers");
    const g = L.layerGroup().addTo(st.map); st.layers.towers = g; st.towerMarkers = {};
    const km = +$("fx-m-km").value, showW = $("fx-m-wedge").checked, inside = st.zone ? new Set(st.zone.towers.map(t => t.tower_id)) : null;
    const mx = Math.max(1, ...st.towers.map(t => t.records));
    st.towers.forEach(t => {
      const dim = inside && !inside.has(t.tower_id), col = dim ? "#94a3b8" : inside ? "#16a34a" : "#f59e0b";
      if (showW && t.azimuth != null) L.polygon(wedge(t.latitude, t.longitude, t.azimuth, t.beamwidth || 65, km), { color: col, weight: 1, fillColor: col, fillOpacity: dim ? .08 : .28 }).addTo(g);
      const m = L.circleMarker([t.latitude, t.longitude], { radius: 5 + 8 * t.records / mx, color: "#fff", weight: 1.5, fillColor: col, fillOpacity: .95 }).addTo(g);
      m.bindPopup(`<b>Tower ${esc(t.tower_id)}</b><br>${t.records} record(s)<br>${t.azimuth != null ? "Azimuth " + t.azimuth + "° · beam " + (t.beamwidth || "65 (assumed)") + "°" : "No azimuth data"}<br>${esc(when(t.first_seen))} → ${esc(when(t.last_seen))}`);
      st.towerMarkers[t.tower_id] = m;
    });
  }
  $("fx-m-load").onclick = loadTowers;
  $("fx-m-wedge").onchange = drawTowers;
  $("fx-m-km").oninput = () => { $("fx-m-kmv").textContent = $("fx-m-km").value + " km"; };
  $("fx-m-km").onchange = drawTowers;

  // ---- playback
  function stopPlay() { if (st.timer) { clearInterval(st.timer); st.timer = null; } if ($("fx-play")) $("fx-play").textContent = "▶ Play"; }
  function frame(i) {
    const n = st.events.length; if (!n) return;
    st.idx = Math.max(0, Math.min(n - 1, i));
    const e = st.events[st.idx], ll = [e.latitude, e.longitude];
    if (!st.layers.marker) st.layers.marker = L.circleMarker(ll, { radius: 9, color: "#fff", weight: 2, fillColor: "#e11d48", fillOpacity: 1 }).addTo(st.map);
    st.layers.marker.setLatLng(ll);
    if (st.layers.trail) st.layers.trail.setLatLngs(st.events.slice(0, st.idx + 1).map(x => [x.latitude, x.longitude]));
    if (!st.map.getBounds().contains(ll)) st.map.panTo(ll);
    $("fx-slider").value = st.idx;
    $("fx-frame").textContent = `${st.idx + 1}/${n} · ${when(e.ts)} · tower ${e.tower_id}`;
  }
  function play() {
    if (!st.events.length) { toast("Load a movement first.", "error"); return; }
    if (st.timer) { stopPlay(); return; }
    if (st.idx >= st.events.length - 1) frame(0);
    $("fx-play").textContent = "⏸ Pause";
    st.timer = setInterval(() => { if (st.idx >= st.events.length - 1) { stopPlay(); return; } frame(st.idx + 1); }, 900 / +$("fx-speed").value);
  }
  $("fx-m-path").onclick = async () => {
    if (!initMap()) return;
    const n = $("fx-m-num").value.trim(); if (!n) { say("fx-m-msg", "Enter the number to replay.", true); return; }
    stopPlay(); busy($("fx-m-path"), true);
    try {
      const d = await api("/api/forensics/playback?" + qs({ number: n, dataset_ids: selIds().join(",") }));
      ["marker", "trail", "route", "pair"].forEach(clearLayer);
      st.events = d.events; st.idx = 0;
      if (!d.events.length) { say("fx-m-msg", "No located events for that number (records need a timestamp and tower coordinates).", true); $("fx-slider").disabled = true; busy($("fx-m-path"), false); return; }
      const all = d.events.map(e => [e.latitude, e.longitude]);
      st.layers.route = L.polyline(all, { color: "#6366f1", weight: 2, opacity: .35, dashArray: "4 6" }).addTo(st.map);
      st.layers.trail = L.polyline([all[0]], { color: "#e11d48", weight: 4 }).addTo(st.map);
      $("fx-slider").max = d.events.length - 1; $("fx-slider").disabled = false;
      st.map.fitBounds(all, { padding: [40, 40], maxZoom: 15 });
      frame(0);
      say("fx-m-msg", `${d.count} located event(s)${d.skipped_without_coordinates ? ` · ${d.skipped_without_coordinates} skipped (no coordinates)` : ""}${d.truncated ? " · truncated to 5000" : ""}. Press Play.`);
    } catch (e) { say("fx-m-msg", e.message, true); }
    busy($("fx-m-path"), false);
  };
  $("fx-play").onclick = play;
  $("fx-back").onclick = () => { stopPlay(); frame(st.idx - 1); };
  $("fx-fwd").onclick = () => { stopPlay(); frame(st.idx + 1); };
  $("fx-slider").oninput = () => { stopPlay(); frame(+$("fx-slider").value); };
  $("fx-speed").onchange = () => { if (st.timer) { stopPlay(); play(); } };

  // ---- KML / KMZ
  const kmlQ = extra => qs(Object.assign({ dataset_ids: selIds().join(","), sectors: $("fx-m-wedge").checked ? "true" : "", sector_km: $("fx-m-km").value }, extra));
  const exportKml = (extra, name) => async () => { try { await download("/api/forensics/export.kml?" + kmlQ(extra), name); toast("Export ready. Open it in Google Earth.", "success"); } catch (e) { say("fx-m-msg", e.message, true); } };
  $("fx-kml").onclick = exportKml({ scope: "towers", fmt: "kml" }, "tower-dump-towers.kml");
  $("fx-kmz").onclick = exportKml({ scope: "towers", fmt: "kmz" }, "tower-dump-towers.kmz");
  $("fx-kml-path").onclick = () => { const n = $("fx-m-num").value.trim(); if (!n) { say("fx-m-msg", "Enter the number whose path you want to export.", true); return; } return exportKml({ scope: "path", number: n, fmt: "kml" }, "tower-dump-path.kml")(); };

  // ---- geofence drawing
  function clearZone(keepOut) {
    ["zone", "zonePreview", "zonePts"].forEach(clearLayer);
    st.draw = null; st.zone = null; hint(""); $("fx-z-finish").classList.add("hidden");
    if (st.map) st.map.getContainer().style.cursor = "";
    if (!keepOut) { $("fx-z-out").innerHTML = ""; if (st.towers.length) drawTowers(); }
  }
  function startDraw(kind) {
    if (!initMap()) return;
    if (!st.towers.length) { say("fx-m-msg", "Load the towers first, then draw the zone.", true); return; }
    clearZone();
    st.draw = { kind, pts: [] };
    st.map.getContainer().style.cursor = "crosshair";
    hint(kind === "circle" ? "Click the centre of the zone, then click its edge" : "Click each corner of the zone, then press Finish polygon");
    if (kind === "polygon") $("fx-z-finish").classList.remove("hidden");
  }
  function onMapClick(ev) {
    const d = st.draw; if (!d) return;
    if (d.kind === "circle") {
      if (!d.pts.length) { d.pts.push(ev.latlng); hint("Now click the edge of the circle"); return; }
      const r = Math.round(st.map.distance(d.pts[0], ev.latlng)); if (r < 10) return;
      finishZone({ shape: "circle", center: [d.pts[0].lat, d.pts[0].lng], radius_m: r });
    } else {
      d.pts.push(ev.latlng); clearLayer("zonePts");
      st.layers.zonePts = L.polyline(d.pts, { color: "#f97316", weight: 2, dashArray: "5 5" }).addTo(st.map);
      hint(`${d.pts.length} point(s). Press Finish polygon when done.`);
    }
  }
  function onMapMove(ev) {
    const d = st.draw; if (!d || d.kind !== "circle" || !d.pts.length) return;
    clearLayer("zonePreview");
    st.layers.zonePreview = L.circle(d.pts[0], { radius: st.map.distance(d.pts[0], ev.latlng), color: "#f97316", weight: 2, fillOpacity: .08 }).addTo(st.map);
  }
  async function finishZone(shape) {
    const draw = st.draw; st.draw = null; hint(""); st.map.getContainer().style.cursor = ""; $("fx-z-finish").classList.add("hidden");
    clearLayer("zonePreview"); clearLayer("zonePts");
    st.layers.zone = (shape.shape === "circle" ? L.circle(shape.center, { radius: shape.radius_m, color: "#f97316", weight: 2, fillOpacity: .1 }) : L.polygon(shape.polygon, { color: "#f97316", weight: 2, fillOpacity: .1 })).addTo(st.map);
    st.zoneShape = Object.assign({ dataset_ids: selIds() }, shape);
    try {
      const r = await api("/api/forensics/geofence", J(st.zoneShape));
      st.zone = r; drawTowers(); renderZone();
    } catch (e) { say("fx-m-msg", e.message, true); clearZone(); }
    return draw;
  }
  $("fx-z-circle").onclick = () => startDraw("circle");
  $("fx-z-poly").onclick = () => startDraw("polygon");
  $("fx-z-finish").onclick = () => {
    const d = st.draw; if (!d || d.pts.length < 3) { say("fx-m-msg", "A polygon needs at least 3 points.", true); return; }
    finishZone({ shape: "polygon", polygon: d.pts.map(p => [p.lat, p.lng]) });
  };
  $("fx-z-clear").onclick = () => clearZone();
  function renderZone() {
    const r = st.zone; if (!r) return;
    $("fx-z-out").innerHTML = `<div class="metrics compact">${[["Towers inside", r.towers.length], ["Records inside", r.records], ["Distinct numbers", r.numbers]].map(([k, v]) => `<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join("")}</div>`
      + table(["Time", "Caller", "Receiver", "Tower", "Type"], r.sample.slice(0, 50).map(x => [esc(x.timestamp || "—"), num(x.caller || ""), num(x.receiver || ""), esc(x.tower_id || ""), esc(x.event_type || "")]), "No records connect to towers inside this zone.")
      + (r.records > 50 ? `<p class="fx-note">Showing the first 50 of ${r.records}. Use “Export zone records” for all of them.</p>` : "");
  }
  $("fx-z-csv").onclick = async () => {
    if (!st.zoneShape) { say("fx-m-msg", "Draw a zone first.", true); return; }
    try { await download("/api/forensics/geofence/export.csv", "geofence-records.csv", J(st.zoneShape)); toast("Zone records exported.", "success"); } catch (e) { say("fx-m-msg", e.message, true); }
  };

  // ------------------------------------------------------------------ 6. share + court PDF
  $("fx-sh-go").onclick = async () => {
    const cid = $("fx-sh-case").value; if (!cid) { say("fx-sh-msg", "Choose a case first.", true); return; }
    busy($("fx-sh-go"), true); say("fx-sh-msg", "");
    try {
      const r = await api("/api/forensics/shares", J({ case_id: cid, expires_hours: +$("fx-sh-exp").value, password: $("fx-sh-pw").value || null, mask_pii: $("fx-sh-mask").checked, include_notes: $("fx-sh-notes").checked, target_numbers: $("fx-sh-keep").value.split(/[\s,;]+/).filter(Boolean) }));
      const warn = r.public ? "" : '<div class="fx-warn">This link only works on this computer. Start the app with <b>python run_public.py</b> and create a new link so the recipient can open it.</div>';
      $("fx-sh-out").innerHTML = `<div class="panel" style="margin-top:10px"><b>Link created</b> · shown only once · expires ${esc(when(r.expires_at))} · ${r.password_protected ? "password protected" : "no password"} · ${r.masked ? "numbers masked" : "numbers in full"}
        <div class="fx-link" id="fx-sh-link">${esc(r.link)}</div>${warn}
        <div class="fx-row"><button class="primary" id="fx-sh-copy" type="button" ${r.public ? "" : "disabled"}>Copy link</button><button class="secondary" id="fx-sh-wa" type="button" ${r.public ? "" : "disabled"}>Share on WhatsApp</button></div>
        <p class="fx-note">${r.password_protected ? "Send the password separately (not in the same message)." : "Anyone with this link can read the report until it expires."}</p></div>`;
      $("fx-sh-copy").onclick = async () => { try { await navigator.clipboard.writeText(r.link); } catch { const x = document.createRange(); x.selectNodeContents($("fx-sh-link")); getSelection().removeAllRanges(); getSelection().addRange(x); document.execCommand("copy"); } toast("Link copied.", "success"); };
      $("fx-sh-wa").onclick = () => window.open("https://wa.me/?text=" + encodeURIComponent("Protected report (read-only): " + r.link), "_blank", "noopener");
      $("fx-sh-pw").value = ""; refreshShares();
    } catch (e) { say("fx-sh-msg", e.message, true); }
    busy($("fx-sh-go"), false);
  };
  async function refreshShares() {
    const box = $("fx-sh-list"); if (!box) return;
    try {
      const d = await api("/api/forensics/shares");
      box.innerHTML = table(["Case", "Created", "Expires", "Status", "Views", "Protection", ""], d.shares.map(s => [esc(s.title), esc(when(s.created_at)), esc(when(s.expires_at)),
        `<span class="fx-chip ${s.status === "active" ? "ok" : "gray"}">${s.status.toUpperCase()}</span>`, s.views, `${s.password_protected ? "password" : "no password"} · ${s.masked ? "masked" : "full"}`,
        s.status === "active" ? `<button class="ghost" data-rev="${esc(s.id)}" type="button">Revoke</button>` : ""]), "No share links yet.");
      box.querySelectorAll("[data-rev]").forEach(b => (b.onclick = async () => { try { await api(`/api/forensics/shares/${b.dataset.rev}/revoke`, { method: "POST" }); toast("Link revoked.", "success"); refreshShares(); } catch (e) { toast(e.message, "error"); } }));
    } catch (e) { box.innerHTML = `<div class="fx-empty">${esc(e.message)}</div>`; }
  }
  $("fx-sh-reload").onclick = refreshShares;
  const courtPdf = (id, mask) => async () => {
    const cid = id(); if (!cid) { toast("Choose a case first.", "error"); return; }
    try { await download(`/api/cases/${cid}/court-report.pdf?mask=${mask}`, `court_report_${cid.slice(0, 8)}${mask ? "_masked" : ""}.pdf`); toast("Court-ready report generated.", "success"); } catch (e) { toast(e.message, "error"); }
  };
  $("fx-pdf-m").onclick = courtPdf(() => $("fx-sh-case").value, true);
  $("fx-pdf-f").onclick = courtPdf(() => $("fx-sh-case").value, false);
  if ($("case-court-pdf")) $("case-court-pdf").onclick = courtPdf(() => $("notes-case") && $("notes-case").value, true);
  if ($("case-court-full")) $("case-court-full").onclick = courtPdf(() => $("notes-case") && $("notes-case").value, false);

  // ------------------------------------------------------------------ 7. lookups
  $("fx-l-go").onclick = async () => {
    try {
      const d = await api("/api/forensics/lookup?" + qs({ imei: $("fx-l-imei").value.trim(), msisdn: $("fx-l-msisdn").value.trim() }));
      let h = `<p class="fx-note">Tables loaded: ${d.tables.tac} device rows · ${d.tables.prefix} prefix rows.</p>`;
      if (d.imei) h += `<div class="panel"><b>IMEI ${imei(d.imei.input)}</b> · check digit ${d.imei.luhn_valid ? "valid" : "invalid"}<br>${d.imei.device ? esc(d.imei.device.brand + " " + d.imei.device.model) + " (TAC " + esc(d.imei.device.tac) + ")" : "Device not in the table. Import a TAC table below."}</div>`;
      if (d.msisdn) h += `<div class="panel"><b>${num(d.msisdn.input)}</b> · ${esc(d.msisdn.country || "Country unknown")}<br>${d.msisdn.operator ? opBadge(d.msisdn.operator, d.msisdn.circle) : "Operator not in the table. Import a prefix table below."}</div>`;
      $("fx-l-out").innerHTML = h;
    } catch (e) { $("fx-l-out").innerHTML = `<div class="fx-warn">${esc(e.message)}</div>`; }
  };
  const importTable = (kind, fileId) => async () => {
    const f = $(fileId).files[0]; if (!f) { say("fx-l-msg", "Choose a CSV file first.", true); return; }
    const fd = new FormData(); fd.append("file", f);
    try { const r = await api("/api/forensics/lookup/import?kind=" + kind, { method: "POST", body: fd }); say("fx-l-msg", `Imported ${r.imported} rows.`); toast("Lookup table imported.", "success"); }
    catch (e) { say("fx-l-msg", e.message, true); }
  };
  $("fx-l-tac").onclick = importTable("tac", "fx-l-tacf");
  $("fx-l-prefix").onclick = importTable("prefix", "fx-l-pref");
})();
