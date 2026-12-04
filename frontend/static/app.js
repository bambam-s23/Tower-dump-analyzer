const $ = id => document.getElementById(id);
let token = localStorage.getItem("tda_token"), charts = {}, map = null, cy = null, currentCases = [], tiles = null, networkMap = null, liveRefreshTimer = null;
let replayEvents = [], replayIndex = 0, replayTimer = null;

const api = async (path, opts = {}) => {
  const headers = opts.headers || {};
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) {
    let msg = "Request failed";
    try { msg = (await res.json()).detail || msg } catch {}
    const err = new Error(msg); err.status = res.status; throw err;
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.blob();
};

function showApp() {
  $("login-screen").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("avatar").textContent = (localStorage.getItem("tda_user") || "A")[0].toUpperCase();
  loadDashboard();
}

function forcePasswordChange(currentPw) {
  return new Promise(resolve => {
    const wrap = document.createElement("div");
    wrap.className = "palette-backdrop";
    wrap.innerHTML = `<div class="login-card" role="dialog" aria-modal="true" aria-label="Set a new password">
      <p class="eyebrow">Security</p><h2 style="margin:0 0 6px;font-size:24px">Set a new password</h2>
      <p class="muted small">Required before you continue. Use 12+ characters with 3 of: lowercase, uppercase, digits, symbols.</p>
      ${currentPw ? "" : '<label>Current password<input id="pw-cur" type="password" autocomplete="current-password"></label>'}
      <label>New password<input id="pw-new" type="password" autocomplete="new-password"></label>
      <div class="error" id="pw-err"></div>
      <button class="primary full" id="pw-save" type="button">Update password</button>
      <button class="ghost full" id="pw-cancel" type="button">Cancel</button></div>`;
    document.body.appendChild(wrap);
    const done = ok => { wrap.remove(); resolve(ok); };
    const save = async () => {
      const cur = currentPw || (wrap.querySelector("#pw-cur") || {}).value || "", next = wrap.querySelector("#pw-new").value;
      try {
        await api("/api/auth/change-password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current_password: cur, new_password: next }) });
        toast("Password updated.", "success"); done(true);
      } catch (e) { wrap.querySelector("#pw-err").textContent = e.message; }
    };
    wrap.querySelector("#pw-save").onclick = save;
    wrap.querySelector("#pw-cancel").onclick = () => done(false);
    wrap.querySelector("#pw-new").addEventListener("keydown", e => { if (e.key === "Enter") save(); });
    setTimeout(() => (wrap.querySelector("#pw-cur") || wrap.querySelector("#pw-new")).focus(), 50);
  });
}

function promptPinSetup(currentPassword = null, currentPin = null) {
  return new Promise(resolve => {
    const wrap = document.createElement("div");
    wrap.className = "palette-backdrop";
    const firstSetup = !currentPin;
    wrap.innerHTML = `<div class="login-card" role="dialog" aria-modal="true" aria-label="Set your 5-digit PIN">
      <p class="eyebrow">Account security</p><h2 style="margin:0 0 6px;font-size:24px">${firstSetup ? "Create your 5-digit PIN" : "Change your 5-digit PIN"}</h2>
      <p class="muted small">Choose any 5 digits you can remember. Your PIN is stored as a secure hash.</p>
      ${firstSetup ? "" : '<label>Current 5-digit PIN<input id="pin-current" type="password" inputmode="numeric" maxlength="5"></label>'}
      <label>New 5-digit PIN<input id="pin-new" type="password" inputmode="numeric" maxlength="5" autocomplete="new-password"></label>
      <label>Confirm new PIN<input id="pin-confirm" type="password" inputmode="numeric" maxlength="5" autocomplete="new-password"></label>
      <div class="error" id="pin-err"></div>
      <button class="primary full" id="pin-save" type="button">${firstSetup ? "Save PIN" : "Update PIN"}</button>
      <button class="ghost full" id="pin-cancel" type="button">Cancel</button></div>`;
    document.body.appendChild(wrap);
    const done = ok => { wrap.remove(); resolve(ok); };
    const save = async () => {
      const next = wrap.querySelector("#pin-new").value;
      const confirm = wrap.querySelector("#pin-confirm").value;
      if (!/^\d{5}$/.test(next)) { wrap.querySelector("#pin-err").textContent = "PIN must contain exactly 5 digits."; return; }
      if (next !== confirm) { wrap.querySelector("#pin-err").textContent = "PIN entries do not match."; return; }
      const body = { pin: next };
      if (!firstSetup) body.current_pin = wrap.querySelector("#pin-current").value;
      try {
        await api("/api/auth/set-pin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
        toast("5-digit PIN saved securely.", "success"); done(true);
      } catch (e) { wrap.querySelector("#pin-err").textContent = e.message; }
    };
    wrap.querySelector("#pin-save").onclick = save;
    wrap.querySelector("#pin-cancel").onclick = () => done(false);
    wrap.querySelector("#pin-confirm").addEventListener("keydown", e => { if (e.key === "Enter") save(); });
    setTimeout(() => (wrap.querySelector("#pin-current") || wrap.querySelector("#pin-new")).focus(), 50);
  });
}

function login() {
  api("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: $("username").value, password: $("password").value, pin: $("pin").value })
  }).then(async x => {
    token = x.token;
    localStorage.setItem("tda_token", token);
    localStorage.setItem("tda_user", x.username);
    if (x.must_change && !(await forcePasswordChange($("password").value))) {
      localStorage.removeItem("tda_token"); token = null;
      $("login-error").textContent = "Password change is required to continue.";
      return;
    }
    if (x.must_set_pin && !(await promptPinSetup($("password").value))) {
      localStorage.removeItem("tda_token"); token = null;
      $("login-error").textContent = "A 5-digit PIN is required to continue.";
      return;
    }
    showApp();
  }).catch(e => $("login-error").textContent = e.message);
}

function switchAuthTab(mode) {
  const isSignup = mode === "signup";
  if ($("signin-panel")) $("signin-panel").classList.toggle("hidden", isSignup);
  if ($("signup-panel")) $("signup-panel").classList.toggle("hidden", !isSignup);
  if ($("tab-signin")) {
    $("tab-signin").className = isSignup ? "secondary" : "primary";
    $("tab-signin").setAttribute("aria-selected", String(!isSignup));
  }
  if ($("tab-signup")) {
    $("tab-signup").className = isSignup ? "primary" : "secondary";
    $("tab-signup").setAttribute("aria-selected", String(isSignup));
  }
  if ($("login-error")) $("login-error").textContent = "";
  if ($("register-error")) $("register-error").textContent = "";
  if ($("register-success")) $("register-success").textContent = "";
}

function registerAccount() {
  const u = ($("reg-username")?.value || "").trim();
  const p = $("reg-password")?.value || "";
  const c = $("reg-confirm")?.value || "";
  $("register-error").textContent = "";
  $("register-success").textContent = "";
  if (p !== c) {
    $("register-error").textContent = "Passwords do not match.";
    return;
  }
  api("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: u, password: p })
  }).then(() => {
    $("register-success").textContent = "Account created! Signing you in…";
    $("username").value = u;
    $("password").value = p;
    login();
  }).catch(e => {
    $("register-error").textContent = e.message;
  });
}

// Login & Sign-up Event Listeners
if ($("tab-signin")) $("tab-signin").addEventListener("click", () => switchAuthTab("signin"));
if ($("tab-signup")) $("tab-signup").addEventListener("click", () => switchAuthTab("signup"));
$("login-form").addEventListener("submit", e => { e.preventDefault(); login(); });
$("password").addEventListener("keydown", e => { if (e.key === "Enter") login() });
if ($("pin")) $("pin").addEventListener("keydown", e => { if (e.key === "Enter") login() });
if ($("register-form")) $("register-form").addEventListener("submit", e => { e.preventDefault(); registerAccount(); });

$("logout").onclick = () => {
  localStorage.removeItem("tda_token");
  token = null;
  location.reload();
};
if ($("change-pin")) $("change-pin").onclick = async () => {
  await promptPinSetup(null, true);
};

// Auto-login if token exists
if (token) {
  api("/api/me").then(async me => {
    if (me.must_change && !(await forcePasswordChange(null))) { localStorage.removeItem("tda_token"); token = null; return; }
    if (me.must_set_pin && !(await promptPinSetup(null))) { localStorage.removeItem("tda_token"); token = null; return; }
    showApp();
  }).catch(e => {
    // Only forget the login when the server says the token is invalid.
    // A slow/reconnecting tunnel or network blip must not log the user out.
    if (e && (e.status === 401 || e.status === 403)) {
      localStorage.removeItem("tda_token");
      token = null;
    } else {
      const le = $("login-error");
      if (le) le.textContent = "Cannot reach the server yet. Wait a few seconds and refresh the page.";
    }
  });
}

// Navigation
document.querySelectorAll(".nav-link").forEach(a => a.onclick = () => navigate(a.dataset.page));
document.querySelectorAll("[data-go]").forEach(b => b.onclick = () => navigate(b.dataset.go));

function navigate(page) {
  document.querySelectorAll(".page").forEach(x => x.classList.add("hidden"));
  const targetPage = $("page-" + page);
  if(targetPage) targetPage.classList.remove("hidden");
  
  document.querySelectorAll(".nav-link").forEach(x => x.classList.toggle("active", x.dataset.page === page));
  
  const TITLES = { overview: "Command Center", upload: "Data import", analytics: "Analytics", geo: "Geo map", network: "Network", live: "Live Monitoring", ai: "AI workspace", replay: "Investigation replay", cases: "Cases & evidence", reports: "Reports", audit: "Audit log" };
  let title = TITLES[page] || page.replace(/^\w/, c => c.toUpperCase());
  if($("page-title")) $("page-title").textContent = title;
  if($("crumb")) $("crumb").textContent = title.toUpperCase();
  
  afterNavigate(page);
  if (page === "geo") loadMap();
  if (page === "network") { loadNetwork(); loadNetworkMap(); loadRelationshipIntelligence(); }
  if (page === "live") { loadLiveMonitor(); startLiveRefresh(); }
  else stopLiveRefresh();
  if (page === "ai") loadAI();
  if (page === "cases") loadCases();
  if (page === "audit") loadAudit();
  if (page === "analytics") { loadOverview(); loadTelecomIntelligence(); }
}

// Charts Helper
function chart(id, type, data, opts = {}) {
  if (!$(id)) return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart($(id), {
    type,
    data,
    options: {
      responsive: true,
      maintainAspectRatio: true,
      animation: { duration: 1200, easing: "easeOutQuart" },
      plugins: { legend: { labels: { color: cssVar("--muted"), font: { size: 11, family: "Inter" }, usePointStyle: true } } },
      scales: type === "doughnut" ? {} : {
        x: { ticks: { color: cssVar("--muted") }, grid: { display: false } },
        y: { ticks: { color: cssVar("--muted") }, grid: { color: "rgba(120,130,200,.16)" }, border: { display: false } }
      },
      ...opts
    }
  });
}

async function loadDashboard() {
  try {
    let d = await api("/api/dashboard");
    $("m-records").textContent = d.metrics.records.toLocaleString();
    $("m-datasets").textContent = d.metrics.datasets;
    $("m-towers").textContent = d.metrics.towers;
    $("m-cases").textContent = d.metrics.cases;
    
    let list = $("dataset-list");
    list.innerHTML = d.datasets.length ? d.datasets.map(x => `
      <div class="dataset-item">
        <b>${esc(x.filename)}</b>
        <span>${x.rows_count.toLocaleString()} rows</span>
        <span class="hash">${x.sha256.slice(0, 20)}…</span>
        <span class="muted">${new Date(x.uploaded_at).toLocaleDateString()}</span>
      </div>
    `).join("") : '<div class="empty">No datasets imported yet. Upload at least two CSV files to begin.</div>';
    $("hero-records").textContent = d.metrics.records.toLocaleString(); $("hero-towers").textContent = d.metrics.towers;
    loadOverview(); loadInsights();
  } catch (e) { console.error(e) }
}

async function loadOverview() {
  try {
    let d = await api("/api/analysis/overview");
    if (d.empty) return;
    
    chart("hourChart", "line", {
      labels: d.hourly.labels.map(x => x + ":00"),
      datasets: [{ label: "Records", data: d.hourly.values, borderColor: "#4f5bf0", backgroundColor: "rgba(79,91,240,.14)", fill: true, tension: .4, borderWidth: 3, pointRadius: 0, pointHoverRadius: 6 }]
    });
    
    chart("hourChart2", "bar", {
      labels: d.hourly.labels.map(x => x + ":00"),
      datasets: [{ label: "Records", data: d.hourly.values, backgroundColor: "#4f5bf0", borderRadius: 8, borderSkipped: false }]
    });
    
    chart("typeChart", "doughnut", {
      labels: d.event_types.labels,
      datasets: [{ data: d.event_types.values, backgroundColor: ["#4f5bf0", "#f0647a", "#f5a04a", "#2fc79a", "#8b6cf6", "#38bdf8"], borderWidth: 0, hoverOffset: 8 }]
    });
    
    chart("towerChart", "bar", {
      labels: d.top_towers.labels,
      datasets: [{ label: "Records", data: d.top_towers.values, backgroundColor: "#f0647a", borderRadius: 8, borderSkipped: false }]
    });
    
    if($("avg-duration")) $("avg-duration").textContent = d.avg_duration ?? "—";
    if($("valid-ts")) $("valid-ts").textContent = d.valid_timestamps;
    if($("missing-tower")) $("missing-tower").textContent = d.missing_tower_ids;
  } catch (e) { console.error(e) }
}

// File Upload Logic
const fileInput = $("csv-files");
let selected = [];

if($("browse")) $("browse").onclick = () => fileInput.click();
if(fileInput) fileInput.onchange = () => {
  const incoming = [...fileInput.files].filter(f => f.name.toLowerCase().endsWith(".csv"));
  const seen = new Set(selected.map(f => `${f.name}:${f.size}:${f.lastModified}`));
  for (const f of incoming) if (!seen.has(`${f.name}:${f.size}:${f.lastModified}`) && selected.length < 23) selected.push(f);
  renderSelected(); fileInput.value = "";
};
if($("clear-files")) $("clear-files").onclick = () => { selected = []; renderSelected(); };

function renderSelected() {
  if($("selected-files")) {
    $("selected-files").innerHTML = selected.map((f,i) => `
      <div class="selected-file">▤ ${esc(f.name)} <span class="muted">· ${(f.size / 1024).toFixed(1)} KB</span><button type="button" class="secondary" data-remove-file="${i}">Remove</button></div>
    `).join("");
    $("selected-files").querySelectorAll("[data-remove-file]").forEach(b => b.onclick = () => { selected.splice(Number(b.dataset.removeFile),1); renderSelected(); });
  }
  if($("selected-count")) $("selected-count").textContent = `${selected.length} / 23 files selected`;
  if($("upload-btn")) $("upload-btn").disabled = selected.length < 1 || selected.length > 23;
}

const dz = $("dropzone");
if(dz) {
  ["dragenter", "dragover"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("drag") }));
  ["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove("drag") }));
  dz.addEventListener("drop", e => {
    const incoming = [...e.dataTransfer.files].filter(f => f.name.toLowerCase().endsWith(".csv"));
    const seen = new Set(selected.map(f => `${f.name}:${f.size}:${f.lastModified}`));
    for (const f of incoming) if (!seen.has(`${f.name}:${f.size}:${f.lastModified}`) && selected.length < 23) selected.push(f);
    renderSelected();
  });
}

if($("upload-btn")) {
  $("upload-btn").onclick = async () => {
    if (selected.length < 1 || selected.length > 23) return;
    let fd = new FormData();
    selected.forEach(f => fd.append("files", f));
    $("upload-btn").disabled = true;
    $("upload-status").textContent = "Uploading and validating files…";
    try {
      let r = await api("/api/upload", { method: "POST", body: fd });
      $("upload-status").textContent = `Success: ${r.datasets.length} datasets imported.`;
      toast(`${r.datasets.length} dataset(s) imported and fingerprinted (SHA-256).`, "success");
      const rej = r.datasets.reduce((a, d) => a + (d.rejected_rows || 0), 0);
      if (rej) toast(`${rej} unparseable row(s) were rejected and recorded.`, "error");
      selected = [];
      renderSelected();
      await loadDashboard();
    } catch (e) {
      $("upload-status").textContent = e.message; toast(e.message, "error");
    } finally {
      $("upload-btn").disabled = selected.length < 1 || selected.length > 23;
    }
  };
}

// Map Logic
async function loadMap() {
  if (!window.L) { $("map-note").textContent = "Map library did not load. Check internet access or CDN availability, then refresh."; return; }
  try {
    if (!map) {
      map = L.map("map", { scrollWheelZoom: true }).setView([23.3441, 85.3096], 6);
      tiles = window.createTdaBaseTiles(map, msg => { if ($("map-note")) $("map-note").textContent = msg; });
    }
    setTimeout(() => map && map.invalidateSize(true), 300);
    const d = await api("/api/analysis/towers");
    const pts = (d.towers || []).map(t => ({...t, latitude:Number(t.latitude), longitude:Number(t.longitude)}))
      .filter(t => Number.isFinite(t.latitude) && Number.isFinite(t.longitude) && Math.abs(t.latitude) <= 90 && Math.abs(t.longitude) <= 180);
    map.eachLayer(l => { if (l instanceof L.CircleMarker) map.removeLayer(l) });
    pts.forEach(t => {
      const mapsUrl = `https://www.google.com/maps?q=${t.latitude},${t.longitude}`;
      L.circleMarker([t.latitude, t.longitude], {
        radius: Math.min(14, 5 + Math.sqrt(Number(t.records) || 1)),
        color: "#4f5bf0", weight: 2, fillColor: "#f0647a", fillOpacity: .6
      }).addTo(map).bindPopup(`<b>${esc(t.tower_id)}</b><br>${Number(t.records)||0} records<br><a href="${mapsUrl}" target="_blank" rel="noopener noreferrer">Open in Google Maps</a>`);
    });
    if (pts.length) {
      map.fitBounds(pts.map(p => [p.latitude, p.longitude]), { padding: [25, 25], maxZoom: 14 });
      $("map-note").textContent = `${pts.length} towers mapped from supplied coordinates. These are tower sites, not live device GPS.`;
    } else {
      $("map-note").textContent = "No valid tower coordinates found. Add latitude and longitude columns to your CSV.";
    }
  } catch (e) { $("map-note").textContent = e.message }
}

// Tower map inside the Communication Network page. It maps only coordinates in the uploaded records.
async function loadNetworkMap() {
  const note = $("network-map-note"), el = $("network-map");
  if (!el) return;
  if (!window.L) { note.textContent = "Map library unavailable. Check internet access/CDN and reload."; return; }
  try {
    if (!networkMap) {
      networkMap = L.map(el, { scrollWheelZoom: true }).setView([23.3441, 85.3096], 6);
      window.createTdaBaseTiles(networkMap, msg => { note.textContent = msg; });
    }
    setTimeout(() => networkMap && networkMap.invalidateSize(true), 250);
    const d = await api("/api/analysis/towers");
    const pts = (d.towers || []).map(t => ({...t, latitude:Number(t.latitude), longitude:Number(t.longitude)}))
      .filter(t => Number.isFinite(t.latitude) && Number.isFinite(t.longitude) && Math.abs(t.latitude)<=90 && Math.abs(t.longitude)<=180);
    networkMap.eachLayer(layer => { if (layer instanceof L.CircleMarker) networkMap.removeLayer(layer); });
    pts.forEach(t => {
      const mapsUrl = `https://www.google.com/maps?q=${t.latitude},${t.longitude}`;
      L.circleMarker([t.latitude,t.longitude], {
        radius: Math.min(15, 5 + Math.sqrt(Number(t.records) || 1)), color:"#4f5bf0", weight:2,
        fillColor:"#f0647a", fillOpacity:.68
      }).addTo(networkMap).bindPopup(`<b>${esc(t.tower_id)}</b><br>${Number(t.records)||0} source records<br><a href="${mapsUrl}" target="_blank" rel="noopener noreferrer">Open in Google Maps</a>`);
    });
    if (pts.length) {
      networkMap.fitBounds(pts.map(t => [+t.latitude,+t.longitude]), {padding:[28,28], maxZoom:14});
      note.textContent = `${pts.length} towers plotted from supplied coordinates. Approximate network-site locations, not device GPS.`;
    } else {
      networkMap.setView([23.3441,85.3096],6);
      note.textContent = "No coordinates available. Add latitude and longitude columns to your authorized CDR/tower CSV.";
    }
  } catch (e) { note.textContent = e.message || "Unable to load tower map."; }
}

// Network Graph Logic
async function loadNetwork() {
  try {
    let d = await api("/api/analysis/network");
    if (!window.cytoscape) {
      $("network-graph").innerHTML = '<div class="empty">Network graph library unavailable. Check internet access/CDN and reload.</div>';
      $("network-note").textContent = `${d.nodes.length} nodes and ${d.edges.length} observed links returned by the analysis API.`;
      return;
    }
    if (cy) cy.destroy();
    cy = cytoscape({
      container: $("network-graph"),
      elements: [
        ...d.nodes.map(n => ({ data: { id: n.id, label: n.label, count: n.count } })),
        ...d.edges.map((e, i) => ({ data: { id: "e" + i, source: e.source, target: e.target, weight: e.weight } }))
      ],
      style: [
        { selector: "node", style: { "background-color": "#4f5bf0", "border-width": 3, "border-color": "#f0647a", "label": "data(label)", "color": cssVar("--text"), "font-size": 9, "text-valign": "bottom", "text-margin-y": 6, "width": "mapData(count,1,30,18,38)", "height": "mapData(count,1,30,18,38)" } },
        { selector: "edge", style: { "line-color": "#9aa6ff", "width": "mapData(weight,1,10,1,5)", "curve-style": "bezier", "opacity": .65 } }
      ],
      layout: { name: "cose", animate: false },
      minZoom: .3, maxZoom: 2
    });
    $("network-note").textContent = `${d.nodes.length} masked nodes and ${d.edges.length} observed directed links. Graph is based only on supplied caller/receiver fields.`;
  } catch (e) { $("network-note").textContent = e.message }
}

// Advanced telecom forensic analysis (Feature 2).
async function loadTelecomIntelligence() {
  if (!$('telecom-run')) return;
  $('telecom-status').textContent = 'Analyzing uploaded telecom records…';
  try {
    const n = $('telecom-number').value.trim();
    const d = await api('/api/analysis/telecom-intelligence' + (n ? '?number=' + encodeURIComponent(n) : ''));
    if (d.empty) { $('telecom-status').textContent = d.message; return; }
    $('telecom-metrics').innerHTML = Object.entries({Records:d.metrics.total_records, 'Unique numbers':d.metrics.unique_numbers, 'Valid party pairs':d.metrics.valid_party_pairs, 'Average duration (sec)':d.metrics.average_duration ?? '—', 'Valid timestamps':d.metrics.valid_timestamps}).map(([k,v])=>`<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join('');
    const renderRows = (arr, nameKey, countKey) => arr.length ? arr.map(x=>`<div class="selected-file"><b>${esc(x[nameKey])}</b><span>${Number(x[countKey]).toLocaleString()} records</span></div>`).join('') : '<div class="empty">No values available.</div>';
    $('telecom-callers').innerHTML = renderRows(d.top_callers,'identifier','interactions');
    $('telecom-receivers').innerHTML = renderRows(d.top_receivers,'identifier','interactions');
    $('telecom-hours').innerHTML = d.hourly_activity.length ? d.hourly_activity.map(x=>`<div class="selected-file"><b>${String(x.hour).padStart(2,'0')}:00</b><span>${x.records} records</span></div>`).join('') : '<div class="empty">No valid timestamps.</div>';
    $('telecom-durations').innerHTML = d.duration_buckets.map(x=>`<div class="selected-file"><b>${esc(x.bucket)}</b><span>${x.records} records</span></div>`).join('');
    $('telecom-profile').innerHTML = d.number_profile ? `<h4>Focused profile · ${esc(d.number_profile.number)}</h4><div class="selected-file">${d.number_profile.record_count} records · ${d.number_profile.as_caller} outgoing-side · ${d.number_profile.as_receiver} incoming-side</div><div class="selected-file">First seen: ${esc(d.number_profile.first_seen||'—')} · Last seen: ${esc(d.number_profile.last_seen||'—')}</div><div class="selected-file">Source record IDs: ${d.number_profile.source_record_ids.join(', ') || '—'}</div><h4>Frequent counterparties</h4>${renderRows(d.number_profile.top_counterparties,'identifier','interactions')}` : '<div class="empty">Enter a number above and run again for an individual profile.</div>';
    $('telecom-status').textContent = d.method_note;
  } catch(e) { $('telecom-status').textContent = e.message; }
}
if ($('telecom-run')) $('telecom-run').onclick = loadTelecomIntelligence;

// Communication relationship intelligence (Feature 3).
async function loadRelationshipIntelligence() {
  if (!$('relationship-intel-run')) return;
  $('relationship-intel-status').textContent = 'Building relationship summaries…';
  try {
    const p = new URLSearchParams();
    const n=$('relationship-number').value.trim(), a=$('relationship-compare-a').value.trim(), b=$('relationship-compare-b').value.trim();
    const lim=$('relationship-limit').value || '20';
    if(n) p.set('number',n); if(a) p.set('compare_a',a); if(b) p.set('compare_b',b); p.set('limit',lim);
    const d=await api('/api/analysis/relationship-intelligence?'+p.toString());
    if(d.empty) { $('relationship-intel-status').textContent=d.message; return; }
    $('relationship-intel-metrics').innerHTML=Object.entries({'Directed pairs':d.metrics.directed_pairs,'Unique numbers':d.metrics.unique_numbers,'Reciprocal pairs':d.metrics.reciprocal_pairs,'Reciprocal pair ratio':d.metrics.reciprocal_pair_percentage+'%'}).map(([k,v])=>`<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join('');
    $('relationship-intel-top').innerHTML=d.top_relationships.length?d.top_relationships.map(x=>`<div class="selected-file"><b>${esc(x.caller)} → ${esc(x.receiver)}</b><span>${x.interactions} interactions</span><div class="muted small">${esc(x.first_seen||'—')} to ${esc(x.last_seen||'—')} · Source rows: ${x.source_record_ids.join(', ')}</div></div>`).join(''):'<div class="empty">No caller/receiver pairs.</div>';
    $('relationship-intel-profile').innerHTML=d.number_profile?`<div class="selected-file"><b>${esc(d.number_profile.number)}</b> · ${d.number_profile.interactions} interactions · ${d.number_profile.unique_contacts} unique contacts</div><div class="selected-file">Incoming-side: ${d.number_profile.incoming} · Outgoing-side: ${d.number_profile.outgoing}</div>`+(d.number_profile.contacts.map(x=>`<div class="selected-file">${esc(x.identifier)} · ${x.interactions} interactions</div>`).join('')||'<div class="empty">No contacts found.</div>'):'<div class="empty">Enter a number for its contact profile.</div>';
    $('relationship-intel-shared').innerHTML=d.comparison_performed?(d.shared_contacts.length?d.shared_contacts.map(x=>`<div class="selected-file"><b>${esc(x.identifier)}</b> · A: ${x.a_interactions} interactions · B: ${x.b_interactions} interactions</div>`).join(''):'<div class="empty">No shared contacts found for these two numbers.</div>'):'<div class="empty">Enter both comparison numbers to compare their observed contacts.</div>';
    $('relationship-intel-status').textContent=d.method_note;
  } catch(e) { $('relationship-intel-status').textContent=e.message; }
}
if ($('relationship-intel-run')) $('relationship-intel-run').onclick = loadRelationshipIntelligence;

// AI Findings Logic
async function loadAI() {
  try {
    let d = await api("/api/analysis/ai");
    $("findings").innerHTML = d.findings.length ? d.findings.map(f => `
      <div class="finding">
        <span class="severity ${f.severity}">${f.severity.toUpperCase()}</span>
        <h4>${esc(f.title)}</h4>
        <p>${esc(f.detail)}</p>
      </div>
    `).join("") : `<div class="empty">${esc(d.summary)}</div>`;
  } catch (e) { $("findings").textContent = e.message }
}

if($("refresh-ai")) $("refresh-ai").onclick = loadAI;

// Cases Logic
if($("create-case")) {
  $("create-case").onclick = async () => {
    try {
      let r = await api("/api/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: $("case-title").value, description: $("case-desc").value })
      });
      $("case-status").textContent = "Case created: " + r.id;
      $("case-title").value = "";
      $("case-desc").value = "";
      loadCases();
    } catch (e) { $("case-status").textContent = e.message }
  };
}

async function loadCases() {
  try {
    let d = await api("/api/cases");
    currentCases = d.cases;
    $("case-list").innerHTML = d.cases.length ? d.cases.map(c => `
      <div class="case-item">
        <b>${esc(c.title)} <span class="tag">${esc(c.status)}</span></b>
        <small>${c.id} · ${new Date(c.created_at).toLocaleString()}</small>
      </div>
    `).join("") : '<div class="empty">No cases created yet.</div>';
    
    const opts = '<option value="">Select case</option>' + d.cases.map(c => `<option value="${c.id}">${esc(c.title)}</option>`).join("");
    $("evidence-case").innerHTML = opts;
    if ($("notes-case")) { const keep = $("notes-case").value; $("notes-case").innerHTML = opts; $("notes-case").value = keep; }
  } catch (e) { $("case-list").textContent = e.message }
}

if($("add-evidence")) {
  $("add-evidence").onclick = async () => {
    let cid = $("evidence-case").value, f = $("evidence-file").files[0];
    if (!cid || !f) { $("evidence-status").textContent = "Select a case and evidence file."; return }
    let fd = new FormData();
    fd.append("file", f);
    try {
      let r = await api(`/api/cases/${cid}/evidence`, { method: "POST", body: fd });
      $("evidence-status").textContent = `Evidence registered. SHA-256: ${r.sha256}`;
      loadEvidence(cid);
    } catch (e) { $("evidence-status").textContent = e.message }
  };
}

async function loadEvidence(cid) {
  let d = await api(`/api/cases/${cid}/evidence`);
  $("evidence-list").innerHTML = d.evidence.map(e => `
    <div class="case-item">
      <b>${esc(e.filename)}</b>
      <small>${e.sha256}</small>
      <button class="ghost verify" data-id="${e.id}">Verify integrity</button>
    </div>
  `).join("");
  
  document.querySelectorAll(".verify").forEach(b => b.onclick = async () => {
    let r = await api(`/api/evidence/${b.dataset.id}/verify`);
    $("evidence-status").textContent = r.valid ? "Integrity verified: SHA-256 matches." : "WARNING: hash mismatch or file missing.";
  });
}

if($("evidence-case")) {
  $("evidence-case").onchange = e => {
    if (e.target.value) loadEvidence(e.target.value);
    else $("evidence-list").innerHTML = "";
  };
}

async function loadAudit() {
  try {
    let d = await api("/api/audit");
    $("audit-list").innerHTML = d.logs.map(x => `
      <div class="dataset-item">
        <b>${esc(x.action)}</b>
        <span>${esc(x.actor)}</span>
        <span>${esc(x.detail)}</span>
        <span>${new Date(x.event_at).toLocaleString()}</span>
      </div>
    `).join("") || "No events";
  } catch (e) { $("audit-list").textContent = e.message }
}

// Report Downloads
document.querySelectorAll("[data-download]").forEach(a => a.onclick = async e => {
  e.preventDefault();
  try {
    let blob = await api(a.getAttribute("href"));
    let url = URL.createObjectURL(blob), link = document.createElement("a");
    link.href = url;
    link.download = a.href.split(".").pop() === "pdf" ? "tower_analysis.pdf" : a.href.split(".").pop() === "xlsx" ? "tower_analysis.xlsx" : "tower_analysis.csv";
    link.click();
    URL.revokeObjectURL(url);
  } catch (err) { alert(err.message) }
});

// HTML Escape Helper
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Game-inspired dashboard motion: reveal cards as they enter view.
function initDashboardMotion() {
  const items = document.querySelectorAll("#page-overview .reveal");
  if (!("IntersectionObserver" in window)) { items.forEach(el => el.classList.add("is-visible")); return; }
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) { entry.target.classList.add("is-visible"); observer.unobserve(entry.target); }
    });
  }, { threshold: .12 });
  items.forEach((el, index) => { el.style.transitionDelay = `${Math.min(index % 4, 3) * 85}ms`; observer.observe(el); });
}
initDashboardMotion();

// AI Chat, Search and Investigation tabs (all responses are grounded in uploaded records).
document.querySelectorAll("[data-ai-tab]").forEach(b => b.onclick = () => {
  ["chat","search","investigation"].forEach(k => $("ai-"+k+"-panel").classList.toggle("hidden", k !== b.dataset.aiTab));
});
if($("ai-chat-send")) $("ai-chat-send").onclick = async () => {
  const message = $("ai-chat-input").value.trim(); if(!message) return;
  $("ai-chat-answer").textContent = "Analyzing uploaded records…";
  try { const r = await api("/api/analysis/chat", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({message})}); $("ai-chat-answer").textContent = r.answer + " " + r.disclaimer; } catch(e) { $("ai-chat-answer").textContent = e.message; }
};
if($("ai-search-run")) $("ai-search-run").onclick = async () => {
  const q = $("ai-search-input").value.trim(); if(!q) return;
  try { const r = await api("/api/analysis/search?q="+encodeURIComponent(q)); $("ai-search-results").innerHTML = r.results.length ? r.results.map(x=>`<div class="selected-file">#${x.id} · ${esc(x.caller||"—")} → ${esc(x.receiver||"—")} · ${esc(x.tower_id||"—")} · ${esc(x.timestamp||"—")}</div>`).join("") : "No matching records."; } catch(e) { $("ai-search-results").textContent=e.message; }
};
if($("relationship-run")) $("relationship-run").onclick = async () => {
  $("relationship-results").textContent="Reviewing caller–receiver pairs…";
  try { const r=await api("/api/analysis/relationships"); $("relationship-results").innerHTML = r.available && r.relationships.length ? r.relationships.map(x=>`<div class="selected-file"><b>${esc(x.caller)} → ${esc(x.receiver)}</b> · ${x.interactions} interactions · ${esc(x.reasons.join(", "))}<div class="muted">${esc(x.first_seen||"")} to ${esc(x.last_seen||"")} · Review lead only</div></div>`).join("") : "No caller–receiver fields or review leads were found in the uploaded data."; } catch(e) { $("relationship-results").textContent=e.message; }
};


// Cross-file overlap and data quality.
if ($("cross-file-run")) $("cross-file-run").onclick = async () => {
  $("cross-file-results").textContent = "Comparing datasets…";
  try {
    const r = await api("/api/analysis/cross-file");
    const shared = [...r.shared_numbers.map(x=>({...x,kind:"number"})), ...r.shared_towers.map(x=>({...x,kind:"tower"}))];
    $("cross-file-results").innerHTML =
      `<div class="selected-file"><b>${r.datasets.length} datasets compared</b></div>` +
      (shared.length ? shared.slice(0,100).map(x=>`<div class="selected-file"><b>${esc(x.kind)}:</b> ${esc(x.value)} · appears in ${x.dataset_count} datasets</div>`).join("") : `<div class="empty">No shared caller, receiver or tower values found across datasets.</div>`) +
      `<p class="muted small">${esc(r.note)}</p>`;
  } catch(e) { $("cross-file-results").textContent=e.message; }
};
if ($("quality-run")) $("quality-run").onclick = async () => {
  $("quality-results").textContent = "Checking records…";
  try {
    const r=await api("/api/analysis/data-quality");
    $("quality-results").innerHTML = r.empty ? "No records uploaded." :
      `<div class="selected-file"><b>${r.total_records.toLocaleString()} records checked</b></div>` +
      r.checks.map(x=>`<div class="selected-file">${esc(x.field)} · ${x.missing} ${x.percentage===null?"":`(${x.percentage}%)`}</div>`).join("");
  } catch(e) { $("quality-results").textContent=e.message; }
};

// Common numbers across towers (core tower-dump question).
if ($("common-run")) $("common-run").onclick = async () => {
  const towers = $("common-towers").value.trim();
  if (!towers.includes(",")) { $("common-results").textContent = "Enter at least two tower IDs separated by commas."; return; }
  $("common-results").textContent = "Searching…";
  const q = new URLSearchParams({ towers, party: $("common-party").value });
  if ($("common-start").value) q.set("start", new Date($("common-start").value).toISOString());
  if ($("common-end").value) q.set("end", new Date($("common-end").value).toISOString());
  try {
    const r = await api("/api/analysis/common-numbers?" + q);
    $("common-results").innerHTML = r.empty ? "No records uploaded." :
      `<div class="selected-file"><b>${r.count} number(s) seen on 2+ of: ${r.towers.map(esc).join(", ")}</b></div>` +
      r.results.map(x => `<div class="selected-file"><b>${esc(x.number)}</b> · ${x.tower_count} towers (${x.towers_seen.map(esc).join(", ")}) · ${x.records} records<br><span class="muted small">${esc(x.first_seen||"")} → ${esc(x.last_seen||"")}</span></div>`).join("") +
      `<p class="muted small">${esc(r.note)}</p>`;
  } catch (e) { $("common-results").textContent = e.message; }
};

// Impossible-travel check.
if ($("travel-run")) $("travel-run").onclick = async () => {
  $("travel-results").textContent = "Analyzing movement…";
  try {
    const r = await api(`/api/analysis/impossible-travel?max_kmh=${encodeURIComponent($("travel-speed").value || 250)}`);
    $("travel-results").innerHTML = r.empty ? "No records uploaded." :
      `<div class="selected-file"><b>${r.count} flagged movement(s)</b></div>` +
      (r.results||[]).map(x => `<div class="selected-file"><b>${esc(x.number)}</b> · ${esc(x.from_tower)} → ${esc(x.to_tower)} · ${x.distance_km} km in ${x.elapsed_minutes} min${x.speed_kmh===null?" (simultaneous)":` (${x.speed_kmh} km/h)`}</div>`).join("") +
      `<p class="muted small">${esc(r.note)}</p>`;
  } catch (e) { $("travel-results").textContent = e.message; }
};

// Chronological replay controls.
function renderReplayEvent() {
  if (!replayEvents.length) return;
  const e=replayEvents[replayIndex];
  $("replay-range").value=String(replayIndex);
  $("replay-current").innerHTML=`<b>Event ${replayIndex+1} / ${replayEvents.length}</b><p>${esc(e.timestamp)} · ${esc(e.caller||"—")} → ${esc(e.receiver||"—")}</p><p>Tower: ${esc(e.tower_id||"—")} · Duration: ${esc(e.duration??"—")} · Record #${e.record_id}</p>`;
  $("replay-status").textContent=`Dataset ${e.dataset_id} · Recorded event only`;
  document.querySelectorAll("[data-replay-index]").forEach(el=>el.classList.toggle("active",Number(el.dataset.replayIndex)===replayIndex));
}
function stopReplay() { if(replayTimer) clearInterval(replayTimer); replayTimer=null; }
function playReplay() {
  if(!replayEvents.length) return;
  stopReplay();
  replayTimer=setInterval(()=>{
    if(replayIndex>=replayEvents.length-1){stopReplay();return;}
    replayIndex++;renderReplayEvent();
  },1200);
}
if($("replay-load")) $("replay-load").onclick=async()=>{
  stopReplay();$("replay-status").textContent="Reconstructing event sequence…";
  try {
    const n=$("replay-number").value.trim();
    const r=await api("/api/analysis/replay?number="+encodeURIComponent(n));
    replayEvents=r.events;replayIndex=0;
    $("replay-range").max=String(Math.max(0,replayEvents.length-1));
    $("replay-range").disabled=!replayEvents.length;
    $("replay-play").disabled=!replayEvents.length;$("replay-pause").disabled=!replayEvents.length;
    $("replay-events").innerHTML=replayEvents.map((e,i)=>`<div class="selected-file" data-replay-index="${i}"><b>${esc(e.timestamp)}</b> · ${esc(e.caller||"—")} → ${esc(e.receiver||"—")} · ${esc(e.tower_id||"—")}</div>`).join("")||"No timestamped events found.";
    $("replay-events").querySelectorAll("[data-replay-index]").forEach(el=>el.onclick=()=>{stopReplay();replayIndex=Number(el.dataset.replayIndex);renderReplayEvent();});
    if(replayEvents.length)renderReplayEvent();else $("replay-current").textContent="No event selected.";
  } catch(e){$("replay-status").textContent=e.message;}
};
if($("replay-play")) $("replay-play").onclick=playReplay;
if($("replay-pause")) $("replay-pause").onclick=stopReplay;
if($("replay-range")) $("replay-range").oninput=()=>{stopReplay();replayIndex=Number($("replay-range").value);renderReplayEvent();};

// Evidence custody history.
const originalLoadEvidence=loadEvidence;
loadEvidence=async function(cid){
  await originalLoadEvidence(cid);
  const selectedEvidence=document.querySelector("#evidence-list [data-id]");
  if(selectedEvidence){
    const id=selectedEvidence.dataset.id;
    try{
      const r=await api(`/api/evidence/${id}/custody`);
      $("custody-list").innerHTML="<h4>Chain-of-custody events</h4>"+r.events.map(x=>`<div class="selected-file">${esc(x.event_at)} · <b>${esc(x.action)}</b> · ${esc(x.actor)} · ${esc(x.note)}</div>`).join("");
    }catch(e){$("custody-list").textContent=e.message;}
  } else $("custody-list").innerHTML="";
};

if($("natural-query-run")) $("natural-query-run").onclick=async()=>{
  const query=$("natural-query").value.trim(); if(!query)return;
  $("natural-query-results").textContent="Interpreting query…";
  try{
    const r=await api("/api/analysis/natural-search",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({query})});
    $("natural-query-results").innerHTML=`<div class="selected-file"><b>Interpreted filters:</b> ${esc(JSON.stringify(r.interpretation||{}))}</div>`+
      (r.events.length?r.events.map(x=>`<div class="selected-file">#${x.record_id} · ${esc(x.timestamp)} · ${esc(x.caller||"—")} → ${esc(x.receiver||"—")} · ${esc(x.tower_id||"—")}</div>`).join(""):"<div class='empty'>No matching events. Check the interpreted filters and source data.</div>")+
      `<p class="muted small">${esc(r.note||"")}</p>`;
  }catch(e){$("natural-query-results").textContent=e.message;}
};


/* ==========================================================================
   v2.1 UI layer: theme, motion, toasts, command palette, insights, case notes
   ========================================================================== */
function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim() || "#6a7399"; }
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
// Shared basemap for all three maps. Uses Esri World Street Map (no API key required).
// Avoids OpenStreetMap volunteer tile endpoints (usage-policy blocks) and CARTO
// basemaps which now require a free API key (tiles otherwise show "API KEY REQUIRED").
window.createTdaBaseTiles = function (leafletMap, onStatus) {
  const esri = L.tileLayer(
    "https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}",
    { maxZoom: 19, attribution: 'Tiles © Esri — Source: Esri, DeLorme, NAVTEQ' }
  );
  esri.on("tileerror", () => {
    if (typeof onStatus === "function") onStatus("Map tiles could not be loaded. Check your internet connection, firewall, or provider availability, then refresh.");
  });
  esri.addTo(leafletMap);
  return esri;
};

// Illustration (one template, unique gradient ids per copy)
document.querySelectorAll("[data-art]").forEach((slot, i) => {
  const tpl = $("tpl-art"); if (!tpl) return;
  slot.innerHTML = tpl.innerHTML.replace(/\bid="(g\w+)"/g, `id="$1-${i}"`).replace(/url\(#(g\w+)\)/g, `url(#$1-${i})`);
});

// Theme
function setTheme(t, silent) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("tda_theme", t); } catch {}
  if ($("theme-toggle")) $("theme-toggle").textContent = t === "dark" ? "☀" : "☾";
  if (!silent && token && !$("app").classList.contains("hidden")) { loadOverview(); }
}
setTheme(document.documentElement.dataset.theme || "light", true);
if ($("theme-toggle")) $("theme-toggle").onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");

// Toasts
function toast(msg, type = "info") {
  const box = $("toasts"); if (!box) return;
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.innerHTML = `<i>${type === "error" ? "!" : type === "success" ? "✓" : "i"}</i><div>${esc(msg)}</div>`;
  box.appendChild(el);
  setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 350); }, 4000);
}

// Count-up numbers for KPI tiles
function countUp(el, to, fmt = v => Math.round(v).toLocaleString()) {
  el.dataset.done = String(to);
  if (reduceMotion) { el.textContent = fmt(to); return; }
  el.dataset.anim = "1"; const t0 = performance.now(), dur = 1200;
  const step = t => {
    const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 4);
    el.textContent = fmt(to * e);
    if (k < 1) requestAnimationFrame(step); else { el.textContent = fmt(to); delete el.dataset.anim; }
  };
  requestAnimationFrame(step);
}
const kpiObserver = new MutationObserver(list => list.forEach(m => {
  const el = m.target.nodeType === 3 ? m.target.parentElement : m.target;
  if (!el || el.dataset.anim) return;
  const raw = (el.textContent || "").replace(/,/g, "");
  if (/^\d+$/.test(raw) && +raw > 0 && el.dataset.done !== raw) countUp(el, +raw);
}));
["m-records", "m-datasets", "m-towers", "m-cases", "hero-records", "hero-towers"].forEach(id => $(id) && kpiObserver.observe($(id), { childList: true, characterData: true, subtree: true }));

// Pointer effects: card spotlight + hero parallax
document.addEventListener("pointermove", e => {
  const t = e.target.closest && e.target.closest(".panel,.metric,.report-card,.mission-card");
  if (t) { const r = t.getBoundingClientRect(); t.style.setProperty("--mx", (e.clientX - r.left) + "px"); t.style.setProperty("--my", (e.clientY - r.top) + "px"); }
  const hero = e.target.closest && e.target.closest(".adventure-hero");
  const scene = $("hero-scene");
  if (scene && !reduceMotion) {
    if (hero) { const r = hero.getBoundingClientRect(); scene.style.transform = `translate3d(${((e.clientX - r.left) / r.width - .5) * -16}px,${((e.clientY - r.top) / r.height - .5) * -12}px,0)`; }
    else scene.style.transform = "";
  }
});

// Navigation extras
function afterNavigate(page) {
  document.querySelector(".sidebar").classList.remove("open");
  window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" });
  const pg = $("page-" + page);
  if (pg && page !== "overview") [pg, ...pg.querySelectorAll(".two-col,.metrics,.report-grid")].forEach(c => {
    c.classList.add("stagger"); [...c.children].forEach((ch, i) => ch.style.setProperty("--i", Math.min(i, 8)));
  });
  if (page === "overview") loadInsights();
}
if ($("menu-toggle")) $("menu-toggle").onclick = () => document.querySelector(".sidebar").classList.toggle("open");

// Insights: health gauge, heatmap, activity feed
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
async function loadInsights() {
  try {
    const [hs, hm, ac] = await Promise.all([api("/api/analysis/health-score"), api("/api/analysis/heatmap"), api("/api/activity")]);
    renderHealth(hs); renderHeatmap(hm); renderActivity(ac.events);
  } catch (e) { console.error(e); }
}
function renderHealth(h) {
  const score = h.empty ? 0 : h.score;
  $("health-grade").textContent = h.empty ? "NO DATA" : h.grade.toUpperCase();
  $("hero-score").textContent = h.empty ? "—" : score + "%";
  requestAnimationFrame(() => setTimeout(() => { $("gauge-bar").style.strokeDashoffset = 326.7 * (1 - score / 100); }, 80));
  countUp($("gauge-num"), score);
  $("health-list").innerHTML = h.empty ? '<div class="empty">Import data to compute a readiness score.</div>' :
    h.components.map(c => `<div class="health-row"><span>${esc(c.label)}</span><b>${c.pct}%</b><i style="--w:0%" data-w="${c.pct}%"></i></div>`).join("");
  setTimeout(() => document.querySelectorAll(".health-row i").forEach(i => i.style.setProperty("--w", i.dataset.w)), 120);
}
function renderHeatmap(h) {
  const box = $("heatmap");
  if (h.empty) { box.innerHTML = '<div class="empty" style="grid-column:1/-1">No timestamped records yet.</div>'; $("hm-legend").innerHTML = ""; return; }
  let html = "<span></span>" + Array.from({ length: 24 }, (_, i) => `<span class="hm-hour">${i % 3 === 0 ? i : ""}</span>`).join("");
  h.matrix.forEach((row, d) => {
    html += `<span class="hm-day">${DAYS[d]}</span>`;
    row.forEach((n, hr) => {
      const v = h.max ? n / h.max : 0;
      html += `<span class="hm-cell" style="--d:${d * 24 + hr};background:rgba(${n ? "79,91,240" : "120,130,200"},${n ? (.14 + .86 * v).toFixed(2) : .08})" title="${DAYS[d]} ${String(hr).padStart(2, "0")}:00 UTC — ${n} record${n === 1 ? "" : "s"}"></span>`;
    });
  });
  box.innerHTML = html;
  $("hm-legend").innerHTML = `<span>Peak: <b>${DAYS[h.peak.weekday]} ${String(h.peak.hour).padStart(2, "0")}:00</b> (${h.peak.count.toLocaleString()})</span><span>Night share (22:00–06:00): <b>${h.night_share_pct}%</b></span>`;
}
const ACTION_UI = {
  LOGIN: ["⎆", "Signed in"], UPLOAD_BATCH: ["⇧", "Imported datasets"], CREATE_CASE: ["⬡", "Created a case"], UPDATE_CASE: ["⬡", "Updated a case"],
  ADD_EVIDENCE: ["◈", "Registered evidence"], VERIFY_EVIDENCE: ["✓", "Verified evidence hash"], COMMON_NUMBERS: ["⌖", "Common-number search"],
  IMPOSSIBLE_TRAVEL: ["➶", "Impossible-travel check"], CASE_REPORT: ["▤", "Generated case report"], ADD_NOTE: ["✎", "Added a case note"],
  EXPORT_CSV: ["▤", "Exported CSV"], EXPORT_XLSX: ["▤", "Exported Excel"], EXPORT_PDF: ["▤", "Exported PDF"], AI_CHAT: ["✦", "Asked the assistant"],
  PASSWORD_CHANGED: ["🔒", "Changed password"], AUDIT_VERIFY: ["✓", "Verified audit chain"], CROSS_FILE_ANALYSIS: ["◫", "Cross-file analysis"]
};
function timeAgo(iso) {
  const s = Math.max(1, (Date.now() - new Date(iso)) / 1000);
  return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + " min ago" : s < 86400 ? Math.floor(s / 3600) + " h ago" : new Date(iso).toLocaleDateString();
}
function renderActivity(ev) {
  $("activity-feed").innerHTML = ev.length ? ev.map((e, i) => {
    const [ic, label] = ACTION_UI[e.action] || ["•", e.action.toLowerCase().replace(/_/g, " ")];
    return `<div class="feed-item" style="--d:${i}"><span class="feed-dot">${ic}</span><div><b>${esc(label)}</b><small>${esc(e.actor)} · ${timeAgo(e.event_at)}</small></div></div>`;
  }).join("") : '<div class="empty">No activity yet.</div>';
}

// Live monitor polls the latest uploaded rows; it does not connect to a carrier.
async function loadLiveMonitor() {
  if (!$("live-status")) return;
  try {
    const d = await api("/api/analysis/live-monitor?limit=40");
    const m = d.metrics || {};
    $("live-metrics").innerHTML = Object.entries({
      "Incoming events":m.incoming||0, "Outgoing events":m.outgoing||0, "SMS events":m.sms||0,
      "Records with tower":m.with_tower||0, "IP fields found":m.with_ip||0, "Total source records":d.total_records||0
    }).map(([k,v])=>`<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join("");
    const rows = d.calls || [];
    $("live-calls").innerHTML = rows.length ? `<table class="data-table"><thead><tr><th>Time</th><th>Caller</th><th>Receiver</th><th>Duration</th><th>Tower</th><th>IP</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.timestamp||"—")}</td><td>${esc(r.caller||"—")}</td><td>${esc(r.receiver||"—")}</td><td>${esc(r.duration_seconds==null?"—":r.duration_seconds+" sec")}</td><td>${esc(r.tower_id||"—")}</td><td>${esc(r.ip_address||"—")}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">No records yet. Import an authorized CDR CSV to populate monitoring.</div>';
    const ips = d.ip_sessions || [];
    $("live-ips").innerHTML = ips.length ? ips.map(x=>`<div class="selected-file"><b>${esc(x.ip_address)}</b><span>${esc(x.timestamp||"No timestamp")} · ${esc(x.tower_id||"No tower")} · Record #${esc(x.source_record_id)}</span></div>`).join("") : '<div class="empty">No IP/session fields found in uploaded records. Import a separate authorized session log containing an IP column.</div>';
    $("live-status").textContent = `Updated from ${d.total_records||0} uploaded records. Source: workspace dataset, not a carrier live feed.`;
    $("live-updated").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch(e) { $("live-status").textContent = e.message; }
}
function startLiveRefresh() {
  stopLiveRefresh();
  loadLiveMonitor();
  liveRefreshTimer = setInterval(() => {
    if (!$("page-live")?.classList.contains("hidden")) loadLiveMonitor();
  }, 15000);
}
function stopLiveRefresh() {
  if (liveRefreshTimer) { clearInterval(liveRefreshTimer); liveRefreshTimer = null; }
}
if ($("live-refresh")) $("live-refresh").onclick = loadLiveMonitor;

// Audit-chain verification
if ($("audit-verify")) $("audit-verify").onclick = async () => {
  try {
    const r = await api("/api/audit/verify");
    $("audit-verify-status").textContent = r.valid ? `Chain intact · ${r.entries} entries · head ${r.head_hash ? r.head_hash.slice(0, 16) + "…" : "—"}` : `Chain BROKEN at entry #${r.first_broken_id}`;
    toast(r.valid ? "Audit chain verified — no tampering detected." : "Audit chain broken — investigate immediately.", r.valid ? "success" : "error");
  } catch (e) { toast(e.message, "error"); }
};

// Case notes + case report
async function loadNotes() {
  const id = $("notes-case").value;
  if (!id) { $("notes-list").innerHTML = '<div class="empty">Select a case to see its notes.</div>'; return; }
  try {
    const r = await api(`/api/cases/${id}/notes`);
    $("notes-list").innerHTML = r.notes.length ? r.notes.map((n, i) => `<div class="case-item" style="--d:${i}"><b>${esc(n.author)} <small>· ${new Date(n.created_at).toLocaleString()}</small></b>${esc(n.body)}</div>`).join("") : '<div class="empty">No notes yet.</div>';
  } catch (e) { $("notes-list").textContent = e.message; }
}
if ($("notes-case")) $("notes-case").onchange = loadNotes;
if ($("note-add")) $("note-add").onclick = async () => {
  const id = $("notes-case").value, body = $("note-body").value.trim();
  if (!id || !body) { $("note-status").textContent = "Select a case and write a note."; return; }
  try {
    await api(`/api/cases/${id}/notes`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ body }) });
    $("note-body").value = ""; $("note-status").textContent = ""; toast("Note saved and logged in the audit trail.", "success"); loadNotes();
  } catch (e) { toast(e.message, "error"); }
};
if ($("case-report-btn")) $("case-report-btn").onclick = async () => {
  const id = $("notes-case").value;
  if (!id) { toast("Select a case first.", "error"); return; }
  try {
    const blob = await api(`/api/cases/${id}/report.pdf`);
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `case_${id.slice(0, 8)}_report.pdf`; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000); toast("Case report generated.", "success");
  } catch (e) { toast(e.message, "error"); }
};

// Command palette (Ctrl/Cmd + K)
const PAGE_CMDS = [["overview", "Command Center", "⌂"], ["upload", "Data import", "⇧"], ["analytics", "Analytics", "◫"], ["geo", "Geo map", "⌖"], ["network", "Network graph", "⌘"], ["live", "Live monitoring", "◉"],
  ["ai", "AI workspace", "✦"], ["replay", "Investigation replay", "▶"], ["cases", "Cases & evidence", "⬡"], ["reports", "Reports", "▤"], ["audit", "Audit log", "◷"]];
const viaAI = (fn) => () => { navigate("ai"); setTimeout(fn, 350); };
const ACTION_CMDS = [
  { icon: "◐", label: "Toggle light / dark theme", hint: "Theme", run: () => $("theme-toggle").click() },
  { icon: "⌖", label: "Find common numbers across towers", hint: "Analysis", run: viaAI(() => $("common-towers").focus()) },
  { icon: "➶", label: "Run impossible-travel check", hint: "Analysis", run: viaAI(() => $("travel-run").click()) },
  { icon: "✓", label: "Run data-quality checks", hint: "Analysis", run: viaAI(() => $("quality-run").click()) },
  { icon: "🔒", label: "Verify audit chain", hint: "Integrity", run: () => { navigate("audit"); setTimeout(() => $("audit-verify").click(), 350); } },
  { icon: "↪", label: "Sign out", hint: "Session", run: () => $("logout").click() }
];
let palIdx = 0, palItems = [];
function paletteBuild(q) {
  q = q.trim().toLowerCase();
  const items = [];
  if (q.length >= 2) items.push({ icon: "⌕", label: `Search records for “${q}”`, hint: "Records", run: () => { navigate("ai"); document.querySelector('[data-ai-tab="search"]').click(); $("ai-search-input").value = q; setTimeout(() => $("ai-search-run").click(), 300); } });
  PAGE_CMDS.forEach(([pg, label, icon]) => items.push({ icon, label: "Go to " + label, hint: "Navigate", run: () => navigate(pg) }));
  ACTION_CMDS.forEach(a => items.push(a));
  palItems = items.filter((it, i) => !q || (i === 0 && q.length >= 2) || it.label.toLowerCase().includes(q) || it.hint.toLowerCase().includes(q));
  palIdx = 0; paletteRender();
}
function paletteRender() {
  $("palette-list").innerHTML = palItems.length ? palItems.map((it, i) => `<div class="palette-item ${i === palIdx ? "active" : ""}" data-i="${i}"><i>${it.icon}</i>${esc(it.label)}<small>${esc(it.hint)}</small></div>`).join("") : '<div class="empty">No matching commands.</div>';
  const a = $("palette-list").querySelector(".active"); if (a) a.scrollIntoView({ block: "nearest" });
}
function paletteOpen() { if ($("app").classList.contains("hidden")) return; $("palette").classList.remove("hidden"); $("palette-input").value = ""; paletteBuild(""); $("palette-input").focus(); }
function paletteClose() { $("palette").classList.add("hidden"); }
function paletteRun(i) { const it = palItems[i]; if (!it) return; paletteClose(); it.run(); }
if ($("palette-open")) $("palette-open").onclick = paletteOpen;
$("palette-input").addEventListener("input", e => paletteBuild(e.target.value));
$("palette-list").addEventListener("click", e => { const t = e.target.closest(".palette-item"); if (t) paletteRun(+t.dataset.i); });
$("palette").addEventListener("mousedown", e => { if (e.target === $("palette")) paletteClose(); });
document.addEventListener("keydown", e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("palette").classList.contains("hidden") ? paletteOpen() : paletteClose(); return; }
  if ($("palette").classList.contains("hidden")) return;
  if (e.key === "Escape") paletteClose();
  else if (e.key === "ArrowDown") { e.preventDefault(); palIdx = (palIdx + 1) % Math.max(1, palItems.length); paletteRender(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); palIdx = (palIdx - 1 + palItems.length) % Math.max(1, palItems.length); paletteRender(); }
  else if (e.key === "Enter") { e.preventDefault(); paletteRun(palIdx); }
});
