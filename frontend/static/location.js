/* ==========================================================================
   Mobile Location Intelligence (v2.3)
   Consent-based GPS sharing + CDR tower analysis. Loaded after app.js and
   reuses its globals: $, api, esc, toast, navigate, tileUrl, PAGE_CMDS.
   ========================================================================== */
(function () {
  "use strict";
  const LOC_PAGES = ["msearch", "gps", "cdrtower", "locmap", "lochist"];
  const LOC_TITLES = { msearch: "Mobile Number Search", gps: "GPS Sharing", cdrtower: "CDR Tower Analysis", locmap: "Location Map", lochist: "Location History" };
  const state = { number: "", lastTowers: [], map: null, layer: null, tiles: null, countdown: null };
  const json = body => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const fmtTime = iso => { try { return new Date(iso).toLocaleString(); } catch { return iso || "—"; } };
  const setNumber = n => { state.number = n; ["ms-number", "gps-number", "cdr-number"].forEach(id => { if ($(id) && !$(id).value) $(id).value = n; }); };

  // ---- route hook: wrap the app's navigate() without changing its code
  const baseNavigate = window.navigate;
  window.navigate = function (page) {
    baseNavigate(page);
    if (!LOC_PAGES.includes(page)) return;
    const title = LOC_TITLES[page];
    if ($("page-title")) $("page-title").textContent = title;
    if ($("crumb")) $("crumb").textContent = title.toUpperCase();
    if (page === "locmap") setTimeout(loadLocMap, 60);
    if (page === "lochist") loadHistory();
    if (state.number) setNumber(state.number);
    document.dispatchEvent(new CustomEvent("tda:page", { detail: page }));
  };
  document.querySelectorAll(".nav-link").forEach(a => (a.onclick = () => window.navigate(a.dataset.page)));
  document.querySelectorAll("[data-go]").forEach(b => (b.onclick = () => window.navigate(b.dataset.go)));
  document.querySelectorAll("[data-loc-go]").forEach(b => (b.onclick = () => { if (state.number) setNumber(state.number); window.navigate(b.dataset.locGo); }));
  if (typeof PAGE_CMDS !== "undefined") PAGE_CMDS.push(["msearch", "Mobile number search", "☎"], ["gps", "GPS sharing", "➤"], ["cdrtower", "CDR tower analysis", "⌁"], ["locmap", "Location map", "⌖"], ["lochist", "Location history", "◴"]);

  // ---- 1. Mobile number search
  async function validate() {
    const n = $("ms-number").value.trim(), box = $("ms-result");
    try {
      const r = await api("/api/location/validate?number=" + encodeURIComponent(n));
      if (r.valid) setNumber(r.normalized);
      box.className = "loc-result show " + (r.valid ? "ok" : "bad");
      box.innerHTML = r.valid
        ? `<i>✓</i><div><b>${esc(r.normalized)}</b><span>Valid format · ${r.digits} digits · shown as ${esc(r.masked)}</span></div>`
        : `<i>!</i><div><b>Not valid</b><span>${esc(r.message)}</span></div>`;
    } catch (e) { box.className = "loc-result show bad"; box.innerHTML = `<i>!</i><div><b>Error</b><span>${esc(e.message)}</span></div>`; }
  }
  $("ms-go").onclick = validate;
  $("ms-number").addEventListener("keydown", e => { if (e.key === "Enter") validate(); });

  // ---- 2. GPS sharing
  let lastWa = "";
  function startCountdown(iso) {
    clearInterval(state.countdown);
    const tag = $("gps-countdown"), end = new Date(iso).getTime();
    const tick = () => {
      const s = Math.max(0, Math.round((end - Date.now()) / 1000));
      tag.textContent = s ? `EXPIRES IN ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}` : "EXPIRED";
      tag.classList.toggle("warn", s < 120);
      if (!s) clearInterval(state.countdown);
    };
    tick(); state.countdown = setInterval(tick, 1000);
  }
  $("gps-create").onclick = async () => {
    $("gps-err").textContent = "";
    const btn = $("gps-create"); btn.disabled = true;
    try {
      const r = await api("/api/location/requests", json({ mobile: $("gps-number").value, purpose: $("gps-purpose").value, expires_minutes: +$("gps-expiry").value }));
      $("gps-link").textContent = r.link; $("gps-link").href = r.link; lastWa = r.whatsapp_url;
      $("gps-to").textContent = r.mobile_masked; $("gps-exp").textContent = fmtTime(r.expires_at);
      $("gps-https").classList.toggle("hidden", !r.https_warning && !r.link_warning);
      if (r.link_warning) $("gps-https").textContent = r.link_warning;
      else $("gps-https").textContent = "This link is not HTTPS. Phones block GPS on plain HTTP: set PUBLIC_BASE_URL to your HTTPS address in .env.";
      $("gps-empty").classList.add("hidden"); $("gps-out").classList.remove("hidden");
      $("gps-out").classList.remove("pop"); void $("gps-out").offsetWidth; $("gps-out").classList.add("pop");
      startCountdown(r.expires_at);
      toast("Secure link generated. The recipient must consent.", "success");
    } catch (e) { $("gps-err").textContent = e.message; }
    btn.disabled = false;
  };
  $("gps-copy").onclick = async () => {
    const t = $("gps-link").href || $("gps-link").textContent;
    try { await navigator.clipboard.writeText(t); }
    catch { const r = document.createRange(); r.selectNodeContents($("gps-link")); const s = getSelection(); s.removeAllRanges(); s.addRange(r); document.execCommand("copy"); }
    toast("Link copied.", "success");
  };
  $("gps-wa").onclick = () => { if (lastWa) window.open(lastWa, "_blank", "noopener"); };

  // ---- 3. CDR tower analysis
  async function cdrSearch() {
    $("cdr-err").textContent = "";
    try {
      const d = await api("/api/location/cdr-search?number=" + encodeURIComponent($("cdr-number").value));
      state.lastTowers = d.towers;
      $("cdr-metrics").innerHTML = [["Matching records", d.matches], ["Distinct towers", d.towers.length], ["Towers with coordinates", d.with_coordinates]]
        .map(([k, v]) => `<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join("");
      $("cdr-towers").innerHTML = d.towers.length
        ? `<table class="data-table"><thead><tr><th>Tower</th><th>Records</th><th>First seen</th><th>Last seen</th><th>Lat / Lon</th></tr></thead><tbody>${d.towers.map(t => `<tr><td><b>${esc(t.tower_id)}</b></td><td>${t.records}</td><td>${esc(t.first_seen || "—")}</td><td>${esc(t.last_seen || "—")}</td><td>${t.latitude != null ? esc(t.latitude.toFixed(4) + ", " + t.longitude.toFixed(4)) : "—"}</td></tr>`).join("")}</tbody></table>`
        : '<div class="empty">No towers found for this number in your uploaded records.</div>';
      $("cdr-records").innerHTML = d.records.length
        ? `<table class="data-table"><thead><tr><th>Time</th><th>Caller</th><th>Receiver</th><th>Dur.</th><th>Tower</th></tr></thead><tbody>${d.records.map(r => `<tr><td>${esc(r.timestamp || "—")}</td><td>${esc(r.caller || "—")}</td><td>${esc(r.receiver || "—")}</td><td>${esc(r.duration ?? "—")}</td><td>${esc(r.tower_id || "—")}</td></tr>`).join("")}</tbody></table>`
        : '<div class="empty">No matching records. Upload authorized CDR files in the Data Import Center.</div>';
      document.dispatchEvent(new CustomEvent("tda:render", { detail: "cdrtower" }));
    } catch (e) { $("cdr-err").textContent = e.message; }
  }
  $("cdr-go").onclick = cdrSearch;
  $("cdr-number").addEventListener("keydown", e => { if (e.key === "Enter") cdrSearch(); });
  $("cdr-map").onclick = () => window.navigate("locmap");

  // ---- 4. Location map
  function ensureMap() {
    if (state.map) { state.map.invalidateSize(); return true; }
    if (typeof L === "undefined") return false;
    state.map = L.map("loc-map", { zoomControl: true }).setView([22.5, 80], 4);
    state.tiles = window.createTdaBaseTiles(state.map, msg => { if ($("lm-status")) $("lm-status").textContent = msg; });
    state.layer = L.layerGroup().addTo(state.map);
    return true;
  }
  const pin = cls => L.divIcon({ className: "loc-pin " + cls, html: "<i></i><b></b>", iconSize: [26, 26], iconAnchor: [13, 13] });
  async function loadLocMap() {
    if (!ensureMap()) { $("lm-status").textContent = "Map library could not load (internet access needed for Leaflet and map tiles)."; return; }
    state.layer.clearLayers();
    try {
      const [pts, tw] = await Promise.all([api("/api/location/points?limit=500"), api("/api/analysis/towers")]);
      const bounds = [];
      (pts.points || []).forEach(p => {
        const lat = Number(p.latitude), lon = Number(p.longitude);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return;
        const ll = [lat, lon], mapsUrl = `https://www.google.com/maps?q=${lat},${lon}`; bounds.push(ll);
        if (p.accuracy_m != null && Number(p.accuracy_m) > 0) L.circle(ll, { radius: Number(p.accuracy_m), color: "#7a68c8", weight: 1, fillOpacity: .12 }).addTo(state.layer);
        L.marker(ll, { icon: pin("gps") }).addTo(state.layer).bindPopup(`<b>Consented GPS</b><br>${esc(p.mobile_masked)}<br>Accuracy ±${p.accuracy_m != null ? Math.round(p.accuracy_m) : "?"} m<br>${esc(fmtTime(p.captured_at))}<br><a href="${mapsUrl}" target="_blank" rel="noopener noreferrer">Open in Google Maps</a>`);
      });
      const hi = new Set(state.lastTowers.map(t => t.tower_id));
      let nt = 0;
      (tw.towers || []).filter(t => !hi.size || hi.has(t.tower_id)).forEach(t => {
        const lat = Number(t.latitude), lon = Number(t.longitude);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return;
        const ll = [lat, lon], mapsUrl = `https://www.google.com/maps?q=${lat},${lon}`; bounds.push(ll); nt++;
        L.marker(ll, { icon: pin("tower") }).addTo(state.layer).bindPopup(`<b>Tower ${esc(t.tower_id)}</b><br>${Number(t.records)||0} records<br><i>Approximate area only</i><br><a href="${mapsUrl}" target="_blank" rel="noopener noreferrer">Open in Google Maps</a>`);
      });
      $("lm-status").textContent = `${pts.count} consented GPS point(s) · ${nt} tower location(s)${hi.size ? " (filtered to your last CDR search)" : ""}`;
      const sig = bounds.length + ":" + (bounds[0] || []).join(",");
      if (bounds.length && sig !== state.sig) { state.sig = sig; state.map.fitBounds(bounds, { padding: [40, 40], maxZoom: 15 }); }
    } catch (e) { $("lm-status").textContent = e.message; }
  }
  $("lm-refresh").onclick = loadLocMap;

  // ---- 5. Location history
  async function loadHistory() {
    try {
      const d = await api("/api/location/requests?limit=200"), rs = d.requests;
      const c = k => rs.filter(r => r.status === k).length;
      $("lh-metrics").innerHTML = [["Requests", rs.length], ["Consented", c("consented") + c("stopped")], ["Declined", c("declined")], ["Location points", rs.reduce((a, r) => a + r.points, 0)]]
        .map(([k, v]) => `<div class="metric"><div class="metric-top">${esc(k.toUpperCase())}</div><strong>${esc(v)}</strong></div>`).join("");
      $("lh-table").innerHTML = rs.length
        ? `<table class="data-table"><thead><tr><th>Created</th><th>Recipient</th><th>Purpose</th><th>Status</th><th>Points</th><th>Last accuracy</th><th></th></tr></thead><tbody>${rs.map(r => `<tr><td>${esc(fmtTime(r.created_at))}</td><td>${esc(r.mobile_masked)}</td><td>${esc(r.purpose)}</td><td><span class="pill ${esc(r.status)}">${esc(r.status)}</span></td><td>${r.points}</td><td>${r.last_point && r.last_point.accuracy_m != null ? "±" + Math.round(r.last_point.accuracy_m) + " m" : "—"}</td><td>${["pending", "opened", "consented"].includes(r.status) ? `<button class="ghost" data-revoke="${esc(r.id)}" type="button">Revoke</button>` : ""}</td></tr>`).join("")}</tbody></table>`
        : '<div class="empty">No GPS-sharing requests yet.</div>';
      document.dispatchEvent(new CustomEvent("tda:render", { detail: "lochist" }));
    } catch (e) { $("lh-table").innerHTML = `<div class="empty">${esc(e.message)}</div>`; }
  }
  $("lh-refresh").onclick = loadHistory;
  $("lh-table").addEventListener("click", async e => {
    const b = e.target.closest("[data-revoke]"); if (!b) return;
    try { await api(`/api/location/requests/${b.dataset.revoke}/revoke`, { method: "POST" }); toast("Request revoked.", "success"); loadHistory(); }
    catch (err) { toast(err.message, "error"); }
  });
  // keep the map and history fresh while open
  setInterval(() => {
    if (!$("page-lochist").classList.contains("hidden")) loadHistory();
    if (!$("page-locmap").classList.contains("hidden") && state.map) loadLocMap();
  }, 20000);
})();
