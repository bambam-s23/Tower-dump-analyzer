/* ==========================================================================
   v2.3 dynamic motion layer. Purely visual: it never changes data or API
   behaviour. Reuses countUp() from app.js. Disabled for reduced-motion users.
   ========================================================================== */
(function () {
  "use strict";
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. Page-change progress bar + replay of card entrance
  const bar = document.createElement("div"); bar.id = "page-progress"; bar.setAttribute("aria-hidden", "true"); document.body.appendChild(bar);
  const prevNav = window.navigate;
  window.navigate = function (page) {
    if (!calm) { bar.classList.remove("run"); void bar.offsetWidth; bar.classList.add("run"); }
    prevNav(page);
    requestAnimationFrame(() => revealScan(document.getElementById("page-" + page)));
  };
  document.querySelectorAll(".nav-link").forEach(a => (a.onclick = () => window.navigate(a.dataset.page)));
  document.querySelectorAll("[data-go]").forEach(b => (b.onclick = () => window.navigate(b.dataset.go)));
  document.querySelectorAll("[data-loc-go]").forEach(b => (b.onclick = () => window.navigate(b.dataset.locGo)));

  // 2. Scroll-reveal for cards (staggered within a row)
  const io = "IntersectionObserver" in window && !calm ? new IntersectionObserver(es => es.forEach(e => {
    if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
  }), { threshold: .08, rootMargin: "0px 0px -40px 0px" }) : null;
  function revealScan(root) {
    if (!io || !root) return;
    root.querySelectorAll(".panel,.mission-card,.report-card,.map-book,.finding").forEach((el, i) => {
      if (el.classList.contains("reveal-on")) return;
      el.classList.add("reveal-on"); el.style.setProperty("--d", String(i % 4));
      const r = el.getBoundingClientRect();
      if (r.top < innerHeight) requestAnimationFrame(() => el.classList.add("in")); else io.observe(el);
    });
  }

  // 3. Ripple on buttons
  document.addEventListener("pointerdown", e => {
    const b = e.target.closest && e.target.closest(".primary,.ghost,.secondary,.wa,.action-card,.hero-secondary");
    if (!b || calm) return;
    const r = b.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;
    const s = document.createElement("span"); s.className = "ripple-fx";
    s.style.cssText = `width:${d}px;height:${d}px;left:${e.clientX - r.left - d / 2}px;top:${e.clientY - r.top - d / 2}px`;
    if (getComputedStyle(b).position === "static") b.style.position = "relative";
    b.style.overflow = "hidden"; b.appendChild(s); setTimeout(() => s.remove(), 700);
  });

  // 4. 3D tilt on KPI tiles + action cards
  document.addEventListener("pointermove", e => {
    if (calm || e.pointerType === "touch") return;
    const t = e.target.closest && e.target.closest(".metric,.action-card");
    document.querySelectorAll(".tilting").forEach(x => { if (x !== t) { x.classList.remove("tilting"); x.style.transform = ""; } });
    if (!t) return;
    const r = t.getBoundingClientRect(), px = (e.clientX - r.left) / r.width - .5, py = (e.clientY - r.top) / r.height - .5;
    t.classList.add("tilting"); t.style.transform = `perspective(700px) rotateX(${-py * 7}deg) rotateY(${px * 9}deg) translateY(-4px)`;
  });
  document.addEventListener("pointerleave", () => document.querySelectorAll(".tilting").forEach(x => { x.classList.remove("tilting"); x.style.transform = ""; }), true);

  // 5. Count-up for every KPI number (including ones rendered dynamically) + table-row stagger
  function animateKpi(el) {
    if (typeof countUp !== "function" || el.dataset.anim) return;
    const raw = (el.textContent || "").replace(/,/g, "").trim();
    if (/^\d+$/.test(raw) && +raw > 0 && el.dataset.done !== raw) countUp(el, +raw);
  }
  function scan(node) {
    if (!node || node.nodeType !== 1) return;
    (node.matches && node.matches(".metric strong") ? [node] : node.querySelectorAll ? [...node.querySelectorAll(".metric strong")] : []).forEach(animateKpi);
    (node.matches && node.matches("tbody") ? [node] : node.querySelectorAll ? [...node.querySelectorAll("tbody")] : []).forEach(tb => {
      [...tb.children].slice(0, 24).forEach((tr, i) => { if (!tr.classList.contains("row-in")) { tr.classList.add("row-in"); tr.style.setProperty("--i", i); } });
    });
  }
  if (!calm) new MutationObserver(list => list.forEach(m => {
    m.addedNodes.forEach(scan);
    if (m.type === "characterData" && m.target.parentElement && m.target.parentElement.matches(".metric strong")) animateKpi(m.target.parentElement);
  })).observe(document.querySelector(".main") || document.body, { childList: true, subtree: true, characterData: true });

  // 6. Charts: animated draw-in, staggered per bar/point
  function tuneCharts() {
    if (typeof Chart === "undefined" || calm) return;
    Chart.defaults.animation = { duration: 1300, easing: "easeOutQuart", delay: ctx => (ctx.type === "data" && ctx.mode === "default" ? ctx.dataIndex * 55 : 0) };
    Chart.defaults.font.family = "Inter, system-ui, sans-serif";
    if (Chart.defaults.elements && Chart.defaults.elements.bar) Chart.defaults.elements.bar.borderRadius = 8;
  }
  tuneCharts(); window.addEventListener("load", tuneCharts);

  // 7. Initial pass
  document.addEventListener("DOMContentLoaded", () => revealScan(document.getElementById("page-overview")));
  revealScan(document.getElementById("page-overview"));
})();
