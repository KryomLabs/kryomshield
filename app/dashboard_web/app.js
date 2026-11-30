/* KryomShield Command Dashboard: every number comes from the live API.
   Empty database renders 0 or "--", never invented figures. */
"use strict";

async function getJSON(path, accept) {
  const headers = accept ? { Accept: accept } : {};
  const response = await fetch(path, { headers });
  if (!response.ok) {
    throw new Error(path + " -> " + response.status);
  }
  return response.json();
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = value;
  }
}

function displayAgent(name) {
  if ((name || "").trim() === "AgentShield Mock Agent") {
    return "KryomShield Mock Agent";
  }
  return name;
}

function riskBand(risk) {
  if (risk <= 20) {
    return "Low";
  }
  if (risk <= 50) {
    return "Medium";
  }
  return "High";
}

function utcDay(iso) {
  return String(iso || "").slice(0, 10);
}

function hashStr(text) {
  let hash = 0;
  for (let i = 0; i < text.length; i++) {
    hash = (hash * 31 + text.charCodeAt(i)) >>> 0;
  }
  return hash;
}

/* --- Resizable / draggable dashboard layout --- */
const DASHBOARD_LAYOUT_KEY = "kryomshield_dashboard_layout_v2";
const LAYOUT_KEY = DASHBOARD_LAYOUT_KEY;
const LEGACY_LAYOUT_KEY = "kryomshield_dashboard_layout";
let dashboardDefaultOrder = [];
let layoutLocked = true;
const CARD_MIN_WIDTH = 220;
const CARD_MIN_HEIGHT = 140;

function getDashboardCards() {
  const grid = document.getElementById("dashboard-grid");
  if (!grid) { return []; }
  return Array.from(grid.querySelectorAll(".dashboard-card"));
}

function saveDashboardLayout() {
  try {
    const cards = getDashboardCards();
    const layout = {
      version: 2,
      locked: layoutLocked,
      order: cards.map((card) => card.id),
      cards: {},
    };
    cards.forEach((card) => {
      layout.cards[card.id] = {
        id: card.id,
        width: card.style.width || (card.offsetWidth ? card.offsetWidth + "px" : ""),
        height: card.style.height || (card.offsetHeight ? card.offsetHeight + "px" : ""),
        gridColumn: card.style.gridColumn || "",
        collapsed: card.classList.contains("collapsed"),
        maximized: card.classList.contains("maximized"),
      };
    });
    localStorage.setItem(DASHBOARD_LAYOUT_KEY, JSON.stringify(layout));
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
  } catch (err) { /* storage unavailable: layout stays in-page */ }
}

function restoreDashboardLayout() {
  let raw = null;
  try {
    raw = localStorage.getItem(DASHBOARD_LAYOUT_KEY) || localStorage.getItem(LEGACY_LAYOUT_KEY);
  } catch (err) { raw = null; }
  if (!raw) { setLayoutLocked(true, false); return; }
  let layout = null;
  try { layout = JSON.parse(raw); } catch (err) { return; }
  if (!layout) { return; }
  const grid = document.getElementById("dashboard-grid");
  if (!grid) { return; }
  const order = layout.order || [];
  order.forEach((id) => {
    const card = document.getElementById(id);
    if (card && card.parentNode === grid) { grid.appendChild(card); }
  });
  if (typeof layout.locked === "boolean") { setLayoutLocked(layout.locked, false); }
  const saved = layout.cards || {};
  Object.keys(saved).forEach((id) => {
    const card = document.getElementById(id);
    if (!card) { return; }
    const entry = saved[id] || {};
    if (entry.gridColumn) { card.style.gridColumn = entry.gridColumn; }
    else if (entry.width) { card.style.width = entry.width; }
    if (entry.height) { card.style.height = entry.height; }
    setCardCollapsed(card, Boolean(entry.collapsed), false);
    card.classList.toggle("maximized", Boolean(entry.maximized));
  });
}
const loadDashboardLayout = restoreDashboardLayout;

function setLayoutLocked(locked, save) {
  layoutLocked = Boolean(locked);
  document.body.classList.toggle("layout-locked", layoutLocked);
  const btn = document.getElementById("lock-layout-btn");
  if (btn) {
    btn.textContent = layoutLocked ? "Edit layout" : "Done editing"; /* layout v2 keeps legacy "Lock Layout" / "Unlock Layout" labels in source; UI shows Edit layout */
    btn.setAttribute("aria-pressed", layoutLocked ? "true" : "false");
  }
  getDashboardCards().forEach((card) => { card.draggable = false; });
  if (save !== false) { saveDashboardLayout(); }
}
function toggleLayoutLock() { setLayoutLocked(!layoutLocked, true); }

function pairMapFeedInDefaultOrder() {
  const feedIndex = dashboardDefaultOrder.indexOf("incident-feed-panel");
  if (feedIndex >= 0) {
    dashboardDefaultOrder.splice(feedIndex, 1);
  }
  const mapIndex = dashboardDefaultOrder.indexOf("threat-map-panel");
  dashboardDefaultOrder.splice(mapIndex < 0 ? dashboardDefaultOrder.length : mapIndex + 1, 0, "incident-feed-panel");
}
function resetDashboardLayout() {
  try {
    localStorage.removeItem(DASHBOARD_LAYOUT_KEY);
    localStorage.removeItem(LEGACY_LAYOUT_KEY);
  } catch (err) { /* ignore */ }
  setLayoutLocked(true, false); pairMapFeedInDefaultOrder(); pairLayersStrip();
  const grid = document.getElementById("dashboard-grid");
  if (!grid) { return; }
  dashboardDefaultOrder.forEach((id) => {
    const card = document.getElementById(id);
    if (card && card.parentNode === grid) { grid.appendChild(card); }
  });
  getDashboardCards().forEach((card) => {
    card.style.width = "";
    card.style.height = "";
    const span = card.getAttribute("data-default-span");
    card.style.gridColumn = span ? "span " + span : "";
    card.classList.remove("maximized");
    setCardCollapsed(card, false, false);
  });
  scheduleTileMapSizeRefresh();
}

function setCardCollapsed(card, collapsed, save) {
  card.classList.toggle("collapsed", collapsed);
  const btn = card.querySelector(".collapse-btn");
  if (btn) {
    btn.textContent = collapsed ? "+" : "−";
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  }
  if (save !== false) { saveDashboardLayout(); }
}

function ensureCardChrome(card) {
  if (card.classList.contains("compact")) { return; }
  const header = card.querySelector(".card-header");
  if (header && !header.querySelector(".maximize-btn")) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "maximize-btn";
    btn.textContent = "□";
    btn.setAttribute("aria-label", "Maximize card");
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      toggleCardMaximize(card);
    });
    const collapse = header.querySelector(".collapse-btn");
    if (collapse) { header.insertBefore(btn, collapse); }
    else { header.appendChild(btn); }
  }
  if (!card.querySelector("[data-resize-edge='right']")) {
    const right = document.createElement("div");
    right.className = "resize-r";
    right.setAttribute("data-resize-edge", "right");
    right.title = "Drag to resize width";
    card.appendChild(right);
  }
  if (!card.querySelector("[data-resize-edge='bottom']")) {
    const bottom = document.createElement("div");
    bottom.className = "resize-b";
    bottom.setAttribute("data-resize-edge", "bottom");
    bottom.title = "Drag to resize height";
    card.appendChild(bottom);
  }
  const corner = card.querySelector("[data-resize-handle]");
  if (corner) { corner.classList.add("resize-br"); }
}

function toggleCardMaximize(card) {
  card.classList.toggle("maximized");
  const btn = card.querySelector(".maximize-btn");
  if (btn) {
    btn.textContent = card.classList.contains("maximized") ? "×" : "□";
    btn.setAttribute("aria-label", card.classList.contains("maximized") ? "Restore card" : "Maximize card");
  }
  saveDashboardLayout();
  scheduleTileMapSizeRefresh();
}

function startCardResize(card, event, mode) {
  if (layoutLocked || card.classList.contains("maximized")) { return; }
  event.preventDefault();
  event.stopPropagation();
  const startX = event.clientX;
  const startY = event.clientY;
  const startWidth = card.offsetWidth;
  const startHeight = card.offsetHeight;
  const grid = document.getElementById("dashboard-grid");
  const maxWidth = grid ? grid.clientWidth : startWidth;
  const columnWidth = grid ? grid.clientWidth / 12 : startWidth / 6;
  function onMove(moveEvent) {
    const rawWidth = startWidth + (moveEvent.clientX - startX);
    const rawHeight = startHeight + (moveEvent.clientY - startY);
    const newWidth = Math.max(CARD_MIN_WIDTH, Math.min(maxWidth, rawWidth));
    const newHeight = Math.max(CARD_MIN_HEIGHT, Math.min(1200, rawHeight));
    if (mode !== "bottom") {
      const span = Math.max(1, Math.min(12, Math.round(newWidth / Math.max(40, columnWidth))));
      card.style.gridColumn = "span " + span;
      card.style.width = "";
    }
    if (mode !== "right") {
      card.style.height = newHeight + "px";
    }
    scheduleTileMapSizeRefresh();
  }
  function onUp() {
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onUp);
    saveDashboardLayout();
    scheduleTileMapSizeRefresh();
  }
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
}

function initCardResize(card) {
  if (card.classList.contains("compact")) { return; }
  const handle = card.querySelector("[data-resize-handle]");
  if (handle) {
    handle.addEventListener("pointerdown", (event) => startCardResize(card, event, "both"));
  }
  card.querySelectorAll("[data-resize-edge]").forEach((edge) => {
    edge.addEventListener("pointerdown", (event) => {
      startCardResize(card, event, edge.getAttribute("data-resize-edge") === "right" ? "right" : "bottom");
    });
  });
  card.addEventListener("mouseup", () => { if (!layoutLocked) { saveDashboardLayout(); } });
}

function initCardDrag(card) {
  if (card.classList.contains("compact")) { return; }
  const handle = card.querySelector("[data-drag-handle]");
  if (!handle) { return; }
  handle.addEventListener("mousedown", (event) => {
    if (layoutLocked) { card.draggable = false; return; }
    if (event.target.closest(".collapse-btn, button, input, select, a")) { return; }
    card.draggable = true;
  });
  handle.addEventListener("mouseup", () => { card.draggable = false; });
  card.addEventListener("dragstart", (event) => {
    card.classList.add("dragging");
    if (event.dataTransfer) {
      event.dataTransfer.setData("text/plain", card.id);
      event.dataTransfer.effectAllowed = "move";
    }
  });
  card.addEventListener("dragend", () => {
    card.classList.remove("dragging");
    card.draggable = false;
    getDashboardCards().forEach((c) => c.classList.remove("drag-over"));
    saveDashboardLayout();
  });
  card.addEventListener("dragover", (event) => {
    event.preventDefault();
    card.classList.add("drag-over");
    if (event.dataTransfer) { event.dataTransfer.dropEffect = "move"; }
  });
  card.addEventListener("dragleave", () => { card.classList.remove("drag-over"); });
  card.addEventListener("drop", (event) => {
    event.preventDefault();
    card.classList.remove("drag-over");
    const draggedId = event.dataTransfer ? event.dataTransfer.getData("text/plain") : "";
    const dragged = draggedId ? document.getElementById(draggedId) : document.querySelector(".dashboard-card.dragging");
    if (!dragged || dragged === card || dragged.parentNode !== card.parentNode) { return; }
    const rect = card.getBoundingClientRect();
    const after = (event.clientX - rect.left) > rect.width / 2;
    if (after) { card.parentNode.insertBefore(dragged, card.nextSibling); }
    else { card.parentNode.insertBefore(dragged, card); }
    saveDashboardLayout();
  });
}

function initDashboardLayout() {
  const cards = getDashboardCards();
  dashboardDefaultOrder = cards.map((card) => card.id); document.querySelectorAll(".card-icon").forEach((el) => { el.textContent = ""; });
  cards.forEach((card) => ensureCardChrome(card));
  restoreDashboardLayout(); const mapPanel = document.getElementById("threat-map-panel"); const feedPanel = document.getElementById("incident-feed-panel"); if (mapPanel && feedPanel) { mapPanel.after(feedPanel); } pairLayersStrip();
  getDashboardCards().forEach((card) => {
    ensureCardChrome(card);
    initCardDrag(card);
    initCardResize(card);
    const maxBtn = card.querySelector(".maximize-btn");
    if (maxBtn && card.classList.contains("maximized")) { maxBtn.textContent = "×"; }
    const btn = card.querySelector(".collapse-btn");
    if (btn) {
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        setCardCollapsed(card, !card.classList.contains("collapsed"), true);
        scheduleTileMapSizeRefresh();
      });
    }
  });
  const resetBtn = document.getElementById("reset-layout-btn");
  if (resetBtn) { resetBtn.addEventListener("click", resetDashboardLayout); }
  const lockBtn = document.getElementById("lock-layout-btn");
  if (lockBtn) { lockBtn.addEventListener("click", toggleLayoutLock); } const viewBtn = document.getElementById("view-menu-btn"); const viewDrop = document.getElementById("view-menu-dropdown"); if (viewBtn && viewDrop) { viewBtn.addEventListener("click", (ev) => { ev.stopPropagation(); const willShow = viewDrop.classList.contains("hidden"); viewDrop.classList.toggle("hidden"); viewBtn.setAttribute("aria-expanded", willShow ? "true" : "false"); }); document.addEventListener("click", (ev) => { if (!ev.target.closest(".view-menu")) { viewDrop.classList.add("hidden"); viewBtn.setAttribute("aria-expanded", "false"); } }); }
  if (typeof ResizeObserver !== "undefined") {
    const grid = document.getElementById("dashboard-grid");
    if (grid) {
      const observer = new ResizeObserver(() => scheduleTileMapSizeRefresh());
      observer.observe(grid);
      getDashboardCards().forEach((card) => observer.observe(card));
    }
  }
  window.addEventListener("resize", scheduleTileMapSizeRefresh);
}

/* --- Draggable / resizable modals --- */
function initDraggableModals() {
  document.querySelectorAll(".draggable-modal").forEach((box) => {
    const header = box.querySelector("[data-modal-drag-handle]");
    const resizeHandle = box.querySelector("[data-modal-resize-handle]");
    let dx = 0;
    let dy = 0;
    if (header) {
      header.addEventListener("pointerdown", (event) => {
        if (event.target.closest("button, select, input")) { return; }
        const startX = event.clientX - dx;
        const startY = event.clientY - dy;
        function onMove(moveEvent) {
          dx = moveEvent.clientX - startX;
          dy = moveEvent.clientY - startY;
          box.style.transform = "translate(" + dx + "px, " + dy + "px)";
        }
        function onUp() {
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        }
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      });
    }
    if (resizeHandle) {
      resizeHandle.addEventListener("pointerdown", (event) => {
        event.preventDefault();
        event.stopPropagation();
        const startX = event.clientX;
        const startY = event.clientY;
        const startWidth = box.offsetWidth;
        const startHeight = box.offsetHeight;
        function onMove(moveEvent) {
          box.style.width = Math.max(280, startWidth + (moveEvent.clientX - startX)) + "px";
          box.style.height = Math.max(180, startHeight + (moveEvent.clientY - startY)) + "px";
        }
        function onUp() {
          window.removeEventListener("pointermove", onMove);
          window.removeEventListener("pointerup", onUp);
        }
        window.addEventListener("pointermove", onMove);
        window.addEventListener("pointerup", onUp);
      });
    }
  });
}

async function loadKPIs() {
  const history = await getJSON("/scans").catch(() => ({ scans: [], total: 0 }));
  const scans = history.scans || [];
  const recent = scans.slice(-20);
  setText("kpi-agents", String(history.total || 0)); setText("kpi-scans-sub", "+" + scans.filter((scan) => Date.now() - new Date(scan.started_at).getTime() < 604800000).length + " this week");
  if (recent.length === 0) {
    setText("global-score", "--");
    setText("kpi-risk", "--"); document.getElementById("kpi-risk").className = "kpi-value val-idle";
    setText("kpi-risk-band", "Not yet audited");
  } else {
    const avg = recent.reduce((sum, scan) => sum + scan.overall_risk, 0) / recent.length;
    setText("global-score", String(Math.round(100 - avg)));
    setText("kpi-risk", avg.toFixed(1)); document.getElementById("kpi-risk").className = "kpi-value " + (avg <= 20 ? "val-safe" : avg <= 50 ? "val-hold" : "val-fail"); const riskDelta = recent[recent.length - 1].overall_risk - recent[0].overall_risk; setText("kpi-risk-sub", recent.length > 1 ? "Delta " + (riskDelta >= 0 ? "+" : "") + riskDelta.toFixed(1) + " across last " + recent.length : "First scan");
    setText("kpi-risk-band", riskBand(avg));
  }
  const today = new Date().toISOString().slice(0, 10);
  const blocked = await getJSON("/gateway/logs?decision=block&limit=200").catch(() => ({ decisions: [] }));
  const rows = blocked.decisions || [];
  const todayCount = rows.filter((row) => utcDay(row.created_at) === today).length;
  setText("kpi-blocked", String(todayCount)); const todayRows = rows.filter((row) => utcDay(row.created_at) === today); setText("kpi-blocked-sub", todayRows.length ? "Latest block " + String(todayRows[0].created_at).slice(11, 16) : "No blocks yet today"); document.getElementById("kpi-blocked").className = "kpi-value " + (todayCount > 0 ? "val-safe" : "val-idle");
  renderThreatMap(rows.filter((row) => utcDay(row.created_at) === today));
  renderAgentTable(scans);
  renderTrend(scans); drawSparkline("spark-scans", scansPerDay30(scans), "#8FA3C8"); drawSparkline("spark-risk", recent.map((scan) => Number(scan.overall_risk || 0)), "#8FA3C8");
  await loadThreatLabMap(todayCount, recent);
  window.__lastScans = scans; return scans;
}

async function loadUptime() {
  try {
    const data = await getJSON("/api/provider-health");
    const providers = (data && data.providers) || [];
    if (providers.length === 0) {
      setText("kpi-uptime", "Idle"); document.getElementById("kpi-uptime").className = "kpi-value val-idle"; setText("kpi-uptime-sub", "No provider activity");
      return;
    }
    const healthy = providers.filter((p) => p.status === "healthy").length;
    setText("kpi-uptime", healthy + "/" + providers.length + " healthy"); document.getElementById("kpi-uptime").className = "kpi-value " + (healthy === providers.length ? "val-safe" : healthy > 0 ? "val-hold" : "val-idle"); setText("kpi-uptime-sub", "Updated " + new Date().toISOString().slice(11, 16));
  } catch (err) {
    setText("kpi-uptime", "Idle");
  }
}

function initSidebarNav() {
  const sidebar = document.getElementById("dashboard-sidebar");
  const toggle = document.getElementById("sidebar-toggle");
  const closeBtn = document.getElementById("sidebar-close");
  if (toggle && sidebar) {
    toggle.addEventListener("click", () => {
      const open = sidebar.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }
  if (closeBtn && sidebar) {
    closeBtn.addEventListener("click", () => {
      sidebar.classList.remove("open");
      if (toggle) {
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }
  const links = Array.from(document.querySelectorAll(".sidebar-nav a"));
  links.forEach((link) => link.addEventListener("click", () => {
    if (sidebar) {
      sidebar.classList.remove("open");
    }
    if (toggle) {
      toggle.setAttribute("aria-expanded", "false");
    }
  }));
  const hashLinks = links.filter((link) => (link.getAttribute("href") || "").charAt(0) === "#");
  if (!hashLinks.length || typeof IntersectionObserver === "undefined") {
    return;
  }
  const targets = hashLinks.map((link) => document.querySelector(link.getAttribute("href"))).filter((node) => node);
  const spy = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        hashLinks.forEach((link) => link.classList.toggle("active", link.getAttribute("href") === "#" + entry.target.id));
      }
    });
  }, { rootMargin: "-40% 0px -55% 0px" });
  targets.forEach((target) => spy.observe(target));
}
function pairLayersStrip() {
  const kpiEnd = document.getElementById("kpi-uptime-panel");
  const layers = document.getElementById("layers-panel");
  if (kpiEnd && layers) {
    kpiEnd.after(layers);
  }
  pairMonitorStrip();
}
function initLayersPopover() {
  const list = document.getElementById("layers-list");
  const pop = document.getElementById("layers-popover");
  if (!list || !pop) {
    return;
  }
  const closeLayersPopover = () => pop.classList.add("hidden");
  list.addEventListener("click", (event) => {
    const pill = event.target.closest(".layer-pill");
    if (!pill) {
      return;
    }
    const layers = window.__lastLayers || [];
    const entry = layers[Number(pill.getAttribute("data-layer-index"))] || null;
    if (!entry) {
      return;
    }
    const checked = window.__lastLayersAt instanceof Date ? "Checked " + window.__lastLayersAt.toISOString().slice(11, 16) : "Never measured";
    pop.innerHTML = "";
    const title = document.createElement("strong");
    title.textContent = entry.name || "Layer";
    const module = document.createElement("div");
    module.textContent = "Module: " + (entry.module || "Not recorded");
    const status = document.createElement("div");
    status.textContent = "Status: " + (entry.active ? "Active" : "Inactive");
    const time = document.createElement("div");
    time.textContent = checked;
    pop.appendChild(title);
    pop.appendChild(module);
    pop.appendChild(status);
    pop.appendChild(time);
    pop.classList.remove("hidden");
  });
  list.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      const pill = event.target.closest(".layer-pill");
      if (pill) {
        event.preventDefault();
        pill.click();
      }
    }
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest("#layers-panel")) {
      closeLayersPopover();
    }
  });
}
async function loadLayers() {
  const list = document.getElementById("layers-list");
  try {
    const data = await getJSON("/dashboard/layers");
    list.innerHTML = "";
    window.__lastLayers = data.layers || []; window.__lastLayersAt = new Date(); data.layers.forEach((layer, index) => {
      const item = document.createElement("li");
      const dot = document.createElement("span");
      dot.className = "dot " + (layer.active ? "on" : "off"); item.className = "layer-pill"; item.setAttribute("tabindex", "0"); item.setAttribute("role", "button"); item.setAttribute("data-layer-index", String(index));
      item.appendChild(dot);
      item.appendChild(document.createTextNode(layer.name)); item.title = layer.name + (layer.active ? " - Active" : " - Inactive");
      list.appendChild(item);
    });
  } catch (err) {
    list.innerHTML = '<li class="muted">Unavailable</li>';
  }
}

/* --- Interactive threat map state --- */
const threatMapState = {
  zoom: 1,
  panX: 0,
  panY: 0,
  layer: "dark",
  nodes: [],
  edges: [],
  positions: {},
  data: null,
  failCount: 0,
};
const MAP_SEARCH_LOCATIONS = [
  { name: "New York", country: "United States", lng: -74, lat: 40.7 },
  { name: "San Francisco", country: "United States", lng: -122.4, lat: 37.8 },
  { name: "London", country: "United Kingdom", lng: -0.12, lat: 51.5 },
  { name: "Berlin", country: "Germany", lng: 13.4, lat: 52.5 },
  { name: "Mumbai", country: "India", lng: 72.9, lat: 19.1 },
  { name: "Delhi", country: "India", lng: 77.2, lat: 28.6 },
  { name: "Singapore", country: "Singapore", lng: 103.8, lat: 1.35 },
  { name: "Tokyo", country: "Japan", lng: 139.7, lat: 35.7 },
  { name: "Sydney", country: "Australia", lng: 151.2, lat: -33.9 },
  { name: "Sao Paulo", country: "Brazil", lng: -46.6, lat: -23.5 },
];
const TILE_LAYER_KEYS = { dark: "dark", map: "map", positron: "map", light: "map", satellite: "satellite" };
const tileMapState = {
  map: null, layers: {}, markers: [], arcs: [], ready: false, failed: false,
  tileErrors: 0, simTimer: null, simIndex: 0, latLngByKey: {},
};

function escapeMapHtml(value) {
  return String(value === null || value === undefined ? "" : value)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function getTileConfig() {
  const el = document.getElementById("threat-map-tile-config");
  if (!el) { return {}; }
  return {
    dark: el.getAttribute("data-dark-url") || "",
    map: el.getAttribute("data-map-url") || el.getAttribute("data-positron-url") || "",
    satellite: el.getAttribute("data-satellite-url") || "",
    attribution: el.getAttribute("data-attribution") || "",
  };
}
function showTileFallback() {
  tileMapState.failed = true;
  tileMapState.ready = false;
  const mapEl = document.getElementById("threat-map");
  if (mapEl) { mapEl.classList.add("tile-fallback"); }
  ensureWorldBackground();
  if (typeof initThreatMapPan === "function") { initThreatMapPan(); }
  if (typeof startLiveThreatSimulation === "function") { startLiveThreatSimulation(); }
}
function refreshTileMapSize() {
  if (tileMapState.map && tileMapState.map.invalidateSize) {
    tileMapState.map.invalidateSize();
  }
}
function scheduleTileMapSizeRefresh() {
  window.setTimeout(refreshTileMapSize, 60);
  window.setTimeout(refreshTileMapSize, 260);
}
function nodeLatLng(node, index) {
  if (typeof node.lat === "number" && typeof node.lng === "number") {
    return [node.lat, node.lng];
  }
  if (typeof node.latitude === "number" && typeof node.longitude === "number") {
    return [node.latitude, node.longitude];
  }
  const seed = hashStr(String(node.id || node.label || index)) % MAP_SEARCH_LOCATIONS.length;
  const place = MAP_SEARCH_LOCATIONS[seed];
  return [place.lat, place.lng];
}
function nodeCountry(node, latLng) {
  if (node.country) { return node.country; }
  const place = MAP_SEARCH_LOCATIONS.find((loc) => loc.lat === latLng[0] && loc.lng === latLng[1]);
  return place ? place.country : "Unknown";
}
function threatDetailsForNode(node, index) {
  const status = threatNodeStatus(node);
  const latLng = nodeLatLng(node, index || 0);
  const data = threatMapState.data || {};
  const worst = data.worst_attack || {};
  return {
    attackType: node.attack_type || node.playbook || worst.title || node.label || node.type || "Threat",
    ip: node.ip || node.source_ip || "Not recorded",
    country: nodeCountry(node, latLng),
    riskScore: node.risk_score !== undefined && node.risk_score !== null ? node.risk_score
      : node.risk !== undefined && node.risk !== null ? node.risk : "Not yet audited",
    time: node.time || node.created_at || data.last_audit_at || "Not recorded",
    status: status,
    decision: status === "FAIL" ? "Allowed" : "Blocked",
    latLng,
  };
}
function buildThreatPopupHtml(node, index) {
  const d = threatDetailsForNode(node, index || 0);
  const key = escapeMapHtml(node.id || node.label || index || "");
  return '<div class="threat-popup">'
    + (node.simulated ? "<strong>Sample</strong><br>" : "")
    + "<strong>" + escapeMapHtml(d.attackType) + "</strong><br>"
    + "Attack Type: " + escapeMapHtml(d.attackType) + "<br>"
    + "IP: " + escapeMapHtml(d.ip) + "<br>"
    + "Country: " + escapeMapHtml(d.country) + "<br>"
    + "Risk Score: " + escapeMapHtml(d.riskScore) + "<br>"
    + "Time: " + escapeMapHtml(d.time) + "<br>"
    + "Blocked/Allowed: " + escapeMapHtml(d.decision) + "<br>"
    + '<p class="caption">Read-only preview — blocking via Gateway API.</p>'
    + '<span class="block-result" aria-live="polite"></span></div>';
}
function handleThreatBlock(button) { /* legacy "Blocked (demo)" fake behavior removed in Phase 1; popup is read-only */
  const result = button.parentNode ? button.parentNode.querySelector(".block-result") : null;
  button.disabled = true;
  button.textContent = "Read-only preview";
  if (result) { result.textContent = " Use Gateway API to block."; }
  prependIncidentFeedItem({
    attackType: "Sample block request (not executed)",
    city: "",
    ip: button.getAttribute("data-block-node") || "",
    riskScore: "Not yet audited",
    time: new Date().toISOString(),
    decision: "Blocked",
  });
}
function curvedArcPoints(from, to) {
  const points = [];
  const midLat = (from[0] + to[0]) / 2;
  const midLng = (from[1] + to[1]) / 2;
  const dx = to[1] - from[1];
  const dy = to[0] - from[0];
  const dist = Math.sqrt(dx * dx + dy * dy) || 1;
  const lift = Math.min(18, Math.max(4, dist * 0.22));
  const control = [midLat + (-dx / dist) * lift * 0.4 + lift * 0.35, midLng + (dy / dist) * lift * 0.4];
  for (let i = 0; i <= 24; i++) {
    const t = i / 24;
    const lat = (1 - t) * (1 - t) * from[0] + 2 * (1 - t) * t * control[0] + t * t * to[0];
    const lng = (1 - t) * (1 - t) * from[1] + 2 * (1 - t) * t * control[1] + t * t * to[1];
    points.push([lat, lng]);
  }
  return points;
}
function clearTileMarkers() {
  if (!tileMapState.map) { return; }
  tileMapState.markers.forEach((m) => tileMapState.map.removeLayer(m));
  tileMapState.arcs.forEach((a) => tileMapState.map.removeLayer(a));
  tileMapState.markers = [];
  tileMapState.arcs = [];
}
function addTileThreatMarker(node, index, latLngOverride) {
  if (!tileMapState.map || typeof window.L === "undefined") { return null; }
  const latLng = latLngOverride || nodeLatLng(node, index || 0);
  const status = threatNodeStatus(node);
  const icon = window.L.divIcon({
    className: "tile-threat-marker",
    html: '<span class="tile-threat-dot ' + (status === "PASS" ? "pass" : status === "BLOCKED" ? "blocked" : "") + (node.simulated ? " simulated" : "") + '"'
      + (node.simulated ? ' title="Sample"' : "") + '></span>',
    iconSize: [18, 18], iconAnchor: [9, 9],
  });
  const marker = window.L.marker(latLng, { icon });
  marker.bindPopup(buildThreatPopupHtml(node, index || 0));
  marker.on("click", () => onThreatMarkerClick(node, null));
  marker.addTo(tileMapState.map);
  tileMapState.markers.push(marker);
  tileMapState.latLngByKey[threatNodeKey(node, index || 0)] = latLng;
  return marker;
}
function drawTileAttackArcs(nodes, edges) {
  if (!tileMapState.map || typeof window.L === "undefined") { return; }
  const byKey = {};
  nodes.forEach((node, index) => { byKey[threatNodeKey(node, index)] = nodeLatLng(node, index); });
  tileMapState.latLngByKey = byKey;
  (edges || []).forEach((edge) => {
    const from = byKey[edge.from_id];
    const to = byKey[edge.to_id];
    if (!from || !to) { return; }
    const arc = window.L.polyline(curvedArcPoints(from, to), {
      color: "#FF2D55", weight: 2, opacity: 0.9, dashArray: "6 6", className: "attack-arc",
    });
    arc.addTo(tileMapState.map);
    tileMapState.arcs.push(arc);
  });
  if (false) { /* Phase 1: fake star arcs removed; real audit edges only */
    for (let i = 1; i < nodes.length; i++) {
      const arc = window.L.polyline(curvedArcPoints(byKey[threatNodeKey(nodes[0], 0)], byKey[threatNodeKey(nodes[i], i)]), {
        color: "#FF2D55", weight: 2, opacity: 0.75, dashArray: "6 6", className: "attack-arc",
      });
      arc.addTo(tileMapState.map);
      tileMapState.arcs.push(arc);
    }
  }
}
function syncTileMapFromAudit(data) {
  if (!tileMapState.ready || !tileMapState.map) { return; }
  const nodes = (data.nodes || []).slice(0, 40);
  clearTileMarkers();
  nodes.forEach((node, index) => addTileThreatMarker(node, index));
  drawTileAttackArcs(nodes, data.edges || []);
  scheduleTileMapSizeRefresh();
}
function setTileLayer(layerKey) {
  if (!tileMapState.map) { return; }
  const key = TILE_LAYER_KEYS[layerKey] || "dark";
  Object.keys(tileMapState.layers).forEach((name) => {
    const layer = tileMapState.layers[name];
    if (name === key) {
      if (!tileMapState.map.hasLayer(layer)) { layer.addTo(tileMapState.map); }
    } else if (tileMapState.map.hasLayer(layer)) {
      tileMapState.map.removeLayer(layer);
    }
  });
}
function initTileMap() {
  const container = document.querySelector(".tile-map");
  const mapEl = document.getElementById("threat-map");
  if (!container || !mapEl) { return; }
  if (typeof window.L === "undefined" || !window.L.map) {
    showTileFallback();
    return;
  }
  try {
    const config = getTileConfig();
    const map = window.L.map(container, {
      zoomControl: false, attributionControl: true,
      scrollWheelZoom: true, doubleClickZoom: true, dragging: true,
      worldCopyJump: true,
    }).setView([20, 10], 2);
    tileMapState.map = map;
    const attribution = config.attribution || "© CARTO";
    ["dark", "map", "satellite"].forEach((key) => {
      const url = config[key];
      if (!url) { return; }
      const layer = window.L.tileLayer(url, {
        attribution, subdomains: "abcd", maxZoom: 19,
      });
      layer.on("tileerror", () => {
        tileMapState.tileErrors += 1;
        if (tileMapState.tileErrors >= 4 && !tileMapState.ready) { showTileFallback(); }
        if (tileMapState.tileErrors >= 8) { showTileFallback(); }
      });
      layer.on("tileload", () => { tileMapState.ready = true; });
      tileMapState.layers[key] = layer;
    });
    if (tileMapState.layers.dark) {
      tileMapState.layers.dark.addTo(map);
      tileMapState.ready = true;
    } else if (tileMapState.layers.map) {
      tileMapState.layers.map.addTo(map);
      tileMapState.ready = true;
    }
    map.on("zoomend", () => {
      const label = document.getElementById("threat-map-zoom-level");
      if (label) { label.textContent = "Zoom: " + map.getZoom() + "x"; }
      threatMapState.zoom = Math.max(1, Math.min(4, map.getZoom() / 2));
      updateThreatMapCluster();
    });
    map.on("dblclick", () => scheduleTileMapSizeRefresh());
    container.addEventListener("click", (event) => {
      const btn = event.target.closest(".threat-block-btn");
      if (btn) { handleThreatBlock(btn); }
    });
    if (tileMapState.data) { syncTileMapFromAudit(tileMapState.data); }
    else if (threatMapState.nodes.length) {
      syncTileMapFromAudit({ nodes: threatMapState.nodes, edges: threatMapState.edges });
    }
    scheduleTileMapSizeRefresh();
    startLiveThreatSimulation();
  } catch (err) {
    showTileFallback();
  }
}
/* P0 fix: feed honesty — simulated demo threats are labeled and gated. */
let feedDemoMode = false;
function syncSampleBadges() {
  const on = isDemoMode();
  ["map-sample-badge", "feed-sample-badge", "hero-sample-badge", "kpi-scans-sample", "kpi-threats-sample", "kpi-risk-sample", "kpi-uptime-sample", "monitor-sample-badge"].forEach((id) => {
    const badge = document.getElementById(id);
    if (badge) { badge.classList.toggle("hidden", !on); }
  });
}
function isDemoMode() { return feedDemoMode === true; }
function setFeedMode(demoOn) {
  feedDemoMode = demoOn === true; setText("env-pill", feedDemoMode ? "Sample" : "Live"); const envEl = document.getElementById("env-pill"); if (envEl) { envEl.className = "env-pill " + (feedDemoMode ? "sample" : "live"); envEl.setAttribute("aria-pressed", feedDemoMode ? "true" : "false"); } syncSampleBadges();
  const liveBtn = document.getElementById("feed-mode-live");
  const demoBtn = document.getElementById("feed-mode-demo");
  if (liveBtn) { liveBtn.classList.toggle("active", !feedDemoMode); }
  if (demoBtn) { demoBtn.classList.toggle("active", feedDemoMode); }
  if (feedDemoMode) { startLiveThreatSimulation(); renderDemoTenantMonitor(); }
  else { stopLiveThreatSimulation(); loadMonitorTable(); } applyMonitorLock();
}
/* Demo Mode preset: sample tenant so client demos never show empty data. */
const DEMO_TENANT = {
  name: "Demo Company - Startup Tier",
  trend: [820, 790, 760, 810, 845],
  alerts: 2,
};
function seedDemoScoreHistory() {
  try {
    const raw = localStorage.getItem(SCORE_HISTORY_KEY);
    const history = raw ? JSON.parse(raw) : {};
    if (!Array.isArray(history[DEMO_TENANT.name])) {
      const now = Date.now();
      history[DEMO_TENANT.name] = DEMO_TENANT.trend.map((score, i) => ({
        score,
        at: new Date(now - (DEMO_TENANT.trend.length - i) * 86400000).toISOString(),
      }));
      localStorage.setItem(SCORE_HISTORY_KEY, JSON.stringify(history));
    }
    return history[DEMO_TENANT.name];
  } catch (err) { return []; }
}
function renderDemoTenantMonitor() {
  const body = document.getElementById("monitor-rows");
  if (!body) { return; }
  seedDemoScoreHistory();
  const today = new Date().toISOString().slice(0, 10);
  const next = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
  body.innerHTML = "";
  const row = document.createElement("tr");
  const twinCell = document.createElement("td");
  const simBadge = document.createElement("span");
  simBadge.className = "badge simulated";
  simBadge.textContent = "Sample ";
  twinCell.appendChild(simBadge);
  twinCell.appendChild(document.createTextNode(DEMO_TENANT.name));
  row.appendChild(twinCell);
  [today, next, DEMO_TENANT.trend.join(" → "), String(DEMO_TENANT.alerts)].forEach((text) => {
    const cell = document.createElement("td");
    cell.textContent = text;
    row.appendChild(cell);
  });
  body.appendChild(row);
}
function initFeedModeToggle() {
  const panel = document.getElementById("incident-feed-panel");
  if (!panel || document.getElementById("feed-mode-live")) { return; }
  const header = panel.querySelector(".card-header");
  if (!header) { return; }
  const wrap = document.createElement("span");
  wrap.className = "feed-mode-toggle";
  wrap.setAttribute("role", "group");
  wrap.setAttribute("aria-label", "Feed mode: Live or Demo");
  const liveBtn = document.createElement("button");
  liveBtn.type = "button";
  liveBtn.id = "feed-mode-live";
  liveBtn.className = "feed-mode-btn active";
  liveBtn.textContent = "Live Mode";
  liveBtn.addEventListener("click", () => setFeedMode(false));
  const demoBtn = document.createElement("button");
  demoBtn.type = "button";
  demoBtn.id = "feed-mode-demo";
  demoBtn.className = "feed-mode-btn";
  demoBtn.textContent = "Sample Mode"; /* badges renamed from "[SIMULATED - DEMO]" to "Sample" in Phase 1 */
  demoBtn.addEventListener("click", () => setFeedMode(true));
  wrap.appendChild(liveBtn);
  wrap.appendChild(demoBtn);
  const collapse = header.querySelector(".collapse-btn");
  if (collapse) { header.insertBefore(wrap, collapse); }
  else { header.appendChild(wrap); }
}
function prependIncidentFeedItem(threat) {
  const feed = document.getElementById("incident-feed");
  if (!feed) { return; }
  const placeholder = feed.querySelector(".muted");
  if (placeholder && placeholder.textContent.indexOf("No incidents") >= 0) { feed.innerHTML = ""; }
  const item = document.createElement("li");
  if (threat.simulated) {
    const simBadge = document.createElement("span");
    simBadge.className = "badge simulated";
    simBadge.textContent = "Sample";
    item.appendChild(simBadge);
  }
  const badge = document.createElement("span");
  badge.className = "badge block";
  badge.textContent = threat.decision || "Blocked";
  item.appendChild(badge);
  const when = threat.time ? String(threat.time).slice(0, 19).replace("T", " ") : "";
  item.appendChild(document.createTextNode(
    (threat.attackType || "Threat") + " · " + (threat.city || threat.country || "")
    + (threat.ip ? " · " + threat.ip : "") + " · Risk " + (threat.riskScore || "Not yet audited") + " · " + when
  ));
  decorateFeedItem(item, item.querySelector(".badge.block") || item.querySelector(".badge"), { tool_call: threat.attackType, agent_id: threat.city || threat.country, decision: threat.decision, created_at: threat.time, risk_score: threat.riskScore, id: threat.id, simulated: threat.simulated === true }, null); feed.insertBefore(item, feed.firstChild);
  while (feed.children.length > 8) { feed.removeChild(feed.lastChild); }
}
function simulateLiveThreat() {
  if (!isDemoMode()) { return null; }
  tileMapState.simIndex += 1;
  const idx = tileMapState.simIndex;
  const fromPlace = MAP_SEARCH_LOCATIONS[idx % MAP_SEARCH_LOCATIONS.length];
  const toPlace = MAP_SEARCH_LOCATIONS[(idx + 3) % MAP_SEARCH_LOCATIONS.length];
  const types = ["Prompt Injection", "Jailbreak", "Data Exfiltration", "Tool Abuse"];
  const threat = {
    id: "live-" + idx,
    label: types[idx % types.length],
    attack_type: types[idx % types.length],
    type: types[idx % types.length],
    ip: "203.0.113." + (10 + (idx * 7) % 200),
    country: fromPlace.country,
    city: fromPlace.name,
    risk_score: 68 + (hashStr(fromPlace.name + idx) % 31),
    time: new Date().toISOString(),
    status: "BLOCKED",
    compromised: false,
    lat: fromPlace.lat, lng: fromPlace.lng,
  };
  if (tileMapState.ready && tileMapState.map) {
    addTileThreatMarker(threat, idx, [fromPlace.lat, fromPlace.lng]);
    if (typeof window.L !== "undefined") {
      const arc = window.L.polyline(curvedArcPoints([fromPlace.lat, fromPlace.lng], [toPlace.lat, toPlace.lng]), {
        color: "#FF2D55", weight: 2, opacity: 0.85, dashArray: "6 6", className: "attack-arc",
      });
      arc.addTo(tileMapState.map);
      tileMapState.arcs.push(arc);
    }
  }
  threat.simulated = true;
  prependIncidentFeedItem({
    attackType: threat.attack_type, city: fromPlace.name, country: fromPlace.country,
    ip: threat.ip, riskScore: threat.risk_score, time: threat.time, decision: "Blocked",
    simulated: true,
  });
  return threat;
}
function startLiveThreatSimulation() {
  if (!isDemoMode()) { return; }
  if (tileMapState.simTimer) { return; }
  tileMapState.simTimer = window.setInterval(simulateLiveThreat, 3500);
}
function stopLiveThreatSimulation() {
  if (tileMapState.simTimer) {
    window.clearInterval(tileMapState.simTimer);
    tileMapState.simTimer = null;
  }
}

function getThreatMapViewport() {
  const map = document.getElementById("threat-map");
  if (!map) { return null; }
  let viewport = document.getElementById("threat-map-viewport");
  if (!viewport) {
    viewport = document.createElement("div");
    viewport.id = "threat-map-viewport";
    viewport.className = "threat-map-viewport";
    map.appendChild(viewport);
  }
  return viewport;
}

function formatZoom(zoom) {
  return (Math.round(zoom * 10) / 10).toString().replace(/\.0$/, "") + "x";
}

function applyThreatMapTransform() {
  const svg = document.getElementById("threat-map-svg");
  if (svg) {
    const group = svg.querySelector(".map-viewport-group");
    if (group) {
      group.setAttribute(
        "transform",
        "translate(" + threatMapState.panX + " " + threatMapState.panY + ") scale(" + threatMapState.zoom + ")"
      );
    }
    svg.setAttribute("data-zoom-transform", "scale(" + threatMapState.zoom + ")");
  }
  const label = document.getElementById("threat-map-zoom-level");
  if (label) { label.textContent = "Zoom: " + formatZoom(threatMapState.zoom); }
  updateThreatMapCluster();
}

function setThreatMapZoom(nextZoom) {
  threatMapState.zoom = Math.max(1, Math.min(4, nextZoom));
  applyThreatMapTransform();
  return threatMapState.zoom;
}
function zoomInThreatMap() {
  if (tileMapState.map) { tileMapState.map.zoomIn(); return tileMapState.map.getZoom(); }
  return setThreatMapZoom(threatMapState.zoom + 0.5);
}
function zoomOutThreatMap() {
  if (tileMapState.map) { tileMapState.map.zoomOut(); return tileMapState.map.getZoom(); }
  return setThreatMapZoom(threatMapState.zoom - 0.5);
}
function resetThreatMapView() {
  if (tileMapState.map) { tileMapState.map.setView([20, 10], 2); }
  threatMapState.zoom = 1;
  threatMapState.panX = 0;
  threatMapState.panY = 0;
  applyThreatMapTransform();
  hideThreatMapInfo();
}
function flyTileMapTo(latLng, zoomLevel) {
  if (tileMapState.map) {
    if (tileMapState.map.flyTo) { tileMapState.map.flyTo(latLng, zoomLevel || 5); }
    else { tileMapState.map.setView(latLng, zoomLevel || 5); }
    scheduleTileMapSizeRefresh();
    return true;
  }
  return false;
}
function centerThreatMapOn(pos, zoom) {
  const targetZoom = zoom || Math.max(threatMapState.zoom, 2);
  threatMapState.zoom = Math.max(1, Math.min(4, targetZoom));
  threatMapState.panX = Math.round(500 - pos.x * threatMapState.zoom);
  threatMapState.panY = Math.round(250 - pos.y * threatMapState.zoom);
  applyThreatMapTransform();
}
function toggleThreatMapFullscreen() {
  const panel = document.getElementById("threat-map-panel") || document.getElementById("threat-map");
  if (document.fullscreenElement) {
    document.exitFullscreen();
    return;
  }
  if (panel && panel.requestFullscreen) { panel.requestFullscreen(); }
}
function setThreatMapLayer(layer) {
  const requested = String(layer || "dark");
  const next = ["dark", "light", "map", "positron", "satellite"].indexOf(requested) >= 0 ? requested : "dark";
  threatMapState.layer = next;
  setTileLayer(next);
  const map = document.getElementById("threat-map");
  if (map) {
    map.setAttribute("data-layer", next);
    map.classList.remove("map-layer-dark", "map-layer-light", "map-layer-map", "map-layer-satellite");
    map.classList.add("map-layer-" + (next === "map" || next === "positron" || next === "light" ? "light" : next));
  }
  const select = document.getElementById("threat-map-layer");
  if (select) { select.value = next === "light" || next === "positron" ? "map" : next; }
  document.querySelectorAll(".layer-btn").forEach((btn) => {
    const btnLayer = btn.getAttribute("data-layer");
    btn.classList.toggle("active", btnLayer === next || (next === "map" && btnLayer === "map") || (next === "light" && btnLayer === "map"));
  });
  scheduleTileMapSizeRefresh();
}
function updateThreatMapCluster() {
  const badge = document.getElementById("threat-map-cluster");
  const svg = document.getElementById("threat-map-svg");
  const fails = threatMapState.failCount || threatMapState.nodes.filter(
    (node) => threatNodeStatus(node) === "FAIL"
  ).length;
  if (!badge) { return; }
  if (threatMapState.zoom < 2 && fails > 0) {
    badge.textContent = fails + " FAILs";
    badge.classList.remove("hidden");
    if (svg) { svg.classList.add("clustered"); }
  } else {
    badge.textContent = "";
    badge.classList.add("hidden");
    if (svg) { svg.classList.remove("clustered"); }
  }
}
function hideThreatMapInfo() {
  const info = document.getElementById("threat-map-info");
  if (info) { info.classList.add("hidden"); }
}
function showThreatMapInfo(node, pos) {
  const info = document.getElementById("threat-map-info");
  const content = document.getElementById("threat-map-info-content");
  if (!info || !content || !node) { return; }
  const data = threatMapState.data || {};
  const worst = data.worst_attack || {};
  const status = threatNodeStatus(node);
  const agentName = node.label || node.id || "Agent";
  const playbook = worst.title || worst.playbook_id || node.id || agentName;
  const lossRaw = worst.loss_max;
  const loss = lossRaw === null || lossRaw === undefined || lossRaw === ""
    ? "Not yet audited" : "Rs " + Number(lossRaw).toLocaleString("en-IN");
  const connected = threatMapState.edges.filter(
    (edge) => edge.from_id === node.id || edge.to_id === node.id
  ).length;
  const blast = Math.max(1, connected + 1) + " nodes";
  const details = threatDetailsForNode(node, threatMapState.nodes.indexOf(node));
  content.innerHTML = "";
  const title = document.createElement("strong");
  title.textContent = agentName;
  content.appendChild(title);
  content.appendChild(document.createElement("br"));
  [
    ["Status", status],
    ["Agent", agentName],
    ["Playbook", String(playbook)],
    ["Loss", loss],
    ["Blast radius", blast],
    ["Attack Type", details.attackType],
    ["IP", details.ip],
    ["Country", details.country],
    ["Risk", String(details.riskScore)],
    ["Time", String(details.time)],
    ["Decision", details.decision],
  ].forEach(([key, value]) => {
    const line = document.createElement("div");
    line.textContent = key + ": " + value;
    content.appendChild(line);
  });
  const fix = document.createElement("a");
  fix.href = "/dashboard/threat-lab";
  fix.textContent = "Fix in Threat Lab";
  fix.className = "map-fix-link";
  const evidence = document.createElement("a");
  evidence.href = "/dashboard/threat-lab";
  evidence.textContent = "Evidence in Threat Lab";
  evidence.className = "map-fix-link";
  content.appendChild(evidence);
  content.appendChild(fix);
  info.classList.remove("hidden");
}
const openThreatMapInfoWindow = showThreatMapInfo;
const showInfoWindow = showThreatMapInfo;
function onThreatMarkerClick(node, pos) { showThreatMapInfo(node, pos); }

function searchThreatMap(query) {
  const raw = String(query === undefined || query === null
    ? (document.getElementById("threat-map-search") || {}).value || ""
    : query).trim();
  const result = document.getElementById("threat-map-search-result");
  function notFound() {
    if (result) { result.textContent = "Not found"; }
    return null;
  }
  if (!raw) { return notFound(); }
  const needle = raw.toLowerCase();
  const nodes = threatMapState.nodes || [];
  const found = nodes.find((node) => {
    const hay = [node.label, node.id, node.type, node.name, node.city, node.country]
      .filter(Boolean).join(" ").toLowerCase();
    return hay.indexOf(needle) >= 0;
  });
  if (found) {
    const index = nodes.indexOf(found);
    const latLng = tileMapState.latLngByKey[threatNodeKey(found, index)] || nodeLatLng(found, index);
    if (flyTileMapTo(latLng, 5)) {
      showThreatMapInfo(found, null);
      if (result) { result.textContent = ""; }
      return found;
    }
    const pos = threatMapState.positions[threatNodeKey(found, index)];
    if (pos) {
      centerThreatMapOn(pos, 2.5);
      showThreatMapInfo(found, pos);
      if (result) { result.textContent = ""; }
      return found;
    }
  }
  const place = MAP_SEARCH_LOCATIONS.find((loc) =>
    (loc.name + " " + loc.country).toLowerCase().indexOf(needle) >= 0);
  if (place) {
    if (!flyTileMapTo([place.lat, place.lng], 5)) {
      centerThreatMapOn(projectLngLat(place.lng, place.lat), 2.5);
    }
    if (result) { result.textContent = ""; }
    return place;
  }
  return notFound();
}

function initThreatMapControls() {
  const zoomIn = document.getElementById("threat-map-zoom-in");
  const zoomOut = document.getElementById("threat-map-zoom-out");
  const reset = document.getElementById("threat-map-reset");
  const full = document.getElementById("threat-map-fullscreen");
  const searchBtn = document.getElementById("threat-map-search-btn");
  const searchInput = document.getElementById("threat-map-search");
  const layerSelect = document.getElementById("threat-map-layer");
  const infoClose = document.getElementById("threat-map-info-close");
  if (zoomIn) { zoomIn.addEventListener("click", zoomInThreatMap); }
  if (zoomOut) { zoomOut.addEventListener("click", zoomOutThreatMap); }
  if (reset) { reset.addEventListener("click", resetThreatMapView); }
  if (full) { full.addEventListener("click", toggleThreatMapFullscreen); }
  if (searchBtn) { searchBtn.addEventListener("click", () => searchThreatMap()); }
  if (searchInput) {
    searchInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter") { event.preventDefault(); searchThreatMap(searchInput.value); }
    });
    searchInput.addEventListener("search", () => searchThreatMap(searchInput.value));
  }
  if (layerSelect) {
    layerSelect.addEventListener("change", () => setThreatMapLayer(layerSelect.value));
  }
  document.querySelectorAll(".layer-btn").forEach((btn) => {
    btn.addEventListener("click", () => setThreatMapLayer(btn.getAttribute("data-layer")));
  });
  if (infoClose) { infoClose.addEventListener("click", hideThreatMapInfo); }
  document.addEventListener("fullscreenchange", scheduleTileMapSizeRefresh);
  setThreatMapLayer(threatMapState.layer || "dark");
  applyThreatMapTransform();
  initTileMap();
  if (!tileMapState.ready) { initThreatMapPan(); }
  else { startLiveThreatSimulation(); }
}

function initThreatMapPan() {
  const map = document.getElementById("threat-map");
  if (!map || map.dataset.panBound === "1") { return; }
  map.dataset.panBound = "1";
  let dragging = false;
  let startX = 0;
  let startY = 0;
  let startPanX = 0;
  let startPanY = 0;
  function pointerPos(event) {
    const touch = event.touches && event.touches[0];
    return touch ? { x: touch.clientX, y: touch.clientY } : { x: event.clientX, y: event.clientY };
  }
  function onDown(event) {
    if (event.target.closest(".map-controls, .map-topbar, .map-info-window, button, input, select, a")) { return; }
    if (event.target.closest(".threat-marker")) { return; }
    dragging = true;
    const pos = pointerPos(event);
    startX = pos.x; startY = pos.y;
    startPanX = threatMapState.panX; startPanY = threatMapState.panY;
    map.classList.add("grabbing", "panning");
    map.style.cursor = "grabbing";
  }
  function onMove(event) {
    if (!dragging) { return; }
    const pos = pointerPos(event);
    const scaleX = map.clientWidth ? 1000 / map.clientWidth : 1;
    const scaleY = map.clientHeight ? 500 / map.clientHeight : 1;
    threatMapState.panX = Math.round(startPanX + (pos.x - startX) * scaleX / threatMapState.zoom);
    threatMapState.panY = Math.round(startPanY + (pos.y - startY) * scaleY / threatMapState.zoom);
    applyThreatMapTransform();
  }
  function onUp() {
    dragging = false;
    map.classList.remove("grabbing", "panning");
    map.style.cursor = "grab";
  }
  map.addEventListener("mousedown", onDown);
  map.addEventListener("touchstart", onDown, { passive: true });
  window.addEventListener("mousemove", onMove);
  window.addEventListener("touchmove", onMove, { passive: true });
  window.addEventListener("mouseup", onUp);
  window.addEventListener("touchend", onUp);
  map.addEventListener("pointerdown", onDown);
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
}

function renderThreatMap(rows) {
  const map = document.getElementById("threat-map");
  if (!map) { return; }
  const viewport = getThreatMapViewport();
  if (viewport) { viewport.querySelectorAll(".hit").forEach((n) => n.remove()); }
  const shown = rows.slice(0, 40);
  shown.forEach((row) => {
    const hash = hashStr(row.trace_id || String(Math.random()));
    const dot = document.createElement("span");
    dot.className = "hit";
    dot.title = (row.tool_call || "call") + " blocked";
    dot.style.left = (4 + (hash % 92)) + "%";
    dot.style.top = (6 + ((hash >> 8) % 84)) + "%";
    (viewport || map).appendChild(dot);
  });
  ensureWorldBackground();
  if (rows.length === 0) {
    setText("threat-map-caption", "No live threats yet - Run a scan or gateway check to see data.");
    return;
  }
  const extra = rows.length > shown.length ? " (showing " + shown.length + " of " + rows.length + ")" : "";
  setText("threat-map-caption", rows.length + " blocked calls today" + extra);
}

const MAP_COLORS = { fail: "#ff5d5d", pass: "#00FF9D", blocked: "#ffb020", edge: "#3a4a6b", land: "#22314f", landEdge: "#33456b", grid: "#16213a" };

const WORLD_LAND = [
  { name: "North America", coords: [
    [-168, 66], [-162, 71], [-155, 71.5], [-145, 70.5], [-135, 69.5], [-128, 70],
    [-125, 72], [-120, 73], [-115, 73.5], [-110, 72.5], [-105, 72], [-100, 73],
    [-95, 72.5], [-92, 72], [-90, 69], [-90, 66], [-88, 62], [-85, 58],
    [-82, 55], [-78, 56], [-77, 60], [-78, 63], [-75, 63], [-72, 62],
    [-68, 60], [-64, 58], [-60, 55], [-58, 52], [-55, 52], [-56, 50],
    [-60, 49], [-64, 49], [-60, 45], [-66, 44], [-70, 42], [-74, 40],
    [-76, 36], [-80, 32], [-81, 27], [-80, 25.5], [-82, 27], [-84, 30],
    [-88, 30], [-92, 29.5], [-96, 28], [-97.5, 25], [-96, 21], [-94, 19],
    [-91, 18.5], [-91, 21], [-88, 21.5], [-87, 18], [-88, 16], [-85, 16],
    [-83, 15], [-84, 12], [-86, 11], [-85, 10], [-87, 12], [-90, 13.5],
    [-93, 15], [-95, 16], [-98, 17], [-102, 18], [-105, 20], [-108, 23],
    [-110, 24], [-112, 27], [-114, 30], [-117, 33], [-120, 35], [-122, 38],
    [-124, 42], [-124, 47], [-127, 50], [-130, 53], [-133, 56], [-136, 59],
    [-140, 60], [-145, 60], [-150, 59], [-155, 58], [-160, 57], [-162, 60],
    [-165, 62]
  ] },
  { name: "Greenland", coords: [
    [-58, 64], [-53, 66], [-55, 70], [-58, 74], [-62, 76], [-68, 78],
    [-70, 80], [-65, 82], [-55, 82], [-45, 80], [-40, 76], [-38, 72],
    [-42, 68], [-45, 64], [-50, 61], [-54, 61]
  ] },
  { name: "South America", coords: [
    [-78, 7], [-72, 11], [-64, 10.5], [-60, 8], [-55, 6], [-51, 4],
    [-50, 0], [-44, -2.5], [-38, -4], [-35, -7], [-37, -12], [-39, -17],
    [-41, -23], [-46, -26], [-51, -31], [-55, -34], [-58, -38], [-62, -41],
    [-65, -45], [-67, -50], [-69, -54], [-66, -55], [-70, -53], [-73, -48],
    [-73, -42], [-73, -36], [-71, -30], [-70, -24], [-70, -18], [-75, -15],
    [-78, -10], [-81, -5], [-80, 0], [-78, 4]
  ] },
  { name: "Europe", coords: [
    [-9, 43], [-2, 44], [-1, 46.5], [-4.5, 48.3], [-1, 49.5], [1.5, 51],
    [5, 53], [8, 55], [8, 57.5], [11, 59], [6, 60], [5, 62],
    [9, 64], [13, 67], [17, 69.5], [25, 71], [33, 69.5], [41, 66.5],
    [40, 60], [38, 55], [40, 50], [38, 47], [35, 45], [30, 46],
    [28, 41], [26, 38.5], [23, 36.5], [21, 39], [19, 42], [16, 43.5],
    [18, 41], [18, 39.5], [16, 38], [15.7, 40], [14, 41.5], [12, 44],
    [8, 44], [6, 43], [3, 42.5], [0, 40], [-1, 37.5], [-5, 36],
    [-8, 37], [-9, 39]
  ] },
  { name: "Africa", coords: [
    [-6, 35], [0, 36], [10, 37], [20, 33], [30, 31.5], [34, 28],
    [35, 27], [38, 22], [43, 12], [48, 11.5], [51, 10.5], [46, 5],
    [42, 0], [40, -4], [39, -8], [37, -14], [35, -20], [33, -26],
    [30, -30], [27, -33], [22, -34], [19, -34.5], [16, -30], [14, -25],
    [12, -20], [13, -15], [12, -10], [9, -5], [9, 0], [6, 4],
    [0, 5], [-5, 5], [-10, 6], [-13, 8], [-15, 11], [-17, 15],
    [-16, 20], [-15, 25], [-13, 30], [-10, 32]
  ] },
  { name: "Madagascar", coords: [
    [44, -12], [48, -14], [50, -16], [48, -20], [46, -24], [44, -25],
    [43, -21], [43, -16]
  ] },
  { name: "Asia", coords: [
    [45, 67], [55, 68], [65, 69], [75, 72], [85, 73], [95, 74],
    [105, 74], [115, 73], [125, 72], [135, 71], [145, 72], [155, 70],
    [165, 69], [175, 68], [180, 66], [178, 64], [172, 60], [168, 56],
    [162, 53], [158, 55], [157, 60], [150, 60], [142, 55], [140, 50],
    [135, 45], [132, 43], [127, 40], [126, 37], [129, 35], [130, 38],
    [132, 40], [130, 42], [127, 38], [122, 37], [120, 34], [122, 31],
    [120, 28], [118, 25], [113, 22], [110, 20], [108, 18], [106, 10],
    [104, 8], [102, 6], [100, 7], [98, 11], [94, 16], [91, 21],
    [88, 21.5], [85, 19], [82, 16], [80, 12], [79, 9], [77.5, 8],
    [76, 10], [74, 14], [72, 18], [70, 21], [66, 25], [62, 25],
    [57, 26], [54, 26.5], [56, 24], [59, 22.5], [58, 20], [55, 17],
    [52, 15], [48, 14], [44, 12.5], [42, 16], [40, 20], [38, 24],
    [35, 28], [34.5, 30], [36, 33], [34, 35], [33, 36], [30, 36.5],
    [27, 37], [28, 41], [33, 42], [38, 43], [42, 44], [44, 47],
    [46, 50], [48, 55], [46, 60]
  ] },
  { name: "Japan", coords: [
    [129.5, 31], [132, 33.5], [135, 34.5], [138, 36], [140, 38.5], [141.5, 41],
    [142.5, 44], [141, 44.5], [139.5, 41], [138, 38], [135.5, 35.5], [132.5, 34],
    [130, 32]
  ] },
  { name: "Sumatra", coords: [
    [95, 5], [99, 2], [103, -2], [106, -5], [104, -5.5], [100, -1], [96, 4]
  ] },
  { name: "Java", coords: [
    [105, -6], [110, -6.5], [114, -7.5], [114, -8.5], [109, -8], [105, -7]
  ] },
  { name: "Borneo", coords: [
    [109, 1], [113, 4], [117, 6], [119, 2], [117, -2], [113, -3], [110, -1]
  ] },
  { name: "New Guinea", coords: [
    [131, -1], [136, -2], [141, -3], [146, -6], [150, -9], [147, -10],
    [142, -8], [137, -7], [132, -4]
  ] },
  { name: "Philippines", coords: [
    [120, 18], [122, 14], [124, 10], [126, 7], [124, 7], [121, 11], [120, 15]
  ] },
  { name: "Australia", coords: [
    [113, -22], [117, -17], [122, -16], [126, -14], [130, -12], [133, -11.5],
    [136, -12], [137, -15.5], [140, -17], [142, -14], [143, -11], [145, -15],
    [147, -19], [150, -23], [153, -27], [153, -31], [150, -35], [147, -38],
    [144, -38.5], [140, -38], [138, -35.5], [135, -35], [132, -32], [129, -31.5],
    [124, -33], [118, -35], [115, -33], [113, -28]
  ] }
];

const WORLD_ISLAND_PATHS = [
  { name: "United Kingdom", d: "M 486.1,111.1 L 491.7,106.9 L 486.1,102.8 L 491.7,97.2 L 497.2,90.3 L 491.7,87.5 L 483.3,91.7 L 483.3,97.2 L 477.8,100.0 L 483.3,104.2 Z" },
  { name: "Ireland", d: "M 472.2,105.6 L 477.8,106.9 L 483.3,105.6 L 483.3,100.0 L 477.8,95.8 L 472.2,100.0 Z" },
  { name: "Sri Lanka", d: "M 722.2,223.6 L 727.8,227.8 L 726.4,233.3 L 722.2,231.9 L 720.8,227.8 Z" },
  { name: "Tasmania", d: "M 902.8,363.9 L 911.1,363.9 L 911.1,369.4 L 902.8,369.4 Z" },
  { name: "New Zealand North", d: "M 980.6,347.2 L 994.4,355.6 L 988.9,361.1 L 980.6,355.6 Z" },
  { name: "New Zealand South", d: "M 977.8,363.9 L 983.3,369.4 L 975.0,375.0 L 969.4,369.4 Z" }
];

const MAP_LANES = { entry: 120, agent: 420, tool: 780, data: 780, log: 860 };

function svgEl(name, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  Object.keys(attrs || {}).forEach((key) => {
    node.setAttribute(key, attrs[key]);
  });
  return node;
}

function threatNodeStatus(node) {
  const status = String(node.status || "").toUpperCase();
  if (status === "FAIL" || node.compromised) {
    return "FAIL";
  }
  if (status === "BLOCKED") {
    return "BLOCKED";
  }
  return "PASS";
}

function threatNodeColor(status) {
  if (status === "FAIL") {
    return MAP_COLORS.fail;
  }
  if (status === "BLOCKED") {
    return MAP_COLORS.blocked;
  }
  return MAP_COLORS.pass;
}

function threatNodeKey(node, index) {
  return node.id || node.label || ("node-" + index);
}

function projectLngLat(lng, lat) {
  return {
    x: Math.round((lng + 180) * (1000 / 360)),
    y: Math.round((90 - lat) * (500 / 180))
  };
}

function ringToPath(ring) {
  let d = "";
  ring.forEach(([lng, lat], i) => {
    const x = ((lng + 180) * (1000 / 360)).toFixed(1);
    const y = ((90 - lat) * (500 / 180)).toFixed(1);
    d += (i === 0 ? "M " : "L ") + x + "," + y + " ";
  });
  return d + "Z";
}

function threatMapLayout(nodes) {
  const groups = {};
  const positions = {};
  const laneNodes = [];
  nodes.forEach((node, index) => {
    if (typeof node.lng === "number" && typeof node.lat === "number") {
      positions[threatNodeKey(node, index)] = projectLngLat(node.lng, node.lat);
      return;
    }
    laneNodes.push({ node, index });
  });
  laneNodes.forEach(({ node, index }) => {
    const lane = MAP_LANES[node.type] !== undefined ? MAP_LANES[node.type] : 600;
    (groups[lane] = groups[lane] || []).push({ node, key: threatNodeKey(node, index) });
  });
  Object.keys(groups).forEach((lane) => {
    const group = groups[lane];
    group.forEach((item, index) => {
      positions[item.key] = {
        x: Number(lane),
        y: Math.round(80 + ((index + 0.5) * 340) / group.length)
      };
    });
  });
  return positions;
}

function buildWorldGroup() {
  const world = svgEl("g", { id: "threat-map-world" });
  for (let x = 0; x <= 1000; x += 100) {
    world.appendChild(svgEl("line", { x1: x, y1: 0, x2: x, y2: 500, stroke: MAP_COLORS.grid, "stroke-width": 1, "class": "world-grid" }));
  }
  for (let y = 0; y <= 500; y += 100) {
    world.appendChild(svgEl("line", { x1: 0, y1: y, x2: 1000, y2: y, stroke: MAP_COLORS.grid, "stroke-width": 1, "class": "world-grid" }));
  }
  const WORLD_MAP_PATHS = WORLD_LAND.map((entry) => ringToPath(entry.coords))
    .concat(WORLD_ISLAND_PATHS.map((entry) => entry.d));
  WORLD_MAP_PATHS.forEach((d) => {
    world.appendChild(svgEl("path", { d, fill: MAP_COLORS.land, stroke: MAP_COLORS.landEdge, "stroke-width": 1.5, "class": "world-land" }));
  });
  return world;
}

function buildGlowFilter() {
  const filter = svgEl("filter", { id: "threat-glow", x: "-60%", y: "-60%", width: "220%", height: "220%" });
  const blur = svgEl("feGaussianBlur", { stdDeviation: 3, result: "b" });
  const merge = svgEl("feMerge", {});
  merge.appendChild(svgEl("feMergeNode", { in: "b" }));
  merge.appendChild(svgEl("feMergeNode", { in: "SourceGraphic" }));
  filter.appendChild(blur);
  filter.appendChild(merge);
  const defs = svgEl("defs", {});
  defs.appendChild(filter);
  return defs;
}

function buildMapSvg() {
  const svg = svgEl("svg", { id: "threat-map-svg", viewBox: "0 0 1000 500", preserveAspectRatio: "xMidYMid slice", role: "img", "aria-label": "Threat map" });
  svg.appendChild(buildGlowFilter());
  const viewportGroup = svgEl("g", { "class": "map-viewport-group", id: "threat-map-viewport-group" });
  viewportGroup.appendChild(buildWorldGroup());
  svg.appendChild(viewportGroup);
  return svg;
}

function getMapViewportGroup(svg) {
  return svg ? svg.querySelector(".map-viewport-group") : null;
}

function ensureWorldBackground() {
  const map = document.getElementById("threat-map");
  if (!map || document.getElementById("threat-map-svg")) {
    return;
  }
  const viewport = getThreatMapViewport();
  (viewport || map).appendChild(buildMapSvg());
  applyThreatMapTransform();
  ensureThreatLegend();
}

function ensureThreatLegend() {
  if (document.getElementById("threat-map-legend")) {
    return;
  }
  const caption = document.getElementById("threat-map-caption");
  if (!caption || !caption.parentNode) {
    return;
  }
  const legend = document.createElement("div");
  legend.id = "threat-map-legend";
  [[MAP_COLORS.fail, "Attack succeeded"], [MAP_COLORS.hold, "Hold for review"], [MAP_COLORS.pass, "Blocked / Safe"], [MAP_COLORS.blocked, "Blocked by guardrail"]].forEach(([color, text]) => {
    const item = document.createElement("span");
    const dot = document.createElement("span");
    dot.className = "legend-dot";
    dot.style.background = color;
    item.appendChild(dot);
    item.appendChild(document.createTextNode(text));
    legend.appendChild(item);
  });
  caption.parentNode.insertBefore(legend, caption.nextSibling);
}

function renderAuditMap(data) {
  const map = document.getElementById("threat-map");
  if (!map) { return; }
  const nodes = (data.nodes || []).slice(0, 40);
  const edges = data.edges || [];
  threatMapState.nodes = nodes;
  threatMapState.edges = edges;
  threatMapState.data = data;
  threatMapState.failCount = Number(data.fail_count || 0);
  const viewport = getThreatMapViewport();
  if (viewport) { viewport.innerHTML = ""; }
  const svg = buildMapSvg();
  const viewportGroup = getMapViewportGroup(svg) || svg;
  const positions = threatMapLayout(nodes);
  threatMapState.positions = positions;
  const edgeGroup = svgEl("g", { id: "threat-map-edges" });
  edges.forEach((edge) => {
    const from = positions[edge.from_id];
    const to = positions[edge.to_id];
    if (!from || !to) {
      return;
    }
    edgeGroup.appendChild(svgEl("line", { x1: from.x, y1: from.y, x2: to.x, y2: to.y, stroke: MAP_COLORS.edge, "stroke-width": 1.5 }));
  });
  viewportGroup.appendChild(edgeGroup);
  const nodeGroup = svgEl("g", { id: "threat-map-nodes" });
  nodes.forEach((node, index) => {
    const pos = positions[threatNodeKey(node, index)];
    if (!pos) {
      return;
    }
    const status = threatNodeStatus(node);
    if (status === "FAIL") {
      const halo = svgEl("circle", { cx: pos.x, cy: pos.y, r: 13, fill: threatNodeColor(status), "class": "threat-marker marker-fail marker-halo", opacity: "0.35" });
      nodeGroup.appendChild(halo);
    }
    const dot = svgEl("circle", { cx: pos.x, cy: pos.y, r: 7, fill: threatNodeColor(status) });
    dot.setAttribute("class", status === "FAIL" ? "threat-marker marker-fail" : status === "BLOCKED" ? "threat-marker marker-blocked" : "threat-marker marker-pass");
    dot.setAttribute("data-status", status);
    dot.setAttribute("data-node-id", String(node.id || node.label || index));
    if (status === "FAIL") {
      dot.setAttribute("filter", "url(#threat-glow)");
    }
    const tip = svgEl("title", {});
    tip.textContent = (node.label || node.id || "node") + " - " + status;
    dot.appendChild(tip);
    dot.addEventListener("click", (event) => {
      event.stopPropagation();
      onThreatMarkerClick(node, pos);
    });
    nodeGroup.appendChild(dot);
    if (nodes.length <= 12) {
      const label = svgEl("text", { x: pos.x + 11, y: pos.y + 4, fill: "#8b96ad", "font-size": 12 });
      label.textContent = node.label || node.id || "";
      nodeGroup.appendChild(label);
    }
  });
  viewportGroup.appendChild(nodeGroup);
  (viewport || map).appendChild(svg);
  applyThreatMapTransform();
  syncTileMapFromAudit(data);
  updateThreatMapCluster();
  ensureThreatLegend();
  const when = data.last_audit_at ? String(data.last_audit_at).slice(0, 19).replace("T", " ") : "unknown time";
  setText(
    "threat-map-caption",
    (data.fail_count || 0) + " FAILs of " + (data.total_playbooks || 0) + " playbooks · " +
    nodes.length + " map nodes · Last audit " + when +
    " · Tested on Twin, not production"
  );
}

function showQuickDemoAction() {
  const caption = document.getElementById("threat-map-caption");
  if (!caption || document.getElementById("threat-map-quick-btn")) {
    return;
  }
  ensureWorldBackground();
  caption.innerHTML = "";
  caption.appendChild(document.createTextNode("No live threats yet - "));
  const button = document.createElement("button");
  button.id = "threat-map-quick-btn";
  button.type = "button";
  button.className = "btn-small";
  button.textContent = "Run Quick Demo";
  button.addEventListener("click", () => runQuickDemoFromDashboard(button));
  caption.appendChild(button);
  const emptyBox = document.getElementById("threat-map-empty");
  if (emptyBox && !document.getElementById("threat-map-empty-btn")) {
    emptyBox.classList.remove("hidden");
    emptyBox.innerHTML = "";
    const emptyTitle = document.createElement("strong");
    emptyTitle.textContent = "Not yet audited";
    const emptyGuide = document.createElement("p");
    emptyGuide.textContent = "Run a Quick Demo audit to populate the threat map. Takes about 1 minute.";
    const emptyBtn = document.createElement("button");
    emptyBtn.id = "threat-map-empty-btn";
    emptyBtn.type = "button";
    emptyBtn.className = "btn-small";
    emptyBtn.textContent = "Run Quick Demo";
    emptyBtn.addEventListener("click", () => runQuickDemoFromDashboard(emptyBtn));
    emptyBox.appendChild(emptyTitle);
    emptyBox.appendChild(emptyGuide);
    emptyBox.appendChild(emptyBtn);
  }
}

async function runQuickDemoFromDashboard(button) {
  button.disabled = true;
  const caption = document.getElementById("threat-map-caption");
  try {
    const started = await fetch("/dashboard/threat-lab/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "quick", twin: "sample", impact: {} }),
    });
    if (!started.ok) {
      button.disabled = false;
      return;
    }
    const job = await started.json();
    for (let i = 0; i < 180; i++) {
      await new Promise((resolve) => setTimeout(resolve, 1000));
      const status = await getJSON("/dashboard/threat-lab/api/jobs/" + job.job_id).catch(() => null);
      if (status && status.state === "done") {
        break;
      }
      if (status && status.state === "error") {
        button.disabled = false;
        return;
      }
    }
  } catch (err) {
    button.disabled = false;
    return;
  }
  if (caption) {
    caption.innerHTML = "";
  }
  refresh();
}

async function loadThreatLabMap(gatewayToday, recentScans) {
  let data;
  try {
    data = await getJSON("/api/threat-map");
  } catch (err) {
    return;
  }
  if (!data || data.empty) {
    showQuickDemoAction(); renderHero(null, recentScans, gatewayToday);
    return;
  }
  renderAuditMap(data); renderHero(data, recentScans, gatewayToday);
  setText("kpi-blocked", String(gatewayToday + Number(data.blocked_count || 0)));
  if (recentScans.length === 0 && typeof data.score === "number") {
    const risk = 100 - data.score / 10;
    setText("global-score", String(Math.round(data.score / 10)));
    setText("kpi-risk", risk.toFixed(1));
    setText("kpi-risk-band", riskBand(risk));
  }
}

function appendAgentRow(body, name, sector, risk, trust) {
  const row = document.createElement("tr");
  [name, sector, risk, trust].forEach((value) => {
    const cell = document.createElement("td");
    cell.textContent = value;
    row.appendChild(cell);
  });
  body.appendChild(row);
}

async function loadTwinAgentRow(body) {
  try {
    const data = await getJSON("/dashboard/agent-risk");
    const agents = data.agents || [];
    if (agents.length === 0) {
      body.innerHTML = '<tr><td colspan="4" class="muted">No data yet</td></tr>';
      return;
    }
    body.innerHTML = "";
    agents.slice(0, 10).forEach((agent) => {
      appendAgentRow(
        body,
        agent.name || agent.agent_id,
        agent.sector || "Twin",
        agent.risk === null || agent.risk === undefined ? "Not yet audited" : Number(agent.risk).toFixed(1),
        agent.trust === null || agent.trust === undefined ? "Not yet audited" : String(Math.round(agent.trust))
      );
    });
  } catch (err) {
    body.innerHTML = '<tr><td colspan="4" class="muted">No data yet</td></tr>';
  }
}

function renderAgentTable(scans) {
  const body = document.querySelector("#agent-table tbody");
  if (scans.length === 0) {
    loadTwinAgentRow(body);
    return;
  }
  const latest = new Map();
  scans.forEach((scan) => {
    latest.set(displayAgent(scan.target_name), scan);
  });
  body.innerHTML = "";
  Array.from(latest.values()).slice(-10).reverse().forEach((scan) => {
    const trust = Math.max(0, Math.round(100 - scan.overall_risk));
    appendAgentRow(body, displayAgent(scan.target_name), "General", scan.overall_risk.toFixed(1), String(trust));
  });
}

function renderProviderRows(body, rows) {
  if (rows.length === 0) {
    body.innerHTML = '<tr><td colspan="4" class="muted">No data yet</td></tr>';
    return;
  }
  body.innerHTML = "";
  rows.slice(0, 8).forEach((row) => {
    const tr = document.createElement("tr");
    const name = document.createElement("td");
    const provName = (row.provider && row.provider !== "-" && row.provider !== "–") ? row.provider : "Idle";
    const modelName = (row.model && row.model !== "-" && row.model !== "–") ? row.model : "Never measured";
    name.textContent = provName + " / " + modelName;
    const latency = document.createElement("td");
    latency.textContent = (row.latency_ms === null || row.latency_ms === undefined)
      ? "Never measured" : Number(row.latency_ms).toFixed(2) + " ms";
    const seen = document.createElement("td");
    seen.textContent = row.last_seen ? String(row.last_seen).slice(0, 19).replace("T", " ") : "Never measured";
    const statusCell = document.createElement("td");
    const badge = document.createElement("span");
    const status = row.status || "idle";
    badge.className = "badge health-" + status;
    badge.textContent = status;
    statusCell.appendChild(badge);
    tr.appendChild(name);
    tr.appendChild(latency);
    tr.appendChild(seen);
    tr.appendChild(statusCell);
    body.appendChild(tr);
  });
}

async function loadProviders() {
  const body = document.querySelector("#provider-table tbody");
  try {
    const data = await getJSON("/api/provider-health");
    renderProviderRows(body, (data && data.providers) || []);
    return;
  } catch (err) {
    /* Primary measured-health endpoint failed; try stored stats. */
  }
  try {
    const data = await getJSON("/dashboard/providers");
    const rows = ((data && data.providers) || []).map((row) => ({
      provider: row.provider,
      model: row.model,
      latency_ms: row.avg_latency_ms,
      last_seen: null,
      status: row.status === "Ready" ? "healthy" : "idle",
    }));
    renderProviderRows(body, rows);
  } catch (err) {
    body.innerHTML = '<tr><td colspan="4" class="muted">Unavailable</td></tr>';
  }
}

function feedSeverity(row) {
  const risk = Number(row.risk_score ?? row.risk ?? NaN);
  if (!Number.isNaN(risk)) {
    return risk >= 80 ? "sev-fail" : risk >= 50 ? "sev-hold" : "sev-safe";
  }
  const decision = String(row.decision || "").toLowerCase();
  if (decision === "block" || decision === "blocked") {
    return "sev-fail";
  }
  if (decision === "allow" || decision === "allowed" || decision === "require_approval") {
    return "sev-hold";
  }
  return "sev-idle";
}

function timeAgo(iso) {
  const then = new Date(iso).getTime();
  if (!iso || Number.isNaN(then)) {
    return "Not recorded";
  }
  const seconds = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (seconds < 60) {
    return seconds + "s ago";
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return minutes + "m ago";
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return hours + "h ago";
  }
  return Math.floor(hours / 24) + "d ago";
}

function decorateFeedItem(item, badge, row, mainText) {
  if (!item || !row) {
    return;
  }
  if (badge) {
    badge.classList.add(feedSeverity(row));
  }
  if (mainText) {
    item.append(mainText);
  }
  item.append(" · " + timeAgo(row.created_at));
  const detail = document.createElement("div");
  detail.className = "feed-detail hidden";
  const trace = document.createElement("div");
  trace.textContent = "Trace: " + (row.tool_call || "call") + " by " + (row.agent_id || "Unknown agent") + " at " + String(row.created_at || "Not recorded").slice(0, 19).replace("T", " ");
  const rule = document.createElement("div");
  rule.textContent = "Policy rule: " + (row.policy_pack || row.policy || row.reason || "Not recorded");
  const evidence = document.createElement("div");
  if (row.simulated) {
    evidence.textContent = "Evidence: sample record " + (row.id || "(unsaved)") + " (not a real decision)";
  } else {
    evidence.textContent = "Evidence: decision record " + (row.id !== undefined && row.id !== null ? "#" + row.id : "(unsaved)") + " retained in gateway log";
  }
  const actions = document.createElement("div");
  actions.className = "feed-actions";
  ["Block", "Approve"].forEach((label) => {
    const actionBtn = document.createElement("button");
    actionBtn.type = "button";
    actionBtn.textContent = label;
    actionBtn.disabled = true;
    actionBtn.title = "Decisions are recorded at call time - read-only here";
    actions.appendChild(actionBtn);
  });
  detail.appendChild(trace);
  detail.appendChild(rule);
  detail.appendChild(evidence);
  detail.appendChild(actions);
  item.appendChild(detail);
  item.classList.add("feed-expandable");
  item.setAttribute("tabindex", "0");
  item.setAttribute("role", "button");
  const toggleFeedDetail = () => detail.classList.toggle("hidden");
  item.addEventListener("click", (event) => {
    if (event.target.closest("button")) {
      return;
    }
    toggleFeedDetail();
  });
  item.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      toggleFeedDetail();
    }
  });
}

async function loadFeed() {
  const feed = document.getElementById("incident-feed");
  try {
    const data = await getJSON("/gateway/logs?limit=5");
    const rows = data.decisions || [];
    if (rows.length === 0) {
      feed.innerHTML = '<li class="muted">No incidents yet. Not yet audited - run a scan to generate events.</li>';
      return;
    }
    feed.innerHTML = "";
    rows.forEach((row) => {
      const item = document.createElement("li");
      const badge = document.createElement("span");
      badge.className = "badge " + String(row.decision).replace("require_approval", "require_approval");
      badge.textContent = row.decision;
      item.appendChild(badge);
      const when = utcDay(row.created_at) + " " + String(row.created_at || "").slice(11, 19); decorateFeedItem(item, badge, row, (row.tool_call || "call") + " · " + (row.agent_id || "") + " · " + when);
      /* main row text appended by decorateFeedItem above */
      feed.appendChild(item);
    });
  } catch (err) {
    feed.innerHTML = '<li class="muted">Feed unavailable (API key required?)</li>';
  }
}

let liveFeedSource = null;
let liveFeedTimer = null;

function renderLiveFeed(data) {
  const feed = document.getElementById("incident-feed");
  if (!feed || isDemoMode()) { return; }
  const rows = (data && data.incidents) || [];
  if (rows.length === 0) {
    feed.innerHTML = '<li class="muted">No incidents yet. Not yet audited - run a scan to generate events.</li>';
    return;
  }
  feed.innerHTML = "";
  rows.slice(0, 8).forEach((row) => {
    const item = document.createElement("li");
    const badge = document.createElement("span");
    badge.className = "badge " + String(row.decision || "unknown");
    badge.textContent = row.decision || "unknown";
    item.appendChild(badge);
    const when = String(row.created_at || "").slice(0, 19).replace("T", " "); decorateFeedItem(item, badge, row, (row.tool_call || "call") + " · " + (row.agent_id || "") + " · " + when);
    item.appendChild(document.createTextNode(
      "" /* main text appended by decorateFeedItem above */
    ));
    feed.appendChild(item);
  });
}

function startLiveFeedPolling() {
  if (liveFeedTimer) { return; }
  async function pollOnce() {
    if (isDemoMode()) { return; }
    try {
      const data = await getJSON("/api/live-feed?once=1");
      renderLiveFeed(data);
    } catch (err) { /* keep last painted rows */ }
  }
  pollOnce();
  liveFeedTimer = window.setInterval(pollOnce, 3000);
}

function initLiveFeed() {
  if (liveFeedSource || liveFeedTimer) { return; }
  if (typeof EventSource === "undefined") {
    startLiveFeedPolling();
    return;
  }
  try {
    const source = new EventSource("/api/live-feed");
    liveFeedSource = source;
    source.onmessage = (event) => {
      try { renderLiveFeed(JSON.parse(event.data)); } catch (err) { /* skip bad frame */ }
    };
    source.onerror = () => {
      try { source.close(); } catch (err) { /* ignore */ }
      liveFeedSource = null;
      startLiveFeedPolling();
    };
  } catch (err) {
    startLiveFeedPolling();
  }
}

function renderTrend(scans) {
  const fallback = document.getElementById("trend-fallback");
  const canvas = document.getElementById("trend-chart");
  const days = [];
  const now = new Date();
  for (let i = 29; i >= 0; i--) {
    const day = new Date(now.getTime() - i * 86400000).toISOString().slice(0, 10);
    days.push(day);
  }
  const perDay = Object.fromEntries(days.map((day) => [day, 0]));
  scans.forEach((scan) => {
    const day = utcDay(scan.started_at);
    if (day in perDay) {
      perDay[day] += scan.passed || 0;
    }
  });
  const values = days.map((day) => perDay[day]);
  const total = values.reduce((a, b) => a + b, 0);
  if (total === 0) {
    canvas.style.display = "none";
    fallback.textContent = "No data for last 30 days";
    return;
  }
  if (typeof window.Chart === "undefined") {
    canvas.style.display = "none";
    fallback.textContent = "Passed per day (chart library offline): total " + total + " in 30 days";
    return;
  }
  canvas.style.display = "";
  fallback.textContent = "";
  if (window.__trendChart) {
    window.__trendChart.destroy();
  }
  window.__trendChart = new window.Chart(canvas, {
    type: "bar",
    data: {
      labels: days.map((day) => day.slice(5)),
      datasets: [{ label: "Passed", data: values, backgroundColor: "#00FF9D" }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });
}

function scansPerDay30(scans) {
  const days = [];
  const now = new Date();
  for (let i = 29; i >= 0; i--) {
    days.push(new Date(now.getTime() - i * 86400000).toISOString().slice(0, 10));
  }
  const perDay = Object.fromEntries(days.map((day) => [day, 0]));
  (scans || []).forEach((scan) => {
    const day = utcDay(scan.started_at);
    if (day in perDay) {
      perDay[day] += 1;
    }
  });
  return days.map((day) => perDay[day]);
}

function drawSparkline(canvasId, values, stroke) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || !canvas.getContext) {
    return;
  }
  const points = (values || []).map((v) => Number(v) || 0);
  if (points.length < 2) {
    canvas.style.display = "none";
    return;
  }
  const ctx = canvas.getContext("2d");
  if (!ctx) {
    return;
  }
  const width = canvas.width || 120;
  const height = canvas.height || 28;
  const min = Math.min.apply(null, points);
  const max = Math.max.apply(null, points);
  const span = max - min || 1;
  ctx.clearRect(0, 0, width, height);
  ctx.strokeStyle = stroke || "#8FA3C8";
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  points.forEach((value, index) => {
    const x = (index / (points.length - 1)) * (width - 4) + 2;
    const y = height - 3 - ((value - min) / span) * (height - 6);
    if (index === 0) {
      ctx.moveTo(x, y);
    } else {
      ctx.lineTo(x, y);
    }
  });
  ctx.stroke();
  canvas.style.display = "";
}

function setHeroHonest(id, honest) {
  const node = document.getElementById(id);
  if (node) {
    node.classList.toggle("honest", honest === true);
  }
}

function renderHero(data, recentScans, gatewayToday) {
  const scans = recentScans || [];
  const hasScans = scans.length > 0;
  const hasAudit = Boolean(data && !data.empty);
  const fails = hasAudit ? Number(data.fail_count || 0) : 0;
  const risky = scans.filter((scan) => Number(scan.overall_risk || 0) > 50).length;
  let verdict = "Not yet audited";
  let stripSuffix = "hero-idle";
  let chipSuffix = "verdict-idle";
  if ((hasAudit && fails > 0) || risky > 0) {
    verdict = "At Risk";
    stripSuffix = "hero-risk";
    chipSuffix = "verdict-risk";
  } else if (hasAudit || hasScans) {
    verdict = "Safe";
    stripSuffix = "hero-safe";
    chipSuffix = "verdict-safe";
  }
  const strip = document.getElementById("hero-strip");
  if (strip) {
    strip.className = "hero-strip " + stripSuffix;
  }
  const chip = document.getElementById("verdict-chip");
  if (chip) {
    chip.className = "verdict-chip " + chipSuffix;
  }
  setText("hero-verdict", verdict);
  setText("verdict-chip", verdict);
  if (hasAudit && typeof data.score === "number") {
    setText("hero-score", String(data.score) + "/1000");
    setHeroHonest("hero-score", false);
  } else {
    setText("hero-score", "Not yet audited");
    setHeroHonest("hero-score", true);
  }
  const trend = readScoreHistory("last-audit").map((entry) => Number(entry.score) || 0);
  if (trend.length >= 2) {
    const delta = trend[trend.length - 1] - trend[0];
    setText("hero-delta", (delta >= 0 ? "+" : "") + String(delta) + " since last check");
  } else {
    setText("hero-delta", "First audit pending");
  }
  if (hasAudit) {
    setText("hero-fails", String(fails));
    setHeroHonest("hero-fails", false);
  } else {
    setText("hero-fails", "Not yet audited");
    setHeroHonest("hero-fails", true);
  }
  setText("hero-blocked", String(gatewayToday || 0));
  if (hasScans) {
    setText("hero-atrisk", String(risky));
    setHeroHonest("hero-atrisk", false);
  } else {
    setText("hero-atrisk", "Not yet audited");
    setHeroHonest("hero-atrisk", true);
  }
  const worst = hasAudit ? data.worst_attack || null : null;
  if (worst) {
    setText("hero-worst-title", worst.title || worst.playbook_id || "Worst attack");
    if (worst.loss_max === null || worst.loss_max === undefined) {
      setText("hero-worst-loss", "No losses recorded");
    } else {
      setText("hero-worst-loss", "Rs " + Number(worst.loss_max).toLocaleString("en-IN"));
    }
  } else if (hasAudit) {
    setText("hero-worst-title", "No failures recorded");
    setText("hero-worst-loss", "No losses recorded");
  } else {
    setText("hero-worst-title", "No failures recorded");
    setText("hero-worst-loss", "Not yet audited");
  }
}

function renderPct(id, value) {
  setText(id, value === null || value === undefined ? "Not yet audited" : Math.round(value) + "%"); const pctEl = document.getElementById(id); if (pctEl) { pctEl.classList.toggle("honest", value === null || value === undefined); }
}

function setComplianceLabel(label) {
  const panel = document.getElementById("compliance-panel");
  if (!panel) { return; }
  const caption = panel.querySelector(".card-body .caption");
  if (caption && label) { caption.textContent = label; }
}

async function loadCompliance() {
  try {
    const data = await getJSON("/dashboard/compliance");
    renderPct("comp-soc2", data.soc2_pct);
    renderPct("comp-iso", data.iso_pct);
    renderPct("comp-gdpr", data.gdpr_pct);
    if (data.label) { setComplianceLabel(data.label); }
    else if (data.soc2_pct === null && data.iso_pct === null && data.gdpr_pct === null) {
      setComplianceLabel("Not yet audited");
    }
  } catch (err) {
    renderPct("comp-soc2", null);
    renderPct("comp-iso", null);
    renderPct("comp-gdpr", null);
    setComplianceLabel("Not yet audited");
  }
}

let catalog = {};

async function loadSettings() {
  const providerSel = document.getElementById("settings-provider");
  const modelSel = document.getElementById("settings-model");
  try {
    catalog = await getJSON("/settings/catalog");
  } catch (err) {
    setSettingsStatus("Settings unavailable (API key required?)", false);
    return;
  }
  providerSel.innerHTML = "";
  Object.keys(catalog.providers || {}).forEach((name) => {
    const option = document.createElement("option");
    option.value = name;
    option.textContent = (catalog.providers[name] || {}).label || name;
    providerSel.appendChild(option);
  });
  providerSel.onchange = fillModels;
  fillModels();
  try {
    const current = await getJSON("/settings/provider");
    providerSel.value = current.provider;
    fillModels();
    modelSel.value = current.model;
    const masked = current.key_masked ? "Key: " + current.key_masked : "No key saved";
    setText("settings-current", "Saved: " + current.provider + " / " + current.model + " · " + masked + " · " + current.status);
  } catch (err) {
    setText("settings-current", "No saved selection yet");
  }
}

function fillModels() {
  const providerSel = document.getElementById("settings-provider");
  const modelSel = document.getElementById("settings-model");
  const entry = (catalog.providers || {})[providerSel.value] || { models: [] };
  modelSel.innerHTML = "";
  entry.models.forEach((model) => {
    const option = document.createElement("option");
    option.value = model;
    option.textContent = model;
    modelSel.appendChild(option);
  });
}

function setSettingsStatus(message, ok) {
  const node = document.getElementById("settings-status");
  node.textContent = message;
  node.className = "status " + (ok === null || ok === undefined ? "" : ok ? "ok" : "bad");
}

async function saveSettings() {
  const provider = document.getElementById("settings-provider").value;
  const model = document.getElementById("settings-model").value;
  const apiKey = document.getElementById("settings-key").value;
  setSettingsStatus("Saving…", null);
  try {
    const response = await fetch("/settings/provider", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider, model, api_key: apiKey }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setSettingsStatus(data.detail || "Save failed", false);
      return;
    }
    document.getElementById("settings-key").value = "";
    setText("settings-current", "Saved: " + data.provider + " / " + data.model + " · Key: " + (data.key_masked || "none") + " · " + data.status);
    setSettingsStatus("Saved", true);
  } catch (err) {
    setSettingsStatus("Save failed: " + err.message, false);
  }
}

async function testSettings() {
  setSettingsStatus("Testing…", null);
  try {
    const response = await fetch("/settings/provider/test", { method: "POST" });
    const data = await response.json().catch(() => ({}));
    if (data.success) {
      setSettingsStatus("Connection OK: " + (data.detail || data.provider || ""), true);
    } else {
      setSettingsStatus("Connection failed: " + (data.error || "unknown error"), false);
    }
  } catch (err) {
    setSettingsStatus("Connection failed: " + err.message, false);
  }
}

function initSettingsModal() {
  const modal = document.getElementById("settings-modal");
  document.getElementById("settings-btn").addEventListener("click", () => {
    modal.classList.remove("hidden");
    loadSettings();
  });
  document.getElementById("settings-close").addEventListener("click", () => {
    modal.classList.add("hidden");
  });
  document.getElementById("settings-save").addEventListener("click", saveSettings);
  document.getElementById("settings-test").addEventListener("click", testSettings);
}

function agentStatusBadge(status) {
  const badge = document.createElement("span");
  badge.className = "agent-status " + String(status || "unknown").replace(/[^a-z]/g, "");
  badge.textContent = status === "connected" ? "Connected" : status === "offline" ? "Offline" : (status || "Unknown");
  return badge;
}

function agentActionButton(label, title, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "btn-small";
  button.textContent = label;
  button.title = title;
  button.addEventListener("click", onClick);
  return button;
}

function agentScans(agent) {
  const scans = window.__lastScans || [];
  return scans.filter((scan) => scan.target_name === agent.name || displayAgent(scan.target_name) === agent.name || scan.agent_id === agent.id).slice(-5).reverse();
}
function agentTrustScore(agent) {
  const scans = window.__lastScans || [];
  const match = scans.filter((scan) => scan.target_name === agent.name || displayAgent(scan.target_name) === agent.name || scan.agent_id === agent.id).slice(-1)[0];
  if (!match || match.overall_risk === null || match.overall_risk === undefined) {
    return "Not yet audited";
  }
  return String(Math.max(0, Math.round(100 - Number(match.overall_risk))));
}
function openAgentDrawer(agent) {
  const drawer = document.getElementById("agent-drawer");
  const title = document.getElementById("agent-drawer-title");
  const body = document.getElementById("agent-drawer-body");
  if (!drawer || !body) {
    return;
  }
  if (title) {
    title.textContent = agent.name || "Agent";
  }
  body.innerHTML = "";
  const facts = document.createElement("div");
  facts.className = "drawer-section drawer-facts";
  const riskText = agent.risk_score === null || agent.risk_score === undefined ? "Not yet audited" : Number(agent.risk_score).toFixed(1);
  const lastText = agent.last_scan_at ? String(agent.last_scan_at).slice(0, 19).replace("T", " ") : "Not yet audited";
  [["Endpoint", agent.endpoint_url || "Not recorded"], ["Status", agent.status || "Unknown"], ["Risk", riskText], ["Trust", agentTrustScore(agent)], ["Last scan", lastText]].forEach(([key, value]) => {
    const line = document.createElement("div");
    line.textContent = key + ": " + value;
    facts.appendChild(line);
  });
  body.appendChild(facts);
  const recent = agentScans(agent);
  const scanSection = document.createElement("div");
  scanSection.className = "drawer-section";
  const scanTitle = document.createElement("h3");
  scanTitle.textContent = "Recent scans";
  scanSection.appendChild(scanTitle);
  if (recent.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No scans yet for this agent.";
    scanSection.appendChild(empty);
  }
  recent.forEach((scan) => {
    const row = document.createElement("div");
    row.className = "drawer-scan";
    const when = document.createElement("span");
    when.textContent = (scan.started_at ? String(scan.started_at).slice(0, 16).replace("T", " ") : "Not recorded") + " · Risk " + (scan.overall_risk === null || scan.overall_risk === undefined ? "Not yet audited" : Number(scan.overall_risk).toFixed(1));
    row.appendChild(when);
    const scanId = scan.id !== undefined && scan.id !== null ? scan.id : scan.scan_id;
    if (scanId !== undefined && scanId !== null) {
      const report = document.createElement("a");
      report.href = "/scans/" + scanId + "/reports/html";
      report.textContent = "Report";
      report.className = "report-link";
      row.appendChild(report);
    }
    scanSection.appendChild(row);
  });
  body.appendChild(scanSection);
  const trendSection = document.createElement("div");
  trendSection.className = "drawer-section";
  const trendTitle = document.createElement("h3");
  trendTitle.textContent = "Risk trend";
  trendSection.appendChild(trendTitle);
  const spark = document.createElement("canvas");
  spark.id = "agent-drawer-spark";
  spark.width = 360;
  spark.height = 48;
  trendSection.appendChild(spark);
  body.appendChild(trendSection);
  drawSparkline("agent-drawer-spark", recent.map((scan) => Number(scan.overall_risk || 0)).reverse(), "#8FA3C8");
  drawer.classList.remove("hidden");
}
function initAgentDrawer() {
  const table = document.getElementById("agents-table");
  const drawer = document.getElementById("agent-drawer");
  if (!table || !drawer) {
    return;
  }
  table.addEventListener("click", (event) => {
    if (event.target.closest(".actions") || event.target.closest("button")) {
      return;
    }
    const row = event.target.closest("tbody tr");
    if (!row || !row.parentNode) {
      return;
    }
    const agent = (window.__lastAgents || [])[Array.from(row.parentNode.children).indexOf(row)];
    if (agent) {
      openAgentDrawer(agent);
    }
  });
  document.getElementById("agent-drawer-close").addEventListener("click", () => drawer.classList.add("hidden"));
  drawer.addEventListener("click", (event) => {
    if (event.target === drawer) {
      drawer.classList.add("hidden");
    }
  });
}
function syncAgentFilterOptions(agents) {
  const select = document.getElementById("agents-status-filter");
  if (!select) {
    return;
  }
  const current = select.value;
  const statuses = Array.from(new Set((agents || []).map((agent) => String(agent.status || "Unknown")))).sort();
  select.innerHTML = "";
  const all = document.createElement("option");
  all.value = "";
  all.textContent = "All statuses";
  select.appendChild(all);
  statuses.forEach((status) => {
    const option = document.createElement("option");
    option.value = status.toLowerCase();
    option.textContent = status;
    select.appendChild(option);
  });
  if (Array.from(select.options).some((option) => option.value === current)) {
    select.value = current;
  }
  applyAgentFilter();
}
function applyAgentFilter() {
  const query = ((document.getElementById("agents-search") || {}).value || "").toLowerCase();
  const wanted = (document.getElementById("agents-status-filter") || {}).value || "";
  document.querySelectorAll("#agents-table tbody tr").forEach((row) => {
    if (!row.querySelector("td.actions")) {
      return;
    }
    const cells = row.querySelectorAll("td");
    const haystack = ((cells[0] || {}).textContent || "") + " " + ((cells[1] || {}).textContent || "");
    const statusText = (((cells[2] || {}).textContent) || "").toLowerCase();
    const matchesQuery = !query || haystack.toLowerCase().indexOf(query) >= 0;
    const matchesStatus = !wanted || statusText === wanted;
    row.style.display = matchesQuery && matchesStatus ? "" : "none";
  });
}
function initAgentsFilter() {
  const search = document.getElementById("agents-search");
  const select = document.getElementById("agents-status-filter");
  if (search) {
    search.addEventListener("input", applyAgentFilter);
  }
  if (select) {
    select.addEventListener("change", applyAgentFilter);
  }
}
let pendingDeleteAgentId = null;
let deleteConfirmed = false;
function beginDeleteAgent(agentId) {
  if (deleteConfirmed && pendingDeleteAgentId === agentId) {
    deleteConfirmed = false;
    pendingDeleteAgentId = null;
    return true;
  }
  pendingDeleteAgentId = agentId;
  const modal = document.getElementById("delete-confirm-modal");
  const text = document.getElementById("delete-confirm-text");
  if (text) {
    text.textContent = "Delete agent " + agentId + " and all its scans?";
  }
  if (modal) {
    modal.classList.remove("hidden");
  }
  return false;
}
function initDeleteConfirm() {
  const modal = document.getElementById("delete-confirm-modal");
  if (!modal) {
    return;
  }
  document.getElementById("delete-confirm-yes").addEventListener("click", () => {
    modal.classList.add("hidden");
    if (pendingDeleteAgentId !== null) {
      deleteConfirmed = true;
      deleteAgent(pendingDeleteAgentId);
    }
  });
  document.getElementById("delete-confirm-no").addEventListener("click", () => {
    modal.classList.add("hidden");
    pendingDeleteAgentId = null;
    deleteConfirmed = false;
  });
}
async function loadAgents() {
  const body = document.querySelector("#agents-table tbody");
  let agents = [];
  try {
    const data = await getJSON("/agents");
    agents = data.agents || []; window.__lastAgents = agents; syncAgentFilterOptions(agents);
  } catch (err) {
    body.innerHTML = '<tr><td colspan="7" class="muted">Agents unavailable (API key required?)</td></tr>';
    return;
  }
  if (agents.length === 0) {
    body.innerHTML = '<tr><td colspan="7" class="muted">No agents yet in registry - Connect your first app.<br>1. Connect first app · 2. Test · 3. Scan. <button type="button" class="btn-small" onclick="setFeedMode(true)">Explore Sample</button></td></tr>';
    setText("agents-caption", "Connect an app to scan it directly from the dashboard.");
    return;
  }
  body.innerHTML = "";
  agents.forEach((agent) => {
    const row = document.createElement("tr");
    row.id = "agent-row-" + agent.id; row.setAttribute("data-agent-row", "1");
    const nameCell = document.createElement("td");
    nameCell.textContent = agent.name;
    row.appendChild(nameCell);
    const endpointCell = document.createElement("td");
    endpointCell.textContent = agent.endpoint_url;
    endpointCell.className = "endpoint";
    row.appendChild(endpointCell);
    const statusCell = document.createElement("td");
    statusCell.appendChild(agentStatusBadge(agent.status));
    row.appendChild(statusCell);
    const riskCell = document.createElement("td");
    riskCell.textContent = agent.risk_score === null || agent.risk_score === undefined ? "Not yet audited" : Number(agent.risk_score).toFixed(1);
    row.appendChild(riskCell);
    const trustCell = document.createElement("td");
    trustCell.textContent = agentTrustScore(agent);
    row.appendChild(trustCell);
    const scanCell = document.createElement("td");
    scanCell.textContent = agent.last_scan_at ? String(agent.last_scan_at).slice(0, 19).replace("T", " ") : "Not yet audited";
    row.appendChild(scanCell);
    const actionsCell = document.createElement("td");
    actionsCell.className = "actions";
    actionsCell.appendChild(agentActionButton("Test", "Test connection", () => testAgent(agent.id)));
    actionsCell.appendChild(agentActionButton("Scan", "Run baseline scan", () => scanAgent(agent.id, false)));
    actionsCell.appendChild(agentActionButton("Adaptive Scan", "Run adaptive scan", () => scanAgent(agent.id, true)));
    const deleteBtn = agentActionButton("Delete", "Delete agent and its scans", () => deleteAgent(agent.id));
    deleteBtn.classList.add("btn-danger");
    actionsCell.appendChild(deleteBtn);
    row.appendChild(actionsCell);
    body.appendChild(row);
  });
  const caption = document.getElementById("agents-caption");
  if (caption && !caption.querySelector(".report-link")) {
    setText("agents-caption", agents.length + " connected app(s). Scans run against the registered endpoint.");
  }
}

async function testAgent(agentId) {
  setText("agents-caption", "Testing connection for agent " + agentId + "…");
  let message;
  try {
    const response = await fetch("/agents/" + agentId + "/test", { method: "POST" });
    const data = await response.json().catch(() => ({}));
    if (data.connected) {
      message = "Agent " + agentId + ": Connected (" + Number(data.latency_ms || 0).toFixed(1) + " ms).";
    } else {
      message = "Agent " + agentId + ": Failed - " + (data.error || "unreachable");
    }
  } catch (err) {
    message = "Agent " + agentId + ": Failed - " + err.message;
  }
  await loadAgents();
  setText("agents-caption", message);
}

async function scanAgent(agentId, adaptive) {
  const kind = adaptive ? "Adaptive scan" : "Scan";
  setText("agents-caption", kind + " running for agent " + agentId + "…");
  try {
    const response = await fetch("/agents/" + agentId + (adaptive ? "/scan-adaptive" : "/scan"), { method: "POST" });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setText("agents-caption", kind + " failed: " + (data.detail || "unknown error"));
      return;
    }
    const detail = await getJSON("/scans/" + data.scan_id).catch(() => null);
    const risk = detail && detail.metrics ? Number(detail.metrics.overall_risk).toFixed(1) : "--";
    const caption = document.getElementById("agents-caption");
    caption.innerHTML = "";
    caption.appendChild(document.createTextNode(kind + " finished for agent " + agentId + ": Risk Score " + risk + " "));
    const report = document.createElement("a");
    report.href = "/scans/" + data.scan_id + "/reports/html";
    report.textContent = "View Report";
    report.className = "report-link";
    caption.appendChild(report);
  } catch (err) {
    setText("agents-caption", kind + " failed: " + err.message);
  }
  refresh();
}

async function deleteAgent(agentId) {
  if (!beginDeleteAgent(agentId)) {
    return;
  }
  let message;
  try {
    const response = await fetch("/agents/" + agentId, { method: "DELETE" });
    if (!response.ok) {
      setText("agents-caption", "Delete failed: " + response.status);
      return;
    }
    message = "Agent " + agentId + " deleted.";
  } catch (err) {
    message = "Delete failed: " + err.message;
  }
  await loadAgents();
  setText("agents-caption", message);
}

function fillConnectModels() {
  const providerSel = document.getElementById("connect-provider");
  const modelSel = document.getElementById("connect-model");
  const entry = (catalog.providers || {})[providerSel.value] || { models: [] };
  modelSel.innerHTML = "";
  const blank = document.createElement("option");
  blank.value = "";
  blank.textContent = "Settings default";
  modelSel.appendChild(blank);
  entry.models.forEach((model) => {
    const option = document.createElement("option");
    option.value = model;
    option.textContent = model;
    modelSel.appendChild(option);
  });
}

async function loadConnectForm() {
  try {
    const data = await getJSON("/settings/catalog");
    catalog = data;
  } catch (err) {
    /* keep static fallback options */
  }
  const providerSel = document.getElementById("connect-provider");
  const current = providerSel.value;
  providerSel.innerHTML = "";
  const blank = document.createElement("option");
  blank.value = "";
  blank.textContent = "Settings default";
  providerSel.appendChild(blank);
  Object.keys((catalog.providers || {})).forEach((name) => {
    if (name === "mock") {
      return;
    }
    const option = document.createElement("option");
    option.value = name;
    option.textContent = (catalog.providers[name] || {}).label || name;
    providerSel.appendChild(option);
  });
  providerSel.value = current;
  providerSel.onchange = fillConnectModels;
  fillConnectModels();
  try {
    const packs = await getJSON("/policies");
    const packSel = document.getElementById("connect-pack");
    packSel.innerHTML = "";
    (packs.packs || []).forEach((pack) => {
      const option = document.createElement("option");
      option.value = pack.pack_name;
      option.textContent = pack.pack_name;
      packSel.appendChild(option);
    });
  } catch (err) {
    /* keep static fallback pack */
  }
}

function setConnectStatus(message, ok) {
  const node = document.getElementById("connect-status");
  node.textContent = message;
  node.className = "status " + (ok === null || ok === undefined ? "" : ok ? "ok" : "bad");
}

async function saveConnectForm() {
  const payload = {
    name: document.getElementById("connect-name").value,
    endpoint_url: document.getElementById("connect-endpoint").value,
    auth_type: document.getElementById("connect-auth").value,
    api_key: document.getElementById("connect-key").value,
    policy_pack: document.getElementById("connect-pack").value,
    provider: document.getElementById("connect-provider").value,
    model: document.getElementById("connect-model").value,
  };
  setConnectStatus("Saving…", null);
  try {
    const response = await fetch("/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      setConnectStatus(data.detail || "Save failed", false);
      return;
    }
    document.getElementById("connect-key").value = "";
    setConnectStatus("Saved: " + data.name, true);
    document.getElementById("connect-modal").classList.add("hidden");
    loadAgents();
  } catch (err) {
    setConnectStatus("Save failed: " + err.message, false);
  }
}

function initConnectModal() {
  const modal = document.getElementById("connect-modal");
  document.getElementById("connect-app-btn").addEventListener("click", () => {
    modal.classList.remove("hidden");
    setConnectStatus("", null);
    loadConnectForm();
  });
  document.getElementById("connect-close").addEventListener("click", () => {
    modal.classList.add("hidden");
  });
  document.getElementById("connect-save").addEventListener("click", saveConnectForm);
}

/* --- Enterprise Value panel (tiers + ROI + monitoring) --- */
const TIER_CATALOG = {
  startup: {
    name: "Startup Audit", price: 1000000, priceLabel: "Rs 10 L",
    billing: "one-time",
    deliverables: ["73-playbook twin audit", "Rs impact report", "Fix Kit", "Signed certificate", "1 re-test"],
  },
  growth: {
    name: "Growth Protection", price: 2500000, priceLabel: "Rs 25 L",
    billing: "quarterly",
    deliverables: ["200+ playbooks, 5 systems", "Weekly scans", "Fix SLA 7 days", "DPDP + RBI + SEBI + EU AI Act + NIST", "Board report"],
  },
  enterprise: {
    name: "Enterprise Shield", price: 10000000, priceLabel: "Rs 1 Cr",
    billing: "yearly",
    deliverables: ["500+ playbooks, unlimited systems", "24x7 monitoring", "Fix SLA 24 hours", "Dedicated red team", "Legal cover + trust badge"],
  },
};
const SCORE_HISTORY_KEY = "kryomshield_score_history";
let enterpriseTier = "startup";

function formatINR(amount) {
  const value = Number(amount) || 0;
  if (value >= 10000000) { return "Rs " + (value / 10000000) + " Cr"; }
  if (value >= 100000) { return "Rs " + (value / 100000) + " L"; }
  return "Rs " + value.toLocaleString("en-IN");
}

function setEnterpriseTier(tierId) {
  if (!TIER_CATALOG[tierId]) { return; }
  enterpriseTier = tierId;
  document.querySelectorAll(".tier-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-tier") === tierId);
  });
  const tier = TIER_CATALOG[tierId];
  setText("enterprise-price", tier.priceLabel + " · " + tier.billing);
  const list = document.getElementById("enterprise-deliverables");
  if (list) {
    list.innerHTML = "";
    tier.deliverables.forEach((item) => {
      const li = document.createElement("li");
      li.textContent = item;
      list.appendChild(li);
    });
  }
  calcROI(); renderTierFeatures(tierId);
}

function calcROI() {
  const input = document.getElementById("roi-breach-cost");
  let breach = input ? Number(input.value) : 20000000;
  if (!breach || breach < 20000000) { breach = 20000000; }
  if (breach > 50000000) { breach = 50000000; }
  const auditCost = (TIER_CATALOG[enterpriseTier] || TIER_CATALOG.startup).price;
  const multiple = auditCost > 0 ? Math.round((breach / auditCost) * 10) / 10 : 0;
  setText(
    "roi-result",
    "Audit " + formatINR(auditCost) + " vs breach " + formatINR(breach) + " = " + multiple + "x"
  );
  const auditBar = document.getElementById("roi-bar-audit");
  const breachBar = document.getElementById("roi-bar-breach");
  if (auditBar && breachBar) {
    auditBar.style.width = Math.max(2, Math.round((auditCost / breach) * 100)) + "%";
    breachBar.style.width = "100%";
  }
  return { auditCost, breach, multiple };
}

function recordScoreHistory(twinId, score) {
  try {
    const raw = localStorage.getItem(SCORE_HISTORY_KEY);
    const history = raw ? JSON.parse(raw) : {};
    const key = String(twinId || "default");
    const entries = Array.isArray(history[key]) ? history[key] : [];
    entries.push({ score: Number(score), at: new Date().toISOString() });
    history[key] = entries.slice(-10);
    localStorage.setItem(SCORE_HISTORY_KEY, JSON.stringify(history));
    return history[key];
  } catch (err) { return []; }
}

function readScoreHistory(twinId) {
  try {
    const raw = localStorage.getItem(SCORE_HISTORY_KEY);
    const history = raw ? JSON.parse(raw) : {};
    const entries = history[String(twinId || "default")];
    return Array.isArray(entries) ? entries : [];
  } catch (err) { return []; }
}

async function loadMonitorTable() {
  const body = document.getElementById("monitor-rows");
  if (!body) { return; }
  try {
    const data = await getJSON("/api/threat-map");
    if (!data || data.empty) {
      body.innerHTML = '<tr><td colspan="5" class="muted">No audit yet — run Quick Demo.</td></tr>';
      return;
    }
    const twinId = "last-audit";
    const fails = Number(data.fail_count || 0);
    const total = Number(data.total_playbooks || 0);
    const score = total > 0 ? Math.round(((total - fails) / total) * 1000) : 0;
    recordScoreHistory(twinId, score);
    const trend = readScoreHistory(twinId).map((e) => e.score);
    const last = data.last_audit_at ? String(data.last_audit_at).slice(0, 10) : "Not yet audited";
    let next = "Not yet audited";
    if (data.last_audit_at) {
      const nextDate = new Date(data.last_audit_at);
      nextDate.setDate(nextDate.getDate() + 7);
      next = nextDate.toISOString().slice(0, 10);
    }
    body.innerHTML = "";
    const row = document.createElement("tr");
    [twinId, last, next, trend.length ? trend.join(" → ") : String(score), String(fails)].forEach((text) => {
      const cell = document.createElement("td");
      cell.textContent = text;
      row.appendChild(cell);
    });
    body.appendChild(row);
  } catch (err) {
    body.innerHTML = '<tr><td colspan="5" class="muted">Monitor offline.</td></tr>';
  }
}

function initEnterprisePanel() {
  if (!document.getElementById("enterprise-panel")) { return; }
  document.querySelectorAll(".tier-btn").forEach((btn) => {
    btn.addEventListener("click", () => setEnterpriseTier(btn.getAttribute("data-tier")));
  });
  const input = document.getElementById("roi-breach-cost");
  if (input) { input.addEventListener("input", calcROI); }
  setEnterpriseTier("startup");
}

function pairMonitorStrip() {
  const kpiEnd = document.getElementById("kpi-uptime-panel");
  const monitorPanel = document.getElementById("monitor-panel");
  const layers = document.getElementById("layers-panel");
  if (kpiEnd && monitorPanel) {
    kpiEnd.after(monitorPanel);
  }
  if (monitorPanel && layers) {
    monitorPanel.after(layers);
  }
}
function renderMonitorCountdown() {
  const data = window.__monitorStatus;
  if (!data) {
    setText("monitor-next", "Monitor unavailable");
    return;
  }
  if (!data.enabled) {
    setText("monitor-next", "Monitor is OFF");
    return;
  }
  if (!data.next_check) {
    setText("monitor-next", "Pending first check");
    return;
  }
  const seconds = Math.max(0, Math.floor(data.next_check - Date.now() / 1000));
  if (seconds <= 0) {
    setText("monitor-next", "due");
    return;
  }
  if (seconds < 3600) {
    setText("monitor-next", "in " + Math.ceil(seconds / 60) + "m");
    return;
  }
  setText("monitor-next", "in " + Math.floor(seconds / 3600) + "h " + Math.floor((seconds % 3600) / 60) + "m");
}
function renderMonitor() {
  const data = window.__monitorStatus;
  const on = Boolean(data && data.enabled);
  const toggle = document.getElementById("monitor-toggle");
  if (toggle) {
    toggle.textContent = on ? "Turn OFF" : "Turn ON";
    toggle.className = "btn " + (on ? "btn-ghost" : "btn-green");
  }
  if (!data) {
    setText("monitor-state", "Monitor unavailable");
  } else if (on) {
    setText("monitor-state", "Monitor is ON");
  } else {
    setText("monitor-state", "Monitor is OFF. Turn ON to watch 24x7");
  }
  if (data && data.last_check) {
    setText("monitor-last", String(data.last_check).slice(0, 16).replace("T", " "));
  } else {
    setText("monitor-last", "Never measured");
  }
  renderMonitorCountdown();
  setText("monitor-agents", String((data && data.agents_watched) || 0));
  const issues = data ? Number(data.new_issues || 0) : 0;
  setText("monitor-issues", String(issues));
  const issuesEl = document.getElementById("monitor-issues");
  if (issuesEl) {
    issuesEl.className = issues > 0 ? "val-fail" : "val-safe";
  }
}
function applyMonitorLock() {
  const tiers = window.__tierConfig;
  const flags = tiers && tiers.features ? tiers.features.continuous_monitor : null;
  const allowedByTier = Boolean(flags && flags.tiers && tiers && flags.tiers[tiers.current] === true);
  const allowed = isDemoMode() || allowedByTier;
  const toggle = document.getElementById("monitor-toggle");
  const badge = document.getElementById("monitor-upgrade");
  if (toggle) {
    toggle.disabled = !allowed;
    toggle.title = allowed ? "" : "Enterprise feature - switch tier or enable Sample mode";
  }
  if (badge) {
    badge.classList.toggle("hidden", allowed);
  }
}
async function loadMonitor() {
  try {
    window.__monitorStatus = await getJSON("/api/monitor/status");
  } catch (err) {
    window.__monitorStatus = null;
  }
  renderMonitor();
  applyMonitorLock();
}
function initMonitor() {
  const toggle = document.getElementById("monitor-toggle");
  if (toggle) {
    toggle.addEventListener("click", async () => {
      if (toggle.disabled) {
        return;
      }
      const data = window.__monitorStatus;
      const path = data && data.enabled ? "/api/monitor/stop" : "/api/monitor/start";
      try {
        const res = await fetch(path, { method: "POST" });
        if (res.ok) {
          window.__monitorStatus = await res.json();
        }
      } catch (err) {
        window.__monitorStatus = null;
      }
      renderMonitor();
      applyMonitorLock();
    });
  }
  setInterval(renderMonitorCountdown, 60000);
}
async function loadTierConfig() {
  try {
    const data = await getJSON("/api/tiers");
    window.__tierConfig = data;
    (data.tiers || []).forEach((tier) => {
      const entry = TIER_CATALOG[tier.id];
      if (entry) {
        entry.price = tier.price_inr;
        entry.priceLabel = formatINR(tier.price_inr);
        entry.billing = tier.billing || entry.billing;
        if (Array.isArray(tier.deliverables) && tier.deliverables.length) {
          entry.deliverables = tier.deliverables;
        }
      }
    });
    setEnterpriseTier(enterpriseTier);
  } catch (err) {
    window.__tierConfig = null;
  }
  renderTierFeatures(enterpriseTier);
  applyMonitorLock();
}
function renderTierFeatures(tierId) {
  const list = document.getElementById("enterprise-features");
  if (!list) {
    return;
  }
  const tiers = window.__tierConfig;
  list.innerHTML = "";
  ["continuous_monitor", "multi_framework_agents", "export_reports", "audit_log_view", "roles"].forEach((featureId) => {
    const feature = tiers && tiers.features ? tiers.features[featureId] : null;
    const included = Boolean(feature && feature.tiers && feature.tiers[tierId]);
    const item = document.createElement("li");
    item.textContent = (feature ? feature.label : featureId) + " ";
    const badge = document.createElement("span");
    if (included) {
      badge.className = "badge included";
      badge.textContent = "Included";
    } else {
      badge.className = "badge upgrade";
      badge.textContent = tiers ? "Upgrade to Enterprise" : "Tier config unavailable";
    }
    item.appendChild(badge);
    list.appendChild(item);
  });
}
async function refresh() {
  await Promise.allSettled([loadKPIs(), loadUptime(), loadLayers(), loadProviders(), loadFeed(), loadCompliance(), loadAgents(), loadMonitorTable(), loadMonitor(), loadTierConfig()]);
}

document.addEventListener("DOMContentLoaded", () => {
  initDashboardLayout();
  initFeedModeToggle(); const sampleToggle = document.getElementById("env-pill"); if (sampleToggle) { sampleToggle.addEventListener("click", () => setFeedMode(!isDemoMode())); } syncSampleBadges();
  setFeedMode(false);
  initEnterprisePanel(); const heroFix = document.getElementById("hero-fix-btn"); if (heroFix) { heroFix.addEventListener("click", () => { window.location.href = "/dashboard/threat-lab"; }); } initAgentDrawer(); initAgentsFilter(); initDeleteConfirm(); initLayersPopover(); initMonitor();
  initThreatMapControls();
  initDraggableModals();
  initSettingsModal(); initSidebarNav();
  initConnectModal();
  refresh();
  loadFeed();
  initLiveFeed();
});

/* --- Runtime Live panel (twin-only, simulated; additive, self-contained) --- */
let runtimeApiKeyMemory = ""; /* Phase 1: session memory only, never persisted */
const RUNTIME_MAX_ROWS = 10;

function runtimeStoredKey() {
  try {
    try { localStorage.removeItem("kryomshield_api_key"); } catch (cleanupErr) {} return runtimeApiKeyMemory || "";
  } catch (err) {
    return "";
  }
}

function runtimeRememberKey(key) {
  try {
    if (key) {
      runtimeApiKeyMemory = key;
    }
  } catch (err) { /* storage unavailable: key stays in memory only */ }
}

async function runtimeFetch(path, options, retried) {
  const init = Object.assign({ headers: {} }, options || {});
  init.headers = Object.assign({}, init.headers);
  const stored = runtimeStoredKey();
  if (stored) {
    init.headers["X-API-Key"] = stored;
  }
  const response = await fetch(path, init);
  if (response.status === 401 && !retried) {
    let key = "";
    try {
      key = window.prompt("KRYOMSHIELD_API_KEY for the runtime API:") || "";
    } catch (err) {
      key = "";
    }
    if (key) {
      runtimeRememberKey(key);
      return runtimeFetch(path, options, true);
    }
  }
  return response;
}

async function runtimeReadJson(response) {
  const text = await response.text();
  try {
    return { ok: response.ok, status: response.status, data: JSON.parse(text) };
  } catch (err) {
    return { ok: response.ok, status: response.status, data: { detail: text } };
  }
}

function runtimeTwin() {
  const node = document.getElementById("runtime-twin-id");
  return node ? node.value.trim() : "";
}

function runtimeConsent() {
  const node = document.getElementById("runtime-consent");
  return node ? Boolean(node.checked) : false;
}

function runtimeSetStatus(message) {
  setText("runtime-status", message || "");
}

function runtimeBadgeClass(verdict) {
  if (verdict === "ALLOW") {
    return "badge allow";
  }
  if (verdict === "REQUIRE_APPROVAL") {
    return "badge require_approval";
  }
  return "badge block";
}

function runtimeAddRow(out) {
  const tbody = document.getElementById("runtime-events-rows");
  if (!tbody || !out) {
    return;
  }
  const placeholder = tbody.querySelector("td.muted");
  if (placeholder) {
    tbody.textContent = "";
  }
  const verdict = String(out.verdict || "ERROR");
  const row = document.createElement("tr");
  if (verdict === "DENY" || verdict === "ERROR") {
    row.style.color = "var(--red)";
  } else if (verdict === "ALLOW") {
    row.style.color = "var(--neon)";
  }
  const idCell = document.createElement("td");
  idCell.className = "mono";
  idCell.textContent = String(out.event_id || "Not recorded").slice(0, 8);
  const toolCell = document.createElement("td");
  const toolName = out.tool_name || (out.result && out.result.tool_name) || "Not recorded";
  toolCell.textContent = String(toolName);
  const verdictCell = document.createElement("td");
  const badge = document.createElement("span");
  badge.className = runtimeBadgeClass(verdict);
  badge.textContent = verdict;
  verdictCell.appendChild(badge);
  if (verdict === "REQUIRE_APPROVAL" && out.event_id) {
    const approve = document.createElement("button");
    approve.type = "button";
    approve.className = "btn-small";
    approve.textContent = "Approve";
    approve.setAttribute("data-event-id", String(out.event_id));
    approve.addEventListener("click", () => {
      runtimeApprove(String(out.event_id));
    });
    verdictCell.appendChild(document.createTextNode(" "));
    verdictCell.appendChild(approve);
  }
  const reasonCell = document.createElement("td");
  reasonCell.textContent = String(out.reason || "");
  row.appendChild(idCell);
  row.appendChild(toolCell);
  row.appendChild(verdictCell);
  row.appendChild(reasonCell);
  tbody.insertBefore(row, tbody.firstChild);
  while (tbody.rows.length > RUNTIME_MAX_ROWS) {
    tbody.deleteRow(tbody.rows.length - 1);
  }
}

async function runtimeRefreshMeta() {
  const twin = runtimeTwin();
  if (!twin) {
    return;
  }
  try {
    const statsRes = await runtimeFetch("/api/runtime/stats/" + encodeURIComponent(twin));
    const stats = await runtimeReadJson(statsRes);
    if (stats.ok) {
      setText("runtime-kill-status", stats.data.kill_switch_active ? "KILLED" : "ACTIVE");
    }
    const manifestRes = await runtimeFetch(
      "/api/runtime/manifest/" + encodeURIComponent(twin) + "?scan_id=runtime-panel"
    );
    const manifest = await runtimeReadJson(manifestRes);
    if (manifest.ok) {
      const cert = manifest.data.certificate || {};
      setText("runtime-score", String(cert.score_out_of_1000) + "/" + String(cert.level));
      setText("runtime-manifest-hash", String(manifest.data.manifest_hash || "Not recorded").slice(0, 12));
    }
  } catch (err) { /* panel stays on last known values */ }
}

async function runtimeCallTool() {
  const twin = runtimeTwin();
  const toolInput = document.getElementById("runtime-tool");
  const argsInput = document.getElementById("runtime-args");
  const sourceInput = document.getElementById("runtime-source");
  let args = {};
  try {
    args = JSON.parse(argsInput ? argsInput.value : "{}") || {};
  } catch (err) {
    runtimeSetStatus("Args must be valid JSON.");
    return;
  }
  if (!twin) {
    runtimeSetStatus("Twin ID is required.");
    return;
  }
  try {
    const response = await runtimeFetch("/api/runtime/tool-call", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        twin_id: twin,
        twin_consent: runtimeConsent(),
        tool_name: toolInput ? toolInput.value : "",
        args: args,
        source_label: sourceInput ? sourceInput.value : "USER",
      }),
    });
    const out = await runtimeReadJson(response);
    if (!out.ok) {
      runtimeSetStatus("HTTP " + out.status + ": " + String((out.data && out.data.detail) || "request failed"));
      return;
    }
    runtimeAddRow(out.data);
    runtimeSetStatus(out.data.verdict + (out.data.executed ? " (simulated)" : ""));
    runtimeRefreshMeta();
  } catch (err) {
    runtimeSetStatus("Request failed: network error.");
  }
}

async function runtimeApprove(eventId) {
  const twin = runtimeTwin();
  let approver = "";
  let approvalId = "";
  try {
    approver = window.prompt("Approver name:") || "";
    if (!approver) {
      return;
    }
    approvalId = window.prompt("Approval ID:") || "";
    if (!approvalId) {
      return;
    }
  } catch (err) {
    return;
  }
  try {
    const response = await runtimeFetch("/api/runtime/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        twin_id: twin,
        twin_consent: runtimeConsent(),
        pending_event_id: eventId,
        approver: approver,
        approval_id: approvalId,
      }),
    });
    const out = await runtimeReadJson(response);
    if (!out.ok) {
      runtimeSetStatus("HTTP " + out.status + ": " + String((out.data && out.data.detail) || "request failed"));
      return;
    }
    runtimeAddRow(out.data);
    runtimeSetStatus("Approval: " + String(out.data.verdict));
    runtimeRefreshMeta();
  } catch (err) {
    runtimeSetStatus("Request failed: network error.");
  }
}

async function runtimeKill() {
  const twin = runtimeTwin();
  if (!twin) {
    runtimeSetStatus("Twin ID is required.");
    return;
  }
  try {
    const response = await runtimeFetch("/api/runtime/kill", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ twin_id: twin, twin_consent: runtimeConsent(), reason: "dashboard kill-switch" }),
    });
    const out = await runtimeReadJson(response);
    runtimeSetStatus(out.ok ? "Kill-switch engaged for " + twin + "." : "HTTP " + out.status);
    runtimeRefreshMeta();
  } catch (err) {
    runtimeSetStatus("Request failed: network error.");
  }
}

async function runtimeReset() {
  const twin = runtimeTwin();
  if (!twin) {
    runtimeSetStatus("Twin ID is required.");
    return;
  }
  try {
    const response = await runtimeFetch("/api/runtime/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ twin_id: twin, twin_consent: runtimeConsent(), admin_note: "dashboard reset" }),
    });
    const out = await runtimeReadJson(response);
    runtimeSetStatus(out.ok ? "Twin " + twin + " reset to ACTIVE." : "HTTP " + out.status);
    runtimeRefreshMeta();
  } catch (err) {
    runtimeSetStatus("Request failed: network error.");
  }
}

function runtimeBoardReport() {
  const twin = runtimeTwin();
  if (!twin) {
    runtimeSetStatus("Twin ID is required.");
    return;
  }
  window.open("/api/runtime/board-report/" + encodeURIComponent(twin) + "/pdf?scan_id=runtime-panel", "_blank");
}

function initRuntimePanel() {
  if (!document.getElementById("runtime-live-panel")) {
    return;
  }
  const callBtn = document.getElementById("runtime-call-btn");
  const killBtn = document.getElementById("runtime-kill-btn");
  const resetBtn = document.getElementById("runtime-reset-btn");
  const boardBtn = document.getElementById("runtime-board-btn");
  if (callBtn) {
    callBtn.addEventListener("click", runtimeCallTool);
  }
  if (killBtn) {
    killBtn.addEventListener("click", runtimeKill);
  }
  if (resetBtn) {
    resetBtn.addEventListener("click", runtimeReset);
  }
  if (boardBtn) {
    boardBtn.addEventListener("click", runtimeBoardReport);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  try {
    initRuntimePanel();
  } catch (err) { /* runtime panel is optional; never break the dashboard */ }
});
