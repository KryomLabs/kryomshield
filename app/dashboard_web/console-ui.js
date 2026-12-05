/* KryomShield Console UI kit: sidebar/topbar layout (rendered once,
   identical on every screen) + shared components. No per-screen DOM
   helpers may live anywhere else. */
(function () {
  "use strict";

  var SCREENS = [
    { num: "01", id: "command-center", name: "Main Command Center", group: "Command Center", blurb: "Risk, threats, defense status, and live events at a glance." },
    { num: "02", id: "security-posture", name: "Security Posture", group: "Command Center", blurb: "Control coverage and posture from stored evidence." },
    { num: "03", id: "live-activity", name: "Live Activity Center", group: "Command Center", blurb: "Newest-first timeline of gateway and audit events." },
    { num: "04", id: "risk-intelligence", name: "Risk Intelligence", group: "Command Center", blurb: "Risk scores, trends, and exposure rankings." },
    { num: "05", id: "twin-overview", name: "Digital Twin Overview", group: "AI Security Digital Twin", blurb: "Tenant twin graph, health, and sync status." },
    { num: "06", id: "asset-intelligence", name: "Asset Intelligence", group: "AI Security Digital Twin", blurb: "Searchable tenant asset inventory." },
    { num: "07", id: "attack-path-explorer", name: "Attack Path Explorer", group: "AI Security Digital Twin", blurb: "Inferred attack paths over the tenant graph." },
    { num: "08", id: "exposure-management", name: "Exposure Management", group: "AI Security Digital Twin", blurb: "Exposure signals and remediation queue." },
    { num: "09", id: "red-team-command", name: "Red Team Command", group: "Autonomous AI Red Team", blurb: "Authorized twin-only campaigns and findings." },
    { num: "10", id: "attack-simulation-lab", name: "Attack Simulation Lab", group: "Autonomous AI Red Team", blurb: "Twin-scoped simulations behind confirmation." },
    { num: "11", id: "vulnerability-intelligence", name: "AI Vulnerability Intelligence", group: "Autonomous AI Red Team", blurb: "Findings from twin analysis, prioritized." },
    { num: "12", id: "red-team-reports", name: "Red Team Reports", group: "Autonomous AI Red Team", blurb: "Audit summaries with tier-gated export." },
    { num: "13", id: "defense-command", name: "Defense Command", group: "Autonomous Defense", blurb: "Defense operations, policies, and effectiveness." },
    { num: "14", id: "incident-response", name: "Incident Response", group: "Autonomous Defense", blurb: "Incidents, severity, status, and workflow." },
    { num: "15", id: "autonomous-remediation", name: "Autonomous Remediation", group: "Autonomous Defense", blurb: "Detect, approve, execute, verify — with rollback." },
    { num: "16", id: "defense-policy-center", name: "Defense Policy Center", group: "Autonomous Defense", blurb: "Policy library, rules, and enforcement status." },
    { num: "17", id: "threat-intelligence", name: "Global Threat Intelligence", group: "Threat Intelligence", blurb: "Local intel only; external feeds unavailable." },
    { num: "18", id: "digital-forensics", name: "Digital Forensics", group: "Threat Intelligence", blurb: "Evidence timeline and chain of custody." },
    { num: "19", id: "agent-intelligence", name: "AI Agent Intelligence", group: "Threat Intelligence", blurb: "Registered agents, trust, and violations." },
    { num: "20", id: "threat-correlation", name: "Threat Correlation Center", group: "Threat Intelligence", blurb: "Correlation graph over tenant events." },
    { num: "21", id: "compliance-center", name: "Compliance Center", group: "Enterprise Governance", blurb: "Framework coverage mapping (no certification claims)." },
    { num: "22", id: "audit-evidence-vault", name: "Audit & Evidence Vault", group: "Enterprise Governance", blurb: "Append-only audit events and evidence." },
    { num: "23", id: "executive-reports", name: "Executive Reports", group: "Enterprise Governance", blurb: "Board-level posture, risk, and outcomes." },
    { num: "24", id: "enterprise-admin", name: "Enterprise Administration", group: "Enterprise Governance", blurb: "Org, tenants, users, billing, and system health." },
    { num: "25", id: "plans", name: "Plans & Billing", group: "Enterprise Governance", blurb: "Plan catalog, current subscription, and upgrade requests." },
    { num: "26", id: "organization-profile", name: "Organization Profile", group: "Enterprise Governance", blurb: "Identity, team, integrations, billing, and danger zone." },
    { num: "27", id: "threat-lab", name: "Advanced Threat Lab", group: "Autonomous AI Red Team", blurb: "Twin-only audits: quick, full, and expanded runs." },
  ];

  /* Single icon source: 24:1 Lucide-style inline SVGs (stroke,
     currentColor). Sidebar, topbar breadcrumb, and view heads all
     render through icon(). No numbers, no emoji, no duplication. */
  var ICONS = {
    "command-center": '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
    "security-posture": '<path d="M5 19a9 9 0 1 1 14 0"/><path d="M12 13l3.5-4.5"/><circle cx="12" cy="13" r="1.2"/>',
    "live-activity": '<polyline points="3 12 7 12 10 5 14 19 17 12 21 12"/>',
    "risk-intelligence": '<polyline points="3 7 9 13 13 9 21 17"/><polyline points="15 17 21 17 21 11"/>',
    "twin-overview": '<circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="19" r="2.2"/><circle cx="19" cy="19" r="2.2"/><path d="M12 7.5V12M11 14l-4 3M13 14l4 3"/>',
    "asset-intelligence": '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/><path d="M4 5.5v13c0 1.6 3.6 2.8 8 2.8s8-1.2 8-2.8v-13"/><path d="M4 12c0 1.6 3.6 2.8 8 2.8s8-1.2 8-2.8"/>',
    "attack-path-explorer": '<circle cx="6" cy="6" r="2.2"/><circle cx="6" cy="18" r="2.2"/><circle cx="18" cy="8" r="2.2"/><path d="M6 8.5v7M18 10.5c0 4-5 3.5-8 5"/>',
    "exposure-management": '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.6"/>',
    "red-team-command": '<circle cx="12" cy="12" r="7"/><path d="M12 2.5v4M12 17.5v4M2.5 12h4M17.5 12h4"/><circle cx="12" cy="12" r="1.2"/>',
    "attack-simulation-lab": '<path d="M9.5 2.5h5M10.5 2.5v5.5L5 17.5A2 2 0 0 0 6.8 20.5h10.4a2 2 0 0 0 1.8-3L13.5 8V2.5"/><path d="M7.5 14.5h9"/>',
    "vulnerability-intelligence": '<ellipse cx="12" cy="13" rx="4.5" ry="6"/><path d="M12 7V5M8.5 5.5L9.8 7.8M15.5 5.5l-1.3 2.3M4.5 13h3M16.5 13h3M6 18.5l2.5-1.5M18 18.5l-2.5-1.5"/>',
    "red-team-reports": '<path d="M6 2.5h8L19 8v13.5H6z"/><path d="M13.5 2.5V8H19M9 12.5h6M9 16h6"/>',
    "defense-command": '<path d="M12 2.5l7.5 3v6c0 5-3.2 8.3-7.5 10-4.3-1.7-7.5-5-7.5-10v-6z"/><polyline points="9 11.5 11.2 13.7 15.2 9.7"/>',
    "incident-response": '<path d="M12 3v3M5.6 5.6l2.2 2.2M3.5 12H7M20.5 12H17M18.4 5.6l-2.2 2.2"/><path d="M7 20a5 5 0 0 1 10 0"/><path d="M12 12v3"/>',
    "autonomous-remediation": '<path d="M14.5 6.5a4 4 0 0 0-5.3 5.3L4 17l3 3 5.2-5.2a4 4 0 0 0 5.3-5.3l-2.7 2.7-2.3-.7-.7-2.3z"/>',
    "defense-policy-center": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.5" r="1.2"/>',
    "threat-intelligence": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.4 3.8 5.6 3.8 9s-1.3 6.6-3.8 9c-2.5-2.4-3.8-5.6-3.8-9S9.5 5.4 12 3z"/>',
    "digital-forensics": '<path d="M12 11a1 1 0 0 1 1 1v3a1 1 0 0 1-2 0v-3a1 1 0 0 1 1-1z"/><path d="M8.5 12.5V15a3.5 3.5 0 0 0 7 0v-2.5"/><path d="M5.5 10v6a6.5 6.5 0 0 0 13 0V9"/><path d="M12 4.5A7.5 7.5 0 0 0 4.5 12"/>',
    "agent-intelligence": '<rect x="4.5" y="9" width="15" height="10" rx="2"/><path d="M12 9V4.5M8.5 4.5h7"/><circle cx="9.5" cy="13.5" r="1"/><circle cx="14.5" cy="13.5" r="1"/><path d="M9.5 16.5h5"/>',
    "threat-correlation": '<path d="M10 14a4 4 0 0 0 6 .4l3-3a4 4 0 0 0-5.6-5.6l-1.7 1.7"/><path d="M14 10a4 4 0 0 0-6-.4l-3 3a4 4 0 0 0 5.6 5.6l1.7-1.7"/>',
    "compliance-center": '<circle cx="12" cy="12" r="8.5"/><polyline points="8.5 12.2 11 14.7 15.8 9.9"/>',
    "audit-evidence-vault": '<rect x="3" y="4" width="18" height="4.5" rx="1"/><path d="M5 8.5V20h14V8.5M10 12.5h4"/>',
    "executive-reports": '<path d="M3.5 3.5v17h17"/><path d="M8 16v-5M12.5 16V8M17 16v-8"/>',
    "enterprise-admin": '<circle cx="12" cy="12" r="3.2"/><path d="M12 2.8v2.6M12 18.6v2.6M2.8 12h2.6M18.6 12h2.6M5.5 5.5l1.8 1.8M16.7 16.7l1.8 1.8M18.5 5.5l-1.8 1.8M7.3 16.7l-1.8 1.8"/>',
    "plans": '<path d="M3 8l3.5 3L12 5.5 17.5 11 21 8l-1.5 10.5h-15z"/>',
    "onboarding": '<circle cx="10" cy="8" r="3.5"/><path d="M3.5 20c.6-3.2 3.2-5 6.5-5s5.9 1.8 6.5 5"/><path d="M18.5 8v6M15.5 11h6"/>',
    "organization-profile": '<rect x="4" y="3" width="16" height="18" rx="1"/><path d="M9 21v-4h6v4"/><path d="M8 7h2M8 11h2M14 7h2M14 11h2"/>',
    "threat-lab": '<path d="M10 2.5h4M11 2.5V8l-5.5 9.5A2 2 0 0 0 7.2 20.5h9.6a2 2 0 0 0 1.7-3L13 8V2.5"/><circle cx="12" cy="16.5" r="1.2"/>',
    "map-locate": '<circle cx="12" cy="12" r="6.5"/><circle cx="12" cy="12" r="1.6" fill="currentColor"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3"/>',
    "map-full": '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>'
  };

  function icon(id, size) {
    var inner = ICONS[id] || "";
    return '<svg width="' + (size || 18) + '" height="' + (size || 18) +
      '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ' +
      'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + "</svg>";
  }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  function fmtInt(value) {
    if (value === null || value === undefined) { return "--"; }
    return Number(value).toLocaleString("en-US");
  }

  function fmt1(value) {
    if (value === null || value === undefined) { return "--"; }
    return Number(value).toFixed(1);
  }

  function fmtPct(value) {
    if (value === null || value === undefined) { return "--"; }
    return Number(value).toFixed(1) + "%";
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    return String(iso).slice(0, 19).replace("T", " ");
  }

  function riskTone(score) {
    if (score === null || score === undefined) { return ""; }
    if (score >= 70) { return "bad"; }
    if (score >= 40) { return "warn"; }
    return "good";
  }

  function pillFor(text) {
    var t = String(text || "").toLowerCase();
    if (t === "critical" || t === "closed-fail" || t === "failed" || t === "down") { return "critical"; }
    if (t === "high" || t === "blocked" || t === "deny" || t === "error") { return "high"; }
    if (t === "medium" || t === "warn" || t === "pending" || t === "require_approval" || t === "idle") { return "medium"; }
    if (t === "low" || t === "pass" || t === "allow" || t === "connected" || t === "healthy" || t === "verified" || t === "ready") { return "low"; }
    return "neutral";
  }

  function pill(text) {
    return '<span class="pill ' + pillFor(text) + '">' + esc(text || "--") + "</span>";
  }

  function badge(kind, text) {
    return '<span class="badge ' + esc(kind) + '">' + esc(text) + "</span>";
  }

  function kpi(label, value, sub, tone) {
    var shown = value === null || value === undefined || value === "--"
      ? '<div class="kpi-value na">--</div>'
      : '<div class="kpi-value' + (tone ? " " + esc(tone) : "") + '">' + esc(value) + "</div>";
    return '<div class="kpi"><div class="kpi-label">' + esc(label) + "</div>" + shown +
      '<div class="kpi-sub">' + (sub || "") + "</div></div>";
  }

  function card(title, bodyHtml, opts) {
    var o = opts || {};
    var head = title === null ? "" : '<div class="card-h"><h2>' + esc(title) + "</h2>" +
      (o.headExtra || "") + '<span class="sp"></span>' + (o.headRight || "") + "</div>";
    return '<section class="card ' + esc(o.span || "s12") + '">' + head +
      '<div class="card-b' + (o.flush ? " flush" : "") + '">' + bodyHtml + "</div></section>";
  }

  function tableHtml(columns, rows, opts) {
    var o = opts || {};
    var thead = "<thead><tr>" + columns.map(function (c) {
      return '<th' + (c.num ? ' style="text-align:right"' : "") + ">" + esc(c.label) + "</th>";
    }).join("") + "</tr></thead>";
    var body = rows.map(function (row) {
      return "<tr>" + columns.map(function (c) {
        var raw = row[c.key];
        var html = c.render ? c.render(raw, row) : esc(raw === null || raw === undefined ? "--" : raw);
        return '<td' + (c.num ? ' class="num"' : "") + ">" + html + "</td>";
      }).join("") + "</tr>";
    }).join("");
    var empty = o.empty || { title: "No rows", need: "No stored records match this view yet." };
    var content = rows.length ? "<table class=\"tbl\">" + thead + "<tbody>" + body + "</tbody></table>"
      : emptyState(empty.title, empty.need);
    return '<div class="tbl-wrap">' + content + "</div>";
  }

  function emptyState(title, need) {
    return '<div class="empty" role="status"><strong>' + esc(title) + "</strong>" +
      '<div class="need">' + esc(need || "No stored data yet.") + "</div></div>";
  }

  function loadingState(label) {
    return '<div class="loading" role="status">' + esc(label || "Loading stored data") + "</div>";
  }

  function errorState(message, retryFnName) {
    var retry = retryFnName
      ? '<div style="margin-top:8px"><button class="btn sm" type="button" onclick="' + esc(retryFnName) + '()">Retry</button></div>'
      : "";
    return '<div class="errorbox" role="alert"><strong>Could not load this panel</strong>' +
      esc(message || "Request failed.") + retry + "</div>";
  }

  function meter(frac, tone) {
    var pct = Math.max(0, Math.min(100, Math.round((frac || 0) * 100)));
    return '<div class="meter" role="img" aria-label="' + pct + '%"><span class="' +
      esc(tone || "") + '" style="width:' + pct + '%"></span></div>';
  }

  /* Minimal inline SVG bar chart. Values are rendered as-is; no smoothing,
     no invented points. bars: [{label, value, tone}]. */
  function barChart(bars, opts) {
    var o = opts || {};
    var w = o.width || 560;
    var rowH = 22;
    var h = Math.max(30, bars.length * rowH + 8);
    var max = 0;
    bars.forEach(function (b) { max = Math.max(max, Number(b.value) || 0); });
    if (max <= 0) { max = 1; }
    var labelW = o.labelWidth || 150;
    var body = bars.map(function (b, i) {
      var y = 6 + i * rowH;
      var bw = Math.round(((Number(b.value) || 0) / max) * (w - labelW - 70));
      return '<text x="0" y="' + (y + 12) + '">' + esc(String(b.label).slice(0, 24)) + "</text>" +
        '<rect class="bar ' + esc(b.tone || "") + '" x="' + labelW + '" y="' + y +
        '" width="' + bw + '" height="13" rx="2"><title>' + esc(b.label + ": " + b.value) + "</title></rect>" +
        '<text x="' + (labelW + bw + 6) + '" y="' + (y + 12) + '">' + esc(b.value) + "</text>";
    }).join("");
    return '<svg class="chart" width="100%" viewBox="0 0 ' + w + " " + h +
      '" role="img" aria-label="' + esc(o.aria || "bar chart") + '">' + body + "</svg>";
  }

  function signinRequired(feature) {
    return emptyState(
      "Sign in required",
      (feature || "This screen") + " reads tenant data behind enterprise " +
      "session auth. Use the top-bar Sign in button (or Create account), " +
      "pick an organization, and this panel loads live data. Nothing is " +
      "shown without a real session."
    );
  }

  /* Single topbar-dropdown source (Task 5): notifications + profile
     panels. One open at a time; closes on outside click or Escape. */
  function closeTopDrop() {
    var root = document.getElementById("top-drop-root");
    if (root) {
      root.innerHTML = "";
      root.style.display = "none";
      root.removeAttribute("data-anchor");
    }
    document.removeEventListener("click", outsideDropCloser, true);
    document.removeEventListener("keydown", escapeDropCloser, true);
  }

  function outsideDropCloser(ev) {
    var root = document.getElementById("top-drop-root");
    if (!root || root.style.display === "none") { return; }
    var anchorClick = ev.target && ev.target.closest && ev.target.closest("[data-drop-anchor]");
    if (!anchorClick && !root.contains(ev.target)) { closeTopDrop(); }
  }

  function escapeDropCloser(ev) {
    if (ev.key === "Escape") { closeTopDrop(); }
  }

  function openTopDrop(anchorEl, titleHtml, bodyHtml) {
    var root = document.getElementById("top-drop-root");
    if (!root || !anchorEl) { return null; }
    var wasOpen = root.style.display !== "none" &&
      root.getAttribute("data-anchor") === (anchorEl.id || "");
    closeTopDrop();
    if (wasOpen) { return null; }
    anchorEl.setAttribute("data-drop-anchor", "1");
    root.setAttribute("data-anchor", anchorEl.id || "");
    root.innerHTML = '<div class="top-drop" role="menu"><div class="top-drop-h">' + titleHtml + "</div>" +
      '<div class="top-drop-b">' + bodyHtml + "</div></div>";
    root.style.display = "";
    document.addEventListener("click", outsideDropCloser, true);
    document.addEventListener("keydown", escapeDropCloser, true);
    return root.querySelector(".top-drop-b");
  }

  /* ---------- shell ---------- */

  /* Client sidebar: clients NEVER see Command Center or the admin
     screens — only their own four entries. Admins and signed-out
     visitors keep the full SCREENS registry. Enforcement is
     server-side too (admin APIs 403 for clients). */
  var CLIENT_SCREENS = [
    { id: "organization-profile", name: "My Organization" },
    { id: "red-team-command", name: "My Threat Lab" },
    { id: "threat-lab", name: "Advanced Threat Lab" },
    { id: "executive-reports", name: "My Reports" },
    { id: "plans", name: "My Plans" },
  ];

  function isClientView() {
    try {
      var api = window.KryomConsoleApi;
      if (!api || !api.session().token) { return false; }
      return api.globalRole() !== "admin";
    } catch (err) { return false; }
  }

  function sideLink(id, name, activeId) {
    return '<a class="side-link' + (id === activeId ? " active" : "") + '" href="#/' + id + '"' +
      (id === activeId ? ' aria-current="page"' : "") +
      ' title="' + esc(name) + '"><span class="side-icon">' + icon(id) + '</span><span class="side-label">' + esc(name) + "</span></a>";
  }

  function renderShell(activeId) {
    var nav;
    if (isClientView()) {
      nav = '<div class="side-group"><div class="side-group-t">My Workspace</div>' +
        CLIENT_SCREENS.map(function (s) {
          return sideLink(s.id, s.name, activeId);
        }).join("") + "</div>";
    } else {
      var groups = [];
      var seen = {};
      SCREENS.forEach(function (s) {
        if (!seen[s.group]) { seen[s.group] = true; groups.push(s.group); }
      });
      nav = groups.map(function (g) {
        var links = SCREENS.filter(function (s) { return s.group === g; }).map(function (s) {
          return sideLink(s.id, s.name, activeId);
        }).join("");
        return '<div class="side-group"><div class="side-group-t">' + esc(g) + "</div>" + links + "</div>";
      }).join("");
    }
    document.getElementById("side-nav").innerHTML =
      '<div class="brand"><span class="brand-mark">K</span><span class="brand-text">' +
      '<span class="brand-name">KRYOMSHIELD</span><br><span class="brand-sub">CONSOLE</span></span></div>' +
      '<div class="side-scroll">' + nav + "</div>" +
      '<div class="side-foot"><button class="btn sm" type="button" id="side-collapse" aria-label="Collapse sidebar">Collapse</button> ' +
      '<a class="btn sm" href="#/threat-lab">Threat Lab</a></div>';
    document.getElementById("side-collapse").addEventListener("click", function () {
      document.body.classList.toggle("side-min");
      document.getElementById("side-nav").classList.toggle("min");
    });
    var active = SCREENS.filter(function (s) { return s.id === activeId; })[0];
    var crumbName = active ? active.name : "";
    if (isClientView()) {
      var mine = CLIENT_SCREENS.filter(function (s) { return s.id === activeId; })[0];
      if (mine) { crumbName = mine.name; }
    }
    document.getElementById("top-title").innerHTML = active
      ? '<span class="crumb-icon">' + icon(active.id, 16) + "</span> " + esc(crumbName)
      : "Console";
    refreshTopMeta();
  }

  /* /me + subscription cache: org names, user email, and the plan
     badge for the topbar. Dropped on login, logout, tenant switch,
     and org create (dropMeCache). */
  var meCache = null;
  var planCache = null;

  function dropMeCache() { meCache = null; planCache = null; }

  function applyPlanBadge(planId, planName) {
    var badge = document.getElementById("top-plan");
    if (!badge) { return; }
    if (!planId) { badge.style.display = "none"; return; }
    badge.textContent = planName || String(planId).toUpperCase();
    badge.style.display = "";
  }

  function refreshPlanBadge() {
    var api = window.KryomConsoleApi;
    if (planCache !== null) {
      applyPlanBadge(planCache.id, planCache.name);
      return;
    }
    api.get("/api/platform/billing/subscription").then(function (sub) {
      var id = (sub && sub.plan_id) || "";
      var name = (sub && sub.plan && sub.plan.name) || "";
      planCache = { id: id, name: name };
      applyPlanBadge(id, name);
    }).catch(function () { applyPlanBadge(""); });
  }

  function showCreateOrgButton(show) {
    var btn = document.getElementById("top-create-org");
    if (btn) { btn.style.display = show ? "" : "none"; }
  }

  function ensureCreateOrgButton() {
    if (document.getElementById("top-create-org")) { return; }
    var btn = document.createElement("button");
    btn.className = "btn sm primary";
    btn.type = "button";
    btn.id = "top-create-org";
    btn.textContent = "Create Organization";
    btn.addEventListener("click", function () {
      window.location.hash = "#/onboarding";
    });
    var org = document.getElementById("top-org");
    org.parentNode.insertBefore(btn, org.nextSibling);
    btn.style.display = "none";
  }

  function applyMe(org, avatar, me, currentTenant) {
    var tenants = (me && me.tenants) || [];
    if (!tenants.length) {
      org.innerHTML = "<option>No organization — create one</option>";
      avatar.textContent = "?";
      avatar.removeAttribute("title");
      showCreateOrgButton(true);
      return;
    }
    showCreateOrgButton(false);
    org.innerHTML = tenants.map(function (t) {
      var label = (t.name || t.tenant_id) + " · " + (t.role || "member");
      return '<option value="' + esc(t.tenant_id) + '"' +
        (t.tenant_id === currentTenant ? " selected" : "") + ">" +
        esc(label) + "</option>";
    }).join("");
    var email = (me && me.email) || "";
    var cur = tenants.filter(function (t) { return t.tenant_id === currentTenant; })[0] || tenants[0];
    avatar.textContent = (email || cur.name || "?").slice(0, 1).toUpperCase();
    avatar.title = email ? (email + " · " + cur.name + " · " + (cur.role || "")) : (cur.name || "");
  }

  function refreshTopMeta() {
    var api = window.KryomConsoleApi;
    var s = api.session();
    var org = document.getElementById("top-org");
    var avatar = document.getElementById("top-avatar");
    ensureCreateOrgButton();
    if (s.token && s.tenant) {
      /* Immediate tenant-id display, replaced by real org names. */
      org.innerHTML = "<option>" + esc(s.tenant) + "</option>";
      avatar.textContent = "?";
      showCreateOrgButton(false);
      if (meCache) {
        applyMe(org, avatar, meCache, s.tenant);
      } else {
        api.get("/api/enterprise/me").then(function (me) {
          meCache = me;
          api.setGlobalRole((me && me.global_role) || "");
          applyMe(document.getElementById("top-org"),
            document.getElementById("top-avatar"), me, api.session().tenant);
        }).catch(function () { /* keep tenant-id display */ });
      }
      api.get("/api/platform/notifications").then(function (data) {
        var n = data && typeof data.total === "number" ? data.total : 0;
        var badgeEl = document.getElementById("bell-count");
        badgeEl.textContent = String(n);
        badgeEl.style.display = n > 0 ? "flex" : "none";
      }).catch(function () {
        document.getElementById("bell-count").style.display = "none";
      });
      refreshPlanBadge();
    } else if (s.token) {
      /* Signed in but no tenant: zero orgs, or still resolving. */
      if (meCache && !((meCache.tenants || []).length)) {
        applyMe(org, avatar, meCache, "");
      } else {
        org.innerHTML = "<option>Resolving organizations…</option>";
        avatar.textContent = "?";
        showCreateOrgButton(false);
        api.get("/api/enterprise/me").then(function (me) {
          meCache = me;
          api.setGlobalRole((me && me.global_role) || "");
          var tenants = (me && me.tenants) || [];
          if (tenants.length && !api.session().tenant) {
            api.setTenant(tenants[0].tenant_id);
            if (window.KryomConsole) { window.KryomConsole.render(); return; }
          }
          applyMe(document.getElementById("top-org"),
            document.getElementById("top-avatar"), me, api.session().tenant);
        }).catch(function () {
          org.innerHTML = "<option>Sign-in expired — sign in again</option>";
        });
      }
      document.getElementById("bell-count").style.display = "none";
      applyPlanBadge("");
    } else {
      org.innerHTML = "<option>Demo Org - Open Data</option>";
      avatar.textContent = "D";
      avatar.title = "Open data mode — sign in for tenant data.";
      showCreateOrgButton(false);
      document.getElementById("bell-count").style.display = "none";
      applyPlanBadge("");
    }
  }

  function screenByNum(num) {
    for (var i = 0; i < SCREENS.length; i++) {
      if (SCREENS[i].num === num) { return SCREENS[i]; }
    }
    return null;
  }

  function viewHead(num, name, blurb, badges, iconId) {
    var scr = screenByNum(num);
    var resolved = iconId || (scr && scr.id) || "";
    var ic = resolved ? '<span class="head-icon">' + icon(resolved, 20) + "</span> " : "";
    return '<div class="view-head"><h1>' + ic + esc(name) + "</h1><p>" +
      esc(blurb || "") + "</p>" + (badges || "") + "</div>";
  }

  function openDrawer(title, bodyHtml) {
    var root = document.getElementById("drawer-root");
    root.innerHTML = '<div class="drawer" role="dialog" aria-label="' + esc(title) + '">' +
      '<div class="drawer-h"><h2>' + esc(title) + "</h2>" +
      '<button class="btn sm" type="button" id="drawer-close">Close</button></div>' +
      '<div class="drawer-b">' + bodyHtml + "</div></div>";
    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  }

  function closeDrawer() {
    document.getElementById("drawer-root").innerHTML = "";
  }

  /* Single upgrade-gate source (Task 4): shown instead of gated UI,
     never with fake data. Buttons POST a logged upgrade request. */
  function upgradeCard(featureName, opts) {
    var o = opts || {};
    return card("Upgrade required",
      "<p>" + uiSafe(featureName) + " needs <strong>" + esc(o.required || "PRO MAX or PRO ULTRA") +
      "</strong>. Your plan: <strong>" + esc(o.plan || "PRO") + "</strong>.</p>" +
      "<p>No payment is taken here: requesting an upgrade only logs the request for an admin.</p>" +
      '<div class="btnrow"><button class="btn primary" type="button" data-upgrade="pro_max">Request PRO MAX</button> ' +
      '<button class="btn" type="button" data-upgrade="pro_ultra">Request PRO ULTRA</button> ' +
      '<a class="btn sm" href="#/plans">Compare plans</a></div><div data-upgrade-out></div>',
      { span: o.span || "s12", headRight: badge("unav", "GATED") });
  }

  function uiSafe(v) { return esc(v === null || v === undefined ? "" : v); }

  function wireUpgradeButtons(root) {
    var api = window.KryomConsoleApi;
    Array.prototype.forEach.call((root || document).querySelectorAll("[data-upgrade]"), function (btn) {
      btn.addEventListener("click", function () {
        var host = btn.closest(".card-b") || root || document;
        var out = host.querySelector("[data-upgrade-out]") || host;
        out.innerHTML = loadingState("Logging request");
        api.post("/api/platform/billing/upgrade-request", { plan_id: btn.getAttribute("data-upgrade") })
          .then(function (r) {
            out.innerHTML = "<p>" + pill("pending") + " Request logged: <span class=\"mono\">" +
              esc(r.request_id || "") + "</span> for <strong>" + esc(r.plan_id || "") +
              "</strong>. Status stays " + esc(r.status || "requested") +
              " until an admin acts — no payment was taken.</p>";
          }).catch(function (err) { out.innerHTML = errorState(err.message); });
      });
    });
  }

  /* Single world-map source (Task 2, tile-policy fix, Esri-only
     fix): real Leaflet + Esri keyless tiles. The previous CDN is
     BANNED — it started returning 403 key-required error tiles.
     of the OSM tile server is banned too (usage-policy 403s).
     Points are plotted ONLY from /api/console/threat-geo responses.
     No random pins, no hardcoded locations. Failover: 3 tile errors
     (or a dead Leaflet CDN) switch to the offline SVG schematic
     below — never 403 tiles, never a blank map. */
  var LEAFLET_CSS = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";
  var LEAFLET_JS = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
  var ESRI_DARK = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}";
  var ESRI_DARK_REF = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}";
  var ESRI_LIGHT = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}";
  var ESRI_LIGHT_REF = "https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Reference/MapServer/tile/{z}/{y}/{x}";
  var ESRI_STREET = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}";
  var ESRI_SAT = "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}";
  var FULL_ATTR = "&copy; Esri &mdash; Source: Esri";
  /* Every layer below is keyless Esri: no API key, billing, or
     token. Anything requiring a key is banned from this file. Each
     canvas mode carries an EXPLICIT label overlay so country/city
     names survive even when the base tiles fail. */
  var MODES = {
    dark: { base: { url: ESRI_DARK, sub: null }, labels: { url: ESRI_DARK_REF, sub: null } },
    light: { base: { url: ESRI_LIGHT, sub: null }, labels: { url: ESRI_LIGHT_REF, sub: null } },
    street: { base: { url: ESRI_STREET, sub: null }, labels: null },
    sat: { base: { url: ESRI_SAT, sub: null }, labels: null },
    hybrid: { base: { url: ESRI_SAT, sub: null }, labels: { url: ESRI_DARK_REF, sub: null } },
  };
  var NOMINATIM = "https://nominatim.openstreetmap.org";
  var MAP_LAYER_KEY = "kryomshield_map_layer";
  var TILE_FAILOVER_AFTER = 3;

  /* Offline-fallback geography labels: real place names at real
     coordinates so the schematic stays readable. These are map
     furniture, NOT threats — no severity, no counts attached. */
  var COUNTRY_LABELS = [
    { name: "India", lat: 22.0, lng: 78.0 },
    { name: "USA", lat: 40.0, lng: -100.0 },
    { name: "UK", lat: 54.0, lng: -2.0 },
    { name: "China", lat: 35.0, lng: 104.0 },
    { name: "Brazil", lat: -10.0, lng: -52.0 },
    { name: "Australia", lat: -25.0, lng: 134.0 },
    { name: "Germany", lat: 51.0, lng: 10.0 },
    { name: "Japan", lat: 37.0, lng: 138.0 },
  ];
  var CITY_DOTS = [
    { name: "Pune", lat: 18.52, lng: 73.86 },
    { name: "Mumbai", lat: 19.08, lng: 72.88 },
    { name: "Delhi", lat: 28.61, lng: 77.21 },
    { name: "London", lat: 51.5, lng: -0.13 },
    { name: "New York", lat: 40.71, lng: -74.0 },
  ];
  var leafletQueue = null; /* null = idle, array = loading, true = ready, false = failed */

  function ensureLeaflet(done) {
    if (window.L && window.L.map) { done(true); return; }
    if (leafletQueue === true) { done(true); return; }
    if (leafletQueue === false) { done(false); return; }
    if (leafletQueue) { leafletQueue.push(done); return; }
    leafletQueue = [done];
    function finish(ok) {
      var waiters = leafletQueue;
      leafletQueue = ok ? true : false;
      waiters.forEach(function (fn) { fn(ok); });
    }
    var link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = LEAFLET_CSS;
    document.head.appendChild(link);
    var script = document.createElement("script");
    script.src = LEAFLET_JS;
    script.onload = function () { finish(!!(window.L && window.L.map)); };
    script.onerror = function () { finish(false); };
    document.head.appendChild(script);
  }

  function sevColor(sev) {
    var s = String(sev || "").toLowerCase();
    if (s === "critical" || s === "high") { return "#ff5d5d"; }
    if (s === "medium") { return "#f5a623"; }
    if (s === "low") { return "#3fd2da"; }
    return "#8b93a7";
  }

  function pointDrawer(point) {
    openDrawer("Threat · " + (point.country || "unknown"),
      "<dl class=\"kv\">" +
      "<dt>label</dt><dd>" + esc(point.label || "--") + "</dd>" +
      "<dt>country</dt><dd>" + esc(point.country || "--") + "</dd>" +
      "<dt>severity</dt><dd>" + pill(point.severity || "info") + "</dd>" +
      "<dt>coords</dt><dd class=\"mono\">" + esc(point.lat) + ", " + esc(point.lng) + "</dd>" +
      "<dt>source</dt><dd class=\"mono\">" + esc(point.source || "--") + "</dd>" +
      "<dt>seen</dt><dd class=\"mono\">" + esc(fmtTime(point.ts)) + "</dd></dl>");
  }

  function legendHtml() {
    return "<strong>Severity</strong>" +
      [["high", "#ff5d5d"], ["medium", "#f5a623"], ["low", "#3fd2da"]].map(function (row) {
        return '<div><span class="dot" style="background:' + row[1] + '"></span>' + row[0] + "</div>";
      }).join("");
  }

  function emptyMapNote(host) {
    var note = document.createElement("div");
    note.className = "map-empty";
    note.setAttribute("role", "status");
    note.textContent = "No threat data yet - connect a source to see live threats";
    host.appendChild(note);
    return note;
  }

  /* Map topbar (Google-Maps-like): search + locate + fullscreen +
     layer switcher. Rendered disabled in the offline fallback. */
  function mapTopbarHtml(mapId, disabled) {
    var dis = disabled ? " disabled" : "";
    var bar = '<div class="map-topbar' + (disabled ? " offline" : "") + '">' +
      '<div class="map-search"><input id="' + mapId + '-q" type="search" ' +
      'placeholder="Search country, city... e.g. Pune, India, London" aria-label="Search location" ' +
      'autocomplete="off"' + dis + '><div class="map-suggest" id="' + mapId + '-suggest" hidden></div></div>';
    if (disabled) {
      return bar + '<span class="map-offline">Offline - map tiles unavailable</span></div>';
    }
    return bar +
      '<button type="button" data-mact="myloc" title="My location" aria-label="My location">' + icon("map-locate", 16) + "</button>" +
      '<button type="button" data-mact="full" title="Fullscreen" aria-label="Fullscreen">' + icon("map-full", 16) + "</button>" +
      '<span class="map-layers" role="group" aria-label="Map layers">' +
      '<button type="button" data-mode="dark">Street Dark</button>' +
      '<button type="button" data-mode="light">Street Light</button>' +
      '<button type="button" data-mode="street">Street</button>' +
      '<button type="button" data-mode="sat">Satellite</button>' +
      '<button type="button" data-mode="hybrid">Hybrid</button></span></div>';
  }

  function zoomForResult(r) {
    /* City 10, country 5, world 2; null = fit the result boundingbox. */
    var t = String(r.addresstype || r.type || "").toLowerCase();
    if (t === "country") { return 5; }
    if (t === "continent" || t === "ocean" || t === "sea") { return 2; }
    if (["city", "town", "village", "hamlet", "municipality", "county", "borough", "suburb"].indexOf(t) >= 0) { return 10; }
    if (["state", "province", "region"].indexOf(t) >= 0) { return 7; }
    return null;
  }

  function parseBbox(raw) {
    if (!raw || raw.length < 4) { return null; }
    var s = parseFloat(raw[0]), n = parseFloat(raw[1]);
    var w = parseFloat(raw[2]), e = parseFloat(raw[3]);
    if (isNaN(s) || isNaN(n) || isNaN(w) || isNaN(e)) { return null; }
    return { s: s, n: n, w: w, e: e };
  }

  function placeParts(addr) {
    addr = addr || {};
    return {
      city: addr.city || addr.town || addr.village || addr.hamlet || addr.county || "",
      country: addr.country || "",
    };
  }

  /* Pins matching a searched/clicked place: same country (loose,
     case-insensitive, either direction) or inside the result bbox.
     No match data is ever invented: no match = honest zero. */
  function matchThreats(rows, country, bbox) {
    var c = String(country || "").toLowerCase();
    return (rows || []).filter(function (p) {
      if (typeof p.lat !== "number" || typeof p.lng !== "number") { return false; }
      var pc = String(p.country || "").toLowerCase();
      if (c && pc && (pc === c || pc.indexOf(c) >= 0 || c.indexOf(pc) >= 0)) { return true; }
      if (bbox && p.lat >= bbox.s && p.lat <= bbox.n && p.lng >= bbox.w && p.lng <= bbox.e) { return true; }
      return false;
    });
  }

  function worldMap(mapId, points) {
    var list = points || [];
    ensureLeaflet(function (ok) {
      var host = document.getElementById(mapId);
      if (!host) { return; } /* view navigated away while loading */
      if (!ok) {
        svgFallback(host, list, "The Leaflet CDN is unreachable.");
        return;
      }
      host.innerHTML = "";
      var map = window.L.map(mapId, { worldCopyJump: true, attributionControl: true }).setView([22, 8], 2);
      var barWrap = document.createElement("div");
      barWrap.innerHTML = mapTopbarHtml(mapId, false);
      var topbar = barWrap.firstChild;
      host.appendChild(topbar);
      window.L.DomEvent.disableClickPropagation(topbar);
      window.L.DomEvent.disableScrollPropagation(topbar);

      var failed = false;
      var tileErrors = 0;
      function onTileError() {
        tileErrors++;
        if (!failed && tileErrors >= TILE_FAILOVER_AFTER) {
          failed = true;
          try { map.remove(); } catch (err) { /* already gone */ }
          var again = document.getElementById(mapId);
          if (again) { svgFallback(again, list, "Map tiles failed to load (blocked or offline)."); }
        }
      }
      /* Layer control: 5 keyless Esri modes, Street Dark default,
         choice remembered per tab. Canvas modes carry an EXPLICIT
         label overlay so names survive base-tile failures; every
         layer carries Esri-only attribution. */
      var layers = {};
      function tileLayerFor(def, countErrors) {
        var opts = { maxZoom: 19, attribution: FULL_ATTR };
        if (def.sub) { opts.subdomains = def.sub; }
        var layer = window.L.tileLayer(def.url, opts);
        if (countErrors) { layer.on("tileerror", onTileError); }
        return layer;
      }
      function setMode(mode, persist) {
        if (!MODES[mode]) { mode = "dark"; }
        Object.keys(layers).forEach(function (m) {
          if (map.hasLayer(layers[m])) { map.removeLayer(layers[m]); }
        });
        var def = MODES[mode];
        if (!layers[mode + ":base"]) { layers[mode + ":base"] = tileLayerFor(def.base, true); }
        layers[mode + ":base"].addTo(map);
        if (def.labels) {
          if (!layers[mode + ":labels"]) {
            layers[mode + ":labels"] = tileLayerFor(def.labels, false);
            layers[mode + ":labels"].setOpacity(0.9);
          }
          layers[mode + ":labels"].addTo(map);
        }
        tileErrors = 0; /* manual switch = fresh start */
        if (persist !== false) {
          try { window.sessionStorage.setItem(MAP_LAYER_KEY, mode); } catch (err) { /* ignore */ }
        }
        Array.prototype.forEach.call(host.querySelectorAll("[data-mode]"), function (b) {
          if (b.getAttribute("data-mode") === mode) { b.classList.add("active"); }
          else { b.classList.remove("active"); }
        });
      }
      function storedMode() {
        try {
          var m = window.sessionStorage.getItem(MAP_LAYER_KEY) || "";
          return MODES[m] ? m : "dark";
        } catch (err) { return "dark"; }
      }
      setMode(storedMode(), false);
      Array.prototype.forEach.call(host.querySelectorAll("[data-mode]"), function (b) {
        b.addEventListener("click", function () { setMode(b.getAttribute("data-mode")); });
      });

      var lastPinAt = 0;
      var bounds = [];
      function addPin(p) {
        if (typeof p.lat !== "number" || typeof p.lng !== "number") { return null; }
        var c = sevColor(p.severity);
        var marker = window.L.circleMarker([p.lat, p.lng], {
          radius: 6, color: c, fillColor: c,
          fillOpacity: 0.75, weight: 1.5,
        }).addTo(map);
        marker.on("click", function () { lastPinAt = Date.now(); pointDrawer(p); });
        return marker;
      }
      list.forEach(function (p) {
        if (addPin(p)) { bounds.push([p.lat, p.lng]); }
      });
      var legend = window.L.control({ position: "bottomright" });
      legend.onAdd = function () {
        var div = window.L.DomUtil.create("div", "map-legend");
        div.innerHTML = legendHtml();
        return div;
      };
      legend.addTo(map);
      if (bounds.length > 1) {
        map.fitBounds(bounds, { padding: [24, 24] });
      } else if (bounds.length === 1) {
        map.setView(bounds[0], 4);
      }
      if (!list.length) { emptyMapNote(host); }
      wireMapSearch(host, map, mapId, list, function () { return lastPinAt; }, function (v) { lastPinAt = v; });
      document.addEventListener("fullscreenchange", function onFs() {
        if (!document.getElementById(mapId)) {
          document.removeEventListener("fullscreenchange", onFs);
          return;
        }
        try { map.invalidateSize(); } catch (err) { /* gone */ }
      });
    });
  }

  /* Location search + reverse geocode + per-place threat card.
     Geocoding is Nominatim (free, keyless, global). lastPin accessors
     keep pin clicks from also firing reverse geocode. */
  function wireMapSearch(host, map, mapId, list, getPinAt, setPinAt) {
    var input = document.getElementById(mapId + "-q");
    var box = document.getElementById(mapId + "-suggest");
    if (!input || !box) { return; }

    function toast(msg) {
      var t = document.createElement("div");
      t.className = "map-toast";
      t.textContent = msg;
      host.appendChild(t);
      window.setTimeout(function () {
        if (t.parentNode) { t.parentNode.removeChild(t); }
      }, 3500);
    }

    function locCard() {
      var card = host.querySelector(".map-loc");
      if (!card) {
        card = document.createElement("div");
        card.className = "map-loc";
        host.appendChild(card);
        window.L.DomEvent.disableClickPropagation(card);
      }
      return card;
    }

    function showLocCard(title, country, bbox, loading) {
      var card = locCard();
      if (loading) {
        card.innerHTML = "<strong>" + esc(title) + "</strong> — locating…";
        return;
      }
      var hits = matchThreats(list, country, bbox);
      var rows = hits.slice(0, 4).map(function (p) {
        return "<li><span class=\"dot\" style=\"background:" + sevColor(p.severity) + '\"></span>' +
          esc(p.label || "threat") + " · " + esc(p.severity || "info") +
          " · " + esc(fmtTime(p.ts)) + "</li>";
      }).join("");
      if (hits.length > 4) { rows += "<li>…and " + (hits.length - 4) + " more</li>"; }
      card.innerHTML = "<button type=\"button\" data-locx aria-label=\"Close\">×</button>" +
        "<strong>" + esc(title) + "</strong> - " + hits.length +
        (hits.length === 1 ? " threat" : " threats") + " found" +
        (hits.length ? "<ul>" + rows + "</ul>"
          : "<div>No threat data yet for this location - connect a source</div>");
      var x = card.querySelector("[data-locx]");
      if (x) { x.addEventListener("click", function () { card.parentNode.removeChild(card); }); }
    }

    function gotoResult(r) {
      var lat = parseFloat(r.lat), lon = parseFloat(r.lon);
      if (isNaN(lat) || isNaN(lon)) { return; }
      var zoom = zoomForResult(r);
      var bbox = parseBbox(r.boundingbox);
      if (zoom === null && bbox) {
        map.flyToBounds([[bbox.s, bbox.w], [bbox.n, bbox.e]], { duration: 1.1 });
      } else {
        map.flyTo([lat, lon], zoom === null ? 8 : zoom, { duration: 1.1 });
      }
      var parts = placeParts(r.address);
      var title = (parts.city ? parts.city + ", " : "") +
        (parts.country || String(r.display_name || "").split(",")[0] || (lat.toFixed(2) + ", " + lon.toFixed(2)));
      input.value = title;
      box.hidden = true;
      box.innerHTML = "";
      setPinAt(Date.now());
      showLocCard(title, parts.country, bbox, false);
    }

    var timer = null;
    var current = [];
    input.addEventListener("input", function () {
      var q = input.value.trim();
      if (timer) { window.clearTimeout(timer); }
      if (q.length < 2) { box.hidden = true; box.innerHTML = ""; return; }
      /* Debounced: Nominatim usage policy wants ≤1 req/s. */
      timer = window.setTimeout(function () {
        window.fetch(NOMINATIM + "/search?format=json&limit=5&addressdetails=1&accept-language=en&q=" +
          encodeURIComponent(q)).then(function (resp) {
          if (!resp.ok) { throw new Error("search failed (" + resp.status + ")"); }
          return resp.json();
        }).then(function (rows) {
          current = rows || [];
          if (!current.length) {
            box.innerHTML = '<div class="sg-none">No places found — try "Pune, India" or "London".</div>';
            box.hidden = false;
            return;
          }
          box.innerHTML = current.map(function (r, i) {
            var parts = placeParts(r.address);
            var head = (parts.city ? parts.city + ", " : "") + (parts.country || r.display_name.split(",")[0]);
            return '<button type="button" class="sg" data-sg="' + i + '"><strong>' + esc(head) +
              "</strong><small>" + esc(r.display_name || "") + "</small></button>";
          }).join("");
          box.hidden = false;
          Array.prototype.forEach.call(box.querySelectorAll("[data-sg]"), function (btn) {
            /* mousedown beats input blur so the click always lands. */
            btn.addEventListener("mousedown", function (ev) {
              ev.preventDefault();
              gotoResult(current[Number(btn.getAttribute("data-sg"))]);
            });
          });
        }).catch(function () {
          box.innerHTML = '<div class="sg-none">Search unavailable — offline or rate-limited. Try again.</div>';
          box.hidden = false;
        });
      }, 400);
    });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" && current.length) { ev.preventDefault(); gotoResult(current[0]); }
      if (ev.key === "Escape") { box.hidden = true; }
    });
    input.addEventListener("blur", function () {
      window.setTimeout(function () { box.hidden = true; }, 150);
    });

    function reverseAt(lat, lng) {
      showLocCard(lat.toFixed(2) + ", " + lng.toFixed(2), "", null, true);
      window.fetch(NOMINATIM + "/reverse?format=json&lat=" + lat + "&lon=" + lng +
        "&addressdetails=1&accept-language=en").then(function (resp) {
        if (!resp.ok) { throw new Error("reverse failed (" + resp.status + ")"); }
        return resp.json();
      }).then(function (data) {
        var parts = placeParts((data && data.address) || {});
        var title = (parts.city ? parts.city + ", " : "") +
          (parts.country || (lat.toFixed(2) + ", " + lng.toFixed(2)));
        showLocCard(title, parts.country, null, false);
      }).catch(function () {
        showLocCard(lat.toFixed(2) + ", " + lng.toFixed(2), "", null, false);
      });
    }
    map.on("click", function (e) {
      if (Date.now() - getPinAt() < 400) { return; } /* pin click, not map click */
      reverseAt(e.latlng.lat, e.latlng.lng);
    });

    Array.prototype.forEach.call(host.querySelectorAll("[data-mact]"), function (btn) {
      btn.addEventListener("click", function () {
        if (btn.getAttribute("data-mact") === "full") {
          if (document.fullscreenElement) {
            if (document.exitFullscreen) { document.exitFullscreen(); }
            return;
          }
          if (host.requestFullscreen) {
            host.requestFullscreen().catch(function () { toast("Fullscreen unavailable."); });
          } else {
            toast("Fullscreen is not supported in this browser.");
          }
          return;
        }
        if (!navigator.geolocation) {
          toast("Geolocation is not supported in this browser.");
          return;
        }
        toast("Locating…");
        navigator.geolocation.getCurrentPosition(function (pos) {
          var lat = pos.coords.latitude, lng = pos.coords.longitude;
          map.flyTo([lat, lng], 12, { duration: 1.1 });
          setPinAt(Date.now());
          reverseAt(lat, lng);
        }, function (err) {
          toast("Location unavailable: " + (err && err.code === 1 ? "permission denied." : "try again."));
        }, { timeout: 8000 });
      });
    });
  }

  /* Offline SVG fallback: simplified continent outlines on the same
     dark theme, equirectangular projection shared by coastlines and
     pins. Labeled schematic — coastlines are coarse on purpose, pins
     still come ONLY from /api/console/threat-geo. Rings below are
     [lng, lat] pairs, each a closed landmass. */
  var LANDMASS = [
    /* North America + Central America */
    [[-168,66],[-158,71],[-145,70],[-130,70],[-120,72],[-110,68],[-100,68],[-90,69],[-85,66],[-80,64],[-85,60],[-92,55],[-85,52],[-75,50],[-65,50],[-58,47],[-62,44],[-70,42],[-75,39],[-77,35],[-80,31],[-81,27],[-83,30],[-88,30],[-93,29],[-97,27],[-96,23],[-92,19],[-88,21],[-87,17],[-83,11],[-79,9],[-84,12],[-90,15],[-95,18],[-102,19],[-107,23],[-110,28],[-114,31],[-118,34],[-122,38],[-124,44],[-127,50],[-132,55],[-138,59],[-146,61],[-153,58],[-160,58],[-166,62],[-168,66]],
    /* Greenland */
    [[-58,64],[-52,60],[-44,60],[-40,64],[-32,68],[-22,70],[-20,74],[-30,76],[-45,78],[-58,76],[-62,73],[-58,64]],
    /* South America */
    [[-78,8],[-72,12],[-64,10],[-58,7],[-51,4],[-50,0],[-44,-3],[-38,-5],[-35,-9],[-38,-15],[-40,-22],[-48,-26],[-52,-32],[-58,-38],[-63,-43],[-66,-49],[-68,-54],[-72,-53],[-73,-47],[-73,-40],[-71,-32],[-70,-25],[-72,-18],[-76,-14],[-79,-7],[-80,-1],[-78,8]],
    /* Europe */
    [[-9,37],[-9,43],[-2,44],[-4,48],[-1,50],[3,51],[7,54],[8,57],[10,59],[5,60],[6,63],[11,65],[16,69],[24,70],[32,69],[38,67],[44,65],[47,61],[44,56],[39,50],[34,45],[29,42],[27,40],[22,38],[17,40],[14,38],[11,42],[6,44],[2,42],[-3,37],[-9,37]],
    /* United Kingdom */
    [[-5,50],[-3,53],[-5,56],[-4,58],[-1,57],[1,53],[1,51],[-2,50],[-5,50]],
    /* Africa */
    [[-6,35],[2,37],[11,37],[20,33],[30,31],[35,27],[37,22],[40,16],[43,12],[51,12],[48,5],[42,-2],[40,-10],[36,-18],[33,-26],[28,-33],[22,-35],[18,-33],[15,-28],[12,-20],[13,-12],[10,-5],[5,2],[-5,5],[-12,8],[-16,13],[-17,17],[-14,22],[-11,27],[-8,31],[-6,35]],
    /* Asia */
    [[25,40],[30,42],[36,45],[42,48],[50,50],[58,54],[66,57],[74,60],[85,62],[95,64],[105,66],[115,68],[125,70],[135,72],[145,72],[155,70],[165,69],[178,66],[178,62],[168,60],[160,57],[157,52],[150,45],[143,40],[136,35],[129,33],[122,30],[120,25],[115,20],[110,15],[108,10],[105,5],[103,1],[100,7],[98,12],[95,16],[92,21],[88,22],[85,20],[82,15],[80,8],[77,8],[74,14],[69,20],[64,22],[58,25],[53,27],[48,30],[43,33],[38,35],[32,36],[25,40]],
    /* Japan */
    [[130,31],[133,34],[137,35],[140,38],[142,42],[143,45],[140,44],[138,40],[135,36],[132,33],[130,31]],
    /* Borneo */
    [[109,1],[113,4],[117,2],[118,-2],[114,-4],[110,-2],[109,1]],
    /* Sumatra + Java */
    [[95,5],[100,0],[105,-5],[110,-7],[114,-8],[113,-9],[107,-8],[102,-6],[97,0],[94,4],[95,5]],
    /* New Guinea */
    [[131,-1],[136,-2],[141,-3],[146,-6],[150,-9],[147,-10],[142,-8],[137,-7],[132,-4],[131,-1]],
    /* Australia */
    [[113,-22],[116,-18],[121,-15],[126,-14],[131,-12],[136,-12],[140,-15],[143,-19],[146,-24],[149,-30],[150,-36],[146,-39],[141,-38],[137,-35],[133,-32],[128,-32],[123,-33],[118,-35],[114,-33],[113,-28],[113,-22]]
  ];

  function projectX(lng) { return (Number(lng) + 180) / 360 * 1000; }
  function projectY(lat) { return (90 - Number(lat)) / 180 * 500; }

  function svgFallback(host, list, reason) {
    var pts = (list || []).filter(function (p) {
      return typeof p.lat === "number" && typeof p.lng === "number";
    });
    var lands = LANDMASS.map(function (ring) {
      return '<polygon points="' + ring.map(function (ll) {
        return projectX(ll[0]).toFixed(1) + "," + projectY(ll[1]).toFixed(1);
      }).join(" ") + '" fill="#1a2742" stroke="#2e4a72" stroke-width="1.2"/>';
    }).join("");
    var pins = pts.map(function (p, i) {
      var c = sevColor(p.severity);
      return '<circle data-pin="' + i + '" cx="' + projectX(p.lng).toFixed(1) +
        '" cy="' + projectY(p.lat).toFixed(1) + '" r="7" fill="' + c +
        '" fill-opacity="0.8" stroke="' + c + '" stroke-width="1.5" style="cursor:pointer">' +
        "<title>" + esc((p.label || "threat") + " · " + (p.country || "")) + "</title></circle>";
    }).join("");
    /* Geography furniture: gray country names + hollow city squares.
       Deliberately NOT circles: only threat pins are circles. */
    var geo = COUNTRY_LABELS.map(function (g) {
      return '<text x="' + projectX(g.lng).toFixed(1) + '" y="' + projectY(g.lat).toFixed(1) +
        '" text-anchor="middle" font-size="13" fill="#8b93a7" font-family="sans-serif">' +
        esc(g.name) + "</text>";
    }).join("") + CITY_DOTS.map(function (g) {
      var x = projectX(g.lng).toFixed(1), y = projectY(g.lat).toFixed(1);
      return '<rect x="' + (x - 2.5) + '" y="' + (y - 2.5) + '" width="5" height="5" fill="none" ' +
        'stroke="#5a6b8c" stroke-width="1.2"><title>' + esc(g.name) + "</title></rect>" +
        '<text x="' + (+x + 7) + '" y="' + (+y + 3) + '" font-size="9" fill="#5a6b8c" ' +
        'font-family="sans-serif">' + esc(g.name) + "</text>";
    }).join("");
    host.innerHTML = '<div class="svgmap with-topbar" role="application" aria-label="Offline world map">' +
      '<svg viewBox="0 0 1000 500" preserveAspectRatio="xMidYMid meet" width="100%" height="100%">' +
      '<rect x="0" y="0" width="1000" height="500" fill="#0a0f1e"/>' + lands + geo + pins + "</svg>" +
      '<div class="map-legend svgmap-legend">' + legendHtml() + "</div>" +
      '<div class="map-zoom"><button type="button" data-zoom="in" aria-label="Zoom in">+</button>' +
      '<button type="button" data-zoom="out" aria-label="Zoom out">−</button></div>' +
      '<div class="map-prov">Offline schematic — coastlines simplified. ' + esc(reason || "") + "</div>" +
      "</div>" + mapTopbarHtml(host.id || "map", true);
    if (!pts.length) { emptyMapNote(host); }
    wireSvgMap(host, pts);
  }

  function wireSvgMap(host, pts) {
    var svg = host.querySelector(".svgmap svg");
    if (!svg) { return; }
    Array.prototype.forEach.call(host.querySelectorAll("[data-pin]"), function (el) {
      el.addEventListener("click", function () {
        var p = pts[Number(el.getAttribute("data-pin"))];
        if (p) { pointDrawer(p); }
      });
    });
    var vb = { x: 0, y: 0, w: 1000, h: 500 };
    function apply() {
      svg.setAttribute("viewBox", vb.x + " " + vb.y + " " + vb.w + " " + vb.h);
    }
    Array.prototype.forEach.call(host.querySelectorAll("[data-zoom]"), function (btn) {
      btn.addEventListener("click", function () {
        var f = btn.getAttribute("data-zoom") === "in" ? 0.7 : 1.4;
        var nw = Math.min(1000, Math.max(120, vb.w * f));
        var nh = nw / 2;
        vb.x += (vb.w - nw) / 2;
        vb.y += (vb.h - nh) / 2;
        vb.w = nw;
        vb.h = nh;
        apply();
      });
    });
    var drag = null;
    svg.addEventListener("pointerdown", function (ev) {
      drag = { x: ev.clientX, y: ev.clientY, vx: vb.x, vy: vb.y };
      svg.setPointerCapture(ev.pointerId);
    });
    svg.addEventListener("pointermove", function (ev) {
      if (!drag) { return; }
      var r = svg.getBoundingClientRect();
      vb.x = drag.vx - (ev.clientX - drag.x) * (vb.w / r.width);
      vb.y = drag.vy - (ev.clientY - drag.y) * (vb.h / r.height);
      apply();
    });
    ["pointerup", "pointercancel", "pointerleave"].forEach(function (t) {
      svg.addEventListener(t, function () { drag = null; });
    });
  }

  /* Map card + separate small audit card below it. The caller renders
     the returned html, then mounts the live map with worldMap(mapId).
     Audit text stays in its own card so it can never read as map data. */
  function threatMapCard(geo, auditInner, mapId, opts) {
    var o = opts || {};
    var count = ((geo && geo.points) || []).length;
    var head = o.badge || badge("live", count ? (count + " POINT" + (count === 1 ? "" : "S")) : "LIVE MAP");
    var mapCard = card(o.title || "Global Threat Map",
      '<div class="worldmap" id="' + esc(mapId) + '" role="application" aria-label="World threat map">' +
      loadingState("Loading world map") + "</div>",
      { span: o.span || "s8", headRight: head });
    var auditCard = card(o.auditTitle || "Last Audit Summary", auditInner, { span: o.span || "s8" });
    return mapCard + auditCard;
  }

  window.KryomConsoleUi = {
    SCREENS: SCREENS,
    ICONS: ICONS,
    icon: icon,
    screenByNum: screenByNum,
    esc: esc,
    fmtInt: fmtInt,
    fmt1: fmt1,
    fmtPct: fmtPct,
    fmtTime: fmtTime,
    riskTone: riskTone,
    pill: pill,
    badge: badge,
    kpi: kpi,
    card: card,
    table: tableHtml,
    empty: emptyState,
    loading: loadingState,
    loadError: errorState,
    meter: meter,
    barChart: barChart,
    signinRequired: signinRequired,
    renderShell: renderShell,
    refreshTopMeta: refreshTopMeta,
    dropMeCache: dropMeCache,
    viewHead: viewHead,
    openDrawer: openDrawer,
    closeDrawer: closeDrawer,
    openTopDrop: openTopDrop,
    closeTopDrop: closeTopDrop,
    worldMap: worldMap,
    threatMapCard: threatMapCard,
    sevColor: sevColor,
    upgradeCard: upgradeCard,
    wireUpgradeButtons: wireUpgradeButtons,
  };
})();
