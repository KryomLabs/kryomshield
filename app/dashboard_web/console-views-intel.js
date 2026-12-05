/* KryomShield Console views: MODULE 5 - Threat Intelligence (17-20).
   Honesty boundary: there are NO external threat feeds in this product.
   Screen 17 says so explicitly and shows what local intel exists. All
   other panels read stored incidents, evidence, and correlations. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* ---------------- 17 Global Threat Intelligence ---------------- */
  Views["threat-intelligence"] = function (view) {
    view.innerHTML = ui.viewHead("17", "Global Threat Intelligence", "Local intel only; external feeds unavailable.",
      ui.badge("live", "LOCAL") + " " + ui.badge("unav", "EXTERNAL UNAVAILABLE")) +
      '<div id="ti-body">' + ui.loading("Loading intel") + "</div>";
    var body = document.getElementById("ti-body");
    var calls = [
      { key: "status", path: "/api/console/intel-status" },
      { key: "map", path: "/api/threat-map" },
      { key: "geo", path: "/api/console/threat-geo" },
      { key: "logs", path: "/gateway/logs?limit=200" },
    ];
    if (api.hasSession()) { calls.push({ key: "corr", path: "/api/defense/correlate" }); }
    api.getAll(calls).then(function (res) {
      var st = res.ok.status || {};
      var local = st.local || {};
      var ext = st.external || {};
      var decisions = ((res.ok.logs || {}).decisions || []);
      var byTool = {};
      decisions.forEach(function (d) {
        if (d.decision === "block") { byTool[d.tool_call || "call"] = (byTool[d.tool_call || "call"] || 0) + 1; }
      });
      var bars = Object.keys(byTool).sort(function (a, b) { return byTool[b] - byTool[a]; }).slice(0, 10).map(function (k) {
        return { label: k, value: byTool[k], tone: "bad" };
      });
      var groups = res.ok.corr || [];
      body.innerHTML = '<div class="grid">' +
        ui.card("Local Intel (real)", "<dl class=\"kv\">" +
          "<dt>gateway events</dt><dd class=\"mono\">" + ui.fmtInt(local.gateway_events) + "</dd>" +
          "<dt>blocked tool calls</dt><dd class=\"mono\">" + ui.fmtInt(local.blocked_tool_calls) + "</dd>" +
          "<dt>last audit</dt><dd class=\"mono\">" + ui.esc(local.last_audit || "--") + "</dd>" +
          "<dt>correlations</dt><dd class=\"mono\">" + (res.ok.corr ? String(groups.length) + " tenant groups" : "sign in for tenant correlations") + "</dd>" +
          "</dl>", { span: "s6" }) +
        ui.card("External Feeds (unavailable)", "<dl class=\"kv\">" +
          "<dt>configured feeds</dt><dd class=\"mono\">" + ui.fmtInt((ext.feeds || []).length) + "</dd>" +
          "<dt>note</dt><dd>" + ui.esc(ext.note || "No external feed is configured.") + "</dd></dl>" +
          "<p>Campaigns, actor activity, malicious infrastructure, and regional trends need an external feed " +
          "integration. They are NOT shown because they would be invented. Local tamper-evident intel is on the left.</p>", { span: "s6" }) +
        ui.card("Blocked Tool Calls (local)", bars.length ? ui.barChart(bars, { aria: "blocked calls per tool" })
          : ui.empty("No blocks recorded", "Gateway block decisions will rank here."), { span: "s6" }) +
        ui.threatMapCard(res.ok.geo, threatSummaryHtml(res.ok.map), "ti-map",
          { span: "s6", title: "Threat Origins (local geo)", auditTitle: "Threat Map Summary (last audit)" }) +
        "</div>";
      ui.worldMap("ti-map", (res.ok.geo && res.ok.geo.points) || []);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function threatSummaryHtml(map) {
    if (!map || map.empty) {
      return ui.empty("No audit yet", "Run the Threat Lab Quick Demo to generate local intel.");
    }
    return "<dl class=\"kv\"><dt>score</dt><dd class=\"mono\">" + ui.esc(map.score) + " (" + ui.esc(map.level) + ")</dd>" +
      "<dt>fails</dt><dd class=\"mono\">" + ui.esc(map.fail_count) + "</dd>" +
      "<dt>worst</dt><dd>" + ui.esc((map.worst_attack || {}).title || (map.worst_attack || {}).playbook_id || "--") + "</dd></dl>";
  }

  /* ---------------- 18 Digital Forensics ---------------- */
  Views["digital-forensics"] = function (view) {
    if (!api.hasSession()) {
      view.innerHTML = ui.viewHead("18", "Digital Forensics", "Evidence timeline and chain of custody.", ui.badge("live", "TENANT")) +
        '<div class="grid">' + ui.card("Digital Forensics", ui.signinRequired("Forensics"), { span: "s12" }) + "</div>";
      return;
    }
    view.innerHTML = ui.viewHead("18", "Digital Forensics", "Evidence timeline and chain of custody.", ui.badge("live", "TENANT")) +
      '<div id="df-body">' + ui.loading("Loading forensics") + "</div>";
    var body = document.getElementById("df-body");
    api.getAll([
      { key: "inc", path: "/api/defense/incidents" },
      { key: "audit", path: "/api/defense/audit?limit=200" },
    ]).then(function (res) {
      var incs = ((res.ok.inc || {}).incidents || []);
      var entries = ((res.ok.audit || {}).audit || []);
      window.__consoleForen = { incs: incs, entries: entries };
      body.innerHTML = '<div class="grid">' +
        ui.card("Investigations (" + incs.length + ")", ui.table([
          { label: "Incident", key: "title" },
          { label: "Severity", key: "severity", render: function (v) { return ui.pill(v); } },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "Evidence refs", key: "evidence_refs", render: function (v) { return ui.esc((v || []).length + " ref(s)"); } },
          { label: "", key: "incident_id", render: function (v) { return '<button class="btn sm" type="button" data-foren="' + ui.esc(v) + '">Timeline</button>'; } },
        ], incs, { empty: { title: "No investigations", need: "Report an incident on screen 14 to open one." } }), { span: "s12" }) +
        ui.card("Integrity", "<p>Defense audit entries are append-only in the tenant store; the global audit log " +
          "is append-only SQLite with no update or delete API. Chain of custody below is the stored actor + " +
          "timestamp trail — no separate notarization service exists.</p>", { span: "s12" }) +
        "</div>";
      body.querySelectorAll("[data-foren]").forEach(function (btn) {
        btn.addEventListener("click", function () { openForensic(btn.getAttribute("data-foren")); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function openForensic(id) {
    var data = window.__consoleForen || { incs: [], entries: [] };
    var inc = null;
    data.incs.forEach(function (i) { if (i.incident_id === id) { inc = i; } });
    if (!inc) { return; }
    var related = data.entries.filter(function (e) {
      return JSON.stringify(e).indexOf(id) >= 0;
    });
    var timeline = (inc.timeline || []).map(function (t) {
      return "<li>" + ui.pill(t.status || "?") + " by " + ui.esc(t.actor || "?") + ' <span class="t">' + ui.esc(ui.fmtTime(t.at)) + "</span></li>";
    }).join("");
    var trail = related.map(function (e) {
      return "<li>" + ui.esc(e.type || "event") + ' <span class="t">' + ui.esc(ui.fmtTime(e.at)) + "</span></li>";
    }).join("");
    ui.openDrawer("Forensics · " + (inc.title || id),
      "<h3>Evidence timeline</h3>" + (timeline ? '<ul class="timeline">' + timeline + "</ul>" : "<p>No transitions yet.</p>") +
      "<h3>Artifacts</h3><p class=\"mono\">" + ui.esc((inc.evidence_refs || []).join(", ") || "none linked") + "</p>" +
      "<h3>Chain of custody (" + related.length + " stored entries)</h3>" +
      (trail ? '<ul class="timeline">' + trail + "</ul>" : "<p>No audit entries reference this incident yet.</p>"));
  }

  /* ---------------- 19 AI Agent Intelligence ---------------- */
  Views["agent-intelligence"] = function (view) {
    view.innerHTML = ui.viewHead("19", "AI Agent Intelligence", "Registered agents, trust, and violations.", ui.badge("live", "LIVE")) +
      '<div class="filterbar" id="ag-filters"></div><div id="ag-body">' + ui.loading("Loading agents") + "</div>";
    var body = document.getElementById("ag-body");
    var calls = [{ key: "conn", path: "/agents" }];
    if (api.hasSession()) {
      calls.push({ key: "twin", path: "/api/twin/agents" });
      calls.push({ key: "logs", path: "/gateway/logs?limit=200" });
    }
    api.getAll(calls).then(function (res) {
      var conn = ((res.ok.conn || {}).agents || []);
      var twin = ((res.ok.twin || {}).agents || []);
      var logs = ((res.ok.logs || {}).decisions || []);
      var blocks = {};
      logs.forEach(function (l) {
        if (l.decision === "block") { blocks[l.agent_id] = (blocks[l.agent_id] || 0) + 1; }
      });
      document.getElementById("ag-filters").innerHTML =
        '<input type="search" id="ag-q" placeholder="Search agents..." aria-label="Search agents">' +
        '<button class="btn sm" type="button" id="ag-apply">Apply</button>';
      function render(q) {
        var needle = (q || "").toLowerCase();
        var cRows = conn.filter(function (a) {
          return !needle || (a.name + " " + a.endpoint_url).toLowerCase().indexOf(needle) >= 0;
        });
        var tRows = twin.filter(function (a) {
          return !needle || ((a.name || "") + " " + (a.asset_id || "")).toLowerCase().indexOf(needle) >= 0;
        });
        body.innerHTML = '<div class="grid">' +
          ui.card("Connected Apps (" + cRows.length + ")", ui.table([
            { label: "Name", key: "name" },
            { label: "Endpoint", key: "endpoint_url" },
            { label: "Risk", key: "risk_score", num: true, render: function (v) { return v === null || v === undefined ? "--" : Number(v).toFixed(1); } },
            { label: "Last scan", key: "last_scan_at", render: function (v) { return ui.fmtTime(v); } },
            { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          ], cRows, { empty: { title: "No connected apps", need: "Connect one on the classic dashboard." } }), { span: "s6" }) +
          (res.ok.twin ? ui.card("Twin AI Agents (" + tRows.length + ")", ui.table([
            { label: "Agent", key: "name" },
            { label: "Framework", key: "framework" },
            { label: "Model", key: "model_identifier" },
            { label: "Tools", key: "tools", num: true, render: function (v) { return String((v || []).length); } },
            { label: "Exposure", key: "network_exposure", render: function (v) { return ui.pill(v); } },
            { label: "Blocks", key: "asset_id", num: true, render: function (v) { return String(blocks[v] || 0); } },
          ], tRows, { empty: { title: "No twin agents", need: "Register ai_agent assets for this tenant." } }), { span: "s6" })
          : ui.card("Twin AI Agents", ui.signinRequired("Twin agents"), { span: "s6" })) +
          "</div>";
      }
      render("");
      document.getElementById("ag-apply").addEventListener("click", function () {
        render(document.getElementById("ag-q").value);
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  }

  /* ---------------- 20 Threat Correlation Center ---------------- */
  Views["threat-correlation"] = function (view) {
    if (!api.hasSession()) {
      view.innerHTML = ui.viewHead("20", "Threat Correlation Center", "Correlation graph over tenant events.", ui.badge("live", "TENANT")) +
        '<div class="grid">' + ui.card("Threat Correlation Center", ui.signinRequired("Correlations"), { span: "s12" }) + "</div>";
      return;
    }
    view.innerHTML = ui.viewHead("20", "Threat Correlation Center", "Correlation graph over tenant events.", ui.badge("live", "TENANT")) +
      '<div class="filterbar"><button class="btn primary" type="button" id="tc-run">Run correlation</button>' +
      '<span class="mono" style="color:var(--faint)">Explicit action: groups tenant events by asset and saves the groups. Internal data only.</span></div>' +
      '<div id="tc-out">' + ui.empty("Not run yet", "Correlation groups events by asset; multi-kind groups escalate +15 risk.") + "</div>";
    document.getElementById("tc-run").addEventListener("click", function () {
      var out = document.getElementById("tc-out");
      out.innerHTML = ui.loading("Correlating");
      api.post("/api/defense/correlate", {}).then(function (groups) {
        renderCorrelation(out, groups || []);
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  };

  function renderCorrelation(out, groups) {
    if (!groups.length) {
      out.innerHTML = ui.card("Correlation Graph", ui.empty("No groups", "Ingest defense events first (POST /api/defense/events)."), { span: "s12" });
      return;
    }
    var nodes = groups.slice(0, 24).map(function (g, i) {
      var r = Math.max(10, Math.min(30, 8 + (g.risk_score || 0) / 5));
      var x = 60 + (i % 6) * 120;
      var y = 60 + Math.floor(i / 6) * 110;
      var fill = (g.risk_score || 0) >= 70 ? "var(--red)" : (g.risk_score || 0) >= 40 ? "var(--amber)" : "var(--blue)";
      return '<circle cx="' + x + '" cy="' + y + '" r="' + r + '" fill="' + fill + '" opacity="0.75">' +
        "<title>" + ui.esc(g.asset_id + " · risk " + g.risk_score + " · " + (g.kinds || []).join(",")) + "</title></circle>" +
        '<text x="' + x + '" y="' + (y + r + 14) + '" text-anchor="middle">' + ui.esc(String(g.asset_id).slice(0, 16)) + "</text>";
    }).join("");
    var rows = groups.map(function (g) {
      return { asset: g.asset_id, kinds: (g.kinds || []).join(", "), risk: g.risk_score,
        obs: g.observed_count, inf: g.inferred_count, expl: g.explanation };
    });
    out.innerHTML = '<div class="grid">' +
      ui.card("Correlation Graph (" + groups.length + " groups)",
        '<svg class="chart" width="100%" viewBox="0 0 780 ' + (60 + Math.ceil(Math.min(groups.length, 24) / 6) * 110) + '" role="img" aria-label="correlation graph">' + nodes + "</svg>" +
        '<p class="mono" style="color:var(--faint)">Node size and color scale with stored group risk. First 24 groups drawn.</p>', { span: "s6" }) +
      ui.card("Leads", ui.table([
        { label: "Asset", key: "asset" }, { label: "Kinds", key: "kinds" },
        { label: "Risk", key: "risk", num: true, render: function (v) { return ui.fmt1(v); } },
        { label: "Observed", key: "obs", num: true }, { label: "Inferred", key: "inf", num: true },
      ], rows), { span: "s6" }) +
      "</div>";
  }
})();
