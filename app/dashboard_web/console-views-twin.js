/* KryomShield Console views: MODULE 2 - AI Security Digital Twin (05-08).
   Tenant-scoped: every panel needs an enterprise session. Without one,
   screens show the sign-in requirement instead of data. Nothing here is
   estimated: counts, graphs, and paths come straight from twin stores. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  function gate(view, num, name, blurb) {
    view.innerHTML = ui.viewHead(num, name, blurb, ui.badge("live", "TENANT")) +
      '<div class="grid">' + ui.card(name, ui.signinRequired(name), { span: "s12" }) + "</div>";
    return true;
  }

  /* ---------------- 05 Digital Twin Overview ---------------- */
  Views["twin-overview"] = function (view) {
    if (!api.hasSession()) { gate(view, "05", "Digital Twin Overview", "Tenant twin graph, health, and sync status."); return; }
    view.innerHTML = ui.viewHead("05", "Digital Twin Overview", "Tenant twin graph, health, and sync status.", ui.badge("live", "TENANT")) +
      '<div id="to-body">' + ui.loading("Loading twin") + "</div>";
    var body = document.getElementById("to-body");
    api.getAll([
      { key: "ov", path: "/api/twin/overview" },
      { key: "graph", path: "/api/twin/graph" },
      { key: "snaps", path: "/api/twin/snapshots" },
    ]).then(function (res) {
      if (!res.ok.ov) { body.innerHTML = ui.loadError("Twin overview unavailable."); return; }
      var ov = res.ok.ov;
      var kinds = ov.by_kind || {};
      var bars = Object.keys(kinds).sort().map(function (k) { return { label: k, value: kinds[k], tone: "" }; });
      var g = res.ok.graph || {};
      var snaps = (res.ok.snaps && res.ok.snaps.snapshots) || [];
      var snapRows = snaps.map(function (s) {
        return typeof s === "string" ? { id: s, detail: "" } : { id: s.snapshot_id || s.id || "?", detail: JSON.stringify(s).slice(0, 120) };
      });
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("Twin Assets", ui.fmtInt(ov.asset_count), "tenant-owned rows", "") +
        ui.kpi("Relationships", ui.fmtInt(ov.relationship_count), "graph edges", "") +
        ui.kpi("Findings", ui.fmtInt(ov.finding_count), "stored analysis results", (ov.finding_count || 0) > 0 ? "warn" : "good") +
        ui.kpi("Snapshots", ui.fmtInt(ov.snapshot_count), "point-in-time copies", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Inventory by Kind", bars.length ? ui.barChart(bars, { aria: "assets by kind" })
          : ui.empty("Empty twin", "Import inventory or register assets to populate the graph."), { span: "s6" }) +
        ui.card("Graph Health", graphHealthHtml(g), { span: "s6" }) +
        ui.card("Snapshots", ui.table([
          { label: "Snapshot", key: "id" }, { label: "Detail", key: "detail" },
        ], snapRows, { empty: { title: "No snapshots", need: "Create one from the API to enable drift comparison." } }), { span: "s6" }) +
        ui.card("Drift Comparison", driftHtml(), { span: "s6" }) +
        "</div>";
      var btn = document.getElementById("drift-run");
      if (btn) {
        btn.addEventListener("click", function () {
          var before = document.getElementById("drift-before").value.trim();
          var after = document.getElementById("drift-after").value.trim();
          var out = document.getElementById("drift-out");
          if (!before || !after) { out.innerHTML = ui.empty("Two snapshot ids required", "Paste both ids, then compare."); return; }
          out.innerHTML = ui.loading("Comparing snapshots");
          api.get("/api/twin/drift?before=" + encodeURIComponent(before) + "&after=" + encodeURIComponent(after)).then(function (d) {
            out.innerHTML = "<pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(JSON.stringify(d, null, 1)).slice(0, 3000) + "</pre>";
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
        });
      }
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function graphHealthHtml(g) {
    if (!g || typeof g.node_count !== "number") {
      return ui.empty("Graph unavailable", "The graph endpoint returned nothing for this tenant.");
    }
    var cycles = g.cycles || [];
    return '<table class="tbl"><tbody>' +
      "<tr><td>Nodes</td><td class=\"num\">" + ui.fmtInt(g.node_count) + "</td></tr>" +
      "<tr><td>Edges</td><td class=\"num\">" + ui.fmtInt(g.edge_count) + "</td></tr>" +
      "<tr><td>Cycles</td><td class=\"num\">" + ui.fmtInt(cycles.length) + "</td></tr>" +
      "</tbody></table>" + (cycles.length
        ? '<p class="mono" style="color:var(--amber)">Cycles: ' + ui.esc(JSON.stringify(cycles).slice(0, 400)) + "</p>"
        : '<p style="color:var(--faint)">No cycles detected.</p>');
  }

  function driftHtml() {
    return '<div class="filterbar"><input type="text" id="drift-before" placeholder="before snapshot id" aria-label="Before snapshot">' +
      '<input type="text" id="drift-after" placeholder="after snapshot id" aria-label="After snapshot">' +
      '<button class="btn sm primary" type="button" id="drift-run">Compare</button></div><div id="drift-out">' +
      ui.empty("No comparison yet", "Snapshots record added, removed, and changed assets.") + "</div>";
  }

  /* ---------------- 06 Asset Intelligence ---------------- */
  var assetCache = [];
  Views["asset-intelligence"] = function (view) {
    if (!api.hasSession()) { gate(view, "06", "Asset Intelligence", "Searchable tenant asset inventory."); return; }
    view.innerHTML = ui.viewHead("06", "Asset Intelligence", "Searchable tenant asset inventory.", ui.badge("live", "TENANT")) +
      '<div class="filterbar" id="ai-filters"></div><div id="ai-body">' + ui.loading("Loading assets") + "</div>";
    var body = document.getElementById("ai-body");
    api.get("/api/twin/assets").then(function (data) {
      assetCache = data.assets || [];
      document.getElementById("ai-filters").innerHTML =
        '<input type="search" id="ai-q" placeholder="Search id, name, owner..." aria-label="Search assets">' +
        '<select id="ai-kind" aria-label="Kind"><option value="">All kinds</option></select>' +
        '<button class="btn sm" type="button" id="ai-apply">Apply</button>' +
        '<span class="mono" style="color:var(--faint)" id="ai-count"></span>';
      var kinds = {};
      assetCache.forEach(function (a) { kinds[a.kind] = true; });
      document.getElementById("ai-kind").innerHTML = '<option value="">All kinds</option>' +
        Object.keys(kinds).sort().map(function (k) { return "<option>" + ui.esc(k) + "</option>"; }).join("");
      document.getElementById("ai-apply").addEventListener("click", function () {
        renderAssets(body, document.getElementById("ai-q").value, document.getElementById("ai-kind").value);
      });
      renderAssets(body, "", "");
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function renderAssets(body, q, kind) {
    var needle = (q || "").toLowerCase();
    var rows = assetCache.filter(function (a) {
      if (kind && a.kind !== kind) { return false; }
      if (needle && ((a.asset_id || "") + " " + (a.name || "") + " " + (a.owner || "")).toLowerCase().indexOf(needle) < 0) { return false; }
      return true;
    }).map(function (a) {
      return {
        id: a.asset_id, name: a.name, kind: a.kind, owner: a.owner || "--",
        crit: a.criticality, status: a.status, ver: a.verification_status,
        seen: a.last_seen_at, raw: a,
      };
    });
    document.getElementById("ai-count").textContent = rows.length + " / " + assetCache.length;
    body.innerHTML = '<div class="grid">' + ui.card("Inventory (" + rows.length + ")", ui.table([
      { label: "Asset", key: "name", render: function (v, r) { return "<strong>" + ui.esc(v) + "</strong><br><span class=\"mono\" style=\"color:var(--faint)\">" + ui.esc(r.id) + "</span>"; } },
      { label: "Kind", key: "kind" },
      { label: "Owner", key: "owner" },
      { label: "Crit", key: "crit", num: true },
      { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
      { label: "Verification", key: "ver", render: function (v) { return ui.pill(v); } },
      { label: "Last seen", key: "seen", render: function (v) { return ui.fmtTime(v); } },
      { label: "", key: "id", render: function (v, r) {
        return '<button class="btn sm" type="button" data-view-asset="' + ui.esc(v) + '">Open</button> ';
      } },
    ], rows, { empty: { title: "No assets match", need: "Register assets via POST /api/twin/assets or import a fixture inventory." } }), { span: "s12" }) + "</div>";
    body.querySelectorAll("[data-view-asset]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var found = null;
        assetCache.forEach(function (a) { if (a.asset_id === btn.getAttribute("data-view-asset")) { found = a; } });
        if (!found) { return; }
        var dl = ["asset_id", "kind", "name", "owner", "status", "criticality", "data_classification",
          "provenance", "confidence", "verification_status", "discovered_at", "last_seen_at"]
          .map(function (k) { return "<dt>" + k + "</dt><dd class=\"mono\">" + ui.esc(found[k] === null || found[k] === undefined ? "--" : found[k]) + "</dd>"; }).join("");
        ui.openDrawer(found.name || found.asset_id, "<dl class=\"kv\">" + dl + "</dl>");
      });
    });
  }

  /* ---------------- 07 Attack Path Explorer ---------------- */
  Views["attack-path-explorer"] = function (view) {
    if (!api.hasSession()) { gate(view, "07", "Attack Path Explorer", "Inferred attack paths over the tenant graph."); return; }
    view.innerHTML = ui.viewHead("07", "Attack Path Explorer", "Inferred attack paths over the tenant graph.", ui.badge("live", "TENANT")) +
      '<div id="ap-body">' + ui.loading("Loading saved paths") + "</div>";
    var body = document.getElementById("ap-body");
    body.innerHTML = '<div class="filterbar"><button class="btn primary" type="button" id="ap-run">Run attack-path analysis</button>' +
      '<span class="mono" style="color:var(--faint)">Explicit action: analyzes the tenant graph now. Paths are INFERRED unless every hop is verified.</span></div><div id="ap-out">' +
      ui.empty("Analysis not run yet", "Press the button. Results persist as findings for this tenant.") + "</div>" +
      '<div class="grid" id="ap-blast">' + ui.card("Blast Radius", ui.loading("Loading assets"), { span: "s12" }) + "</div>";
    document.getElementById("ap-run").addEventListener("click", function () {
      var out = document.getElementById("ap-out");
      out.innerHTML = ui.loading("Analyzing graph");
      api.post("/api/twin/attack-paths/analyze", {}).then(function (data) {
        renderPaths(out, data.attack_paths || [], data.note || "");
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    renderBlastCard(document.getElementById("ap-blast"));
  };

  /* Parity migration 3: blast-radius calculator. Asset list and result
     come from the twin backend; nothing is invented client-side. */
  var BLAST_SCENARIOS = ["compromised_agent", "compromised_mcp_tool", "rag_poisoning",
    "excessive_permissions", "compromised_identity"];
  function renderBlastCard(host) {
    api.get("/api/twin/assets").then(function (data) {
      var assets = (data && data.assets) || [];
      if (!assets.length) {
        host.innerHTML = ui.card("Blast Radius",
          ui.empty("No assets to assess", "Register twin assets first (screen 05 import)."), { span: "s12" });
        return;
      }
      host.innerHTML = ui.card("Blast Radius",
        '<div class="filterbar"><label>Compromised asset <select id="br-asset">' +
        assets.map(function (a) {
          return '<option value="' + ui.esc(a.asset_id) + '">' + ui.esc(a.name || a.asset_id) + "</option>";
        }).join("") + "</select></label>" +
        '<label>Scenario <select id="br-scenario">' +
        BLAST_SCENARIOS.map(function (s) { return "<option>" + s + "</option>"; }).join("") +
        "</select></label>" +
        '<label>Downtime hrs <input type="text" id="br-hours" size="6" placeholder="optional"></label>' +
        '<label>Cost/hr <input type="text" id="br-rate" size="8" placeholder="optional"></label>' +
        '<label>Recovery cost <input type="text" id="br-rec" size="8" placeholder="optional"></label>' +
        '<button class="btn primary" type="button" id="br-run">Calculate Blast Radius</button></div>' +
        '<div id="br-out">' + ui.empty("Not calculated yet", "Pick an asset and press the button.") + "</div>",
        { span: "s12" });
      document.getElementById("br-run").addEventListener("click", function () {
        var out = document.getElementById("br-out");
        var input = {
          compromised_asset_id: document.getElementById("br-asset").value,
          scenario: document.getElementById("br-scenario").value,
        };
        [["br-hours", "downtime_hours"], ["br-rate", "downtime_cost_per_hour"], ["br-rec", "recovery_cost"]].forEach(function (pair) {
          var raw = document.getElementById(pair[0]).value.trim();
          if (raw !== "") {
            var num = Number(raw);
            if (isFinite(num) && num >= 0) { input[pair[1]] = num; }
          }
        });
        out.innerHTML = ui.loading("Calculating reachability");
        api.post("/api/twin/blast-radius", { input: input }).then(function (d) {
          var fin = d.financial_estimate;
          out.innerHTML = "<dl class=\"kv\">" +
            "<dt>scenario</dt><dd class=\"mono\">" + ui.esc(d.scenario) + "</dd>" +
            "<dt>affected assets</dt><dd class=\"mono\">" + ui.esc(d.affected_count) + "</dd>" +
            "<dt>downtime risk</dt><dd>" + ui.pill(d.downtime_risk) + "</dd>" +
            "<dt>privilege escalation</dt><dd>" + ui.pill(d.privilege_escalation_potential ? "possible" : "none") + "</dd>" +
            "<dt>max criticality</dt><dd class=\"mono\">" + ui.esc(d.criticality_max) + "</dd>" +
            "<dt>confidence</dt><dd class=\"mono\">" + ui.esc(d.confidence) + "</dd>" +
            "<dt>financial</dt><dd class=\"mono\">" + (fin ? ui.esc(fin.estimated_total) + " " + ui.esc(fin.currency) : "omitted — no cost inputs") + "</dd></dl>" +
            "<h3>Affected (" + (d.affected_assets || []).length + ")</h3><p class=\"mono\">" +
            ui.esc((d.affected_assets || []).join(", ") || "none") + "</p>" +
            "<h3>Connected agents</h3><p class=\"mono\">" + ui.esc((d.connected_agents || []).join(", ") || "none") + "</p>" +
            "<h3>Sensitive data reachable</h3><p class=\"mono\">" + ui.esc((d.sensitive_data_accessible || []).join(", ") || "none") + "</p>" +
            "<h3>Assumptions</h3><ul class=\"timeline\">" + (d.assumptions || []).map(function (a) {
              return "<li>" + ui.esc(a) + "</li>";
            }).join("") + "</ul>";
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    }).catch(function (err) {
      host.innerHTML = ui.card("Blast Radius", ui.loadError(err.message), { span: "s12" });
    });
  }

  function renderPaths(out, paths, note) {
    if (!paths.length) {
      out.innerHTML = ui.card("Attack Paths", ui.empty("No attack paths found",
        "The analyzer found no multi-hop route to a sensitive asset. Add relationships or assets and re-run."), { span: "s12" });
      return;
    }
    window.__consolePaths = paths;
    var rows = paths.map(function (p, i) {
      return { i: i, entry: p.entry_point, target: p.target, hops: (p.nodes || []).length,
        risk: p.risk_score, cls: p.classification, sev: p.severity, expl: p.explanation };
    });
    out.innerHTML = '<div class="grid">' + ui.card("Attack Paths (" + paths.length + ")",
      (note ? '<p class="mono" style="color:var(--amber)">' + ui.esc(note) + "</p>" : "") + ui.table([
        { label: "#", key: "i", num: true },
        { label: "Entry", key: "entry" },
        { label: "Target", key: "target" },
        { label: "Hops", key: "hops", num: true },
        { label: "Risk", key: "risk", num: true, render: function (v) { return ui.fmt1(v); } },
        { label: "Class", key: "cls", render: function (v) { return ui.pill(v); } },
        { label: "Severity", key: "sev", render: function (v) { return ui.pill(v); } },
        { label: "", key: "i", render: function (v) { return '<button class="btn sm" type="button" data-path="' + v + '">Chain</button>'; } },
      ], rows), { span: "s12" }) + "</div>";
    out.querySelectorAll("[data-path]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var p = window.__consolePaths[Number(btn.getAttribute("data-path"))];
        var chain = (p.nodes || []).map(function (n) { return "<li class=\"mono\">" + ui.esc(n) + "</li>"; }).join("");
        ui.openDrawer("Path " + p.path_id,
          "<dl class=\"kv\"><dt>classification</dt><dd>" + ui.pill(p.classification) + "</dd>" +
          "<dt>risk</dt><dd class=\"mono\">" + ui.fmt1(p.risk_score) + "</dd>" +
          "<dt>trust crossings</dt><dd class=\"mono\">" + ui.esc(p.trust_boundary_crossings) + "</dd>" +
          "<dt>permissions</dt><dd class=\"mono\">" + ui.esc((p.required_permissions || []).join(", ") || "--") + "</dd>" +
          "<dt>exposure</dt><dd class=\"mono\">" + ui.esc((p.sensitive_data_exposure || []).join(", ") || "--") + "</dd>" +
          "<dt>confidence</dt><dd class=\"mono\">" + ui.esc(p.confidence) + "</dd></dl>" +
          "<p>" + ui.esc(p.explanation || "") + "</p><h3>Chain</h3><ul class=\"timeline\">" + chain + "</ul>");
      });
    });
  }

  /* ---------------- 08 Exposure Management ---------------- */
  Views["exposure-management"] = function (view) {
    if (!api.hasSession()) { gate(view, "08", "Exposure Management", "Exposure signals and remediation queue."); return; }
    view.innerHTML = ui.viewHead("08", "Exposure Management", "Exposure signals and remediation queue.", ui.badge("live", "TENANT")) +
      '<div id="ex-body">' + ui.loading("Loading exposure") + "</div>";
    var body = document.getElementById("ex-body");
    api.getAll([
      { key: "mcp", path: "/api/twin/mcp" },
      { key: "rag", path: "/api/twin/rag" },
      { key: "fw", path: "/api/twin/frameworks" },
      { key: "assets", path: "/api/twin/assets" },
      { key: "findings", path: "/api/twin/findings" },
      { key: "registry", path: "/agents" },
      { key: "tags", path: "/api/export/framework-tags" },
    ]).then(function (res) {
      var assets = ((res.ok.assets || {}).assets || []);
      var mcp = res.ok.mcp || { servers: [], tools: [] };
      var rag = res.ok.rag || { pipelines: [], vector_databases: [] };
      var riskyIdent = assets.filter(function (a) { return a.kind === "identity"; });
      var vulnApis = assets.filter(function (a) { return a.kind === "api_endpoint"; });
      var queue = ((res.ok.findings || {}).findings || []).filter(function (f) { return f.remediation; }).slice(0, 20);
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("MCP Servers", ui.fmtInt((mcp.servers || []).length), "registered in twin", "") +
        ui.kpi("MCP Tools", ui.fmtInt((mcp.tools || []).length), "registered in twin", "") +
        ui.kpi("RAG Pipelines", ui.fmtInt((rag.pipelines || []).length), "registered in twin", "") +
        ui.kpi("Risky Identities", ui.fmtInt(riskyIdent.length), "identity-kind assets", riskyIdent.length ? "warn" : "good") +
        "</div>" + '<div class="grid">' +
        ui.card("Vulnerable API Endpoints (" + vulnApis.length + ")", vulnApis.length ? ui.table([
          { label: "Asset", key: "name" }, { label: "Criticality", key: "criticality", num: true },
          { label: "Verification", key: "verification_status", render: function (v) { return ui.pill(v); } },
        ], vulnApis.map(function (a) { return { name: a.name, criticality: a.criticality, verification_status: a.verification_status }; })) :
          ui.empty("No API endpoints registered", "Register api_endpoint assets to track them here."), { span: "s6" }) +
        ui.card("Remediation Queue", queue.length ? ui.table([
          { label: "Finding", key: "title" }, { label: "Severity", key: "severity", render: function (v) { return ui.pill(v); } },
          { label: "Remediation", key: "remediation" },
        ], queue) : ui.empty("Queue empty", "Findings with remediation text will queue here."), { span: "s6" }) +
        ui.card("Framework Adapters", frameworkHtml(res.ok.fw), { span: "s6" }) +
        ui.card("Surface Trend", ui.empty("No trend series",
          "Needs: repeated snapshots over time. Create snapshots, then compare drift on screen 05."), { span: "s6" }) +
        frameworkHealthCard(res.ok.registry, res.failed.registry, res.ok.tags) +
        "</div>";
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  /* Parity migration 6: framework health from the registry. Agents
     group by their synced server-side framework tag (never browser
     storage); health counts status === "connected" per framework. */
  var FW_ORDER = ["custom", "crewai", "autogen", "openai_agents"];
  var FW_LABELS = { custom: "Custom", crewai: "CrewAI", autogen: "AutoGen", openai_agents: "OpenAI Agents" };
  function frameworkHealthCard(registry, failedRegistry, tagsResp) {
    var body;
    if (failedRegistry) {
      body = ui.loadError(failedRegistry.message) +
        "<p>Registry needs the dashboard key (top-bar Key button).</p>";
    } else {
      var agents = ((registry || {}).agents || []);
      var tags = ((tagsResp || {}).tags || {});
      body = ui.table([
        { label: "Framework", key: "fw" },
        { label: "Health", key: "health", render: function (v, row) {
          return row.total === 0 ? ui.pill("not connected") : ui.pill(v);
        } },
        { label: "Connected", key: "conn", num: true },
        { label: "Total", key: "total", num: true },
      ], FW_ORDER.map(function (fw) {
        var subset = agents.filter(function (a) {
          var tag = tags[String(a.id)] || {};
          var f = FW_LABELS[tag.framework] ? tag.framework : "custom";
          return f === fw;
        });
        var conn = subset.filter(function (a) { return a.status === "connected"; }).length;
        return {
          fw: FW_LABELS[fw],
          health: subset.length === 0 ? "not connected"
            : conn === subset.length ? "healthy" : conn > 0 ? "degraded" : "down",
          conn: conn,
          total: subset.length,
        };
      }));
    }
    return ui.card("Framework Health", body +
      '<p class="mono" style="color:var(--faint)">Groups use synced tags (org profile S4 registry). ' +
      "Untagged agents count as Custom, same as the classic dashboard.</p>", { span: "s12" });
  }

  function frameworkHtml(fw) {
    if (!fw) { return ui.loadError("frameworks unavailable"); }
    var rows = (fw.frameworks || []).map(function (f) {
      return "<tr><td>" + ui.esc(f.name || f.id || "?") + "</td><td>" + ui.esc(f.mode || f.status || "") + "</td></tr>";
    }).join("");
    return (fw.note ? '<p class="mono" style="color:var(--amber)">' + ui.esc(fw.note) + "</p>" : "") +
      (rows ? '<table class="tbl"><tbody>' + rows + "</tbody></table>" : ui.empty("No adapters", "No framework adapters registered."));
  }
})();
