/* KryomShield Console views: MODULE 1 - Command Center (01-04).
   Every number below comes from a live API response or renders as an
   honest empty state. No constants, no random data, no demo mode. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  function failedNote(failed) {
    var keys = Object.keys(failed);
    if (!keys.length) { return ""; }
    return '<div class="inline-err">Some panels failed to load (' +
      ui.esc(keys.join(", ")) + "). Showing the rest.</div>";
  }

  function riskBand(r) {
    if (r === null || r === undefined) { return ""; }
    if (r >= 70) { return "High"; }
    if (r >= 40) { return "Medium"; }
    return "Low";
  }

  /* ---------------- 01 Main Command Center ---------------- */
  Views["command-center"] = function (view) {
    view.innerHTML = ui.viewHead("01", "Main Command Center",
      "Risk, threats, defense status, and live events at a glance.", ui.badge("live", "LIVE")) +
      '<div id="cc-body">' + ui.loading("Loading command data") + "</div>";
    var body = document.getElementById("cc-body");
    var calls = [
      { key: "ov", path: "/api/console/overview" },
      { key: "map", path: "/api/threat-map" },
      { key: "geo", path: "/api/console/threat-geo" },
      { key: "agents", path: "/dashboard/agent-risk" },
      { key: "feed", path: "/api/live-feed?once=1" },
      { key: "health", path: "/api/provider-health" },
    ];
    var sess = api.hasSession();
    if (sess) {
      calls.push({ key: "def", path: "/api/defense/overview" });
      calls.push({ key: "metrics", path: "/api/defense/metrics" });
      calls.push({ key: "inc", path: "/api/defense/incidents" });
    }
    api.getAll(calls).then(function (res) {
      var ov = res.ok.ov || {};
      var map = res.ok.map || {};
      var agents = (res.ok.agents && res.ok.agents.agents) || [];
      var feed = (res.ok.feed && res.ok.feed.incidents) || [];
      var scans = ov.scans || {};
      var kpis = '<div class="kpi-grid">' +
        ui.kpi("Security Score", scans.score === null || scans.score === undefined ? "--" : String(scans.score),
          "100 - avg scan risk (last 20)", scans.score === null || scans.score === undefined ? "" : (scans.score >= 60 ? "good" : "warn")) +
        ui.kpi("Avg Risk", scans.avg_risk === null || scans.avg_risk === undefined ? "--" : Number(scans.avg_risk).toFixed(1),
          riskBand(scans.avg_risk), ui.riskTone(scans.avg_risk)) +
        ui.kpi("Protected Agents", String((ov.agents && ov.agents.total) || 0), "GET /agents count", "") +
        ui.kpi("Threats Blocked (today)", String((ov.gateway_today && ov.gateway_today.blocked) || 0),
          "gateway decisions + audit blocks", "") +
        ui.kpi("Provider Uptime", ov.providers ? (ov.providers.healthy + "/" + ov.providers.total + " healthy") : "--",
          "measured scan evidence", "") +
        mttrKpi(res.ok.inc) +
        "</div>";
      var mapHtml = ui.threatMapCard(res.ok.geo, auditSummaryHtml(map), "cc-map");
      var alerts = feed.slice(0, 8).map(function (row) {
        return '<li class="' + (row.decision === "block" ? "crit" : "") + '">' +
          ui.pill(row.decision || "unknown") + " " + ui.esc(row.tool_call || "call") +
          ' <span class="t">' + ui.esc(ui.fmtTime(row.created_at)) + "</span></li>";
      });
      var alertsCard = ui.card("Critical Alerts", alerts.length
        ? '<ul class="timeline">' + alerts.join("") + "</ul>"
        : ui.empty("No incidents stored", "Run a scan or gateway check to see data."), { span: "s4" });
      var defCard = sess ? defenseStatusCard(res.ok.def, res.ok.metrics) :
        ui.card("Autonomous Defense Status", ui.signinRequired("Defense status"), { span: "s4" });
      var trustRows = agents.slice(0, 10).map(function (a) {
        return { name: a.name || a.agent_id, sector: a.sector || "--", risk: a.risk, trust: a.trust };
      });
      var trustCard = ui.card("Agent Trust", ui.table([
        { label: "Agent", key: "name" },
        { label: "Sector", key: "sector" },
        { label: "Risk", key: "risk", num: true, render: function (v) { return v === null || v === undefined ? "--" : Number(v).toFixed(1); } },
        { label: "Trust", key: "trust", num: true, render: function (v) { return v === null || v === undefined ? "--" : String(Math.round(v)); } },
      ], trustRows, { empty: { title: "No agents yet", need: "Connect an app or run a Threat Lab audit." } }), { span: "s4" });
      var analytics = threatAnalyticsCard(res.ok.feed);
      var uptime = providerUptimeCard(res.ok.health, res.failed.health);
      body.innerHTML = failedNote(res.failed) + kpis +
        '<div class="grid">' + mapHtml + alertsCard + defCard + trustCard + analytics + uptime + "</div>";
      ui.worldMap("cc-map", (res.ok.geo && res.ok.geo.points) || []);
    }).catch(function (err) {
      body.innerHTML = ui.loadError(err.message);
    });
  };

  /* Parity migration 10: per-provider uptime from /api/provider-health.
     "Scan success" is measured only: 100*(scans-errors)/scans, N/A when
     the provider never ran. Status/health counts match the KPI row. */
  function providerUptimeCard(health, failed) {
    var rows = (health && health.providers) || [];
    var body;
    if (failed) {
      body = ui.loadError(failed.message);
    } else if (!rows.length) {
      body = ui.empty("No provider data yet", "Run a scan to record provider health.");
    } else {
      body = ui.table([
        { label: "Provider", key: "provider" },
        { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
        { label: "Scan success", key: "success", render: function (v) {
          return v === null ? "N/A" : v + "%";
        } },
        { label: "Scans", key: "scans", num: true },
        { label: "Errors", key: "errors", num: true },
        { label: "Latency", key: "latency_ms", render: function (v) {
          return v === null || v === undefined ? "N/A" : v + " ms";
        } },
        { label: "Last seen", key: "last_seen", render: function (v) {
          return v ? ui.fmtTime(v) : "never";
        } },
      ], rows.map(function (p) {
        var scans = Number(p.scans || 0);
        var errors = Number(p.errors || 0);
        return {
          provider: p.provider + (p.model && p.model !== "-" ? " · " + p.model : ""),
          status: p.status,
          success: scans > 0 ? Math.max(0, Math.round(((scans - errors) / scans) * 100)) : null,
          scans: scans,
          errors: errors,
          latency_ms: p.latency_ms,
          last_seen: p.last_seen,
        };
      }));
    }
    return ui.card("Provider Uptime Detail", body +
      '<p class="mono" style="color:var(--faint)">Status: latest scan clean = healthy, ' +
      "errors = down, never used = idle. Success % is measured scan evidence, never estimated.</p>",
      { span: "s12" });
  }

  function mttrKpi(incData) {
    if (!incData) {
      return ui.kpi("MTTR", "--", "N/A — sign in for incident data", "");
    }
    var samples = [];
    (incData.incidents || []).forEach(function (inc) {
      if (inc.status !== "closed") { return; }
      var closedAt = null;
      (inc.timeline || []).forEach(function (t) {
        if (t.status === "closed" && t.at) { closedAt = t.at; }
      });
      if (closedAt && inc.created_at) {
        var ms = Date.parse(closedAt) - Date.parse(inc.created_at);
        if (ms >= 0) { samples.push(ms); }
      }
    });
    if (!samples.length) {
      return ui.kpi("MTTR", "N/A", "No closed incidents with timestamps yet", "");
    }
    var meanHrs = samples.reduce(function (a, b) { return a + b; }, 0) / samples.length / 3600000;
    return ui.kpi("MTTR", meanHrs.toFixed(1) + "h", "mean over " + samples.length + " closed incident(s)", "");
  }

  /* Audit text lives in its own small card below the world map —
     it is Threat Lab audit data, never map data. */
  function auditSummaryHtml(map) {
    if (!map || map.empty) {
      return ui.empty("No audit yet",
        (map && map.message) || "Run a scan, gateway check, or Threat Lab audit to see data.");
    }
    var worst = map.worst_attack ? ("Worst: <strong>" + ui.esc(map.worst_attack.title || map.worst_attack.playbook_id) +
      "</strong> · loss " + ui.esc(map.worst_attack.loss_max)) : "No failed attack recorded.";
    var nodes = map.nodes || [];
    var compromised = nodes.filter(function (n) { return n.compromised; }).length;
    return '<p class="mono" style="color:var(--muted)">Audit ' + ui.esc(map.twin_id || "") +
      " · " + ui.esc(map.fail_count) + " fail / " + ui.esc(map.pass_count) + " pass / " +
      ui.esc(map.blocked_count) + " blocked · score " + ui.esc(map.score) + " (" + ui.esc(map.level) + ")</p>" +
      "<p>" + worst + "</p>" +
      '<p class="mono" style="color:var(--muted)">Attack graph: ' + ui.esc(compromised) +
      " compromised / " + ui.esc(nodes.length) + " nodes · " +
      ui.esc((map.edges || []).length) + " edges · full graph in Attack Path Explorer</p>";
  }

  function defenseStatusCard(def, metrics) {
    if (!def) { return ui.card("Autonomous Defense Status", ui.empty("No defense data", "Defense store is empty for this tenant."), { span: "s4" }); }
    var rows = [
      ["Events", def.events], ["Incidents", def.incidents],
      ["Approvals pending", def.approvals_pending], ["Actions", def.actions],
      ["Connectors", def.connectors],
      ["Verification rate", metrics && metrics.remediation_verification_rate !== null && metrics.remediation_verification_rate !== undefined
        ? (metrics.remediation_verification_rate * 100).toFixed(0) + "%" : "--"],
    ].map(function (r) {
      return "<tr><td>" + ui.esc(r[0]) + '</td><td class="num">' + ui.esc(r[1] === null || r[1] === undefined ? "--" : r[1]) + "</td></tr>";
    }).join("");
    return ui.card("Autonomous Defense Status", '<table class="tbl"><tbody>' + rows + "</tbody></table>", { span: "s4" });
  }

  function threatAnalyticsCard(feed) {
    var rows = (feed && feed.incidents) || [];
    if (!rows.length) {
      return ui.card("Threat Analytics", ui.empty("No analytics yet", "Gateway decisions will appear here once traffic flows."), { span: "s8" });
    }
    var byTool = {};
    rows.forEach(function (r) {
      var k = r.tool_call || "call";
      byTool[k] = (byTool[k] || 0) + 1;
    });
    var bars = Object.keys(byTool).sort(function (a, b) { return byTool[b] - byTool[a]; }).slice(0, 8).map(function (k) {
      return { label: k, value: byTool[k], tone: "" };
    });
    return ui.card("Threat Analytics", ui.barChart(bars, { aria: "decisions per tool call" }), { span: "s8" });
  }

  /* ---------------- 02 Security Posture ---------------- */
  Views["security-posture"] = function (view) {
    view.innerHTML = ui.viewHead("02", "Security Posture", "Control coverage and posture from stored evidence.", ui.badge("live", "LIVE")) +
      '<div id="sp-body">' + ui.loading("Loading posture data") + "</div>";
    var body = document.getElementById("sp-body");
    var calls = [
      { key: "comp", path: "/dashboard/compliance" },
      { key: "layers", path: "/dashboard/layers" },
      { key: "prov", path: "/dashboard/providers" },
      { key: "scans", path: "/scans" },
      { key: "logs", path: "/gateway/logs?limit=200" },
      { key: "tmap", path: "/api/threat-map" },
    ];
    if (api.hasSession()) { calls.push({ key: "findings", path: "/api/twin/findings" }); }
    api.getAll(calls).then(function (res) {
      var comp = res.ok.comp || {};
      var pcts = [comp.soc2_pct, comp.iso_pct, comp.gdpr_pct].filter(function (v) { return typeof v === "number"; });
      var posture = pcts.length ? (pcts.reduce(function (a, b) { return a + b; }, 0) / pcts.length) : null;
      var layerRows = ((res.ok.layers || {}).layers || []);
      var layers = layerRows.map(function (l) {
        return "<tr><td>" + ui.esc(l.name) + "</td><td>" + ui.pill(l.active ? "ready" : "down") + "</td></tr>";
      }).join("");
      var decisions = ((res.ok.logs || {}).decisions || []);
      var allow = decisions.filter(function (d) { return d.decision === "allow"; }).length;
      var block = decisions.filter(function (d) { return d.decision === "block"; }).length;
      var scans = ((res.ok.scans || {}).scans || []).slice(-10);
      var kpis = '<div class="kpi-grid">' +
        ui.kpi("Posture Score", posture === null ? "--" : posture.toFixed(1) + "%",
          comp.label || "mean of measured framework coverage", posture === null ? "" : (posture >= 70 ? "good" : "warn")) +
        ui.kpi("SOC 2", comp.soc2_pct === null || comp.soc2_pct === undefined ? "--" : comp.soc2_pct + "%", "source: " + (comp.source || "--"), "") +
        ui.kpi("ISO", comp.iso_pct === null || comp.iso_pct === undefined ? "--" : comp.iso_pct + "%", "source: " + (comp.source || "--"), "") +
        ui.kpi("GDPR", comp.gdpr_pct === null || comp.gdpr_pct === undefined ? "--" : comp.gdpr_pct + "%", "source: " + (comp.source || "--"), "") +
        "</div>";
      var trendBars = scans.map(function (s) {
        return { label: String(s.scan_id).slice(0, 14), value: Number(s.overall_risk).toFixed(1), tone: s.overall_risk >= 70 ? "bad" : s.overall_risk >= 40 ? "warn" : "good" };
      });
      var vuln = res.ok.findings ? vulnDistCard(res.ok.findings.findings || []) :
        ui.card("Vulnerability Distribution", ui.signinRequired("Twin findings"), { span: "s6" });
      body.innerHTML = failedNote(res.failed) + kpis + '<div class="grid">' +
        ui.card("Defense Layers", layerRows.length ? '<table class="tbl"><tbody>' + layers + "</tbody></table>"
          : ui.empty("No layer data", "The layers endpoint returned nothing."), { span: "s4" }) +
        ui.card("Control Effectiveness", decisions.length
          ? ui.barChart([{ label: "allow", value: allow, tone: "good" }, { label: "block", value: block, tone: "bad" }], { aria: "gateway decisions" })
          : ui.empty("No decisions yet", "Gateway checks will appear here."), { span: "s4" }) +
        ui.card("Historical Risk Comparison", trendBars.length ? ui.barChart(trendBars, { aria: "risk per scan" })
          : ui.empty("No scans yet", "Run a scan to start history."), { span: "s4" }) +
        vuln +
        ui.card("Misconfiguration Trends", ui.empty("No misconfiguration feed",
          "Needs: a config/compliance collector writing stored findings. Nothing is estimated."), { span: "s6" }) +
        monitorCard(res.ok.tmap, res.failed.tmap) +
        "</div>";
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  /* Parity migration 5: continuous monitoring from /api/threat-map.
     Classic's trend came from persistent browser-side history — that is
     deliberately NOT migrated. Only the stored last-audit values show:
     one row, current score, next weekly run. No invented history. */
  function monitorCard(tmap, failed) {
    var body;
    if (failed) {
      body = ui.loadError(failed.message);
    } else if (!tmap || tmap.empty) {
      body = ui.empty("No audit yet", "Run a Threat Lab audit to start monitoring.");
    } else {
      var fails = Number(tmap.fail_count || 0);
      var total = Number(tmap.total_playbooks || 0);
      var score = total > 0 ? Math.round(((total - fails) / total) * 1000) : 0;
      var last = tmap.last_audit_at ? String(tmap.last_audit_at).slice(0, 10) : null;
      var next = null;
      if (tmap.last_audit_at) {
        var d = new Date(tmap.last_audit_at);
        d.setDate(d.getDate() + 7);
        next = d.toISOString().slice(0, 10);
      }
      body = ui.table([
        { label: "Asset", key: "asset" },
        { label: "Check", key: "check" },
        { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
        { label: "Score", key: "score", num: true },
        { label: "Fails", key: "fails", num: true },
        { label: "Last Run", key: "last" },
        { label: "Next Run", key: "next" },
      ], [{
        asset: "last-audit",
        check: "weekly posture audit",
        status: fails > 0 ? "failing" : "passing",
        score: score,
        fails: fails,
        last: last || "--",
        next: next || "--",
      }]);
    }
    return ui.card("Continuous Monitoring", body +
      '<p class="mono" style="color:var(--faint)">Score = (passed/total)*1000 from the stored ' +
      "audit. No trend line: history lives only in repeated audits, not browser storage.</p>",
      { span: "s6" });
  }

  function vulnDistCard(findings) {
    if (!findings.length) {
      return ui.card("Vulnerability Distribution", ui.empty("No findings stored",
        "Run Attack Path Explorer analysis to generate findings for this tenant."), { span: "s6" });
    }
    var bySev = {};
    findings.forEach(function (f) {
      var k = (f.severity || "unknown").toLowerCase();
      bySev[k] = (bySev[k] || 0) + 1;
    });
    var bars = Object.keys(bySev).map(function (k) {
      return { label: k, value: bySev[k], tone: k === "critical" || k === "high" ? "bad" : k === "medium" ? "warn" : "good" };
    });
    return ui.card("Vulnerability Distribution", ui.barChart(bars, { aria: "findings by severity" }), { span: "s6" });
  }

  /* ---------------- 03 Live Activity Center ---------------- */
  var activityCache = [];
  Views["live-activity"] = function (view) {
    view.innerHTML = ui.viewHead("03", "Live Activity Center", "Newest-first timeline of gateway and audit events.", ui.badge("live", "LIVE")) +
      '<div class="filterbar" id="ac-filters"></div><div id="ac-body">' + ui.loading("Loading activity") + "</div>";
    var body = document.getElementById("ac-body");
    api.getAll([
      { key: "act", path: "/api/console/activity?limit=200" },
    ]).then(function (res) {
      if (!res.ok.act) {
        body.innerHTML = ui.loadError((res.failed.act && res.failed.act.message) || "activity unavailable");
        return;
      }
      activityCache = res.ok.act.events || [];
      renderActivity(body, "", "");
      document.getElementById("ac-filters").innerHTML =
        '<input type="search" id="ac-q" placeholder="Filter text..." aria-label="Filter text">' +
        '<select id="ac-sev" aria-label="Severity"><option value="">All severities</option>' +
        "<option>critical</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>" +
        '<button class="btn sm" type="button" id="ac-apply">Apply</button>';
      document.getElementById("ac-apply").addEventListener("click", function () {
        renderActivity(body, document.getElementById("ac-q").value, document.getElementById("ac-sev").value);
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function renderActivity(body, q, sev) {
    var needle = (q || "").toLowerCase();
    var rows = activityCache.filter(function (e) {
      if (sev && String(e.severity || "").toLowerCase() !== sev) { return false; }
      if (needle && (e.title + " " + e.source + " " + e.kind).toLowerCase().indexOf(needle) < 0) { return false; }
      return true;
    });
    var items = rows.slice(0, 60).map(function (e) {
      var cls = e.severity === "critical" || e.severity === "high" ? "crit" : e.severity === "medium" ? "warn" : "";
      return '<li class="' + cls + '">' + ui.pill(e.severity || "info") + " " + ui.esc(e.title) +
        ' <span class="t">' + ui.esc(e.source + " · " + ui.fmtTime(e.ts)) + "</span></li>";
    });
    var byHour = {};
    rows.forEach(function (e) {
      var h = String(e.ts || "").slice(0, 13);
      if (h) { byHour[h] = (byHour[h] || 0) + 1; }
    });
    var bars = Object.keys(byHour).sort().slice(-12).map(function (h) {
      return { label: h.slice(5), value: byHour[h], tone: "" };
    });
    body.innerHTML = '<div class="grid">' +
      ui.card("Activity Graph", bars.length ? ui.barChart(bars, { aria: "events per hour" }) : ui.empty("No activity", "Events will appear here."), { span: "s12" }) +
      ui.card("Event Timeline (" + rows.length + ")", items.length ? '<ul class="timeline">' + items.join("") + "</ul>"
        : ui.empty("No matching events", "Loosen the filters or generate traffic."), { span: "s12" }) +
      "</div>";
  }

  /* ---------------- 04 Risk Intelligence ---------------- */
  Views["risk-intelligence"] = function (view) {
    view.innerHTML = ui.viewHead("04", "Risk Intelligence", "Risk scores, trends, and exposure rankings.", ui.badge("live", "LIVE")) +
      '<div id="ri-body">' + ui.loading("Loading risk data") + "</div>";
    var body = document.getElementById("ri-body");
    api.getAll([{ key: "risk", path: "/api/console/risk" }]).then(function (res) {
      if (!res.ok.risk) {
        body.innerHTML = ui.loadError((res.failed.risk && res.failed.risk.message) || "risk unavailable");
        return;
      }
      var r = res.ok.risk;
      var m = r.matrix || {};
      function cell(h, v) {
        var n = (m[h] && m[h][v]) || 0;
        var tone = (h === "high" && v !== "low") || (v === "high" && h !== "low") ? "bad" : (h === "low" && v === "low") ? "good" : "warn";
        return '<td class="num"><span class="pill ' + (n ? (tone === "bad" ? "critical" : tone === "warn" ? "medium" : "low") : "neutral") + '">' + n + "</span></td>";
      }
      var matrix = '<table class="tbl"><thead><tr><th>Likelihood \\ Impact</th><th>Low</th><th>Medium</th><th>High</th></tr></thead><tbody>' +
        ["high", "medium", "low"].map(function (h) {
          return "<tr><td><strong>" + h + "</strong></td>" + cell(h, "low") + cell(h, "medium") + cell(h, "high") + "</tr>";
        }).join("") + "</tbody></table>";
      var trend = (r.per_scan || []).map(function (s) {
        return { label: String(s.scan_id).slice(0, 14), value: Number(s.overall_risk).toFixed(1), tone: s.overall_risk >= 70 ? "bad" : s.overall_risk >= 40 ? "warn" : "good" };
      });
      var expo = (r.exposure || []).map(function (e) {
        return { tool: e.tool_call, blocks: e.blocks, risk: e.avg_risk };
      });
      var bi = r.business_impact;
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("Enterprise Risk", r.avg_risk === null || r.avg_risk === undefined ? "--" : Number(r.avg_risk).toFixed(1), riskBand(r.avg_risk), ui.riskTone(r.avg_risk)) +
        ui.kpi("Scans Measured", ui.fmtInt(r.scan_count), "basis of this screen", "") +
        ui.kpi("Worst Attack Loss", bi ? String(bi.loss_max) : "--", bi ? ui.esc(bi.title || bi.playbook_id || "") : "no audit yet", bi ? "warn" : "") +
        "</div>" + '<div class="grid">' +
        ui.card("Likelihood vs Impact", matrix + '<p class="mono" style="color:var(--faint)">Cells count stored scans by risk band (likelihood) and worst-attack loss band (impact). Empty cells are real zeros.</p>', { span: "s6" }) +
        ui.card("Risk Trend", trend.length ? ui.barChart(trend, { aria: "risk per scan" }) : ui.empty("No scans yet", "Run a scan to start the trend."), { span: "s6" }) +
        ui.card("Exposure Rankings", ui.table([
          { label: "Tool call", key: "tool" },
          { label: "Blocks", key: "blocks", num: true },
          { label: "Avg risk", key: "risk", num: true, render: function (v) { return ui.fmt1(v); } },
        ], expo, { empty: { title: "No exposure signals", need: "Gateway blocks will rank tool calls here." } }), { span: "s6" }) +
        ui.card("Reduction Actions", bi && bi.explanation ? "<p>" + ui.esc(bi.explanation) + "</p>" +
          '<p><a href="#/red-team-reports">Open Red Team Reports</a> for fixes and re-test proof.</p>'
          : ui.empty("No actions yet", "Run a Threat Lab audit to generate fixes."), { span: "s6" }) +
        "</div>";
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };
})();
