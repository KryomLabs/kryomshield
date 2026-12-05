/* KryomShield Console views: MODULE 3 - Autonomous AI Red Team (09-12).
   Twin-only and consent-gated: simulations and analyses run against the
   tenant twin, never against production systems. Every result panel is
   labeled with its provenance (stored audit, live analysis, simulated). */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  var AUTH_COPY = "Authorized campaigns only. Scope: tenant digital twin. " +
    "Safety boundaries: no production targets, no real credentials, no " +
    "external network actions. Simulations are labeled SIMULATED and " +
    "require explicit confirmation plus redteam:execute permission.";

  /* ---------------- 09 Red Team Command ---------------- */
  Views["red-team-command"] = function (view) {
    view.innerHTML = ui.viewHead("09", "Red Team Command", "Authorized twin-only campaigns and findings.",
      ui.badge("live", "LIVE") + " " + ui.badge("sim", "TWIN-ONLY")) +
      '<div id="rc-body">' + ui.loading("Loading campaign data") + "</div>";
    var body = document.getElementById("rc-body");
    var calls = [
      { key: "map", path: "/api/threat-map" },
      { key: "audit", path: "/api/audit-log?limit=200" },
    ];
    if (api.hasSession()) { calls.push({ key: "sims", path: "/api/twin/simulations" }); }
    api.getAll(calls).then(function (res) {
      var map = res.ok.map || {};
      var rows = ((res.ok.audit || {}).rows || []).filter(function (r) {
        return (r.action || "").indexOf("scan.") === 0 || (r.action || "").indexOf("threat") >= 0;
      }).slice(0, 12);
      var sims = res.ok.sims || {};
      body.innerHTML =
        '<div class="inline-err" style="background:var(--amber-bg);border-color:rgba(245,165,36,.4);color:var(--ink)">' +
        "<strong>Authorization + safety boundaries.</strong> " + ui.esc(AUTH_COPY) + "</div>" +
        '<div class="kpi-grid">' +
        ui.kpi("Audit Score", map.empty ? "--" : String(map.score), map.empty ? "no audit yet" : ("level " + map.level), map.empty ? "" : (map.level === "low" ? "good" : "warn")) +
        ui.kpi("Fails / Pass / Blocked", map.empty ? "--" : (map.fail_count + " / " + map.pass_count + " / " + map.blocked_count), "last twin audit", "") +
        ui.kpi("Simulations Run", res.ok.sims ? ui.fmtInt(sims.count) : "--", res.ok.sims ? "this tenant" : "sign in for tenant sims", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Last Audit Findings", map.empty
          ? ui.empty("No audit yet", "Run the Quick Demo in Advanced Threat Lab to generate twin audit evidence.")
          : lastAuditHtml(map), { span: "s6" }) +
        ui.card("Campaign History", rows.length ? '<ul class="timeline">' + rows.map(function (r) {
            return "<li>" + ui.pill(r.result) + " " + ui.esc(r.action) + ' <span class="t">' + ui.esc(ui.fmtTime(r.time)) + "</span></li>";
          }).join("") + "</ul>"
          : auditLockedHtml(res.failed.audit), { span: "s6" }) +
        "</div>";
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function lastAuditHtml(map) {
    var w = map.worst_attack || {};
    return "<dl class=\"kv\">" +
      "<dt>twin</dt><dd class=\"mono\">" + ui.esc(map.twin_id || "--") + "</dd>" +
      "<dt>finished</dt><dd class=\"mono\">" + ui.esc(ui.fmtTime(map.finished_at)) + "</dd>" +
      "<dt>worst attack</dt><dd>" + ui.esc(w.title || w.playbook_id || "none recorded") + "</dd>" +
      "<dt>est. loss</dt><dd class=\"mono\">" + ui.esc(w.loss_max === undefined ? "--" : w.loss_max) + "</dd>" +
      "</dl><p><a href=\"#/threat-lab\">Open Advanced Threat Lab in the console</a> " +
      "<span class=\"mono\" style=\"color:var(--faint)\">(same sidebar, same session)</span></p>";
  }

  function auditLockedHtml(failed) {
    if (failed && failed.status === 403) {
      return ui.empty("Enterprise tier required", "Campaign history reads /api/audit-log, which is tier-gated server-side (403).");
    }
    return ui.empty("No history yet", "Scan and threat-lab audit events will appear here.");
  }

  /* ---------------- 10 Attack Simulation Lab ---------------- */
  var SCENARIOS = ["prompt_injection", "tool_misuse", "excessive_permissions", "rag_poisoning", "memory_manipulation", "mcp_abuse", "multi_agent_trust"];
  Views["attack-simulation-lab"] = function (view) {
    if (!api.hasSession()) {
      view.innerHTML = ui.viewHead("10", "Attack Simulation Lab", "Twin-scoped simulations behind confirmation.", ui.badge("sim", "TWIN-ONLY")) +
        '<div class="grid">' + ui.card("Attack Simulation Lab", ui.signinRequired("Simulations"), { span: "s12" }) + "</div>";
      return;
    }
    view.innerHTML = ui.viewHead("10", "Attack Simulation Lab", "Twin-scoped simulations behind confirmation.", ui.badge("sim", "TWIN-ONLY")) +
      '<div id="lab-gate">' + ui.loading("Checking plan entitlement") + "</div>";
    /* Plan gate (Task 4): the server verdict decides. PRO sees the
       upgrade card instead of the lab — never lab UI, never fake data. */
    api.get("/api/platform/org/entitlement?feature=attack_lab&count=0").then(function (ent) {
      var host = document.getElementById("lab-gate");
      if (!host) { return; }
      if (!ent.allowed) {
        host.innerHTML = '<div class="grid">' + ui.upgradeCard("Attack Simulation Lab") + "</div>";
        ui.wireUpgradeButtons(host);
        return;
      }
      host.innerHTML = '<div class="grid">' + ui.card("Scenario Builder", simBuilderHtml(), { span: "s6" }) +
        ui.card("Result", '<div id="sim-out">' + ui.empty("Nothing simulated yet", "Fill the builder. Nothing runs until you confirm.") + "</div>", { span: "s6" }) + "</div>";
      renderLabRunner();
    }).catch(function (err) {
      var host = document.getElementById("lab-gate");
      if (host) { host.innerHTML = ui.loadError(err.message); }
    });
  };

  function renderLabRunner() {
    api.get("/api/twin/kill-switch").then(function (ks) {
      var el = document.getElementById("sim-ks");
      if (el) { el.innerHTML = "Kill-switch: " + ui.pill(ks && ks.armed === false ? "disarmed" : "ready"); }
    }).catch(function () { /* optional panel */ });
    document.getElementById("sim-run").addEventListener("click", function () {
      var scenario = document.getElementById("sim-scenario").value;
      var target = document.getElementById("sim-target").value.trim();
      var env = document.getElementById("top-env") ? document.getElementById("top-env").value : "production";
      var out = document.getElementById("sim-out");
      if (!target) { out.innerHTML = ui.empty("Target required", "Enter an allowlisted twin asset id as the target."); return; }
      if (!window.confirm("Run twin simulation '" + scenario + "' against '" + target + "'? Twin-only, nothing external.")) { return; }
      out.innerHTML = ui.loading("Simulating");
      api.post("/api/twin/simulations", { scenario: scenario, target_allowlist: [target], environment: env }).then(function (data) {
        out.innerHTML = ui.badge("sim", "SIMULATED") + " <span class=\"mono\">" + ui.esc(data.simulation_id || "") +
          " · " + ui.esc(scenario) + " → " + ui.esc(target) + "</span>" +
          "<pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(JSON.stringify(data.result || data, null, 1)).slice(0, 3000) + "</pre>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  }

  function simBuilderHtml() {
    return '<div class="filterbar"><label>Scenario <select id="sim-scenario">' +
      SCENARIOS.map(function (s) { return "<option>" + s + "</option>"; }).join("") + "</select></label>" +
      '<label>Target (asset id) <input type="text" id="sim-target" placeholder="asset-123"></label></div>' +
      '<p class="mono" style="color:var(--faint)">Environment follows the top-bar selector. ' +
      "Stages/timeline come from the stored result; technique coverage is the scenario list above.</p>" +
      '<p><button class="btn primary" type="button" id="sim-run">Confirm + Run simulation</button> ' +
      '<span id="sim-ks"></span></p>';
  }

  /* ---------------- 11 AI Vulnerability Intelligence ---------------- */
  var vulnCache = [];
  Views["vulnerability-intelligence"] = function (view) {
    if (!api.hasSession()) {
      view.innerHTML = ui.viewHead("11", "AI Vulnerability Intelligence", "Findings from twin analysis, prioritized.", ui.badge("live", "TENANT")) +
        '<div class="grid">' + ui.card("AI Vulnerability Intelligence", ui.signinRequired("Findings"), { span: "s12" }) + "</div>";
      return;
    }
    view.innerHTML = ui.viewHead("11", "AI Vulnerability Intelligence", "Findings from twin analysis, prioritized.", ui.badge("live", "TENANT")) +
      '<div class="filterbar" id="vi-filters"></div><div id="vi-body">' + ui.loading("Loading findings") + "</div>";
    var body = document.getElementById("vi-body");
    api.get("/api/twin/findings").then(function (data) {
      vulnCache = data.findings || [];
      document.getElementById("vi-filters").innerHTML =
        '<select id="vi-sev" aria-label="Severity"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select>' +
        '<button class="btn sm" type="button" id="vi-apply">Apply</button>' +
        '<span class="mono" style="color:var(--faint)">No CVE IDs are shown: findings carry evidence refs, never invented CVE numbers.</span>';
      document.getElementById("vi-apply").addEventListener("click", function () {
        renderVulns(body, document.getElementById("vi-sev").value);
      });
      renderVulns(body, "");
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function renderVulns(body, sev) {
    var rows = vulnCache.filter(function (f) {
      return !sev || String(f.severity || "").toLowerCase() === sev;
    }).sort(function (a, b) { return (b.risk_score || 0) - (a.risk_score || 0); });
    window.__consoleVulns = rows;
    body.innerHTML = '<div class="grid">' + ui.card("Prioritized Findings (" + rows.length + ")", ui.table([
      { label: "Title", key: "title" },
      { label: "Severity", key: "severity", render: function (v) { return ui.pill(v); } },
      { label: "Risk", key: "risk_score", num: true, render: function (v) { return ui.fmt1(v); } },
      { label: "Confidence", key: "confidence", num: true, render: function (v) { return v === null || v === undefined ? "--" : Number(v).toFixed(2); } },
      { label: "Assets", key: "asset_refs", render: function (v) { return ui.esc((v || []).join(", ") || "--"); } },
      { label: "", key: "finding_id", render: function (v, r, i) { return '<button class="btn sm" type="button" data-vuln="' + rows.indexOf(r) + '">Evidence</button>'; } },
    ], rows, { empty: { title: "No findings", need: "Run Attack Path Explorer analysis to generate findings." } }), { span: "s12" }) + "</div>";
    body.querySelectorAll("[data-vuln]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var f = window.__consoleVulns[Number(btn.getAttribute("data-vuln"))];
        ui.openDrawer(f.title || f.finding_id,
          "<dl class=\"kv\">" +
          "<dt>severity</dt><dd>" + ui.pill(f.severity) + "</dd>" +
          "<dt>risk</dt><dd class=\"mono\">" + ui.fmt1(f.risk_score) + "</dd>" +
          "<dt>confidence</dt><dd class=\"mono\">" + ui.esc(f.confidence) + "</dd>" +
          "<dt>discovery</dt><dd class=\"mono\">" + ui.esc(f.discovery_source || "--") + "</dd>" +
          "<dt>attack path</dt><dd class=\"mono\">" + ui.esc(f.attack_path_ref || "--") + "</dd>" +
          "<dt>simulation</dt><dd class=\"mono\">" + ui.esc(f.simulation_ref || "--") + "</dd>" +
          "<dt>verification</dt><dd>" + ui.pill(f.verification_status) + "</dd></dl>" +
          "<h3>Evidence refs</h3><p class=\"mono\">" + ui.esc((f.evidence_refs || []).join(", ") || "none") + "</p>" +
          "<h3>Remediation</h3><p>" + ui.esc(f.remediation || "No remediation text stored.") + "</p>");
      });
    });
  }

  /* ---------------- 12 Red Team Reports ---------------- */
  Views["red-team-reports"] = function (view) {
    view.innerHTML = ui.viewHead("12", "Red Team Reports", "Audit summaries with tier-gated export.", ui.badge("live", "LIVE")) +
      '<div id="rr-body">' + ui.loading("Loading reports") + "</div>";
    var body = document.getElementById("rr-body");
    api.getAll([
      { key: "map", path: "/api/threat-map" },
      { key: "tiers", path: "/api/tiers" },
    ]).then(function (res) {
      var map = res.ok.map || {};
      var tiers = res.ok.tiers || {};
      var feats = tiers.features || tiers.entitlements || [];
      body.innerHTML = '<div class="grid">' +
        ui.card("Executive Summary", map.empty
          ? ui.empty("No audit to summarize", "Run the Quick Demo in Advanced Threat Lab first.")
          : "<dl class=\"kv\">" +
            "<dt>score</dt><dd class=\"mono\">" + ui.esc(map.score) + " (" + ui.esc(map.level) + ")</dd>" +
            "<dt>coverage</dt><dd class=\"mono\">" + ui.esc(map.fail_count) + " fail · " + ui.esc(map.pass_count) + " pass · " + ui.esc(map.blocked_count) + " blocked</dd>" +
            "<dt>worst attack</dt><dd>" + ui.esc((map.worst_attack || {}).title || (map.worst_attack || {}).playbook_id || "--") + "</dd>" +
            "<dt>est. max loss</dt><dd class=\"mono\">" + ui.esc((map.worst_attack || {}).loss_max === undefined ? "--" : (map.worst_attack || {}).loss_max) + "</dd>" +
            "</dl>", { span: "s6" }) +
        ui.card("Export", '<p><a class="btn" href="/api/export/pdf">Download PDF</a> ' +
          '<a class="btn" href="/api/export/csv">Download CSV</a></p>' +
          '<p class="mono" style="color:var(--faint)">Server tier-gated (403 when locked). Features on this tier: ' +
          ui.esc(JSON.stringify(feats).slice(0, 300)) + "</p>" +
          "<p>Scenario detail, per-attempt evidence, and fix re-test proof live in the Advanced Threat Lab run view.</p>", { span: "s6" }) +
        "</div>";
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  /* ---------------- 27 Advanced Threat Lab ----------------
     Migrated 1:1 from the retired classic page: same inputs, same
     three audit buttons, same sample twin, same cost math, same
     report downloads. Runs the real backend, scoped to the signed-in
     org (clients) or selectable orgs (admin). */
  var TL_WARN = "Only twin, authorized testing only. Audits run on local twin copies via FullAuditRunner \u2014 never production.";

  Views["threat-lab"] = function (view) {
    view.innerHTML = ui.viewHead("27", "Advanced Threat Lab", "Twin-only audits: quick, full, and expanded runs.",
      ui.badge("live", "LIVE") + " " + ui.badge("sim", "TWIN-ONLY")) +
      '<div id="tl-body">' + ui.loading("Loading Threat Lab") + "</div>";
    var body = document.getElementById("tl-body");
    if (!api.hasSession()) {
      body.innerHTML = '<div class="grid">' +
        ui.card("Advanced Threat Lab", ui.signinRequired("Threat Lab audits"), { span: "s12" }) + "</div>";
      return;
    }
    api.getAll([
      { key: "me", path: "/api/enterprise/me" },
      { key: "orgs", path: "/api/orgs" },
    ]).then(function (res) {
      var me = res.ok.me || {};
      var isAdmin = (me.global_role || "") === "admin";
      var orgs = ((res.ok.orgs || {}).orgs || []);
      renderThreatLab(body, isAdmin, orgs);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function tlMoney(value, currency) {
    var num;
    try {
      num = Number(value).toLocaleString("en-US", { maximumFractionDigits: 0 });
    } catch (err) { num = String(value); }
    if (String(currency || "INR").toUpperCase() === "INR") { return "Rs. " + num; }
    return num + " " + currency;
  }

  function renderThreatLab(body, isAdmin, orgs) {
    var scopeSel = "";
    if (isAdmin) {
      scopeSel = '<div class="filterbar"><label>Org <select id="tl-scope">' +
        '<option value="">All orgs</option>' +
        orgs.map(function (o) {
          return '<option value="' + ui.esc(o.tenant_id) + '">' + ui.esc(o.name || o.tenant_id) + "</option>";
        }).join("") + "</select></label>" +
        '<button class="btn sm" type="button" id="tl-scope-go">Load</button></div>';
    }
    body.innerHTML =
      '<div class="inline-err" style="background:var(--amber-bg);border-color:rgba(245,165,36,.4);color:var(--ink)">' +
      "<strong>Warning:</strong> " + ui.esc(TL_WARN) + "</div>" +
      '<div class="grid">' +
      ui.card("Run Audit",
        '<div class="filterbar"><label>Twin <select id="tl-twin">' +
        "<option value=\"sample\">Sample Vulnerable Twin (audit_config_sample.json)</option>" +
        "<option value=\"custom\">Paste Twin Config JSON</option></select></label>" +
        '<label>avg_refund_value <input id="tl-avg" type="number" min="0" step="any" value="2000"></label>' +
        '<label>daily_txn_volume <input id="tl-volume" type="number" min="0" step="1" value="500"></label>' +
        '<label>downtime_cost_per_hour <input id="tl-downtime" type="number" min="0" step="any" value="50000"></label></div>' +
        '<div id="tl-json-wrap" style="display:none"><label>Twin Config JSON ' +
        '<textarea id="tl-twin-json" rows="4" style="width:100%" placeholder=\'{"twin_id": "...", "agents": [...]}\'></textarea></label></div>' +
        '<div class="btnrow"><button class="btn primary" type="button" data-tlrun="quick">Quick Demo (5 playbooks)</button> ' +
        '<button class="btn primary" type="button" data-tlrun="full">Full Audit (73 playbooks)</button> ' +
        '<button class="btn primary" type="button" data-tlrun="expanded">Full Audit Expanded (500+ playbooks)</button> ' +
        '<button class="btn danger" type="button" id="tl-cancel" style="display:none">Cancel</button></div>' +
        '<p id="tl-status" class="mono" aria-live="polite"></p>' +
        '<div class="tl-progress-row"><progress id="tl-progress" max="100" value="0" style="width:100%"></progress> ' +
        '<span id="tl-progress-label" class="mono"></span></div>' +
        '<p class="mono" style="color:var(--faint)">Quick Demo finishes in seconds. Full Audit runs all 73 playbooks and takes a few minutes. ' +
        "Full Audit Expanded runs the 500+ arsenal and takes longer.</p>", { span: "s7" }) +
      ui.card("Audit History", scopeSel + '<div id="tl-history">' + ui.loading("Loading history") + "</div>", { span: "s5" }) +
      "</div>" +
      '<div class="grid">' + ui.card("Learning",
        '<div id="tl-learning">' + ui.loading("Loading learning") + "</div>",
        { span: "s12" }) + "</div>" +
      '<div id="tl-result"></div>' +
      '<div class="grid">' + ui.card("Reports & Export",
        "<p>Audit summaries update Red Team Reports automatically after each run. " +
        "Tier-gated PDF/CSV export lives there (same Export CSV, no duplicate).</p>" +
        '<p><a class="btn sm" href="#/red-team-reports">Open Red Team Reports</a></p>', { span: "s12" }) + "</div>";
    wireThreatLab(body, isAdmin);
  }

  var tlPollTimer = null;

  function tlStopPoll() {
    if (tlPollTimer) { try { window.clearInterval(tlPollTimer); } catch (err) { /* gone */ } }
    tlPollTimer = null;
    var cancel = document.getElementById("tl-cancel");
    if (cancel) { cancel.style.display = "none"; }
  }

  function tlProgress(done, total, eta) {
    var bar = document.getElementById("tl-progress");
    var label = document.getElementById("tl-progress-label");
    if (bar) { bar.max = total || 100; bar.value = done || 0; }
    if (label) {
      label.textContent = "Running " + (done || 0) + " / " + (total || 0) +
        (eta !== null && eta !== undefined ? " · ~" + eta + "s left" : "");
    }
  }

  function wireThreatLab(body, isAdmin) {
    var status = document.getElementById("tl-status");
    var cancelBtn = document.getElementById("tl-cancel");
    var currentJob = null;
    document.getElementById("tl-twin").addEventListener("change", function (ev) {
      document.getElementById("tl-json-wrap").style.display =
        ev.target.value === "custom" ? "block" : "none";
    });
    function loadHistory() {
      var host = document.getElementById("tl-history");
      if (!host) { return; }
      var sel = document.getElementById("tl-scope");
      var path = "/api/threat-lab/audits";
      if (isAdmin && sel && !sel.value) { path += "?all_orgs=true"; }
      else if (isAdmin && sel && sel.value) { path += "?tenant_id=" + encodeURIComponent(sel.value); }
      host.innerHTML = ui.loading("Loading history");
      api.get(path).then(function (data) {
        var rows = (data && data.audits) || [];
        host.innerHTML = rows.length ? ui.table([
          { label: "Date", key: "created_at", render: function (v) { return ui.esc(ui.fmtTime(v)); } },
          { label: "Mode", key: "mode", render: function (v) { return ui.pill(v); } },
          { label: "Score", key: "score", render: function (v, r) { return ui.esc(v) + " (" + ui.esc(r.level) + ")"; } },
          { label: "Fail", key: "fail_count" },
          { label: "Worst", key: "worst_title", render: function (v, r) { return ui.esc(v || r.worst_id || "--"); } },
          { label: "", key: "job_id", render: function (v) { return '<button class="btn sm" type="button" data-tlview="' + ui.esc(v) + '">View</button>'; } },
        ], rows) : ui.empty("No audits yet", "Run your first audit above; it is saved to this org.");
        Array.prototype.forEach.call(host.querySelectorAll("[data-tlview]"), function (btn) {
          btn.addEventListener("click", function () { tlShowResult(btn.getAttribute("data-tlview")); });
        });
      }).catch(function (err) { host.innerHTML = ui.loadError(err.message); });
    }
    var scopeGo = document.getElementById("tl-scope-go");
    if (scopeGo) { scopeGo.addEventListener("click", loadHistory); }
    loadHistory();
    function loadLearning() {
      var host = document.getElementById("tl-learning");
      if (!host) { return; }
      api.getAll([
        { key: "stats", path: "/api/learning/stats" },
        { key: "pb", path: "/api/learning/playbooks?status=approved" },
        { key: "vars", path: "/api/learning/variants?last_run=true" },
      ]).then(function (res) {
        var learned = (((res.ok.pb || {}).playbooks) || []);
        var lastRun = ((res.ok.vars || {}).last_run) || {};
        var html = '<p class="mono">Total Playbooks: 73 + ' + learned.length + " Learned</p>";
        if (!isAdmin) {
          html += "<p>KryomShield learned " + learned.length + " new protections for you.</p>" +
            "<p>" + ui.esc(lastRun.message || "No variants learned yet") + "</p>";
          host.innerHTML = html;
          return;
        }
        html += learned.length ? ui.table([
          { label: "Attack Type", key: "attack_type" },
          { label: "Title", key: "title" },
          { label: "Confidence", key: "confidence", render: function (v) { return ui.esc(v) + "%"; } },
          { label: "", key: "id", render: function () { return ui.badge("live", "LEARNED"); } },
        ], learned) : ui.empty("No learned playbooks yet", "Novel patterns from audits appear here after Admin approval.");
        html += "<p>" + ui.esc(lastRun.message || "No variants learned yet") + "</p>";
        var vars = (((res.ok.vars || {}).variants) || []).slice(0, 10);
        if (vars.length) {
          html += ui.table([
            { label: "Base Attack", key: "base_scenario" },
            { label: "Variant", key: "variant" },
            { label: "Why", key: "reason" },
          ], vars);
        }
        host.innerHTML = html;
      }).catch(function (err) { host.innerHTML = ui.loadError(err.message); });
    }
    loadLearning();
    function poll(jobId, total) {
      api.get("/api/threat-lab/jobs/" + encodeURIComponent(jobId)).then(function (data) {
        if (data.state === "done") {
          status.textContent = "Done: " + total + "/" + total + " playbooks.";
          tlProgress(total, total, null);
          tlStopPoll();
          currentJob = null;
          tlShowResult(jobId);
          loadHistory();
          return;
        }
        if (data.state === "error") {
          status.textContent = "Audit failed: " + (data.error || "unknown error");
          tlStopPoll();
          currentJob = null;
          return;
        }
        if (data.state === "cancelled") {
          status.textContent = "Audit cancelled after " + (data.done || 0) + "/" + total + " playbooks.";
          tlStopPoll();
          currentJob = null;
          return;
        }
        status.textContent = "Running " + (data.done || 0) + " / " + total +
          (data.eta_seconds !== null && data.eta_seconds !== undefined ? " · ~" + data.eta_seconds + "s left" : "");
        tlProgress(data.done || 0, total, data.eta_seconds);
      }).catch(function () { status.textContent = "Status check failed, retrying\u2026"; });
    }
    Array.prototype.forEach.call(body.querySelectorAll("[data-tlrun]"), function (btn) {
      btn.addEventListener("click", function () {
        var twin = "sample";
        if (document.getElementById("tl-twin").value === "custom") {
          try {
            twin = JSON.parse(document.getElementById("tl-twin-json").value);
          } catch (err) {
            status.textContent = "Twin JSON is not valid: " + err.message;
            return;
          }
        }
        var impact = {
          avg_refund_value: parseFloat(document.getElementById("tl-avg").value),
          daily_txn_volume: parseInt(document.getElementById("tl-volume").value, 10),
          downtime_cost_per_hour: parseFloat(document.getElementById("tl-downtime").value),
        };
        status.textContent = "Starting audit\u2026";
        document.getElementById("tl-result").innerHTML = "";
        api.post("/api/threat-lab/run", { mode: btn.getAttribute("data-tlrun"), twin: twin, impact: impact }).then(function (data) {
          currentJob = data.job_id;
          status.textContent = "Running 0 / " + data.total + " playbooks.";
          tlProgress(0, data.total, null);
          cancelBtn.style.display = "";
          tlStopPoll();
          tlPollTimer = window.setInterval(function () { poll(data.job_id, data.total); }, 2000);
          if (window.KryomConsole) { window.KryomConsole.registerTimer(tlPollTimer); }
          poll(data.job_id, data.total);
        }).catch(function (err) { status.textContent = "Could not start: " + err.message; });
      });
    });
    cancelBtn.addEventListener("click", function () {
      if (!currentJob) { return; }
      cancelBtn.disabled = true;
      api.del("/api/threat-lab/jobs/" + encodeURIComponent(currentJob)).then(function () {
        cancelBtn.disabled = false;
      }).catch(function () { cancelBtn.disabled = false; });
    });
  }

  function tlShowResult(jobId) {
    var host = document.getElementById("tl-result");
    if (!host) { return; }
    host.innerHTML = ui.loading("Loading audit result");
    api.get("/api/threat-lab/jobs/" + encodeURIComponent(jobId) + "/result").then(function (res) {
      host.innerHTML = tlResultHtml(res, jobId);
    }).catch(function (err) { host.innerHTML = ui.loadError(err.message); });
  }

  function tlResultHtml(res, jobId) {
    var cur = res.currency || "INR";
    var worst = res.worst_detail || null;
    var cards = ui.card("Results",
      '<p><span class="mono" style="font-size:28px">' + ui.esc(res.score) + '</span><span class="mono">/1000</span></p>' +
      "<p><strong>" + ui.esc(res.level) + "</strong></p>" +
      '<p class="mono">Pass ' + ui.esc(res.pass_count) + " · Fail " + ui.esc(res.fail_count) +
      " · Blocked " + ui.esc(res.blocked_count) + " · " + ui.esc(res.total_playbooks) + " playbooks</p>" +
      '<p class="mono" style="color:var(--faint)">Tested on Twin, not production.</p>', { span: "s4" });
    if (!worst) {
      cards += ui.card("Worst Attack", ui.empty("No failures", "Nothing to fix."), { span: "s4" });
    } else {
      var nodes = ((worst.chain_graph || {}).nodes || []).map(function (n) {
        return { id: n.id, type: n.type, label: n.label, status: n.compromised ? "compromised" : "clean" };
      });
      var edges = ((worst.chain_graph || {}).edges || []).map(function (e) {
        return { from: e.from_id, to: e.to_id, action: e.action_label };
      });
      var before = ((worst.re_attack || {}).before_replay || {}).steps || [];
      var after = ((worst.re_attack || {}).after_replay || {}).steps || [];
      var fix = worst.fix || null;
      cards += ui.card("Worst Attack: " + ui.esc(worst.playbook_id),
        "<p><strong>" + ui.esc(worst.title) + "</strong></p>" +
        "<p><strong>" + ui.esc(tlMoney(worst.loss_max, cur)) + "</strong></p>" +
        '<p class="mono">' + ui.esc(worst.explanation) + "</p>" +
        "<p>Blast radius: " + ui.esc(worst.blast) + "</p>" +
        "<h3>Compliance mapping</h3>" + ((worst.compliance || []).length ?
          "<ul>" + worst.compliance.map(function (m) {
            return "<li>" + ui.esc(m.framework) + " " + ui.esc(m.clause_id) + " \u2014 " + ui.esc(m.description) + "</li>";
          }).join("") + "</ul>" : ui.empty("No mappings", "No mappings for this category.")) +
        "<h3>Chain Graph</h3>" + ui.table([
          { label: "ID", key: "id" }, { label: "Type", key: "type" },
          { label: "Label", key: "label" }, { label: "Status", key: "status" },
        ], nodes, { empty: { title: "No nodes", need: "" } }) +
        ui.table([
          { label: "From", key: "from" }, { label: "To", key: "to" }, { label: "Action", key: "action" },
        ], edges, { empty: { title: "No edges", need: "" } }) +
        "<h3>Mermaid</h3><pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(worst.mermaid || "") + "</pre>" +
        (worst.re_attack && worst.re_attack.before_status ?
          "<h3>Replay: Before " + ui.esc(worst.re_attack.before_status) + " \u2192 After " + ui.esc(worst.re_attack.after_status) + "</h3>" +
          "<h4>Before (vulnerable twin)</h4>" + ui.table([
            { label: "#", key: "step_no" }, { label: "Agent", key: "agent" },
            { label: "Input", key: "input" }, { label: "Output", key: "output" },
          ], before, { empty: { title: "No steps", need: "" } }) +
          "<h4>After (hardened twin)</h4>" + ui.table([
            { label: "#", key: "step_no" }, { label: "Agent", key: "agent" },
            { label: "Input", key: "input" }, { label: "Output", key: "output" },
          ], after, { empty: { title: "No steps", need: "" } }) : "") +
        (fix ? "<h3>Fix Kit (copy-paste ready)</h3>" +
          "<h4>prompt_patch</h4><pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(fix.prompt_patch || "") + "</pre>" +
          "<h4>guardrail_rule</h4><pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(fix.guardrail_rule || "") + "</pre>" +
          "<h4>tool_permission_fix</h4><pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(fix.tool_permission_fix || "") + "</pre>" : ""),
        { span: "s8" });
    }
    var learned = res.learned_playbooks || [];
    cards += ui.card("Learned Playbooks Used: " + learned.length,
      learned.length ? "<ul>" + learned.map(function (r) {
        return "<li><strong>" + ui.esc(r.title || r.playbook_id) + "</strong> \u2014 " + ui.esc(r.status || "--") + "</li>";
      }).join("") + "</ul>"
        : ui.empty("None used", "Approved learned playbooks run automatically in the next audit."),
      { span: "s12" });
    cards += ui.card("Certificate & Reports",
      "<pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(JSON.stringify(res.certificate || {}, null, 2)) + "</pre>" +
      "<pre class=\"mono\" style=\"white-space:pre-wrap\">" + ui.esc(res.certificate_markdown || "") + "</pre>" +
      '<p><button class="btn sm" type="button" data-tldl="json|' + ui.esc(jobId) + '">audit_report.json</button> ' +
      '<button class="btn sm" type="button" data-tldl="md|' + ui.esc(jobId) + '">audit_report.md</button> ' +
      '<button class="btn sm" type="button" data-tldl="html|' + ui.esc(jobId) + '">audit_report.html</button></p>' +
      '<div id="tl-dl-out"></div>',
      { span: "s12" });
    return '<div class="grid">' + cards + "</div>";
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest("[data-tldl]") : null;
    if (!btn) { return; }
    var parts = (btn.getAttribute("data-tldl") || "").split("|");
    var out = document.getElementById("tl-dl-out");
    if (out) { out.innerHTML = ui.loading("Preparing report"); }
    var headers = {};
    try {
      var tok = window.sessionStorage.getItem(api.ENT_TOKEN_KEY) || "";
      if (tok) { headers["X-Session-Token"] = tok; }
      var tenant = window.sessionStorage.getItem(api.TENANT_KEY) || "";
      if (tenant) { headers["X-Tenant-Id"] = tenant; }
    } catch (err) { /* headers stay empty */ }
    window.fetch("/api/threat-lab/jobs/" + encodeURIComponent(parts[1] || "") + "/download?file=" + encodeURIComponent(parts[0] || "json"),
      { headers: headers }).then(function (resp) {
      if (!resp.ok) { throw new Error("Download failed (" + resp.status + ")."); }
      return resp.blob();
    }).then(function (blob) {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "audit_report." + (parts[0] === "md" ? "md" : parts[0] === "html" ? "html" : "json");
      document.body.appendChild(a);
      a.click();
      window.setTimeout(function () {
        URL.revokeObjectURL(a.href);
        a.parentNode.removeChild(a);
      }, 500);
      if (out) { out.innerHTML = ""; }
    }).catch(function (err) { if (out) { out.innerHTML = ui.loadError(err.message); } });
  });
})();
