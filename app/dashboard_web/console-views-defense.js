/* KryomShield Console views: MODULE 4 - Autonomous Defense (13-16).
   Tenant-scoped behind enterprise session auth. High-impact remediation
   needs an approval record plus separation of duties (approver must
   differ from requester); the UI enforces confirmation dialogs and
   surfaces backend 4xx decisions verbatim instead of guessing. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  function gate(view, num, name, blurb) {
    view.innerHTML = ui.viewHead(num, name, blurb, ui.badge("live", "TENANT")) +
      '<div class="grid">' + ui.card(name, ui.signinRequired(name), { span: "s12" }) + "</div>";
  }

  function reload() {
    var fn = window.KryomConsole && window.KryomConsole.rerender;
    if (fn) { fn(); }
  }

  /* ---------------- 13 Defense Command ---------------- */
  Views["defense-command"] = function (view) {
    if (!api.hasSession()) { gate(view, "13", "Defense Command", "Defense operations, policies, and effectiveness."); return; }
    view.innerHTML = ui.viewHead("13", "Defense Command", "Defense operations, policies, and effectiveness.", ui.badge("live", "TENANT")) +
      '<div id="dc-body">' + ui.loading("Loading defense ops") + "</div>";
    var body = document.getElementById("dc-body");
    api.getAll([
      { key: "ov", path: "/api/defense/overview" },
      { key: "metrics", path: "/api/defense/metrics" },
      { key: "con", path: "/api/defense/connectors" },
      { key: "audit", path: "/api/defense/audit?limit=15" },
      { key: "health", path: "/api/provider-health" },
      { key: "layers", path: "/dashboard/layers" },
    ]).then(function (res) {
      if (!res.ok.ov) { body.innerHTML = ui.loadError("Defense overview unavailable."); return; }
      var ov = res.ok.ov;
      var m = res.ok.metrics || {};
      var cons = (res.ok.con && res.ok.con.connectors) || [];
      var entries = (res.ok.audit && res.ok.audit.audit) || [];
      var verifyRate = (m.remediation_verification_rate === null || m.remediation_verification_rate === undefined)
        ? "--" : (m.remediation_verification_rate * 100).toFixed(0) + "%";
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("Threats Detected", ui.fmtInt(m.detections_total), "stored detections", "") +
        ui.kpi("High Severity", ui.fmtInt(m.high_severity_total), "stored detections", (m.high_severity_total || 0) > 0 ? "warn" : "good") +
        ui.kpi("Open Incidents", ui.fmtInt(m.incidents_open), "not closed", (m.incidents_open || 0) > 0 ? "warn" : "good") +
        ui.kpi("Pending Approvals", ui.fmtInt(m.approvals_pending), "awaiting a second human", (m.approvals_pending || 0) > 0 ? "warn" : "") +
        ui.kpi("Verify Rate", verifyRate, "remediation verified", "") +
        ui.kpi("Policies", ui.fmtInt((ov.policies && ov.policies.length) || 0), "versions in force", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Protection Policies", (ov.policies || []).length ? ui.table([
          { label: "Version", key: "version" }, { label: "Rules", key: "rule_count", num: true },
        ], ov.policies) : ui.empty("No policies stored", "Save a policy on screen 16 first."), { span: "s4" }) +
        ui.card("Connectors", cons.length ? ui.table([
          { label: "Connector", key: "kind" }, { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "Detail", key: "detail" },
        ], cons) : ui.empty("No connectors", "Register connectors via the defense API."), { span: "s4" }) +
        ui.card("Enforcement Activity", entries.length ? '<ul class="timeline">' + entries.slice(0, 12).map(function (e) {
            return "<li>" + ui.esc(e.type || "event") + ' <span class="t">' + ui.esc(ui.fmtTime(e.at)) + "</span></li>";
          }).join("") + "</ul>" : ui.empty("No activity yet", "Approvals, executions, and verifies land here."), { span: "s4" }) +
        ui.card("Auto-Response Policy Check", policyCheckHtml(), { span: "s12" }) +
        gatewayHealthCard(res.ok.health, res.failed.health) +
        layersCard(res.ok.layers, res.failed.layers) +
        ui.card("Runtime Live Sandbox", runtimeSandboxHtml(),
          { span: "s12", headRight: ui.badge("sim", "SIMULATED TWIN") }) +
        "</div>";
      wireRuntimeSandbox();
      document.getElementById("pc-run").addEventListener("click", function () {
        var out = document.getElementById("pc-out");
        out.innerHTML = ui.loading("Evaluating");
        api.post("/api/defense/policy/evaluate", {
          event: { kind: "policy_violation", severity: document.getElementById("pc-sev").value },
          current_risk: Number(document.getElementById("pc-risk").value) || 0,
        }).then(function (d) {
          out.innerHTML = "<dl class=\"kv\"><dt>decision</dt><dd>" + ui.pill(d.decision) + "</dd>" +
            "<dt>explanation</dt><dd>" + ui.esc(d.explanation || "") + "</dd></dl>";
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  /* Parity migration 4: provider gateway health. Green = healthy,
     Red = down, N/A = idle/never used. Straight from measured evidence. */
  function gatewayHealthCard(health, failed) {
    var rows = (health && health.providers) || [];
    var body;
    if (failed) {
      body = ui.loadError(failed.message);
    } else if (!rows.length) {
      body = ui.empty("No provider data yet", "Run a scan to record provider health.");
    } else {
      body = ui.table([
        { label: "Provider", key: "provider" },
        { label: "Gateway", key: "status", render: function (v) { return ui.pill(v); } },
        { label: "Latency", key: "latency_ms", render: function (v) {
          return v === null || v === undefined ? "N/A" : v + " ms";
        } },
        { label: "Last seen", key: "last_seen", render: function (v) {
          return v ? ui.fmtTime(v) : "N/A";
        } },
      ], rows.map(function (p) { return p; }));
    }
    return ui.card("Provider Gateway Health", body, { span: "s6" });
  }

  /* Parity migration 9: 7-layer defense viz. Layers and active flags
     come from /dashboard/layers; nothing is hardcoded. */
  function layersCard(layers, failed) {
    var rows = (layers && layers.layers) || [];
    var body;
    if (failed) {
      body = ui.loadError(failed.message);
    } else if (!rows.length) {
      body = ui.empty("No layer data", "The layers endpoint returned nothing.");
    } else {
      body = '<ol class="layer-stack">' + rows.map(function (l, i) {
        return '<li class="' + (l.active ? "on" : "off") + '"><span class="layer-num">' + (i + 1) +
          "</span> " + ui.esc(l.name) + " " + ui.pill(l.active ? "active" : "inactive") + "</li>";
      }).join("") + "</ol>";
    }
    return ui.card("7-Layer Defense (" + rows.length + ")", body +
      '<p class="mono" style="color:var(--faint)">Active = module imports now. ' +
      "Order follows the backend layer registry.</p>", { span: "s6" });
  }

  /* Parity migration 2: runtime live sandbox. Call Tool, Kill-switch
     toggle (live state from stats), Reset, Board Report — all wired to
     /api/runtime/*. Twin-only simulation, consent-gated server-side. */
  function runtimeSandboxHtml() {
    return '<div class="filterbar"><label>Twin id <input type="text" id="rt-twin" value="console-sandbox"></label>' +
      '<label><input type="checkbox" id="rt-consent"> Twin consent</label>' +
      "<span>Kill-switch: <strong id=\"rt-kill-state\">unknown</strong></span>" +
      '<button class="btn sm" type="button" id="rt-refresh">Refresh state</button></div>' +
      '<div class="filterbar"><label>Tool <input type="text" id="rt-tool" value="read_file" size="14"></label>' +
      '<label>Args (JSON) <input type="text" id="rt-args" value="{}" size="24"></label>' +
      '<label>Source <input type="text" id="rt-source" value="USER" size="8"></label>' +
      '<button class="btn primary" type="button" id="rt-call">Call Tool</button>' +
      '<button class="btn danger" type="button" id="rt-kill">Engage Kill-Switch</button>' +
      '<button class="btn" type="button" id="rt-reset">Reset</button>' +
      '<button class="btn" type="button" id="rt-board">Board Report</button></div>' +
      '<div id="rt-status" class="mono"></div><div id="rt-calls"></div><div id="rt-board-out"></div>';
  }

  function rtTwin() {
    var el = document.getElementById("rt-twin");
    return el ? el.value.trim() : "";
  }

  function rtConsent() {
    var el = document.getElementById("rt-consent");
    return el ? el.checked : false;
  }

  function rtStatus(msg) {
    var el = document.getElementById("rt-status");
    if (el) { el.textContent = msg || ""; }
  }

  function rtRefreshMeta() {
    var twin = rtTwin();
    if (!twin) { return; }
    api.get("/api/runtime/stats/" + encodeURIComponent(twin)).then(function (st) {
      var el = document.getElementById("rt-kill-state");
      if (el) { el.textContent = st.kill_switch_active ? "KILLED" : "ACTIVE"; }
    }).catch(function () { /* twin unknown until first consented call */ });
  }

  function wireRuntimeSandbox() {
    rtRefreshMeta();
    document.getElementById("rt-refresh").addEventListener("click", rtRefreshMeta);
    document.getElementById("rt-call").addEventListener("click", function () {
      var twin = rtTwin();
      var args;
      try {
        args = JSON.parse(document.getElementById("rt-args").value || "{}") || {};
      } catch (err) { rtStatus("Args must be valid JSON."); return; }
      if (!twin) { rtStatus("Twin id is required."); return; }
      rtStatus("Calling…");
      api.post("/api/runtime/tool-call", {
        twin_id: twin,
        twin_consent: rtConsent(),
        tool_name: document.getElementById("rt-tool").value,
        args: args,
        source_label: document.getElementById("rt-source").value || "USER",
      }).then(function (out) {
        rtStatus(out.verdict + (out.executed ? " (simulated)" : ""));
        var host = document.getElementById("rt-calls");
        var row = "<dl class=\"kv\"><dt>event</dt><dd class=\"mono\">" + ui.esc(String(out.event_id || "-").slice(0, 8)) + "</dd>" +
          "<dt>tool</dt><dd class=\"mono\">" + ui.esc(out.tool_name || "-") + "</dd>" +
          "<dt>verdict</dt><dd>" + ui.pill(out.verdict || "error") + "</dd>" +
          "<dt>reason</dt><dd>" + ui.esc(out.reason || "") + "</dd></dl>";
        if (out.verdict === "REQUIRE_APPROVAL" && out.event_id) {
          row += '<div class="filterbar"><label>Approver <input type="text" id="rt-approver" size="12"></label>' +
            '<label>Approval id <input type="text" id="rt-approval" size="12"></label>' +
            '<button class="btn sm primary" type="button" id="rt-approve">Approve</button></div>';
        }
        host.innerHTML = row;
        var go = document.getElementById("rt-approve");
        if (go) {
          go.addEventListener("click", function () {
            var approver = document.getElementById("rt-approver").value.trim();
            var approvalId = document.getElementById("rt-approval").value.trim();
            if (!approver || !approvalId) { rtStatus("Approver + approval id required."); return; }
            api.post("/api/runtime/approve", {
              twin_id: twin, twin_consent: rtConsent(),
              pending_event_id: out.event_id, approver: approver, approval_id: approvalId,
            }).then(function (d) {
              rtStatus("Approved: " + (d.verdict || "done") + " (simulated)");
              rtRefreshMeta();
            }).catch(function (err) { rtStatus(err.message); });
          });
        }
        rtRefreshMeta();
      }).catch(function (err) { rtStatus(err.message); });
    });
    document.getElementById("rt-kill").addEventListener("click", function () {
      if (!rtTwin()) { rtStatus("Twin id is required."); return; }
      if (!window.confirm("Engage the kill-switch for twin '" + rtTwin() + "'? Simulated twin only.")) { return; }
      api.post("/api/runtime/kill", { twin_id: rtTwin(), twin_consent: rtConsent(), reason: "console kill-switch" }).then(function () {
        rtStatus("Kill-switch engaged.");
        rtRefreshMeta();
      }).catch(function (err) { rtStatus(err.message); });
    });
    document.getElementById("rt-reset").addEventListener("click", function () {
      if (!rtTwin()) { rtStatus("Twin id is required."); return; }
      api.post("/api/runtime/reset", { twin_id: rtTwin(), twin_consent: rtConsent(), admin_note: "console reset" }).then(function () {
        rtStatus("Kill-switch reset to ACTIVE.");
        rtRefreshMeta();
      }).catch(function (err) { rtStatus(err.message); });
    });
    document.getElementById("rt-board").addEventListener("click", function () {
      var twin = rtTwin();
      if (!twin) { rtStatus("Twin id is required."); return; }
      var out = document.getElementById("rt-board-out");
      out.innerHTML = ui.loading("Building board report");
      api.get("/api/runtime/board-report/" + encodeURIComponent(twin) + "?scan_id=console-sandbox").then(function (d) {
        var rep = d.board_report || {};
        var man = d.manifest || {};
        out.innerHTML = "<dl class=\"kv\"><dt>score</dt><dd class=\"mono\">" +
          ui.esc((man.certificate || {}).score_out_of_1000) + " / " + ui.esc((man.certificate || {}).level) + "</dd>" +
          "<dt>manifest</dt><dd class=\"mono\">" + ui.esc(String(man.manifest_hash || "--").slice(0, 16)) + "</dd>" +
          "<dt>summary</dt><dd>" + ui.esc(rep.executive_summary || rep.summary || JSON.stringify(rep).slice(0, 300)) + "</dd></dl>" +
          '<p><a class="btn sm" target="_blank" rel="noreferrer" href="/api/runtime/board-report/' +
          encodeURIComponent(twin) + '/pdf?scan_id=console-sandbox">Open PDF</a></p>';
        rtStatus("Board report built from recorded artifacts.");
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  }

  function policyCheckHtml() {
    return '<div class="filterbar"><label>Severity <select id="pc-sev"><option>low</option><option>medium</option><option>high</option><option>critical</option></select></label>' +
      '<label>Current risk <input type="text" id="pc-risk" value="0" size="6"></label>' +
      '<button class="btn sm primary" type="button" id="pc-run">Evaluate</button></div><div id="pc-out">' +
      ui.empty("Not evaluated", "Dry-run the active policy: allow, require approval, or auto-remediate.") + "</div>";
  }

  /* ---------------- 14 Incident Response ---------------- */
  var STATUSES = ["detected", "triaged", "investigating", "contained", "responded", "verified", "closed"];
  Views["incident-response"] = function (view) {
    if (!api.hasSession()) { gate(view, "14", "Incident Response", "Incidents, severity, status, and workflow."); return; }
    view.innerHTML = ui.viewHead("14", "Incident Response", "Incidents, severity, status, and workflow.", ui.badge("live", "TENANT")) +
      '<div id="ir-body">' + ui.loading("Loading incidents") + "</div>";
    var body = document.getElementById("ir-body");
    api.get("/api/defense/incidents").then(function (data) {
      var incs = data.incidents || [];
      window.__consoleIncs = incs;
      var crit = incs.filter(function (i) { return i.severity === "critical" && i.status !== "closed"; });
      body.innerHTML = (crit.length ? '<div class="inline-err"><strong>' + crit.length + " critical open incident(s).</strong> Newest first below.</div>" : "") +
        '<div class="kpi-grid">' +
        ui.kpi("Open", ui.fmtInt(incs.filter(function (i) { return i.status !== "closed"; }).length), "incidents", "") +
        ui.kpi("Critical Open", ui.fmtInt(crit.length), "incidents", crit.length ? "bad" : "good") +
        ui.kpi("Closed", ui.fmtInt(incs.filter(function (i) { return i.status === "closed"; }).length), "incidents", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Active Incidents", ui.table([
          { label: "Title", key: "title", render: function (v, r) { return "<strong>" + ui.esc(v) + "</strong><br><span class=\"mono\" style=\"color:var(--faint)\">" + ui.esc(r.incident_id) + "</span>"; } },
          { label: "Severity", key: "severity", render: function (v) { return ui.pill(v); } },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "Assets", key: "asset_refs", render: function (v) { return ui.esc((v || []).join(", ") || "--"); } },
          { label: "Opened", key: "created_at", render: function (v) { return ui.fmtTime(v); } },
          { label: "", key: "incident_id", render: function (v) { return '<button class="btn sm" type="button" data-inc="' + ui.esc(v) + '">Open</button>'; } },
        ], incs, { empty: { title: "No incidents", need: "Report one below or wait for detections to create them." } }), { span: "s8" }) +
        ui.card("Report Incident", reportFormHtml(), { span: "s4" }) +
        "</div>";
      body.querySelectorAll("[data-inc]").forEach(function (btn) {
        btn.addEventListener("click", function () { openIncident(btn.getAttribute("data-inc")); });
      });
      document.getElementById("ri-create").addEventListener("click", function () {
        var payload = {
          title: document.getElementById("ri-title").value.trim(),
          severity: document.getElementById("ri-sev").value,
          asset_refs: document.getElementById("ri-assets").value.split(",").map(function (s) { return s.trim(); }).filter(Boolean),
        };
        if (!payload.title) { window.alert("Title is required."); return; }
        api.post("/api/defense/incidents", payload).then(reload).catch(function (err) { window.alert(err.message); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function reportFormHtml() {
    return '<div class="filterbar"><input type="text" id="ri-title" placeholder="Title" aria-label="Title" style="flex:1">' +
      '<select id="ri-sev" aria-label="Severity"><option>low</option><option>medium</option><option>high</option><option>critical</option></select></div>' +
      '<div class="filterbar"><input type="text" id="ri-assets" placeholder="asset ids, comma separated" aria-label="Assets" style="flex:1"></div>' +
      '<button class="btn primary" type="button" id="ri-create">Report incident</button>';
  }

  function openIncident(id) {
    var inc = null;
    (window.__consoleIncs || []).forEach(function (i) { if (i.incident_id === id) { inc = i; } });
    if (!inc) { return; }
    var timeline = (inc.timeline || []).map(function (t) {
      return "<li>" + ui.pill(t.status || "?") + " by " + ui.esc(t.actor || "?") + ' <span class="t">' + ui.esc(ui.fmtTime(t.at)) + "</span></li>";
    }).join("");
    ui.openDrawer(inc.title || inc.incident_id,
      "<dl class=\"kv\"><dt>severity</dt><dd>" + ui.pill(inc.severity) + "</dd>" +
      "<dt>status</dt><dd>" + ui.pill(inc.status) + "</dd>" +
      "<dt>origin</dt><dd class=\"mono\">" + ui.esc(inc.origin_event_id || inc.detection_id || "--") + "</dd>" +
      "<dt>responders</dt><dd class=\"mono\">" + ui.esc((inc.assigned_responders || []).join(", ") || "--") + "</dd>" +
      "<dt>evidence</dt><dd class=\"mono\">" + ui.esc((inc.evidence_refs || []).join(", ") || "--") + "</dd>" +
      "<dt>impact</dt><dd>" + ui.esc(inc.business_impact || "--") + "</dd></dl>" +
      "<h3>Timeline</h3>" + (timeline ? '<ul class="timeline">' + timeline + "</ul>" : "<p>No transitions yet.</p>") +
      "<h3>Transition</h3><div class=\"filterbar\"><select id=\"inc-next\" aria-label=\"Next status\">" +
      STATUSES.map(function (s) { return "<option" + (s === inc.status ? " selected" : "") + ">" + s + "</option>"; }).join("") +
      "</select><button class=\"btn sm primary\" type=\"button\" id=\"inc-go\">Apply</button></div>" +
      "<p class=\"mono\" style=\"color:var(--faint)\">Invalid transitions are rejected by the backend (400).</p>");
    document.getElementById("inc-go").addEventListener("click", function () {
      var next = document.getElementById("inc-next").value;
      api.put("/api/defense/incidents/" + encodeURIComponent(id), { status: next }).then(function () {
        ui.closeDrawer(); reload();
      }).catch(function (err) { window.alert(err.message); });
    });
  }

  /* ---------------- 15 Autonomous Remediation ---------------- */
  Views["autonomous-remediation"] = function (view) {
    if (!api.hasSession()) { gate(view, "15", "Autonomous Remediation", "Detect, approve, execute, verify — with rollback."); return; }
    view.innerHTML = ui.viewHead("15", "Autonomous Remediation", "Detect, approve, execute, verify — with rollback.", ui.badge("live", "TENANT")) +
      '<div id="ar-body">' + ui.loading("Loading remediation") + "</div>";
    var body = document.getElementById("ar-body");
    /* GET /api/defense/actions returns both actions and approvals, so
       one real call replaces the old (404) /api/defense/approvals call. */
    api.get("/api/defense/actions").then(function (data) {
      var actions = (data.actions || []);
      var approvals = (data.approvals || []);
      window.__consoleActions = actions;
      var planned = actions.filter(function (a) { return a.status === "planned"; }).length;
      var approved = actions.filter(function (a) { return a.status === "approved"; }).length;
      var executed = actions.filter(function (a) { return a.status === "executed"; }).length;
      var verified = actions.filter(function (a) { return a.status === "verified"; }).length;
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("Detected / Planned", ui.fmtInt(planned), "awaiting approval", "") +
        ui.kpi("Approved", ui.fmtInt(approved), "ready to execute", "") +
        ui.kpi("Executed", ui.fmtInt(executed), "awaiting verification", "") +
        ui.kpi("Verified", ui.fmtInt(verified), "closed loop", "good") +
        "</div>" + '<div class="grid">' +
        ui.card("Actions", ui.table([
          { label: "Kind", key: "kind", render: function (v) { return "<strong>" + ui.esc(v) + "</strong>"; } },
          { label: "Target", key: "target_id" },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "Rollback", key: "rollback_plan", render: function (v) { return (v && v.steps && v.steps.length) || (v && v.description) ? ui.pill("ready") : ui.pill("none"); } },
          { label: "", key: "action_id", render: function (v, r) { return actionButtons(r); } },
        ], actions, { empty: { title: "No actions", need: "Propose one below or let detections propose them." } }), { span: "s8" }) +
        ui.card("Propose Action", proposeHtml(), { span: "s4" }) +
        ui.card("Pending Human Approvals (" + approvals.length + ")", approvals.length ? ui.table([
          { label: "Action", key: "action_id" },
          { label: "Requested by", key: "requested_by" },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "", key: "approval_id", render: function (v) {
            return '<button class="btn sm" type="button" data-appr-ok="' + ui.esc(v) + '">Approve</button> ' +
              '<button class="btn sm danger" type="button" data-appr-no="' + ui.esc(v) + '">Reject</button>';
          } },
        ], approvals) : ui.empty("Nothing pending", "High-impact actions request approval here. Approver must differ from requester."), { span: "s12" }) +
        "</div>";
      wireRemediation(body);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  var ACTION_KINDS = ["recommend_restriction", "create_ticket", "apply_policy_restriction", "disable_agent", "revoke_tool_permission", "disable_integration", "request_credential_rotation"];

  function actionButtons(r) {
    var id = ui.esc(r.action_id);
    var out = "";
    if (r.status === "planned") { out += '<button class="btn sm" type="button" data-act-req="' + id + '">Request approval</button> '; }
    if (r.status === "approved") { out += '<button class="btn sm primary" type="button" data-act-exec="' + id + '">Execute</button> '; }
    if (r.status === "executed") { out += '<button class="btn sm" type="button" data-act-ver="' + id + '">Verify</button> '; }
    if (r.rollback_plan && (r.rollback_plan.steps || r.rollback_plan.description) && r.status !== "rolled_back") {
      out += '<button class="btn sm danger" type="button" data-act-rb="' + id + '">Rollback</button>';
    }
    return out || '<span class="mono" style="color:var(--faint)">—</span>';
  }

  function proposeHtml() {
    return '<div class="filterbar"><select id="pa-kind" aria-label="Kind">' +
      ACTION_KINDS.map(function (k) { return "<option>" + k + "</option>"; }).join("") + "</select></div>" +
      '<div class="filterbar"><input type="text" id="pa-target" placeholder="target id" aria-label="Target" style="flex:1"></div>' +
      '<div class="filterbar"><input type="text" id="pa-inc" placeholder="incident id (optional)" aria-label="Incident" style="flex:1"></div>' +
      '<button class="btn primary" type="button" id="pa-go">Propose</button>' +
      '<p class="mono" style="color:var(--faint)">High-impact kinds need approval + separation of duties before execution.</p>';
  }

  function wireRemediation(body) {
    function done(promise) {
      promise.then(reload).catch(function (err) { window.alert(err.message); });
    }
    body.querySelectorAll("[data-act-req]").forEach(function (b) {
      b.addEventListener("click", function () { done(api.post("/api/defense/actions/" + encodeURIComponent(b.getAttribute("data-act-req")) + "/request-approval", {})); });
    });
    body.querySelectorAll("[data-act-exec]").forEach(function (b) {
      b.addEventListener("click", function () {
        if (!window.confirm("Execute remediation " + b.getAttribute("data-act-exec") + "?")) { return; }
        done(api.post("/api/defense/actions/" + encodeURIComponent(b.getAttribute("data-act-exec")) + "/execute", {}));
      });
    });
    body.querySelectorAll("[data-act-ver]").forEach(function (b) {
      b.addEventListener("click", function () {
        done(api.post("/api/defense/actions/" + encodeURIComponent(b.getAttribute("data-act-ver")) + "/verify", { verified: true }));
      });
    });
    body.querySelectorAll("[data-act-rb]").forEach(function (b) {
      b.addEventListener("click", function () {
        if (!window.confirm("Roll back remediation " + b.getAttribute("data-act-rb") + "?")) { return; }
        done(api.post("/api/defense/actions/" + encodeURIComponent(b.getAttribute("data-act-rb")) + "/rollback", {}));
      });
    });
    body.querySelectorAll("[data-appr-ok]").forEach(function (b) {
      b.addEventListener("click", function () {
        if (!window.confirm("Approve as a second human? (You must differ from the requester.)")) { return; }
        done(api.post("/api/defense/approvals/" + encodeURIComponent(b.getAttribute("data-appr-ok")) + "/decide", { approved: true }));
      });
    });
    body.querySelectorAll("[data-appr-no]").forEach(function (b) {
      b.addEventListener("click", function () {
        var reason = window.prompt("Rejection reason (optional):", "") || "";
        done(api.post("/api/defense/approvals/" + encodeURIComponent(b.getAttribute("data-appr-no")) + "/decide", { approved: false, reason: reason }));
      });
    });
    document.getElementById("pa-go").addEventListener("click", function () {
      var target = document.getElementById("pa-target").value.trim();
      if (!target) { window.alert("Target id is required."); return; }
      done(api.post("/api/defense/actions", {
        kind: document.getElementById("pa-kind").value,
        target_id: target,
        incident_id: document.getElementById("pa-inc").value.trim() || null,
      }));
    });
  }

  /* ---------------- 16 Defense Policy Center ---------------- */
  Views["defense-policy-center"] = function (view) {
    if (!api.hasSession()) { gate(view, "16", "Defense Policy Center", "Policy library, rules, and enforcement status."); return; }
    view.innerHTML = ui.viewHead("16", "Defense Policy Center", "Policy library, rules, and enforcement status.", ui.badge("live", "TENANT")) +
      '<div id="pc-body">' + ui.loading("Loading policy") + "</div>";
    var body = document.getElementById("pc-body");
    api.getAll([
      { key: "pol", path: "/api/defense/policy" },
      { key: "packs", path: "/policies" },
    ]).then(function (res) {
      var pol = res.ok.pol || { version: 0, rules: [] };
      var packs = ((res.ok.packs || {}).packs || []);
      var rules = (pol.rules || []).map(function (r, i) {
        return { i: i + 1, name: r.name || ("rule-" + (i + 1)), detail: JSON.stringify(r).slice(0, 160) };
      });
      body.innerHTML = '<div class="grid">' +
        ui.card("Active Tenant Policy (v" + ui.esc(pol.version) + ")", ui.table([
          { label: "#", key: "i", num: true }, { label: "Rule", key: "name" }, { label: "Detail", key: "detail" },
        ], rules, { empty: { title: "No rules stored", need: "Save a policy document below. Empty policy denies nothing until rules exist." } }), { span: "s6" }) +
        ui.card("Save Policy", '<textarea id="pol-text" rows="10" style="width:100%;font-family:var(--mono);font-size:12px" aria-label="Policy JSON">' +
          ui.esc(JSON.stringify({ version: (pol.version || 0) + 1, rules: pol.rules || [] }, null, 1)) + "</textarea>" +
          '<p><button class="btn primary" type="button" id="pol-save">Save policy</button></p><div id="pol-out"></div>', { span: "s6" }) +
        ui.card("Policy Pack Library", packs.length ? ui.table([
          { label: "Pack", key: "pack_name" }, { label: "Version", key: "version" },
          { label: "Rules", key: "rule_count", num: true }, { label: "Description", key: "description" },
        ], packs) : ui.empty("No packs", "Policy packs failed to load."), { span: "s6" }) +
        ui.card("Exceptions", ui.empty("Exceptions are not modeled",
          "The tenant policy schema has rules only. Exception workflows need a backend addition; nothing is faked here."), { span: "s6" }) +
        "</div>";
      document.getElementById("pol-save").addEventListener("click", function () {
        var out = document.getElementById("pol-out");
        var parsed;
        try { parsed = JSON.parse(document.getElementById("pol-text").value); }
        catch (err) { out.innerHTML = ui.loadError("Invalid JSON: " + err.message); return; }
        api.put("/api/defense/policy", parsed).then(function () {
          out.innerHTML = "<p>Saved. Reloading.</p>"; reload();
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };
})();
