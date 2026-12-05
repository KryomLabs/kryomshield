/* KryomShield Console views: MODULE 6 - Enterprise Governance (21-24).
   No certification claims anywhere: compliance panels show measured
   coverage from stored evidence plus explicit mapping-only notes.
   Billing panels repeat the backend's own NOT_IMPLEMENTED payment note. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* ---------------- 21 Compliance Center ---------------- */
  Views["compliance-center"] = function (view) {
    view.innerHTML = ui.viewHead("21", "Compliance Center", "Framework coverage mapping (no certification claims).", ui.badge("live", "LIVE")) +
      '<div id="cc21-body">' + ui.loading("Loading compliance") + "</div>";
    var body = document.getElementById("cc21-body");
    api.get("/dashboard/compliance").then(function (comp) {
      var rows = comp.scans || [];
      var gaps = rows.filter(function (r) { return !(r.soc2 && r.iso && r.gdpr); });
      body.innerHTML =
        '<div class="inline-err" style="background:var(--bg2);border-color:var(--line);color:var(--ink)">' +
        "<strong>Mapping only — no certification.</strong> Percentages measure evidence coverage in stored " +
        "scans/audits. They are not ISO 27001, SOC 2, GDPR, or NIST certifications or audit opinions.</div>" +
        '<div class="kpi-grid">' +
        ui.kpi("SOC 2 coverage", comp.soc2_pct === null || comp.soc2_pct === undefined ? "--" : comp.soc2_pct + "%", comp.label || "", "") +
        ui.kpi("ISO coverage", comp.iso_pct === null || comp.iso_pct === undefined ? "--" : comp.iso_pct + "%", comp.label || "", "") +
        ui.kpi("GDPR coverage", comp.gdpr_pct === null || comp.gdpr_pct === undefined ? "--" : comp.gdpr_pct + "%", comp.label || "", "") +
        ui.kpi("Source", comp.source || "--", (comp.total_scans || 0) + " item(s) measured", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Framework Detail", '<table class="tbl"><thead><tr><th>Framework</th><th>Measured</th><th>Basis</th></tr></thead><tbody>' +
          "<tr><td>SOC 2</td><td>" + pct(comp.soc2_pct) + "</td><td>OWASP + NIST mapping + stored evidence per attack</td></tr>" +
          "<tr><td>ISO 27001</td><td>" + pct(comp.iso_pct) + "</td><td>audit history + policy decisions + evidence</td></tr>" +
          "<tr><td>GDPR</td><td>" + pct(comp.gdpr_pct) + "</td><td>evidence present, no secret markers in outputs</td></tr>" +
          "<tr><td>NIST</td><td>" + ui.badge("empty", "MAPPING ONLY") + "</td><td>per-attack NIST tags exist in reports; no separate NIST endpoint</td></tr>" +
          "</tbody></table>", { span: "s6" }) +
        ui.card("Gaps (" + gaps.length + ")", gaps.length ? ui.table([
          { label: "Item", key: "id" },
          { label: "SOC2", key: "soc2", render: function (v) { return ui.pill(v ? "pass" : "failed") + ' <span class="mono">Heuristic mapping - not certification</span>' + evidenceLink("SOC2"); } },
          { label: "ISO", key: "iso", render: function (v) { return ui.pill(v ? "pass" : "failed") + ' <span class="mono">Heuristic mapping - not certification</span>' + evidenceLink("ISO27001"); } },
          { label: "GDPR", key: "gdpr", render: function (v) { return ui.pill(v ? "pass" : "failed") + ' <span class="mono">Heuristic mapping - not certification</span>' + evidenceLink("GDPR"); } },
        ], gaps.map(function (r) { return { id: r.scan_id || r.playbook_id, soc2: r.soc2, iso: r.iso, gdpr: r.gdpr }; })) :
          (rows.length ? ui.empty("No gaps", "Every measured item passes all three frameworks.") :
            ui.empty("Nothing measured", "Run a scan or Threat Lab audit to measure coverage.")), { span: "s6" }) +
        "</div>";
      wireEvidenceLinks(body);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function pct(v) {
    return (v === null || v === undefined) ? "--" : v + "%";
  }

  /* Additive (P0-5): link a heuristic pill to the real Evidence Pack.
     The heuristic label stays; the button opens Compliance Evidence
     for that framework (selection passed via sessionStorage). */
  function evidenceLink(framework) {
    return ' <a class="btn sm" href="#/compliance-evidence" ' +
      'data-cev-fw="' + framework + '">View Evidence</a>';
  }

  function wireEvidenceLinks(root) {
    (root || document).querySelectorAll("[data-cev-fw]")
      .forEach(function (a) {
        a.addEventListener("click", function () {
          try {
            window.sessionStorage.setItem(
              "kryomshield_compliance_framework",
              a.getAttribute("data-cev-fw"));
          } catch (err) { /* navigation still works */ }
        });
      });
  }

  /* ---------------- 22 Audit & Evidence Vault ---------------- */
  Views["audit-evidence-vault"] = function (view) {
    view.innerHTML = ui.viewHead("22", "Audit & Evidence Vault", "Append-only audit events and evidence.", ui.badge("live", "LIVE")) +
      '<div class="filterbar" id="av-filters"></div><div id="av-body">' + ui.loading("Loading vault") + "</div>";
    var body = document.getElementById("av-body");
    var calls = [{ key: "log", path: "/api/audit-log?limit=200" }];
    if (api.hasSession()) { calls.push({ key: "def", path: "/api/defense/audit?limit=200" }); }
    api.getAll(calls).then(function (res) {
      var rows = ((res.ok.log || {}).rows || []);
      window.__consoleVault = rows;
      document.getElementById("av-filters").innerHTML =
        '<input type="search" id="av-q" placeholder="Search time, user, action..." aria-label="Search vault">' +
        '<button class="btn sm" type="button" id="av-apply">Apply</button>' +
        '<span class="mono" style="color:var(--faint)">Append-only: no update or delete API exists.</span>';
      document.getElementById("av-apply").addEventListener("click", function () {
        renderVault(body, res, document.getElementById("av-q").value);
      });
      renderVault(body, res, "");
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function renderVault(body, res, q) {
    var needle = (q || "").toLowerCase();
    var rows = (window.__consoleVault || []).filter(function (r) {
      return !needle || (r.time + " " + r.user + " " + r.action + " " + r.agent + " " + r.result).toLowerCase().indexOf(needle) >= 0;
    });
    var def = ((res.ok.def || {}).audit || []).slice(0, 50);
    var left = res.ok.log ? ui.card("Global Audit Log (" + rows.length + ")", ui.table([
        { label: "Time", key: "time", render: function (v) { return ui.fmtTime(v); } },
        { label: "User", key: "user" }, { label: "Action", key: "action" },
        { label: "Agent", key: "agent" },
        { label: "Result", key: "result", render: function (v) { return ui.pill(v); } },
      ], rows.slice(0, 100), { empty: { title: "No rows match", need: "Loosen the search or generate traffic." } }), { span: "s8" })
      : ui.card("Global Audit Log", res.failed.log && res.failed.log.status === 403
        ? ui.empty("Enterprise tier required", "The audit-log view is tier-gated server-side (403).")
        : ui.loadError("Audit log unavailable."), { span: "s8" });
    var right = res.ok.def ? ui.card("Defense Audit (" + def.length + ")", def.length ? '<ul class="timeline">' +
        def.map(function (e) { return "<li>" + ui.esc(e.type || "event") + ' <span class="t">' + ui.esc(ui.fmtTime(e.at)) + "</span></li>"; }).join("") + "</ul>"
        : ui.empty("No defense entries", "Approvals and executions land here."), { span: "s4" })
      : ui.card("Defense Audit", ui.signinRequired("Defense audit"), { span: "s4" });
    body.innerHTML = '<div class="grid">' + left + right + "</div>";
  }

  /* ---------------- 23 Executive Reports ---------------- */
  Views["executive-reports"] = function (view) {
    view.innerHTML = ui.viewHead("23", "Executive Reports", "Board-level posture, risk, and outcomes.", ui.badge("live", "LIVE")) +
      '<div id="er-body">' + ui.loading("Loading executive data") + "</div>";
    var body = document.getElementById("er-body");
    api.getAll([
      { key: "ex", path: "/api/console/executive" },
      { key: "comp", path: "/dashboard/compliance" },
    ]).then(function (res) {
      if (!res.ok.ex) { body.innerHTML = ui.loadError("Executive rollup unavailable."); return; }
      var ex = res.ok.ex;
      var trend = (ex.risk_trend || []).map(function (s) {
        return { label: String(s.scan_id).slice(0, 12), value: Number(s.overall_risk).toFixed(1), tone: s.overall_risk >= 70 ? "bad" : s.overall_risk >= 40 ? "warn" : "good" };
      });
      body.innerHTML = '<div class="kpi-grid">' +
        ui.kpi("Security Score", ex.score === null || ex.score === undefined ? "--" : String(ex.score), "100 - avg risk", ex.score === null || ex.score === undefined ? "" : (ex.score >= 60 ? "good" : "warn")) +
        ui.kpi("Scans", ui.fmtInt(ex.scan_count), "measured basis", "") +
        ui.kpi("Blocked (total)", ui.fmtInt(ex.blocked_total), "gateway decisions", "") +
        ui.kpi("Incidents", ex.incidents ? (ex.incidents.open + " open / " + ex.incidents.closed + " closed") : "--", ex.incidents ? "tenant" : ex.incidents_note || "sign in for tenant", "") +
        "</div>" + '<div class="grid">' +
        ui.card("Risk Trend", trend.length ? ui.barChart(trend, { aria: "risk per scan" }) : ui.empty("No trend", "Run scans to build history."), { span: "s6" }) +
        ui.card("Compliance Snapshot", complianceMini(res.ok.comp), { span: "s6" }) +
        ui.card("Outcomes & Investment", '<dl class="kv">' +
          "<dt>verify rate</dt><dd class=\"mono\">" + ui.esc(ex.verify_rate === null || ex.verify_rate === undefined ? "--" : (ex.verify_rate * 100).toFixed(0) + "%") + "</dd>" +
          "<dt>mttr</dt><dd class=\"mono\">" + ui.esc(ex.mttr_hours === null || ex.mttr_hours === undefined ? "N/A — " + (ex.mttr_note || "no data") : ex.mttr_hours.toFixed(1) + "h") + "</dd>" +
          "<dt>exports</dt><dd><a class=\"btn sm\" href=\"/api/export/pdf\">PDF</a> <a class=\"btn sm\" href=\"/api/export/csv\">CSV</a> <span class=\"mono\" style=\"color:var(--faint)\">tier-gated</span></dd>" +
          "</dl><p>Investment guidance is intentionally absent: the product records outcomes; it does not invent ROI advice.</p>", { span: "s12" }) +
        "</div>";
      wireEvidenceLinks(body);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function complianceMini(comp) {
    if (!comp) { return ui.loadError("compliance unavailable"); }
    if (comp.total_scans === 0) { return ui.empty("Not yet audited", "Run a scan or audit to measure coverage."); }
    return "<dl class=\"kv\"><dt>SOC 2</dt><dd class=\"mono\">" + pct(comp.soc2_pct) + " (Heuristic mapping - not certification)" + evidenceLink("SOC2") + "</dd>" +
      "<dt>ISO</dt><dd class=\"mono\">" + pct(comp.iso_pct) + " (Heuristic mapping - not certification)" + evidenceLink("ISO27001") + "</dd>" +
      "<dt>GDPR</dt><dd class=\"mono\">" + pct(comp.gdpr_pct) + " (Heuristic mapping - not certification)" + evidenceLink("GDPR") + "</dd></dl>";
  }

  /* ---------------- 24 Enterprise Administration ---------------- */
  Views["enterprise-admin"] = function (view) {
    view.innerHTML = ui.viewHead("24", "Enterprise Administration", "Org, tenants, users, billing, and system health.",
      api.hasSession() ? ui.badge("live", "TENANT") : ui.badge("empty", "MIXED")) +
      '<div id="ea-body">' + ui.loading("Loading administration") + "</div>";
    var body = document.getElementById("ea-body");
    var calls = [
      { key: "health", path: "/health" },
      { key: "ready", path: "/ready" },
      { key: "tiers", path: "/api/tiers" },
      { key: "sel", path: "/settings/provider" },
    ];
    if (api.hasSession()) {
      calls.push({ key: "me", path: "/api/enterprise/me" });
      calls.push({ key: "plans", path: "/api/platform/billing/plans" });
      calls.push({ key: "sub", path: "/api/platform/billing/subscription" });
      calls.push({ key: "integ", path: "/api/platform/integrations" });
      calls.push({ key: "cfg", path: "/api/enterprise/config/health" });
      calls.push({ key: "leads", path: "/api/leads?limit=100" });
    }
    api.getAll(calls).then(function (res) {
      var me = res.ok.me || {};
      var tenants = me.tenants || [];
      var health = res.ok.health || {};
      var ready = res.ok.ready || {};
      body.innerHTML = '<div class="grid">' +
        (res.ok.me ? ui.card("Identity & Tenants", "<dl class=\"kv\"><dt>user</dt><dd class=\"mono\">" + ui.esc(me.email || me.user_id) + "</dd>" +
          "<dt>tenants</dt><dd>" + (tenants.length ? tenants.map(function (t) {
            return "<span class=\"pill info\" title=\"" + ui.esc(t.tenant_id) + "\">" + ui.esc(t.name || t.tenant_id) + " · " + ui.esc(t.role) + "</span> ";
          }).join("") : "none") + "</dd></dl>" +
          '<div class="filterbar"><input type="text" id="tn-name" placeholder="New tenant name" aria-label="Tenant name">' +
          '<button class="btn sm primary" type="button" id="tn-go">Create tenant</button></div><div id="tn-out"></div>' +
          '<p><a class="btn sm" href="#/onboarding">Open onboarding wizard (team, connectors, first audit)</a> ' +
          '<a class="btn sm" href="#/organization-profile">Organization Profile</a></p>', { span: "s4" })
          : ui.card("Identity & Tenants", ui.signinRequired("Identity") + "<p>SSO and MFA are not implemented in this product; " +
            "sign-in is email + password session tokens. No SSO/MFA status is claimed.</p>", { span: "s4" })) +
        ui.card("Subscription & Billing", billingHtml(res.ok.plans, res.ok.sub, res.ok.tiers), { span: "s4" }) +
        ui.card("System Health", "<dl class=\"kv\">" +
          "<dt>app</dt><dd class=\"mono\">" + ui.esc(health.app || "--") + " " + ui.esc(health.version || "") + "</dd>" +
          "<dt>uptime</dt><dd class=\"mono\">" + ui.esc(health.uptime_seconds === undefined ? "--" : health.uptime_seconds + "s") + "</dd>" +
          "<dt>db</dt><dd>" + ui.pill(health.db_status || "--") + "</dd>" +
          "<dt>redis</dt><dd>" + ui.pill(health.redis_status || "--") + "</dd>" +
          "<dt>ready</dt><dd>" + ui.pill(ready.status || "--") + "</dd>" +
          "<dt>usage</dt><dd class=\"mono\">" + ui.esc(JSON.stringify((res.ok.tiers || {}).usage || "--")) + "</dd></dl>", { span: "s4" }) +
        (res.ok.integ ? ui.card("Integrations", "<pre class=\"mono\" style=\"white-space:pre-wrap\">" +
          ui.esc(JSON.stringify(res.ok.integ, null, 1)).slice(0, 1500) + "</pre>", { span: "s6" })
          : ui.card("Integrations", ui.signinRequired("Integrations"), { span: "s6" })) +
        (res.ok.cfg ? ui.card("Deployment Config", "<pre class=\"mono\" style=\"white-space:pre-wrap\">" +
          ui.esc(JSON.stringify(res.ok.cfg, null, 1)).slice(0, 1500) + "</pre>" +
          "<p>API keys are server-managed and never displayed. No key values exist in this UI by design.</p>", { span: "s6" })
          : ui.card("Deployment Config", ui.signinRequired("Config"), { span: "s6" })) +
        ui.card("Provider Settings (LLM)", providerSettingsCard(res.ok.sel, res.failed.sel), { span: "s12" }) +
        ui.card("Sales Leads (admin only)", leadsCard(res.ok.leads, res.failed.leads), { span: "s12" }) +
        "</div>";
      wireProviderSettings();
      var go = document.getElementById("tn-go");
      if (go) {
        go.addEventListener("click", function () {
          var name = document.getElementById("tn-name").value.trim();
          var out = document.getElementById("tn-out");
          if (!name) { out.innerHTML = ui.loadError("Tenant name is required."); return; }
          api.post("/api/enterprise/tenants", { name: name, plan_tier: "startup" }).then(function (d) {
            out.innerHTML = "<p>Created tenant <span class=\"mono\">" + ui.esc(d.tenant_id) + "</span>. Reload to refresh.</p>";
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
        });
      }
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  /* Admin Command Center (hidden route #/admin-command-center).
     Admin-only by server verdict: the overview call 403s for clients
     and the page then shows Access Denied with zero admin data.
     Direct Bank Transfer only — no gateway widgets anywhere. */
  Views["admin-command-center"] = function (view) {
    view.innerHTML = '<div class="view-head"><h1>Admin Command Center</h1><p>' +
      "Owner console: requests, invoices, proofs, and plan prices.</p>" +
      ui.badge("unav", "DIRECT ONLY") + "</div>" +
      '<div id="adm-body">' + ui.loading("Loading command center") + "</div>";
    var body = document.getElementById("adm-body");
    if (!api.session().token) {
      body.innerHTML = '<div class="grid">' +
        ui.card("Admin", ui.signinRequired("Admin Command Center"), { span: "s12" }) + "</div>";
      return;
    }
    api.getAll([
      { key: "ov", path: "/api/admin/overview" },
      { key: "leads", path: "/api/admin/leads" },
      { key: "invoices", path: "/api/admin/invoices" },
      { key: "payments", path: "/api/admin/payments" },
      { key: "plans", path: "/api/admin/plans" },
      { key: "learn", path: "/api/learning/stats?all_orgs=true" },
      { key: "drafts", path: "/api/learning/playbooks?status=draft&all_orgs=true" },
    ]).then(function (res) {
      if (!res.ok.ov) {
        var denied = res.failed.ov && res.failed.ov.status === 403;
        body.innerHTML = '<div class="grid">' + ui.card("Admin Command Center",
          denied ? ui.empty("Access Denied - Admins only",
            "This console is for the owner account only. No admin data was sent.")
            : ui.loadError((res.failed.ov && res.failed.ov.message) || "Unavailable."),
          { span: "s12" }) + "</div>";
        return;
      }
      renderCommandCenter(body, res.ok);
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  };

  function fmtINR(value) {
    if (value === null || value === undefined) { return "--"; }
    try {
      return "\u20B9" + Number(value).toLocaleString("en-IN", { maximumFractionDigits: 0 });
    } catch (err) { return "\u20B9" + value; }
  }

  function fmtUSD(value) {
    if (value === null || value === undefined) { return "--"; }
    try {
      return "$" + Number(value).toLocaleString("en-US", { maximumFractionDigits: 0 });
    } catch (err) { return "$" + value; }
  }

  function fmtAmount(low, high, fmt) {
    if (Number(low) === Number(high)) { return fmt(low); }
    return fmt(low) + " - " + fmt(high);
  }

  function reqStatusPill(status) {
    var map = { pending: "pending", accepted: "connected", rejected: "blocked", paid: "pass" };
    return '<span class="pill ' + (map[status] || "neutral") + '">' + ui.esc(status || "--") + "</span>";
  }

  function invStatusLabel(status) {
    var map = { sent: "Invoice Sent", proof_uploaded: "Proof Uploaded", paid: "Paid", rejected: "Rejected" };
    return map[status] || status || "--";
  }

  function downloadPdf(path, filename, outEl) {
    var headers = {};
    try {
      var tok = window.sessionStorage.getItem(api.ENT_TOKEN_KEY) || "";
      if (tok) { headers["X-Session-Token"] = tok; }
      var tenant = window.sessionStorage.getItem(api.TENANT_KEY) || "";
      if (tenant) { headers["X-Tenant-Id"] = tenant; }
    } catch (err) { /* headers stay empty */ }
    outEl.innerHTML = ui.loading("Preparing PDF");
    window.fetch(path, { headers: headers }).then(function (resp) {
      if (!resp.ok) { throw new Error("PDF failed (" + resp.status + ")."); }
      return resp.blob();
    }).then(function (blob) {
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.setTimeout(function () {
        URL.revokeObjectURL(a.href);
        a.parentNode.removeChild(a);
      }, 500);
      outEl.innerHTML = "";
    }).catch(function (err) { outEl.innerHTML = ui.loadError(err.message); });
  }

  function renderCommandCenter(body, ok) {
    var ov = ok.ov || {};
    var leads = ((ok.leads || {}).leads || []);
    var invoices = ((ok.invoices || {}).invoices || []);
    var plans = ((ok.plans || {}).plans || []);
    var priceById = {};
    plans.forEach(function (p) { priceById[p.plan_id] = p; });
    function leadAmount(lead) {
      var p = priceById[lead.plan_id];
      if (!p) { return "--"; }
      return fmtAmount(p.inr_low, p.inr_high, fmtINR) + " · " + fmtAmount(p.usd_low, p.usd_high, fmtUSD);
    }
    var learn = ok.learn || {};
    var drafts = ((ok.drafts || {}).playbooks || []);
    var learnRate = (learn.success_rate === null || learn.success_rate === undefined)
      ? "--" : Math.round(Number(learn.success_rate) * 100) + "%";
    body.innerHTML = '<div class="kpi-grid">' +
      ui.kpi("Total Clients", ui.fmtInt(ov.total_clients), "client accounts", "") +
      ui.kpi("Pending Requests", ui.fmtInt(ov.pending_requests), "awaiting decision", "") +
      ui.kpi("Live Threats Today", ui.fmtInt(ov.live_threats_today), "blocked calls today", "") +
      ui.kpi("Total Revenue Paid", fmtINR(ov.revenue_paid), "verified proofs", "good") +
      ui.kpi("Total Pending Payment", fmtINR(ov.pending_payment), "open invoices", "warn") +
      ui.kpi("Learning Pending", ui.fmtInt(learn.pending_approval), "drafts awaiting approval", "") +
      "</div>" + '<div class="grid">' +
      ui.card("Learning",
        "<dl class=\"kv\">" +
        "<dt>total learned</dt><dd class=\"mono\">" + ui.esc(ui.fmtInt(learn.total_learned)) + "</dd>" +
        "<dt>pending approval</dt><dd class=\"mono\">" + ui.esc(ui.fmtInt(learn.pending_approval)) + "</dd>" +
        "<dt>approved</dt><dd class=\"mono\">" + ui.esc(ui.fmtInt(learn.approved)) + "</dd>" +
        "<dt>rejected</dt><dd class=\"mono\">" + ui.esc(ui.fmtInt(learn.rejected)) + "</dd>" +
        "<dt>success rate</dt><dd class=\"mono\">" + ui.esc(learnRate) + "</dd></dl>",
        { span: "s12" }) +
      ui.card("Learned Playbooks - Pending Approval (" + drafts.length + ")",
        drafts.length ? ui.table([
          { label: "Attack Type", key: "attack_type" },
          { label: "Evidence", key: "evidence", render: function (v) {
            var s = String(v || "--");
            return ui.esc(s.length > 120 ? s.slice(0, 120) + "..." : s);
          } },
          { label: "Confidence", key: "confidence", render: function (v) { return ui.esc(v) + "%"; } },
          { label: "Actions", key: "id", render: function (v) {
            return '<button class="btn sm primary" type="button" data-learn-approve="' + ui.esc(v) + '">Approve</button> ' +
              '<button class="btn sm danger" type="button" data-learn-reject="' + ui.esc(v) + '">Reject</button>';
          } },
        ], drafts) : ui.empty("No drafts pending", "Novel attack patterns from audits land here for your decision."),
        { span: "s12" }) +
      ui.card("Client Requests (" + leads.length + ")",
        leads.length ? ui.table([
          { label: "Company", key: "company" },
          { label: "Contact", key: "email" },
          { label: "Plan", key: "plan_name" },
          { label: "Amount", key: "lead_id", render: function (v, row) { return ui.esc(leadAmount(row)); } },
          { label: "Date", key: "created_at", render: function (v) { return ui.esc(ui.fmtTime(v)); } },
          { label: "Status", key: "status", render: function (v) { return reqStatusPill(v); } },
          { label: "Actions", key: "lead_id", render: function (v, row) {
            if (row.status !== "pending") {
              return '<button class="btn sm" type="button" data-view="' + ui.esc(v) + '">View Details</button>';
            }
            return '<button class="btn sm primary" type="button" data-accept="' + ui.esc(v) + '">Accept</button> ' +
              '<button class="btn sm danger" type="button" data-reject="' + ui.esc(v) + '">Reject</button> ' +
              '<button class="btn sm" type="button" data-view="' + ui.esc(v) + '">View Details</button>';
          } },
        ], leads) : ui.empty("No requests", "Quote requests from #/plans land here."),
        { span: "s12" }) +
      ui.card("Invoices & Proofs (" + invoices.length + ")",
        invoices.length ? ui.table([
          { label: "Invoice", key: "invoice_id", render: function (v) { return '<span class="mono">KS-' + ui.esc(String(v).slice(0, 12).toUpperCase()) + "</span>"; } },
          { label: "Company", key: "company" },
          { label: "Plan", key: "plan_name" },
          { label: "Amount", key: "invoice_id", render: function (v, row) {
            return ui.esc(fmtAmount(row.inr_low, row.inr_high, fmtINR));
          } },
          { label: "Status", key: "status", render: function (v) { return ui.pill(invStatusLabel(v)); } },
          { label: "Proof", key: "proof", render: function (p) {
            if (!p) { return "--"; }
            return '<span class="mono">' + ui.esc(p.utr_number) + "</span> " + ui.esc(p.receipt_filename) +
              " · " + ui.esc(fmtINR(p.amount_paid)) + " · " + ui.esc(p.paid_date);
          } },
          { label: "Actions", key: "invoice_id", render: function (v, row) {
            var out = '<button class="btn sm" type="button" data-pdf="' + ui.esc(v) + '">PDF</button>';
            if (row.status === "proof_uploaded") {
              out += ' <button class="btn sm primary" type="button" data-verify="' + ui.esc(v) + '">Verify & Mark Paid</button> ' +
                '<button class="btn sm danger" type="button" data-rejectproof="' + ui.esc(v) + '">Reject Proof</button>';
            }
            return out;
          } },
        ], invoices) : ui.empty("No invoices", "Accepted requests generate invoices here."),
        { span: "s12" }) +
      ui.card("All Plans (" + plans.length + ")",
        plans.length ? ui.table([
          { label: "Plan", key: "plan_name" },
          { label: "INR", key: "plan_id", render: function (v, row) { return ui.esc(fmtAmount(row.inr_low, row.inr_high, fmtINR)); } },
          { label: "USD", key: "plan_id", render: function (v, row) { return ui.esc(fmtAmount(row.usd_low, row.usd_high, fmtUSD)); } },
          { label: "Actions", key: "plan_id", render: function (v) {
            return '<button class="btn sm" type="button" data-editprice="' + ui.esc(v) + '">Edit Price</button>';
          } },
        ], plans) : ui.empty("No plans", "Plan prices failed to load."),
        { span: "s12" }) +
      '<div id="adm-out"></div></div>';
    wireCommandCenter(body, leads, invoices, plans);
  }

  function admRerender() {
    if (window.KryomConsole) { window.KryomConsole.render(); }
  }

  function wireCommandCenter(body, leads, invoices, plans) {
    var out = document.getElementById("adm-out");
    function sayLoading(msg) { if (out) { out.innerHTML = ui.loading(msg); } }
    function sayError(msg) { if (out) { out.innerHTML = ui.loadError(msg); } }
    var byLead = {};
    leads.forEach(function (l) { byLead[l.lead_id] = l; });
    Array.prototype.forEach.call(body.querySelectorAll("[data-accept]"), function (btn) {
      btn.addEventListener("click", function () {
        sayLoading("Accepting — generating invoice");
        api.put("/api/admin/leads/" + encodeURIComponent(btn.getAttribute("data-accept")) + "/accept", {})
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-reject]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Reject this request? No invoice is created.")) { return; }
        sayLoading("Rejecting request");
        api.put("/api/admin/leads/" + encodeURIComponent(btn.getAttribute("data-reject")) + "/reject", { reason: "" })
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-view]"), function (btn) {
      btn.addEventListener("click", function () {
        var lead = byLead[btn.getAttribute("data-view")] || {};
        ui.openDrawer("Request Details",
          "<dl class=\"kv\">" +
          "<dt>company</dt><dd>" + ui.esc(lead.company || "--") + "</dd>" +
          "<dt>contact</dt><dd>" + ui.esc(lead.name || "--") + " · <span class=\"mono\">" + ui.esc(lead.email || "--") + "</span></dd>" +
          "<dt>phone</dt><dd class=\"mono\">" + ui.esc(lead.phone || "--") + "</dd>" +
          "<dt>plan</dt><dd>" + ui.esc(lead.plan_name || lead.plan_id || "--") + "</dd>" +
          "<dt>status</dt><dd>" + reqStatusPill(lead.status) + "</dd>" +
          "<dt>date</dt><dd class=\"mono\">" + ui.esc(ui.fmtTime(lead.created_at)) + "</dd>" +
          "<dt>message</dt><dd>" + ui.esc(lead.message || "--") + "</dd></dl>");
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-pdf]"), function (btn) {
      btn.addEventListener("click", function () {
        var id = btn.getAttribute("data-pdf");
        downloadPdf("/api/admin/invoices/" + encodeURIComponent(id) + "/pdf",
          "kryomshield-invoice-" + id.slice(0, 8) + ".pdf", out);
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-verify]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Proof verified? This marks Paid, activates the plan, and starts the first scan.")) { return; }
        sayLoading("Verifying — activating plan");
        api.post("/api/admin/payments/" + encodeURIComponent(btn.getAttribute("data-verify")) + "/verify", {})
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-rejectproof]"), function (btn) {
      btn.addEventListener("click", function () {
        var reason = window.prompt("Reason for rejecting this proof (client sees it):", "") || "";
        sayLoading("Rejecting proof");
        api.post("/api/admin/payments/" + encodeURIComponent(btn.getAttribute("data-rejectproof")) + "/reject-proof", { reason: reason })
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-editprice]"), function (btn) {
      btn.addEventListener("click", function () {
        openPriceDrawer(btn.getAttribute("data-editprice"), plans);
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-learn-approve]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Approve this learned playbook? It becomes Active for the next audits.")) { return; }
        sayLoading("Approving learned playbook");
        api.post("/api/learning/playbooks/" + encodeURIComponent(btn.getAttribute("data-learn-approve")) + "/approve", {})
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-learn-reject]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Reject this learned playbook? It will never be used.")) { return; }
        sayLoading("Rejecting learned playbook");
        api.post("/api/learning/playbooks/" + encodeURIComponent(btn.getAttribute("data-learn-reject")) + "/reject", {})
          .then(admRerender).catch(function (err) { sayError(err.message); });
      });
    });
  }

  function openPriceDrawer(planId, plans) {
    var plan = plans.filter(function (p) { return p.plan_id === planId; })[0] || {};
    ui.openDrawer("Edit Price — " + (plan.plan_name || planId),
      '<label class="fld"><span>INR low</span><input type="number" id="ep-inr-low" min="0" step="1" value="' + ui.esc(plan.inr_low) + '"></label>' +
      '<label class="fld"><span>INR high</span><input type="number" id="ep-inr-high" min="0" step="1" value="' + ui.esc(plan.inr_high) + '"></label>' +
      '<label class="fld"><span>USD low</span><input type="number" id="ep-usd-low" min="0" step="1" value="' + ui.esc(plan.usd_low) + '"></label>' +
      '<label class="fld"><span>USD high</span><input type="number" id="ep-usd-high" min="0" step="1" value="' + ui.esc(plan.usd_high) + '"></label>' +
      '<div class="btnrow"><button class="btn primary" type="button" id="ep-save">Save Price</button></div>' +
      '<div id="ep-out"></div>' +
      '<p class="mono" style="color:var(--faint)">Saved to the backend; the plans sheet and invoices read it live.</p>');
    document.getElementById("ep-save").addEventListener("click", function () {
      var out = document.getElementById("ep-out");
      out.innerHTML = ui.loading("Saving price");
      api.put("/api/admin/plans/" + encodeURIComponent(planId), {
        inr_low: Number(document.getElementById("ep-inr-low").value),
        inr_high: Number(document.getElementById("ep-inr-high").value),
        usd_low: Number(document.getElementById("ep-usd-low").value),
        usd_high: Number(document.getElementById("ep-usd-high").value),
      }).then(function () {
        ui.closeDrawer();
        admRerender();
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  }

  /* Parity migration 1: classic Provider Settings modal as a dialog
     drawer. Catalog + saved selection load live; Save shows backend
     validation verbatim; Test Connection probes the saved selection. */
  function providerSettingsCard(sel, failed) {
    var summary = failed ? ui.loadError(failed.message)
      : sel ? "<dl class=\"kv\"><dt>saved</dt><dd class=\"mono\">" + ui.esc(sel.provider) +
        " / " + ui.esc(sel.model) + "</dd><dt>key</dt><dd class=\"mono\">" +
        ui.esc(sel.key_masked || "none") + "</dd><dt>status</dt><dd>" +
        ui.pill(sel.status || "unknown") + "</dd></dl>"
      : ui.empty("No saved selection", "Open settings to pick a provider.");
    return summary +
      '<div class="btnrow"><button class="btn primary" type="button" id="ps-open">Open Provider Settings</button></div>';
  }

  function wireProviderSettings() {
    var btn = document.getElementById("ps-open");
    if (!btn) { return; }
    btn.addEventListener("click", function () {
      ui.openDrawer("Provider Settings", ui.loading("Loading catalog"));
      api.getAll([
        { key: "cat", path: "/settings/catalog" },
        { key: "sel", path: "/settings/provider" },
      ]).then(function (res) {
        var host = document.querySelector("#drawer-root .drawer-b");
        if (!host) { return; }
        if (!res.ok.cat) {
          host.innerHTML = ui.loadError((res.failed.cat && res.failed.cat.message) || "catalog unavailable");
          return;
        }
        var providers = res.ok.cat.providers || {};
        var sel = res.ok.sel || {};
        host.innerHTML =
          '<label class="fld"><span>Provider</span><select id="ps-provider">' +
          Object.keys(providers).map(function (name) {
            return '<option value="' + ui.esc(name) + '"' + (name === sel.provider ? " selected" : "") + ">" +
              ui.esc((providers[name] || {}).label || name) + "</option>";
          }).join("") + "</select></label>" +
          '<label class="fld"><span>Model</span><select id="ps-model"></select></label>' +
          '<label class="fld"><span>API key (blank keeps saved)</span>' +
          '<input type="text" id="ps-key" placeholder="sk-..." autocomplete="off"></label>' +
          '<p class="mono" id="ps-current">Saved: ' + ui.esc(sel.provider || "--") + " / " +
          ui.esc(sel.model || "--") + " · Key: " + ui.esc(sel.key_masked || "none") +
          " · " + ui.esc(sel.status || "--") + "</p>" +
          '<div class="btnrow"><button class="btn primary" type="button" id="ps-save">Save</button>' +
          '<button class="btn" type="button" id="ps-test">Test Connection</button></div>' +
          '<div id="ps-out"></div>';
        var modelSel = document.getElementById("ps-model");
        function fillModels() {
          var p = document.getElementById("ps-provider").value;
          var models = (providers[p] || {}).models || [];
          modelSel.innerHTML = models.map(function (m) {
            var name = typeof m === "string" ? m : (m.id || m.name);
            return '<option value="' + ui.esc(name) + '"' + (name === sel.model ? " selected" : "") + ">" +
              ui.esc(name) + "</option>";
          }).join("");
        }
        document.getElementById("ps-provider").addEventListener("change", fillModels);
        fillModels();
        document.getElementById("ps-save").addEventListener("click", function () {
          var out = document.getElementById("ps-out");
          out.innerHTML = ui.loading("Saving");
          api.post("/settings/provider", {
            provider: document.getElementById("ps-provider").value,
            model: modelSel.value,
            api_key: document.getElementById("ps-key").value,
          }).then(function (d) {
            document.getElementById("ps-key").value = "";
            document.getElementById("ps-current").textContent = "Saved: " + d.provider + " / " + d.model +
              " · Key: " + (d.key_masked || "none") + " · " + d.status;
            out.innerHTML = "<p>" + ui.pill("connected") + " Saved.</p>";
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
        });
        document.getElementById("ps-test").addEventListener("click", function () {
          var out = document.getElementById("ps-out");
          out.innerHTML = ui.loading("Testing saved selection");
          api.post("/settings/provider/test", {}).then(function (d) {
            out.innerHTML = d.success
              ? "<p>" + ui.pill("connected") + " Connection OK: " + ui.esc(d.detail || d.provider || "") + "</p>"
              : ui.loadError("Connection failed: " + (d.error || "unknown error"));
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
        });
      });
    });
  }

  /* Sales-lead inbox: admin-only by server verdict (users:manage).
     Non-admins see the honest 403 state, never the rows. */
  function leadsCard(leads, failed) {
    if (!api.hasSession()) {
      return ui.signinRequired("Sales Leads");
    }
    if (failed) {
      return failed.status === 403
        ? ui.empty("Admins only", "The lead inbox needs an org-admin role. Quote requests still save from #/plans.")
        : ui.loadError(failed.message);
    }
    var rows = ((leads || {}).leads || []);
    if (!rows.length) {
      return ui.empty("No leads yet", "Quote requests from #/plans land here.");
    }
    return ui.table([
      { label: "Date", key: "created_at", render: function (v) { return ui.esc(ui.fmtTime(v)); } },
      { label: "Name", key: "name" },
      { label: "Company", key: "company" },
      { label: "Email", key: "email" },
      { label: "Phone", key: "phone" },
      { label: "Plan", key: "plan_name" },
      { label: "Message", key: "message" },
    ], rows);
  }

  function billingHtml(plans, sub, tiers) {
    if (!plans) {
      return ui.signinRequired("Billing") + "<p class=\"mono\" style=\"color:var(--faint)\">Current tier (public): " +
        ui.esc((tiers && tiers.current) || "--") + "</p>";
    }
    var planName = (sub && sub.plan && sub.plan.name) || (sub && sub.plan_id) || "--";
    return "<dl class=\"kv\"><dt>current plan</dt><dd><strong>" + ui.esc(planName) + "</strong> " +
      ui.badge("live", "SUBSCRIPTION") + "</dd>" +
      "<dt>deploy tier</dt><dd class=\"mono\">" + ui.esc(plans.current_tier) + "</dd>" +
      "<dt>payment</dt><dd>" + ui.badge("unav", "NOT_IMPLEMENTED") + "</dd>" +
      "<dt>plans</dt><dd class=\"mono\">" + ui.esc(JSON.stringify(plans.plans).slice(0, 200)) + "</dd>" +
      "<dt>subscription</dt><dd class=\"mono\">" + ui.esc(JSON.stringify(sub).slice(0, 200)) + "</dd></dl>" +
      "<p>" + ui.esc(plans.note || "") + "</p>" +
      '<p><a class="btn sm" href="#/plans">Open Plans &amp; Billing</a></p>';
  }

  /* ---------------- 25 Plans & Billing ----------------
     FINAL premium price sheet (display) + quote-request leads
     (server). Payment mode is DIRECT ONLY: no gateway, no card
     input. "Request Quote" / "Contact Sales" open a lead
     form saved to POST /api/leads. Feature gates still read the
     enforced subscription record, shown as one strip when signed
     in. Premium positioning only. */
  var MONTHLY_PLANS = [
    { id: "pro", name: "Pro", inr: "₹9,999 /month", usd: "$199 /month",
      badge: "", btn: "Request Quote", feats: [
      "10 Agents", "Automatic Scan", "Basic Threat Lab",
      "Real-time Threat Map", "Basic Reports PDF",
      "Email Support 2 days", "Self Onboarding", "No SLA"] },
    { id: "pro_max", name: "Pro Max", inr: "₹29,999 /month", usd: "$599 /month",
      badge: "Most Popular", btn: "Request Quote", feats: [
      "50 Agents", "Automatic Scan", "Full Threat Lab",
      "Continuous Monitor", "Real-time Threat Map", "Compliance Reports",
      "Priority Email Support", "Self Onboarding", "No SLA"] },
    { id: "pro_ultra", name: "Pro Ultra", inr: "₹99,999 /month", usd: "$1,999 /month",
      badge: "Best Value", btn: "Request Quote", feats: [
      "100 Agents", "Automatic Scan", "Full Threat Lab",
      "Continuous Monitor", "Real-time Threat Map",
      "Red Team Automatic Scan", "Compliance Evidence",
      "Board Report Basic", "Priority Support", "Self Onboarding",
      "No SLA"] },
  ];
  var ENTERPRISE_PLANS = [
    { id: "audit_single", name: "Single Audit", inr: "₹500,000 - ₹1,000,000",
      usd: "$15,000 - $30,000", badge: "", btn: "Contact Sales", feats: [
      "One-time Full Audit", "Automatic + Manual Review",
      "Findings Report", "Fix Plan", "1 Week Support"] },
    { id: "redteam_operation", name: "Full Red Team Operation",
      inr: "₹2,500,000 - ₹5,000,000", usd: "$75,000 - $150,000",
      badge: "Most Advanced", btn: "Contact Sales", feats: [
      "Automated Red Team Simulation (simulated, no human red team)", "Simulated Attack Demo (simulated, no real hacking)",
      "Loss Quantification in $ / ₹", "Board Report",
      "Fix Verification", "1 Month Support"] },
    { id: "enterprise_yearly", name: "Yearly Enterprise",
      inr: "₹10,000,000 - ₹20,000,000 (₹10M - ₹20M)", usd: "$150,000 - $300,000",
      badge: "Enterprise", btn: "Contact Sales", feats: [
      "Unlimited Agents", "Automatic Red Team (simulated)",
      "Continuous Protection Full Year",
      "Board Report + Full Compliance Evidence", "Business-hours Support (Mon-Fri, see SLA v1)",
      "Support via Tickets (see Support page)", "SLA v1 after sign-off (see SLA.md)",
      "Onboarding by Our Team", "NDA"] },
  ];
  var PLAN_NAMES = {};
  MONTHLY_PLANS.concat(ENTERPRISE_PLANS).forEach(function (p) {
    PLAN_NAMES[p.id] = p.name;
  });
  var DIFF_ROWS = [
    { k: "Agents", m: "Monthly: Pro Ultra, up to 100", e: "Enterprise: Unlimited" },
    { k: "Scan", m: "Monthly: Automatic scan", e: "Enterprise: Automatic Red Team (simulated)" },
    { k: "Report", m: "Monthly: Normal PDF", e: "Enterprise: Board Report + Compliance Evidence" },
    { k: "Support", m: "Monthly: Email, 2 days", e: "Enterprise: Business-hours + Tickets (see SLA v1)" },
    { k: "SLA", m: "Monthly: No SLA", e: "Enterprise: SLA v1 after sign-off (see SLA.md)" },
    { k: "Onboarding", m: "Monthly: Self setup", e: "Enterprise: Onboarding by our team" },
  ];

  function planCurrency() {
    try {
      return window.sessionStorage.getItem("kryomshield_currency") === "usd" ? "usd" : "inr";
    } catch (err) { return "inr"; }
  }

  function setPlanCurrency(cur) {
    try { window.sessionStorage.setItem("kryomshield_currency", cur); } catch (err) { /* memory only */ }
  }

  function planCards(plans, cur) {
    return plans.map(function (p) {
      var feats = '<ul class="plan-feats">' + p.feats.map(function (f) {
        return "<li>" + ui.esc(f) + "</li>";
      }).join("") + "</ul>";
      return ui.card(p.name,
        '<div class="plan-price" data-plan-price="' + p.id + '">' + ui.esc(cur === "usd" ? p.usd : p.inr) + "</div>" + feats +
        '<div class="btnrow"><button class="btn primary" type="button" data-quote="' + p.id + '">' +
        ui.esc(p.btn) + "</button></div>",
        { span: "s4", headRight: p.badge ? ui.badge("live", p.badge) : "" });
    }).join("");
  }

  /* Backend prices win: after the sheet renders with its built-in
     fallback amounts, live prices from /api/plans replace them so an
     Admin price edit shows here without a redeploy. */
  function refreshPlanPrices(root, cur) {
    api.get("/api/plans").then(function (data) {
      var byId = {};
      ((data && data.plans) || []).forEach(function (p) { byId[p.plan_id] = p; });
      Array.prototype.forEach.call(root.querySelectorAll("[data-plan-price]"), function (el) {
        var p = byId[el.getAttribute("data-plan-price")];
        if (!p) { return; }
        var low = cur === "usd" ? p.usd_low : p.inr_low;
        var high = cur === "usd" ? p.usd_high : p.inr_high;
        var sym = cur === "usd" ? "$" : "\u20B9";
        function grp(v) {
          try {
            return Number(v).toLocaleString(cur === "usd" ? "en-US" : "en-IN", { maximumFractionDigits: 0 });
          } catch (err) { return String(v); }
        }
        var text = Number(low) === Number(high) ? sym + grp(low) : sym + grp(low) + " - " + sym + grp(high);
        if (p.kind === "monthly") { text += " /month"; }
        el.textContent = text;
      });
    }).catch(function () { /* fallback amounts stay */ });
  }

  Views.plans = function (view) {
    view.innerHTML = ui.viewHead("25", "Plans & Billing", "Premium price sheet and quote requests (Direct payment only).",
      ui.badge("unav", "DIRECT ONLY — NO GATEWAY")) +
      '<div id="pl-body">' + ui.loading("Loading plans") + "</div>";
    renderPlans();
  };

  function renderPlans() {
    var body = document.getElementById("pl-body");
    if (!body) { return; }
    var cur = planCurrency();
    var toggle =
      '<div class="filterbar" role="group" aria-label="Currency">' +
      '<button class="btn sm' + (cur === "inr" ? " primary" : "") + '" type="button" data-cur="inr">India (₹ INR)</button>' +
      '<button class="btn sm' + (cur === "usd" ? " primary" : "") + '" type="button" data-cur="usd">Global ($ USD)</button>' +
      '<span class="mono" style="color:var(--faint)">Premium pricing only.</span></div>';
    var diff = ui.table([
      { label: "", key: "k" },
      { label: "Monthly", key: "m" },
      { label: "Enterprise", key: "e" },
    ], DIFF_ROWS);
    body.innerHTML = toggle + '<div id="pl-current"></div>' +
      "<h2>Monthly Subscription</h2>" + '<div class="grid" id="pl-monthly">' + planCards(MONTHLY_PLANS, cur) + "</div>" +
      "<h2>One-Time Enterprise Audit</h2>" + '<div class="grid" id="pl-onetime">' + planCards(ENTERPRISE_PLANS, cur) + "</div>" +
      '<div class="grid">' +
      ui.card("Monthly vs Enterprise", diff, { span: "s12" }) +
      ui.card("Why Premium",
        "<p>KryomShield is premium because it gives all features in one platform - " +
        "Threat Lab, Continuous Monitor, Red Team, Compliance. Cheap tools give only one part.</p>",
        { span: "s12" }) + "</div>" +
      '<p class="mono">Support is business-hours only. No 24/7 staffed support is claimed. ' +
      "SLA v1 applies only after sign-off. Demos are simulated.</p>";
    body.querySelectorAll("[data-cur]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setPlanCurrency(btn.getAttribute("data-cur"));
        renderPlans();
      });
    });
    body.querySelectorAll("[data-quote]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        openQuoteDrawer(btn.getAttribute("data-quote"));
      });
    });
    refreshPlanPrices(body, cur);
    if (api.hasSession()) {
      api.get("/api/platform/billing/subscription").then(function (sub) {
        var host = document.getElementById("pl-current");
        if (host) {
          host.innerHTML = '<div class="grid">' + ui.card("Current subscription (server record)",
            "<dl class=\"kv\"><dt>plan</dt><dd class=\"mono\">" + ui.esc(sub.plan_id || "--") + "</dd>" +
            "<dt>status</dt><dd class=\"mono\">" + ui.esc(sub.status || "--") + "</dd>" +
            "<dt>payment</dt><dd>" + ui.badge("unav", "DIRECT ONLY") + "</dd></dl>" +
            "<p>Feature gates read this record via /api/platform/org/entitlement, not the sheet below.</p>",
            { span: "s12" }) + "</div>";
        }
      }).catch(function () { /* sheet stays public without it */ });
    }
  }

  function openQuoteDrawer(planId) {
    var name = PLAN_NAMES[planId] || planId;
    ui.openDrawer("Request Quote — " + name,
      "<p>Our team will contact you. Payment via Direct Bank Transfer / Invoice.</p>" +
      '<label class="fld"><span>Name</span><input type="text" id="q-name" autocomplete="name"></label>' +
      '<label class="fld"><span>Company Name</span><input type="text" id="q-company" autocomplete="organization"></label>' +
      '<label class="fld"><span>Email</span><input type="text" id="q-email" autocomplete="email" placeholder="you@company.com"></label>' +
      '<label class="fld"><span>Phone</span><input type="text" id="q-phone" autocomplete="tel" placeholder="optional"></label>' +
      '<label class="fld"><span>Plan Selected</span><input type="text" id="q-plan" value="' + ui.esc(name) +
      '" readonly aria-readonly="true"></label>' +
      '<label class="fld"><span>Message</span><input type="text" id="q-msg" placeholder="What do you need?"></label>' +
      '<div class="btnrow"><button class="btn primary" type="button" id="q-send">Send Request</button></div>' +
      '<div id="q-out"></div>');
    document.getElementById("q-send").addEventListener("click", function () {
      var out = document.getElementById("q-out");
      var payload = {
        name: document.getElementById("q-name").value.trim(),
        company: document.getElementById("q-company").value.trim(),
        email: document.getElementById("q-email").value.trim(),
        phone: document.getElementById("q-phone").value.trim(),
        plan_id: planId,
        message: document.getElementById("q-msg").value.trim(),
      };
      if (!payload.name || !payload.company || !payload.email) {
        out.innerHTML = ui.loadError("Name, Company Name, and Email are required.");
        return;
      }
      out.innerHTML = ui.loading("Sending request");
      api.post("/api/leads", payload).then(function () {
        out.innerHTML = "<p>" + ui.pill("connected") +
          " Request received. Our team will contact you. No SLA is currently offered. " +
          "Payment via Direct Bank Transfer / Invoice.</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  }
})();
