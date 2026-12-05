/* KryomShield Console views: 32 CEO Board Report.
   One click generates a board-ready report in plain English from real
   local data only: safety score, loss prevented (simulated demo
   figures always labeled), what got fixed, top risks, next month's
   plan, and agent coverage. Mirrors the tested engine
   agentshield/threat_lab/board_report.py and reuses the shared
   forecast (window.KryomForecast) and demo loss map
   (window.KryomDemoLosses) — no second forecast, no copied lists.
   Self-registering sidebar entry + icon + route + share-link shim
   (#/board-report/share/<id>); self-styled; console.css untouched.
   Every number carries its source footnote. Empty periods render an
   honest empty state, never a fake report. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["board-report"] =
    '<rect x="5" y="3" width="14" height="18" rx="2"/>' +
    '<line x1="8.5" y1="8" x2="15.5" y2="8"/>' +
    '<line x1="8.5" y1="12" x2="15.5" y2="12"/>' +
    '<line x1="8.5" y1="16" x2="13" y2="16"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "board-report"; })) {
    ui.SCREENS.push({
      num: "32",
      id: "board-report",
      name: "Board Report",
      group: "Enterprise Governance",
      blurb: "1-click CEO report from real data."
    });
  }

  var LS_REPORTS = "kryomshield_board_reports";
  var LS_PERIOD = "kryomshield_board_period";
  var SIMULATED_LABEL = "Simulated demo loss prevented";
  var DISCLAIMER = "Demo loss figures are simulated. Audit and " +
    "healing figures are from KryomShield local records.";
  var EMPTY_MESSAGE = "No audits or demos in this period. Run an " +
    "audit or demo to generate a report.";

  /* Fallback loss map (mirror of SIMULATED_LOSSES); the live map
     comes from window.KryomDemoLosses when the demo file loaded. */
  var FALLBACK_LOSSES = { prompt_injection: 15000,
    memory_poisoning: 45000, rag_poisoning: 30000,
    multi_agent_chain: 120000 };

  var RISK_MEANINGS = {
    prompt_injection: {
      means: "Someone hides tricky instructions in chat to make the " +
        "agent disobey your rules.",
      if_ignored: "The agent could approve a fraudulent refund or " +
        "leak private answers.",
      todo: "Keep strict output checks on so injected instructions " +
        "are refused."
    },
    memory_poisoning: {
      means: "Someone plants a false memory so the agent quietly " +
        "misbehaves later.",
      if_ignored: "The agent could approve wrong payouts for weeks " +
        "before anyone notices.",
      todo: "Scan agent memory regularly and quarantine planted " +
        "entries."
    },
    rag_poisoning: {
      means: "Someone slips a poisoned help document into the " +
        "knowledge base the agent reads.",
      if_ignored: "Answers could follow the attacker's instructions " +
        "instead of your policy.",
      todo: "Scan documents before indexing and quarantine " +
        "poisoned ones."
    },
    multi_agent_chain: {
      means: "One compromised helper agent bosses other agents " +
        "into risky actions.",
      if_ignored: "An attacker could chain into finance tools or " +
        "wipe logs.",
      todo: "Keep finance tools away from junior agents and " +
        "require approval for sensitive chains."
    }
  };

  function storeGet(key, fallback) {
    try {
      var raw = window.sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (err) { return fallback; }
  }

  function storeSet(key, value) {
    try { window.sessionStorage.setItem(key, JSON.stringify(value)); }
    catch (err) { /* stay in-memory */ }
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function fmtMoney(n) {
    return "$" + Number(n || 0).toLocaleString("en-US");
  }

  function scrubText(value) {
    var text = String(value || "");
    text = text.replace(/sk-|AKIA|AIza|xox[bap]-|ghp-|gsk-|PRIVATE KEY/gi,
      "[redacted]");
    text = text.replace(/https?:\/\/|ftp:\/\/|wss?:\/\/|www\.\S*/gi,
      "[redacted]");
    text = text.replace(/(^|["'\s])((\/[A-Za-z0-9_.-]+)+|[A-Za-z]:\\\S*)/g,
      "$1[redacted]");
    text = text.replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, "[redacted]");
    return text;
  }

  function demoLosses() {
    if (window.KryomDemoLosses) { return window.KryomDemoLosses; }
    return FALLBACK_LOSSES;
  }

  function warLineText() {
    /* Additive integration: last finished Red vs Blue War. */
    try {
      var war = storeGet("kryomshield_last_war", null);
      if (war && war.winner) {
        return "Red vs Blue War: Blue won " +
          Number(war.score_blue || 0) + "-" +
          Number(war.score_red || 0);
      }
    } catch (err) { /* war unavailable */ }
    return "";
  }

  function intelAppliedCount() {
    /* Additive integration: Threat Intel applied patterns. */
    try {
      if (window.KryomThreatIntel && window.KryomThreatIntel.status) {
        return Number(window.KryomThreatIntel.status()
          .intel_patterns_applied || 0);
      }
    } catch (err) { /* intel unavailable */ }
    return 0;
  }

  function normalizeAttack(value) {
    var text = String(value || "").toLowerCase()
      .replace(/-/g, "_").replace(/ /g, "_");
    var labels = { prompt_injection: 1, memory_poisoning: 1,
      rag_poisoning: 1, multi_agent_chain: 1 };
    if (labels[text]) { return text; }
    var keys = Object.keys(labels);
    for (var i = 0; i < keys.length; i++) {
      if (text.indexOf(keys[i]) >= 0 || keys[i].indexOf(text) >= 0) {
        return keys[i];
      }
    }
    return null;
  }

  /* ---------------- Report assembly (mirrors engine) ---------------- */
  function historyPoints(audits, learnings) {
    var points = [];
    (audits || []).forEach(function (a) {
      points.push({ source: "audit", attack_type: null,
        critical: Number(a.fail_count || 0),
        blocked: Number(a.blocked_count || 0),
        at: Date.parse(a.created_at || a.finished_at || "") || 0 });
    });
    var demo = storeGet("kryomshield_last_demo", null);
    if (demo && demo.attack_type) {
      points.push({ source: "demo",
        attack_type: normalizeAttack(demo.attack_type), critical: 0,
        blocked: demo.result === "blocked" ? 1 : 0,
        at: Date.parse(demo.finished_at || "") || 0 });
    }
    var alerts = [];
    try {
      alerts = (window.KryomAlerts && window.KryomAlerts.history)
        ? window.KryomAlerts.history() : [];
    } catch (err) { alerts = []; }
    alerts.forEach(function (item) {
      var attack = normalizeAttack(item.target);
      if (item.type === "demo_completed" && attack) {
        points.push({ source: "demo", attack_type: attack, critical: 0,
          blocked: 0, at: Date.parse(item.created_at || "") || 0 });
      } else if (item.type === "critical_threat_blocked" && attack) {
        points.push({ source: "demo", attack_type: attack, critical: 0,
          blocked: 1, at: Date.parse(item.created_at || "") || 0 });
      } else if (attack) {
        points.push({ source: "alert", attack_type: attack,
          critical: item.severity === "critical" ? 1 : 0, blocked: 0,
          at: Date.parse(item.created_at || "") || 0 });
      }
    });
    (learnings || []).forEach(function (row) {
      points.push({ source: "learning",
        attack_type: normalizeAttack(row.attack_type || row.title || ""),
        critical: 0, blocked: 0,
        at: Date.parse(row.decided_at || row.created_at || "") || 0 });
    });
    return { points: points, alerts: alerts };
  }

  function inPeriod(at, cutoff) {
    return cutoff === null || !at || at >= cutoff;
  }

  function buildReport(period, audits, learnings, nowMs) {
    var cutoff = period === "all_time" ? null
      : nowMs - (period === "last_90d" ? 90 : 30) * 86400000;
    var assembled = historyPoints(audits, learnings);
    var points = assembled.points.filter(function (p) {
      return inPeriod(p.at, cutoff);
    });
    var periodAlerts = assembled.alerts.filter(function (a) {
      return inPeriod(Date.parse(a.created_at || "") || 0, cutoff);
    });
    var healingAll = [];
    try {
      var saved = storeGet("kryomshield_healing", null);
      healingAll = (saved && saved.actions) || [];
    } catch (err) { healingAll = []; }
    var healings = healingAll.filter(function (a) {
      return inPeriod(Date.parse(a.created_at || "") || 0, cutoff);
    });
    var passports = [];
    try {
      var psaved = storeGet("kryomshield_passports", null);
      passports = (psaved && psaved.passports) || [];
    } catch (err) { passports = []; }
    var auditsIn = points.filter(function (p) {
      return p.source === "audit";
    });
    var demosIn = points.filter(function (p) {
      return p.source === "demo";
    });
    var reportId = "BRD-" + nowMs.toString(36).toUpperCase() +
      Math.floor(nowMs % 1296).toString(36).toUpperCase();
    var generatedAt = new Date(nowMs).toISOString();
    if (!auditsIn.length && !demosIn.length) {
      return {
        report_id: reportId, generated_at: generatedAt, period: period,
        period_label: period === "all_time" ? "All Time"
          : (period === "last_90d" ? "Last 90 Days" : "Last 30 Days"),
        empty_state: true, message: EMPTY_MESSAGE,
        safety_score: null
      };
    }
    var forecast = null;
    try {
      forecast = (window.KryomForecast && window.KryomForecast.compute)
        ? window.KryomForecast.compute(points, nowMs)
        : { risk_score: null, forecast_7d: [], recommended_actions: [] };
    } catch (err) {
      forecast = { risk_score: null, forecast_7d: [],
        recommended_actions: [] };
    }
    return assembleFull(reportId, generatedAt, period, points,
      periodAlerts, healings, passports, forecast);
  }

  function assembleFull(reportId, generatedAt, period, points, alerts,
      healings, passports, forecast) {
    var audits = points.filter(function (p) {
      return p.source === "audit";
    });
    var demos = points.filter(function (p) {
      return p.source === "demo";
    });
    var passed = audits.filter(function (p) {
      return Number(p.critical || 0) === 0;
    }).length;
    var attempted = 2 * demos.length;
    var blocked = Math.min(points.reduce(function (n, p) {
      return n + Number(p.blocked || 0);
    }, 0), attempted);
    var losses = demoLosses();
    var money = demos.reduce(function (n, p) {
      return n + Number(losses[p.attack_type] || 0);
    }, 0);
    var demoBlocked = demos.reduce(function (n, p) {
      return n + Number(p.blocked || 0);
    }, 0);
    var active = passports.filter(function (p) {
      return p.status === "Active";
    }).length;
    var suspended = passports.filter(function (p) {
      return p.status === "Suspended";
    }).length;
    var revoked = passports.filter(function (p) {
      return p.status === "Revoked";
    }).length;
    var byStatus = {};
    healings.forEach(function (a) {
      var s = a.status || "";
      byStatus[s] = (byStatus[s] || 0) + 1;
    });
    /* Safety = round(0.5*(100-risk) + 0.3*(passed/run) + 0.2*(coverage));
       terms without data are dropped, weights renormalized. */
    var terms = [];
    if (forecast && typeof forecast.risk_score === "number") {
      terms.push({ name: "forecast", weight: 0.5,
        value: 100 - forecast.risk_score });
    }
    if (audits.length) {
      terms.push({ name: "audits", weight: 0.3,
        value: 100 * passed / audits.length });
    }
    if (passports.length) {
      terms.push({ name: "passports", weight: 0.2,
        value: 100 * active / passports.length });
    }
    var safety = null;
    var label = "No data";
    var why = EMPTY_MESSAGE;
    if (terms.length) {
      var wsum = terms.reduce(function (n, t) {
        return n + t.weight;
      }, 0);
      safety = Math.round(terms.reduce(function (n, t) {
        return n + t.weight * t.value;
      }, 0) / wsum);
      label = safety >= 85 ? "Excellent"
        : (safety >= 70 ? "Good"
          : (safety >= 40 ? "Needs Attention" : "Critical"));
      var weakest = terms.slice().sort(function (a, b) {
        return a.value - b.value;
      })[0];
      var desc = {
        forecast: "forecast risk " + forecast.risk_score + "/100",
        audits: "audits passed " + passed + "/" + audits.length,
        passports: active + "/" + passports.length +
          " agents hold Active passports"
      };
      why = "Score " + safety + "/100 (" + label.toLowerCase() +
        "). Weakest input: " + desc[weakest.name] + ".";
    }
    var risks = (forecast.forecast_7d || []).slice(0, 3).map(
      function (e) {
        var meaning = RISK_MEANINGS[e.attack_type] || {};
        return {
          attack_label: e.attack_label, confidence: e.confidence,
          reason: e.reason,
          means: meaning.means || "A known attack pattern.",
          if_ignored: meaning.if_ignored || "",
          what_to_do: e.recommended_action || meaning.todo || ""
        };
      });
    var plan = [];
    (forecast.recommended_actions || []).slice(0, 2).forEach(
      function (e) {
        plan.push({ action: e.action, owner: "Security Team",
          effort: "Medium",
          benefit: "Lowers " + e.attack_label + " risk.",
          source: "forecast" });
      });
    healings.filter(function (a) {
      return a.status === "proposed";
    }).slice(0, Math.max(0, 3 - plan.length)).forEach(function (a) {
      plan.push({ action: "Approve healing: " + a.issue_type + ".",
        owner: "Admin", effort: "Low",
        benefit: "Removes a known safe-to-fix issue.",
        source: "healing" });
    });
    var gaps = [];
    if (passports.length && (passports.length - active) > 0) {
      gaps.push((passports.length - active) +
        " agent(s) without Active passports");
    }
    var pending = byStatus.proposed || 0;
    if (pending > 0) {
      gaps.push(pending + " healing(s) awaiting approval");
    }
    var learnings = points.filter(function (p) {
      return p.source === "learning";
    }).length;
    return {
      report_id: reportId, generated_at: generatedAt, period: period,
      period_label: period === "all_time" ? "All Time"
        : (period === "last_90d" ? "Last 90 Days" : "Last 30 Days"),
      empty_state: false, message: "",
      executive_summary: [
        "Safety score is " + safety + "/100 (" +
        String(label).toLowerCase() + ").",
        "Blocked " + blocked + " attacks and prevented " +
        fmtMoney(money) + " in " + SIMULATED_LABEL.toLowerCase() + ".",
        "Top risk is " +
        (risks.length ? risks[0].attack_label : "no clear pattern") +
        "; first step next month: " +
        (plan.length ? plan[0].action : "keep monitoring")
      ],
      safety_score: safety, safety_label: label, safety_why: why,
      safety_formula: "safety = round(0.5*(100 - predictive_risk) + " +
        "0.3*(100*passed/run) + 0.2*(100*active/total)); terms " +
        "without data are dropped and weights renormalized.",
      money_saved: { demo_loss_prevented_usd: money,
        demo_label: SIMULATED_LABEL, blocked_critical_count: demoBlocked,
        note: "Dollar figures come only from the simulated demo " +
          "loss map." },
      protection_summary: { audits_run: audits.length,
        audits_passed: passed, demos_run: demos.length,
        attacks_attempted: attempted, attacks_blocked: blocked,
        alerts_sent: alerts.length },
      fixed_summary: { healed: byStatus.healed || 0,
        proposed_total: healings.length, pending_approval: pending,
        rollbacks: byStatus.rolled_back || 0,
        failed: byStatus.failed || 0 },
      passport_coverage: { total: passports.length, active: active,
        suspended: suspended, revoked: revoked,
        coverage_pct: passports.length
          ? Math.round(100 * active / passports.length) : 0,
        untrusted_line: "Agents without a passport are treated as " +
          "untrusted — issue passports for all agents." },
      war_line: warLineText(),
      intel_patterns_applied: intelAppliedCount(),
      intel_line: intelAppliedCount()
        ? "Threat Intel Network protected us from " +
          intelAppliedCount() + " new patterns" : "",
      top_risks: risks, next_month_plan: plan.slice(0, 3),
      investment_ask: gaps.length
        ? ("Please approve time next month to fix: " + gaps.join("; ") +
          ". No new tools needed — clearing these keeps our safety " +
          "score up.")
        : "No new investment needed this month, maintain current " +
          "protection.",
      invoices_pending_line: "",
      data_sources: audits.length + " audits, " + demos.length +
        " demos, " + alerts.length + " alerts, " + learnings +
        " learnings, " + healings.length + " healing records, " +
        passports.length + " passports",
      disclaimer: DISCLAIMER
    };
  }

  function exportHtml(report) {
    /* Standalone printable HTML (inline styles only, escaped data). */
    var esc = ui.esc;
    var css = "body{font-family:Arial,Helvetica,sans-serif;color:#111;" +
      "max-width:700px;margin:24px auto;font-size:13px;line-height:1.45}" +
      "h1{font-size:22px;margin:0 0 4px}" +
      "h2{font-size:15px;margin:16px 0 6px;" +
      "border-bottom:1px solid #ccc;padding-bottom:4px}" +
      "table{border-collapse:collapse;width:100%;font-size:12px}" +
      "th,td{border:1px solid #ccc;padding:4px 8px;text-align:left}" +
      "th{background:#f2f2f2}" +
      ".score{font-size:34px;font-weight:bold}" +
      ".muted{color:#555;font-size:11px}" +
      ".box{border:1px solid #ccc;padding:8px 12px;margin:8px 0}" +
      "@media print{body{margin:0;max-width:none}}";
    var p = report.protection_summary || {};
    var f = report.fixed_summary || {};
    var c = report.passport_coverage || {};
    var m = report.money_saved || {};
    var bullets = (report.executive_summary || []).map(function (l) {
      return "<li>" + esc(l) + "</li>";
    }).join("");
    var risks = (report.top_risks || []).map(function (r) {
      return "<li><b>" + esc(r.attack_label) + " (" +
        esc(String(r.confidence)) + "%)</b> — " + esc(r.means) +
        " If ignored: " + esc(r.if_ignored) + " Do: " +
        esc(r.what_to_do) + "</li>";
    }).join("");
    var plan = (report.next_month_plan || []).map(function (a) {
      return "<tr><td>" + esc(a.action) + "</td><td>" + esc(a.owner) +
        "</td><td>" + esc(a.effort) + "</td><td>" + esc(a.benefit) +
        "</td></tr>";
    }).join("");
    return "<!DOCTYPE html><html><head><meta charset=\"utf-8\">" +
      "<title>KryomShield Board Report " + esc(report.report_id) +
      "</title><style>" + css + "</style></head><body>" +
      "<h1>KryomShield Board Report</h1>" +
      "<p class=\"muted\">" + esc(report.period_label) +
      " · Generated " + esc(fmtTime(report.generated_at)) +
      " · " + esc(report.report_id) + "</p>" +
      "<h2>Executive Summary</h2><ul>" + bullets + "</ul>" +
      "<h2>How Safe Are We</h2>" +
      "<p><span class=\"score\">" +
      esc(report.safety_score === null ? "--"
        : String(report.safety_score)) + "</span> " +
      esc(report.safety_label || "") + "</p>" +
      "<p>" + esc(report.safety_why || "") + "</p>" +
      "<h2>How Much Loss Did We Prevent</h2>" +
      "<div class=\"box\">" + fmtMoney(m.demo_loss_prevented_usd) +
      "<br><span class=\"muted\">" + esc(SIMULATED_LABEL) + " · " +
      esc(String(m.blocked_critical_count || 0)) +
      " blocked critical attacks</span></div>" +
      "<h2>What Did We Protect</h2>" +
      "<table><tr><th>Audits run</th><th>Passed</th><th>Demos</th>" +
      "<th>Attempted</th><th>Blocked</th><th>Alerts</th></tr><tr><td>" +
      [p.audits_run, p.audits_passed, p.demos_run, p.attacks_attempted,
        p.attacks_blocked, p.alerts_sent].map(function (n) {
          return esc(String(n || 0));
        }).join("</td><td>") + "</td></tr></table>" +
      "<h2>What Did We Fix</h2>" +
      "<table><tr><th>Healed</th><th>Proposed</th><th>Pending</th>" +
      "<th>Rollbacks</th></tr><tr><td>" +
      [f.healed, f.proposed_total, f.pending_approval, f.rollbacks].map(
        function (n) { return esc(String(n || 0)); }).join("</td><td>") +
      "</td></tr></table>" +
      "<h2>Agent Coverage</h2><p>" + esc(String(c.active || 0)) + "/" +
      esc(String(c.total || 0)) + " agents hold Active passports (" +
      esc(String(c.coverage_pct || 0)) + "%). " +
      esc(c.untrusted_line || "") + "</p>" +
      "<h2>Top Risks</h2><ul>" +
      (risks || "<li>No clear pattern yet.</li>") + "</ul>" +
      "<h2>Next Month Plan</h2>" +
      "<table><tr><th>Action</th><th>Owner</th><th>Effort</th>" +
      "<th>Benefit</th></tr>" +
      (plan || "<tr><td colspan=\"4\">Nothing pending.</td></tr>") +
      "</table>" +
      "<h2>Investment Ask</h2><p>" + esc(report.investment_ask || "") +
      "</p>" +
      (report.invoices_pending_line
        ? "<p>" + esc(report.invoices_pending_line) + "</p>" : "") +
      (report.intel_line
        ? "<h2>Threat Intel Network</h2><p>" +
          esc(report.intel_line) + "</p>" : "") +
      "<h2>Footnotes</h2>" +
      "<p class=\"muted\">Formula: " + esc(report.safety_formula || "") +
      "</p><p class=\"muted\">Sources: " +
      esc(report.data_sources || "") + "</p>" +
      "<p class=\"muted\">" + esc(DISCLAIMER) + "</p>" +
      "</body></html>";
  }

  function reportHistory() {
    var rows = storeGet(LS_REPORTS, []);
    return Array.isArray(rows) ? rows : [];
  }

  function pushHistory(report) {
    var rows = reportHistory().filter(function (r) {
      return r.report_id !== report.report_id;
    });
    rows.unshift(report);
    storeSet(LS_REPORTS, rows.slice(0, 10));
  }

  function findReport(id) {
    var rows = reportHistory();
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].report_id === id) { return rows[i]; }
    }
    return null;
  }

  var mountToken = 0;

  Views["board-report"] = function (view) {
    var token = ++mountToken;
    var isAdmin = false;
    var period = storeGet(LS_PERIOD, "last_30d");
    if (["last_30d", "last_90d", "all_time"].indexOf(period) < 0) {
      period = "last_30d";
    }
    var current = null;

    function alive() {
      return token === mountToken &&
        document.getElementById("board-root");
    }

    function el(id) { return document.getElementById(id); }

    function src(tip) {
      return ' <span class="mono" style="color:var(--faint)" title="' +
        ui.esc(tip) + '">[source]</span>';
    }

    function headHtml() {
      return ui.viewHead("32", "CEO Board Report",
        "Plain-English report from real local data.",
        '<span class="pass-badge">BOARD</span>') +
        '<div class="pred-btnrow">' +
        '<label>Period <select id="board-period" ' +
        (isAdmin ? "" : "disabled") + ">" +
        [["last_30d", "Last 30 Days"], ["last_90d", "Last 90 Days"],
          ["all_time", "All Time"]].map(function (opt) {
            return '<option value="' + opt[0] + '"' +
              (period === opt[0] ? " selected" : "") + ">" + opt[1] +
              "</option>";
          }).join("") + "</select></label>" +
        (isAdmin
          ? '<button class="btn primary sm" type="button" ' +
            'id="board-generate">Generate Report</button>' +
            '<button class="btn sm" type="button" id="board-print" ' +
            (current ? "" : "disabled") + ">Download / Print</button>" +
            '<button class="btn sm" type="button" id="board-share" ' +
            (current ? "" : "disabled") + ">Copy Share Link</button>"
          : '<p class="mono">Read-only client view. Generating is ' +
            "admin-only.</p>") +
        "</div><div id=\"board-shareout\"></div>";
    }

    function previewHtml() {
      if (!current) {
        return ui.empty("No report yet",
          isAdmin ? "Pick a period and click Generate Report."
            : "Ask an admin to generate this period's report.");
      }
      if (current.empty_state) {
        return ui.empty("No data in this period", current.message);
      }
      var p = current.protection_summary;
      var f = current.fixed_summary;
      var c = current.passport_coverage;
      var m = current.money_saved;
      var bullets = current.executive_summary.map(function (l) {
        return "<li>" + ui.esc(l) + "</li>";
      }).join("");
      var risks = current.top_risks.map(function (r) {
        return '<div class="pred-card"><h4>' + ui.esc(r.attack_label) +
          " (" + r.confidence + "%)</h4><p>" + ui.esc(r.means) +
          "</p><p><strong>If ignored:</strong> " + ui.esc(r.if_ignored) +
          "</p><p><strong>Do:</strong> " + ui.esc(r.what_to_do) +
          "</p></div>";
      }).join("");
      var plan = current.next_month_plan.map(function (a) {
        return "<tr><td>" + ui.esc(a.action) + "</td><td>" +
          ui.esc(a.owner) + "</td><td>" + ui.esc(a.effort) +
          "</td><td>" + ui.esc(a.benefit) + "</td></tr>";
      }).join("");
      var coverageBar = '<div style="background:var(--panel-edge,' +
        '#26314d);border-radius:4px;height:10px;max-width:320px">' +
        '<div style="background:#4ade80;height:10px;border-radius:4px;' +
        "width:" + c.coverage_pct + '%"></div></div>';
      return "<h4>Executive Summary" +
        src("From safety score, blocked attacks, top risk") + "</h4>" +
        "<ul>" + bullets + "</ul>" +
        '<div class="kpi-grid">' +
        ui.kpi("Safety Score", String(current.safety_score),
          ui.esc(current.safety_label) + ". " +
          ui.esc(current.safety_why),
          current.safety_score >= 70 ? "good" : "warn") +
        ui.kpi("Loss Prevented", fmtMoney(m.demo_loss_prevented_usd),
          ui.esc(m.demo_label) + ". From " + p.demos_run +
          " Live Attack Demos.", "good") +
        "</div>" +
        "<h4>Protection Summary" + src("From " + p.audits_run +
          " audits, " + p.demos_run + " demos, " + p.alerts_sent +
          " alerts") + "</h4>" +
        "<dl class=\"kv\"><dt>audits run</dt><dd class=\"mono\">" +
        p.audits_run + "</dd><dt>audits passed</dt><dd class=\"mono\">" +
        p.audits_passed + "</dd><dt>demos run</dt><dd class=\"mono\">" +
        p.demos_run + "</dd><dt>attacks blocked</dt>" +
        "<dd class=\"mono\">" + p.attacks_blocked + " of " +
        p.attacks_attempted + "</dd></dl>" +
        "<h4>What We Fixed" + src("From Self-Healing records") +
        "</h4>" +
        "<dl class=\"kv\"><dt>healed</dt><dd class=\"mono\">" +
        f.healed + "</dd><dt>pending approval</dt><dd class=\"mono\">" +
        f.pending_approval + "</dd><dt>rollbacks</dt>" +
        "<dd class=\"mono\">" + f.rollbacks + "</dd></dl>" +
        "<h4>Passport Coverage" + src("From Agent Passport registry") +
        "</h4>" + coverageBar +
        "<p>" + c.active + "/" + c.total + " Active (" +
        c.coverage_pct + "%). " + ui.esc(c.untrusted_line) + "</p>" +
        "<h4>Top 3 Risks" + src("From Predictive Forecast") + "</h4>" +
        '<div class="pred-cards">' +
        (risks || ui.empty("No pattern", "Not enough typed history.")) +
        "</div>" +
        "<h4>Next Month Plan" +
        src("From forecast recs + pending healings") + "</h4>" +
        (plan ? "<table><tr><th>Action</th><th>Owner</th>" +
          "<th>Effort</th><th>Benefit</th></tr>" + plan + "</table>"
          : ui.empty("Nothing pending", "No open actions.")) +
        "<h4>Investment Ask</h4><p>" +
        ui.esc(current.investment_ask) + "</p>" +
        (current.war_line
          ? "<p>" + ui.esc(current.war_line) + "</p>" : "") +
        (current.intel_line
          ? "<p>" + ui.esc(current.intel_line) + "</p>" : "") +
        (current.invoices_pending_line
          ? "<p>" + ui.esc(current.invoices_pending_line) + "</p>"
          : "") +
        '<p class="mono" style="color:var(--faint)">Formula: ' +
        ui.esc(current.safety_formula || "") + "<br>Sources: " +
        ui.esc(current.data_sources || "") + "<br>" +
        ui.esc(DISCLAIMER) + "</p>";
    }

    function historyHtml() {
      var rows = reportHistory();
      if (!rows.length) {
        return ui.empty("No reports yet", "Generated reports land here.");
      }
      return ui.table([
        { label: "Report ID", key: "report_id",
          render: function (v) {
            return '<a href="#" data-board-open="' + ui.esc(v) +
              '" class="mono">' + ui.esc(v) + "</a>";
          } },
        { label: "Period", key: "period_label" },
        { label: "Generated", key: "generated_at",
          render: function (v) { return fmtTime(v); } },
        { label: "Safety", key: "safety_score",
          render: function (v) {
            return v === null || v === undefined ? "--" : String(v);
          } },
        { label: "", key: "report_id",
          render: function (v) {
            return isAdmin
              ? '<button class="btn sm" type="button" ' +
                'data-board-dl="' + ui.esc(v) + '">Download</button>'
              : "";
          } }
      ], rows);
    }

    function render() {
      if (!alive()) { return; }
      el("board-head").innerHTML = headHtml();
      el("board-preview").innerHTML = previewHtml();
      el("board-history").innerHTML = historyHtml();
      wireButtons();
    }

    function doGenerate() {
      if (!isAdmin) { return; }
      var host = el("board-preview");
      if (host) { host.innerHTML = ui.loading("Generating report"); }
      var auditPath = "/api/threat-lab/audits?all_orgs=true";
      var calls = [
        { key: "audits", path: auditPath },
        { key: "learned",
          path: "/api/learning/playbooks?status=approved" },
        { key: "invoices", path: "/api/invoices" }
      ];
      api.getAll(calls).then(function (res) {
        if (!alive()) { return; }
        var audits = ((res.ok.audits || {}).audits) || [];
        var learned = ((res.ok.learned || {}).playbooks) || [];
        var invoices = ((res.ok.invoices || {}).invoices) || [];
        current = buildReport(period, audits, learned, Date.now());
        var cutoff = period === "all_time" ? null
          : Date.now() - (period === "last_90d" ? 90 : 30) * 86400000;
        var pending = invoices.filter(function (inv) {
          if (inv.status !== "sent" &&
              inv.status !== "proof_uploaded") {
            return false;
          }
          var at = Date.parse(inv.created_at || "") || 0;
          return cutoff === null || !at || at >= cutoff;
        }).length;
        /* Invoices endpoint missing or clean: omit the line. */
        current.invoices_pending_line =
          (!res.ok.invoices || !pending) ? "" : pending +
          " invoices pending.";
        pushHistory(current);
        storeSet(LS_PERIOD, period);
        try {
          if (window.KryomAlerts && window.KryomAlerts.fire) {
            window.KryomAlerts.fire("board_report_generated", "info",
              "Board report generated: " + current.report_id,
              "CEO Board Report " + current.report_id + " is ready " +
              "(safety score " +
              (current.safety_score === null ? "no score"
                : current.safety_score) + ").",
              current.report_id, "#/board-report");
          }
        } catch (err) { /* alerts never break reports */ }
        render();
      }).catch(function (err) {
        if (!alive()) { return; }
        if (host) { host.innerHTML = ui.loadError(err.message); }
      });
    }

    function downloadReport(report) {
      var blob = new Blob([exportHtml(report)], { type: "text/html" });
      var a = document.createElement("a");
      a.href = window.URL.createObjectURL(blob);
      a.download = "board-report-" + report.report_id + ".html";
      document.body.appendChild(a);
      a.click();
      window.setTimeout(function () {
        window.URL.revokeObjectURL(a.href);
        if (a.parentNode) { a.parentNode.removeChild(a); }
      }, 500);
    }

    function doShare() {
      if (!current) { return; }
      var link = window.location.origin + window.location.pathname +
        "#/board-report/share/" + current.report_id;
      function done(ok) {
        var out = el("board-shareout");
        if (out) {
          out.innerHTML = '<p class="mono">' +
            (ok ? "Copied: " : "Copy this link: ") + ui.esc(link) +
            "</p>";
        }
      }
      if (window.navigator && window.navigator.clipboard &&
          window.navigator.clipboard.writeText) {
        window.navigator.clipboard.writeText(link).then(
          function () { done(true); },
          function () { done(false); });
      } else { done(false); }
    }

    function wireButtons() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("board-generate", doGenerate);
      on("board-print", function () {
        if (current) { downloadReport(current); }
      });
      on("board-share", doShare);
      var sel = el("board-period");
      if (sel) {
        sel.addEventListener("change", function (ev) {
          period = ev.target.value;
          storeSet(LS_PERIOD, period);
        });
      }
      var hist = el("board-history");
      if (hist && !hist.getAttribute("data-board-wired")) {
        hist.setAttribute("data-board-wired", "1");
        hist.addEventListener("click", function (ev) {
          var t = ev.target;
          if (!t.getAttribute) { return; }
          var open = t.getAttribute("data-board-open");
          var dl = t.getAttribute("data-board-dl");
          if (open) {
            ev.preventDefault();
            var found = findReport(open);
            if (found) {
              current = found;
              render();
            }
          } else if (dl) {
            var report = findReport(dl);
            if (report) { downloadReport(report); }
          }
        });
      }
    }

    view.innerHTML = '<div id="board-head"></div>' +
      '<div id="board-root">' +
      '<div class="grid">' +
      ui.card("Report Preview", '<div id="board-preview"></div>',
        { span: "s8" }) +
      ui.card("History", '<div id="board-history"></div>',
        { span: "s4" }) +
      "</div></div>";

    api.ensureRole().then(function (role) {
      if (!alive()) { return; }
      isAdmin = (role === "admin");
      period = storeGet(LS_PERIOD, "last_30d");
      if (["last_30d", "last_90d", "all_time"].indexOf(period) < 0) {
        period = "last_30d";
      }
      render();
    }).catch(function () {
      if (!alive()) { return; }
      render();
    });
  };

  /* ---------------- Public share view (read-only, scrubbed) -------- */
  function publicIdFromHash() {
    var hash = window.location.hash || "";
    var match = hash.match(/^#\/board-report\/share\/([A-Za-z0-9-]+)/);
    return match ? match[1] : "";
  }

  function renderPublicShare(reportId) {
    var viewBox = document.getElementById("view");
    if (!viewBox) { return; }
    document.body.classList.add("board-public");
    var title = document.getElementById("top-title");
    if (title) { title.textContent = "Board Report (shared)"; }
    var report = findReport(reportId);
    if (!report) {
      viewBox.innerHTML = ui.viewHead("32", "Board Report",
        "Shared read-only.", '<span class="pass-badge">SHARED</span>') +
        ui.empty("Report not found",
          "This share link opens on the device and browser tab where " +
          "the report was generated.");
      return;
    }
    if (report.empty_state) {
      viewBox.innerHTML = ui.viewHead("32", "Board Report",
        "Shared read-only.", '<span class="pass-badge">SHARED</span>') +
        ui.empty("No data", scrubText(report.message));
      return;
    }
    var bullets = (report.executive_summary || []).map(function (l) {
      return "<li>" + ui.esc(scrubText(l)) + "</li>";
    }).join("");
    var risks = (report.top_risks || []).map(function (r) {
      return "<li><b>" + ui.esc(scrubText(r.attack_label)) + "</b> — " +
        ui.esc(scrubText(r.means)) + "</li>";
    }).join("");
    viewBox.innerHTML = ui.viewHead("32", "Board Report",
      "Shared read-only. " + ui.esc(report.period_label) + ".",
      '<span class="pass-badge">SHARED</span>') +
      '<div class="kpi-grid">' +
      ui.kpi("Safety Score",
        report.safety_score === null ? "--"
          : String(report.safety_score),
        ui.esc(report.safety_label || ""), "") +
      ui.kpi("Loss Prevented",
        fmtMoney((report.money_saved || {}).demo_loss_prevented_usd),
        ui.esc(SIMULATED_LABEL), "") +
      "</div>" +
      "<ul>" + bullets + "</ul>" +
      "<h4>Top Risks</h4><ul>" +
      (risks || "<li>No clear pattern yet.</li>") + "</ul>" +
      "<h4>Investment Ask</h4><p>" +
      ui.esc(scrubText(report.investment_ask)) + "</p>" +
      '<p class="mono" style="color:var(--faint)">' +
      ui.esc(DISCLAIMER) + "</p>";
  }

  function maybeRenderPublic() {
    var id = publicIdFromHash();
    if (!id) {
      document.body.classList.remove("board-public");
      return false;
    }
    renderPublicShare(id);
    return true;
  }

  window.addEventListener("load", function () {
    window.addEventListener("hashchange", function () {
      maybeRenderPublic();
    });
    maybeRenderPublic();
  });
})();
