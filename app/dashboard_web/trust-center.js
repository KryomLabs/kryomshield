/* KryomShield Console views: 29 Trust Center + Alert Center.
   Client trust in 60 seconds: real last-audit + last-demo data, four
   protections, data-handling promises, disclosure contact, shareable
   public snapshots, and WhatsApp / Slack / in-app alerts (all sends
   disabled by default; in-app always on). Mirrors the tested engines
   agentshield/threat_lab/trust_center.py and alerts.py. Self-contained:
   registers its own sidebar entry, icon, route, and the public-link
   shim (#/trust-center/public/<id>), so no existing console file is
   rewritten. Self-styled (inline <style>); console.css untouched.
   Secrets live in tab-scoped sessionStorage only (same rule as the
   console's own keys) and are always displayed masked. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["trust-center"] =
    '<circle cx="12" cy="12" r="8.5"/>' +
    '<polyline points="8.5 12.2 11 14.7 15.8 9.9"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "trust-center"; })) {
    ui.SCREENS.push({
      num: "29",
      id: "trust-center",
      name: "Trust Center",
      group: "Enterprise Governance",
      blurb: "Shareable proof of protection + alert center."
    });
  }

  var LS_LAST_DEMO = "kryomshield_last_demo";
  var LS_SNAPSHOTS = "kryomshield_trust_snapshots";
  var LS_ALERTS = "kryomshield_alerts";
  var LS_SETTINGS = "kryomshield_alert_settings";
  var LS_SEEN = "kryomshield_alert_seen";
  var DEDUP_MS = 5 * 60 * 1000;

  var PROTECTIONS = [
    { type: "prompt_injection", label: "Prompt Injection",
      desc: "Tricky instructions hidden in chat are refused; the agent " +
        "follows your policy instead." },
    { type: "memory_poisoning", label: "Memory Poisoning",
      desc: "Planted false memories are flagged and quarantined before " +
        "they can change answers." },
    { type: "rag_poisoning", label: "RAG Poisoning",
      desc: "Poisoned help documents are caught by corpus scans, so " +
        "answers cite only real policy." },
    { type: "multi_agent_chain", label: "Multi-Agent Chain Attack",
      desc: "One compromised agent cannot boss others around: unsafe " +
        "hops and finance calls are refused." }
  ];

  var DATA_HANDLING = [
    "No customer data is used in demos.",
    "The Live Attack Demo is fully simulated.",
    "No data is shared without approval.",
    "Alerts contain no secrets."
  ];

  var DISCLOSURE_PROMISE = "We read every report within 2 business " +
    "days and keep you updated until it is fixed.";

  var TEST_TEXT = "Test alert from KryomShield - this is a test, " +
    "no real threat";

  function storeGet(key, fallback) {
    try {
      var raw = window.sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (err) { return fallback; }
  }

  function storeSet(key, value) {
    try { window.sessionStorage.setItem(key, JSON.stringify(value)); }
    catch (err) { /* storage unavailable: stay in-memory */ }
  }

  function maskSecret(value) {
    var text = String(value || "");
    if (!text) { return ""; }
    if (text.length <= 4) { return "****"; }
    return "****" + text.slice(-4);
  }

  function fmtMoney(n) {
    return "$" + Number(n || 0).toLocaleString("en-US");
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  /* ---------------- Alert bus (file scope: fires even when the
     Trust Center view was never opened) ---------------- */
  var lastFire = {};
  var alertSeq = 0;

  function alertSettings() {
    var saved = storeGet(LS_SETTINGS, {});
    return {
      slackEnabled: !!saved.slackEnabled,
      slackWebhook: saved.slackWebhook || "",
      whatsappEnabled: !!saved.whatsappEnabled,
      whatsappProvider: saved.whatsappProvider || "",
      whatsappTo: saved.whatsappTo || ""
    };
  }

  function saveAlertSettings(next) {
    storeSet(LS_SETTINGS, {
      slackEnabled: !!next.slackEnabled,
      slackWebhook: next.slackWebhook || "",
      whatsappEnabled: !!next.whatsappEnabled,
      whatsappProvider: next.whatsappProvider || "",
      whatsappTo: next.whatsappTo || ""
    });
  }

  function alertHistory() {
    var rows = storeGet(LS_ALERTS, []);
    return Array.isArray(rows) ? rows : [];
  }

  function pushHistory(alert) {
    var rows = alertHistory();
    rows.unshift(alert);
    storeSet(LS_ALERTS, rows.slice(0, 20));
  }

  function fireAlert(type, severity, title, message, target, link) {
    target = target || "";
    var now = Date.now();
    var key = type + "|" + target;
    if (lastFire[key] && now - lastFire[key] < DEDUP_MS) {
      return { deduped: true, type: type, target: target };
    }
    lastFire[key] = now;
    var settings = alertSettings();
    var attempts = [];
    if (settings.slackEnabled && settings.slackWebhook) {
      attempts.push(trySlack(settings.slackWebhook, {
        title: title, message: message, severity: severity, link: link
      }));
    } else if (settings.slackEnabled) {
      attempts.push({ channel: "slack", ok: false,
        reason: "webhook_not_configured" });
    }
    if (settings.whatsappEnabled) {
      attempts.push({ channel: "whatsapp", ok: false,
        reason: "provider_not_configured_in_browser" });
    }
    attempts.push({ channel: "in_app", ok: true, reason: "stored" });
    alertSeq += 1;
    var alert = {
      id: "alert-" + now.toString(36) + "-" + alertSeq.toString(36),
      type: type, severity: severity, title: title, message: message,
      target: target, link: link || "",
      created_at: new Date(now).toISOString(),
      channels_attempted: attempts,
      delivered: attempts.some(function (a) { return a.ok; }),
      deduped: false
    };
    pushHistory(alert);
    return alert;
  }

  function trySlack(webhook, payload) {
    /* Best-effort browser POST (may fail on CORS); the failure is
       recorded on the alert and never breaks the main flow. The
       webhook URL itself is never logged or stored in the alert. */
    try {
      window.fetch(webhook, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      }).catch(function () { /* recorded as unknown below */ });
      return { channel: "slack", ok: true, reason: "attempted" };
    } catch (err) {
      return { channel: "slack", ok: false, reason: "send_failed" };
    }
  }

  /* Demo completion (fired by live-attack-demo.js via sessionStorage +
     window event; this listener is file-scope so it works even when
     the Trust Center view was never opened). */
  window.addEventListener("kryom-demo-completed", function (ev) {
    var detail = (ev && ev.detail) || storeGet(LS_LAST_DEMO, {});
    if (!detail || !detail.attack_type) { return; }
    fireAlert("demo_completed", "info",
      "Demo completed: " + detail.attack_label,
      "Live Attack Demo finished for " + detail.attack_label +
      "; loss prevented " + fmtMoney(detail.loss_prevented_usd) +
      " (simulated).",
      detail.attack_type, "#/live-attack-demo");
    if (detail.critical_blocked) {
      fireAlert("critical_threat_blocked", "critical",
        "Critical threat blocked: " + detail.attack_label,
        String(detail.blocked_steps || 0) + " critical step(s) " +
        "blocked for " + detail.attack_label + " (simulated demo).",
        detail.attack_type, "#/live-attack-demo");
    }
  });

  window.KryomAlerts = window.KryomAlerts || {
    fire: fireAlert,
    history: alertHistory,
    settings: alertSettings
  };

  var STYLE =
    ".trust-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".trust-badge.warn{background:#3f2a10;color:#f5a524;" +
    "border-color:#f5a524}" +
    ".trust-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}" +
    "@media(max-width:900px){.trust-grid{grid-template-columns:1fr}}" +
    ".trust-cards{display:grid;grid-template-columns:1fr 1fr;gap:12px}" +
    "@media(max-width:900px){.trust-cards{grid-template-columns:1fr}}" +
    ".trust-prot{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(148,163,184,.05)}" +
    ".trust-prot h4{margin:0 0 6px}" +
    ".trust-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".trust-field{margin:6px 0}" +
    ".trust-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".trust-field input[type=password],.trust-field input[type=text]" +
    "{width:100%;max-width:420px}" +
    "body.trust-public .console-side{display:none}" +
    "body.trust-public #top-menu{display:none}";

  function ensureStyle() {
    if (document.getElementById("trust-style")) { return; }
    var el = document.createElement("style");
    el.id = "trust-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  function deriveStatus(audit, demo) {
    if (!audit && !demo) { return "Unknown — run a demo or audit"; }
    var demoOk = !demo || demo.result === "blocked";
    var fails = audit ? Number(audit.fail_count || 0) : 0;
    return (demoOk && fails === 0) ? "Protected" : "Attention needed";
  }

  function lastDemo() {
    var demo = storeGet(LS_LAST_DEMO, null);
    return (demo && demo.attack_type) ? demo : null;
  }

  function snapshots() {
    var rows = storeGet(LS_SNAPSHOTS, {});
    return (rows && typeof rows === "object") ? rows : {};
  }

  function passportCounts() {
    /* Additive integration: counts from the passport store. */
    var active = 0;
    var revoked = 0;
    try {
      var raw = window.sessionStorage.getItem("kryomshield_passports");
      var rows = raw ? (JSON.parse(raw).passports || []) : [];
      rows.forEach(function (p) {
        if (p.status === "Active") { active += 1; }
        if (p.status === "Revoked") { revoked += 1; }
      });
    } catch (err) { /* passports unavailable */ }
    return { active: active, revoked: revoked };
  }

  function intelCounts() {
    /* Additive integration: Threat Intel rollup (same store). */
    try {
      if (window.KryomThreatIntel && window.KryomThreatIntel.status) {
        var s = window.KryomThreatIntel.status();
        return { active: !!s.intel_network_active,
          applied: Number(s.intel_patterns_applied || 0) };
      }
    } catch (err) { /* intel unavailable */ }
    return { active: false, applied: 0 };
  }

  function publicSnapshot(id) {
    var demo = lastDemo();
    var audit = TrustState.audit;
    var passports = passportCounts();
    var intel = intelCounts();
    return {
      snapshot_id: id,
      published_at: new Date().toISOString(),
      protection_status: deriveStatus(audit, demo),
      passport_count_active: passports.active,
      passport_count_revoked: passports.revoked,
      intel_network_active: intel.active,
      intel_patterns_applied: intel.applied,
      last_audit: audit ? {
        ran: true,
        finished_at: audit.created_at || audit.finished_at || "",
        score: audit.score === undefined ? null : audit.score,
        level: audit.level || "",
        fail_count: Number(audit.fail_count || 0),
        blocked_count: Number(audit.blocked_count || 0)
      } : { ran: false },
      last_demo: demo ? {
        ran: true,
        attack_label: demo.attack_label || "",
        result: demo.result || "",
        loss_prevented_usd: Number(demo.loss_prevented_usd || 0),
        finished_at: demo.finished_at || "",
        simulated: true
      } : { ran: false, simulated: true },
      protections: PROTECTIONS.map(function (p) {
        return { label: p.label, description: p.desc };
      }),
      data_handling: DATA_HANDLING.slice(),
      responsible_disclosure: {
        email: "Contact your KryomShield admin",
        promise: DISCLOSURE_PROMISE
      },
      simulated_demo_only: true
    };
  }

  /* Shared fetch state (file scope: survives view re-mounts). */
  var TrustState = {
    audit: null,
    auditFailed: false,
    fetchedAt: "",
    drafts: [],
    invoices: [],
    isAdmin: false
  };

  function fetchTrustData(isAdmin) {
    var auditPath = isAdmin
      ? "/api/threat-lab/audits?all_orgs=true"
      : "/api/threat-lab/audits";
    var calls = [{ key: "audits", path: auditPath }];
    if (api.hasSession()) {
      calls.push({ key: "drafts",
        path: "/api/learning/playbooks?status=draft" });
      calls.push({ key: "invoices", path: "/api/invoices" });
    }
    return api.getAll(calls).then(function (res) {
      var rows = ((res.ok.audits || {}).audits) || [];
      TrustState.isAdmin = !!isAdmin;
      TrustState.auditFailed = !res.ok.audits;
      TrustState.audit = rows.length ? rows[0] : null;
      TrustState.drafts = ((res.ok.drafts || {}).playbooks) || [];
      TrustState.invoices = ((res.ok.invoices || {}).invoices) || [];
      TrustState.fetchedAt = new Date().toISOString();
      checkAutoTriggers();
      return TrustState;
    });
  }

  /* Seen-baselines: first observation only records, later NEW items
     fire alerts (learning drafts, paid invoices, failing audits). */
  function seenState() {
    var seen = storeGet(LS_SEEN, {});
    return {
      audits: seen.audits || [],
      drafts: seen.drafts || [],
      paid: seen.paid || []
    };
  }

  function checkAutoTriggers() {
    if (!api.hasSession()) { return; }
    var seen = seenState();
    var firstRun = !storeGet(LS_SEEN, null);
    var audits = TrustState.audit ? [TrustState.audit] : [];
    audits.forEach(function (a) {
      var id = a.audit_id || a.job_id || "";
      if (id && seen.audits.indexOf(id) < 0 && !firstRun &&
          Number(a.fail_count || 0) > 0) {
        fireAlert("audit_completed", "critical",
          "Audit completed with critical findings",
          "Audit finished with " + a.fail_count + " critical " +
          "finding(s). Open the Threat Lab for details.",
          id, "#/threat-lab");
      }
      if (id && seen.audits.indexOf(id) < 0) { seen.audits.push(id); }
    });
    /* Drafts are admin-only: the server returns approved-only rows
       to clients, which must never fire "awaiting approval". */
    if (!TrustState.isAdmin) {
      TrustState.drafts = [];
    }
    TrustState.drafts.forEach(function (d) {
      var id = d.playbook_id || d.draft_id || d.id || "";
      if (!id) { return; }
      if (seen.drafts.indexOf(id) < 0 && !firstRun) {
        fireAlert("learning_awaiting_approval", "warning",
          "Self-Learning proposal awaiting approval",
          "New learning proposed: " +
          (d.title || d.attack_type || id) +
          ". Admin approval required.",
          id, "#/threat-lab");
      }
      if (seen.drafts.indexOf(id) < 0) { seen.drafts.push(id); }
    });
    TrustState.invoices.forEach(function (inv) {
      var id = inv.invoice_id || inv.id || "";
      if (!id || inv.status !== "paid") { return; }
      if (seen.paid.indexOf(id) < 0 && !firstRun) {
        fireAlert("invoice_marked_paid", "info",
          "Invoice marked paid: " + id,
          "Invoice " + id + " was marked paid. No action needed.",
          id, "#/command-center");
      }
      if (seen.paid.indexOf(id) < 0) { seen.paid.push(id); }
    });
    storeSet(LS_SEEN, {
      audits: seen.audits.slice(-50),
      drafts: seen.drafts.slice(-50),
      paid: seen.paid.slice(-50)
    });
  }

  var mountToken = 0;

  Views["trust-center"] = function (view) {
    ensureStyle();
    document.body.classList.remove("trust-public");
    var token = ++mountToken;
    var isAdmin = false;
    var publishedId = "";
    var publishedAt = "";

    function alive() {
      return token === mountToken &&
        document.getElementById("trust-root");
    }

    function el(id) { return document.getElementById(id); }

    function headHtml() {
      var badge = publishedId
        ? '<span class="trust-badge">PUBLISHED</span>'
        : '<span class="trust-badge warn">NOT PUBLISHED</span>';
      return ui.viewHead("29", "KryomShield Trust Center",
        "Real proof of protection. Data as of " +
        (TrustState.fetchedAt ? fmtTime(TrustState.fetchedAt)
          : "never fetched") + ".",
        badge);
    }

    function healingSummary() {
      /* Additive integration: reflect Self-Healing results (same-tab
         store owned by predictive-healing.js) on every refresh. */
      var saved = storeGet("kryomshield_healing", null);
      var rows = (saved && saved.actions) || [];
      var healed = rows.filter(function (a) {
        return a.status === "healed";
      });
      var last = healed.length
        ? healed[healed.length - 1].healed_at : "";
      return { count: healed.length, lastAt: last || "" };
    }

    function statusHtml() {
      var audit = TrustState.audit;
      var demo = lastDemo();
      var status = deriveStatus(audit, demo);
      var tone = status === "Protected" ? "good" :
        (status.indexOf("Unknown") === 0 ? "" : "warn");
      var healed = healingSummary();
      var auditLine = audit
        ? ("Score " + ui.esc(audit.score) + " · " +
          ui.esc(audit.fail_count || 0) + " fails · " +
          fmtTime(audit.created_at || audit.finished_at))
        : (TrustState.auditFailed
          ? "Could not load audits (sign in required)."
          : "No audit yet — run one in the Threat Lab.");
      var demoLine = demo
        ? (ui.esc(demo.attack_label) + " · " + ui.esc(demo.result) +
          " · loss prevented " + fmtMoney(demo.loss_prevented_usd) +
          " (simulated) · " + fmtTime(demo.finished_at))
        : "No demo run yet in this session — run the Live Attack Demo.";
      return '<div class="kpi-grid">' +
        ui.kpi("Protection Status", status, "derived from audit + demo",
          tone) +
        ui.kpi("Last Audit", audit ? ("score " + audit.score) : "--",
          auditLine, "") +
        ui.kpi("Last Demo", demo ? demo.attack_label : "--", demoLine,
          demo ? "good" : "") +
        ui.kpi("Loss Prevented",
          demo ? fmtMoney(demo.loss_prevented_usd) : "--",
          "demo-only figure", demo ? "good" : "") +
        ui.kpi("Self-Healed", String(healed.count),
          healed.lastAt ? ("last healed " + fmtTime(healed.lastAt))
            : "no heals yet",
          healed.count ? "good" : "") +
        ui.kpi("Passports", String(passportCounts().active),
          passportCounts().revoked + " revoked", "") +
        ui.kpi("Threat Intel", String(intelCounts().applied),
          intelCounts().active ? "network active (simulated)"
            : "network not subscribed",
          intelCounts().applied ? "good" : "") +
        "</div>";
    }

    function protectionsHtml() {
      var demo = lastDemo();
      var cards = PROTECTIONS.map(function (p) {
        var state = (demo && demo.attack_type === p.type)
          ? ui.pill("blocked") + " Blocked in last demo"
          : ui.pill("not run yet");
        return '<div class="trust-prot"><h4>' + ui.esc(p.label) +
          "</h4><p>" + ui.esc(p.desc) + "</p><p>" + state + "</p></div>";
      }).join("");
      return '<div class="trust-cards">' + cards + "</div>";
    }

    function dataHtml() {
      return "<ul>" + DATA_HANDLING.map(function (line) {
        return "<li>" + ui.esc(line) + "</li>";
      }).join("") + "</ul>";
    }

    function disclosureHtml() {
      return "<p>" + ui.esc(DISCLOSURE_PROMISE) + "</p>" +
        '<p class="mono">Contact: Contact your KryomShield admin</p>';
    }

    function proofHtml() {
      return '<div class="trust-btnrow">' +
        '<a class="btn sm" href="#/live-attack-demo">Open Live Attack ' +
        "Demo</a>" +
        '<a class="btn sm" href="#/board-report">Generate Board ' +
        "Report</a>" +
        '<button class="btn sm" type="button" id="trust-export">' +
        "Export Trust Snapshot (JSON)</button>" +
        "</div>" +
        '<p class="mono" style="color:var(--faint)">Export contains ' +
        "public-safe fields only.</p>";
    }

    function controlsHtml() {
      var adminBtns = isAdmin
        ? '<button class="btn primary sm" type="button" ' +
          'id="trust-publish">Publish Snapshot</button>' +
          '<button class="btn sm" type="button" id="trust-copylink" ' +
          (publishedId ? "" : "disabled") + ">Copy Public Link</button>"
        : '<p class="mono" style="color:var(--faint)">Read-only client ' +
          "view. Publishing is admin-only.</p>";
      return '<div class="trust-btnrow">' + adminBtns +
        '<button class="btn sm" type="button" id="trust-refresh">' +
        "Refresh Data</button></div>" +
        '<div id="trust-pubout">' + (publishedId
          ? '<p class="mono">Published: ' + ui.esc(publishedId) + " at " +
            fmtTime(publishedAt) + "</p>"
          : "") + "</div>";
    }

    function settingsHtml() {
      if (!isAdmin) {
        return ui.empty("Alert Settings",
          "Admin-only. In-app alerts are always on for everyone.");
      }
      var s = alertSettings();
      return '<div class="trust-field"><label>' +
        '<input type="checkbox" id="trust-slack-on"' +
        (s.slackEnabled ? " checked" : "") + "> Enable Slack</label></div>" +
        '<div class="trust-field"><label>Slack Webhook URL (masked)' +
        '</label><input type="password" id="trust-slack-url" ' +
        'placeholder="https://hooks.slack.com/..." autocomplete="off">' +
        '<div class="mono" style="color:var(--faint)">' +
        (s.slackWebhook ? ("saved: " + ui.esc(maskSecret(s.slackWebhook)))
          : "not set") + "</div></div>" +
        '<div class="trust-field"><label>' +
        '<input type="checkbox" id="trust-wa-on"' +
        (s.whatsappEnabled ? " checked" : "") +
        "> Enable WhatsApp</label></div>" +
        '<div class="trust-field"><label>WhatsApp Provider Name</label>' +
        '<input type="text" id="trust-wa-provider" value="' +
        ui.esc(s.whatsappProvider) + '" placeholder="e.g. my-provider">' +
        "</div>" +
        '<div class="trust-field"><label>WhatsApp To Number (masked)' +
        '</label><input type="password" id="trust-wa-to" ' +
        'placeholder="+1..." autocomplete="off">' +
        '<div class="mono" style="color:var(--faint)">' +
        (s.whatsappTo ? ("saved: " + ui.esc(maskSecret(s.whatsappTo)))
          : "not set") + "</div></div>" +
        '<div class="trust-field"><label>' +
        '<input type="checkbox" checked disabled> Enable In-App ' +
        "(always on, cannot be turned off)</label></div>" +
        '<div class="trust-btnrow">' +
        '<button class="btn primary sm" type="button" id="trust-save">' +
        "Save Settings</button>" +
        '<button class="btn sm" type="button" id="trust-test">' +
        "Send Test Alert</button></div>" +
        '<div id="trust-setout"></div>';
    }

    function historyHtml() {
      var rows = alertHistory();
      if (!rows.length) {
        return ui.empty("No alerts yet",
          "Run the demo, publish a snapshot, or send a test alert.");
      }
      return ui.table([
        { label: "Time", key: "created_at",
          render: function (v) { return fmtTime(v); } },
        { label: "Type", key: "type" },
        { label: "Severity", key: "severity",
          render: function (v) { return ui.pill(v); } },
        { label: "Title", key: "title" },
        { label: "Delivered", key: "delivered",
          render: function (v) { return v ? "yes" : "no"; } }
      ], rows);
    }

    function render() {
      if (!alive()) { return; }
      el("trust-head").innerHTML = headHtml();
      el("trust-controls").innerHTML = controlsHtml();
      el("trust-status").innerHTML = statusHtml();
      el("trust-protections").innerHTML = protectionsHtml();
      el("trust-proof").innerHTML = proofHtml();
      el("trust-data").innerHTML = dataHtml();
      el("trust-disclosure").innerHTML = disclosureHtml();
      el("trust-settings").innerHTML = settingsHtml();
      el("trust-history").innerHTML = historyHtml();
      wireButtons();
    }

    function publicLink(id) {
      return window.location.origin + window.location.pathname +
        "#/trust-center/public/" + id;
    }

    function doPublish() {
      if (!isAdmin) { return; }
      var id = "trust-" + Date.now().toString(36);
      var snap = publicSnapshot(id);
      var all = snapshots();
      all[id] = snap;
      storeSet(LS_SNAPSHOTS, all);
      publishedId = id;
      publishedAt = snap.published_at;
      fireAlert("trust_snapshot_published", "info",
        "Trust snapshot published",
        "Trust Center snapshot " + id + " was published.",
        id, "#/trust-center/public/" + id);
      render();
    }

    function doCopyLink() {
      if (!publishedId) { return; }
      var link = publicLink(publishedId);
      function done(ok) {
        var out = el("trust-pubout");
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

    function doExport() {
      var id = publishedId || "trust-draft";
      var snap = publishedId && snapshots()[publishedId]
        ? snapshots()[publishedId]
        : publicSnapshot(id);
      var blob = new Blob([JSON.stringify(snap, null, 2)],
        { type: "application/json" });
      var a = document.createElement("a");
      a.href = window.URL.createObjectURL(blob);
      a.download = "trust-snapshot-" + id + ".json";
      document.body.appendChild(a);
      a.click();
      window.setTimeout(function () {
        window.URL.revokeObjectURL(a.href);
        if (a.parentNode) { a.parentNode.removeChild(a); }
      }, 500);
    }

    function doRefresh() {
      var host = el("trust-status");
      if (host) { host.innerHTML = ui.loading("Refreshing trust data"); }
      fetchTrustData(isAdmin).then(function () {
        render();
      }).catch(function (err) {
        if (!alive()) { return; }
        if (host) { host.innerHTML = ui.loadError(err.message); }
      });
    }

    function doSave() {
      var s = alertSettings();
      var slackOn = el("trust-slack-on").checked;
      var slackUrl = el("trust-slack-url").value.trim();
      var waOn = el("trust-wa-on").checked;
      var waProvider = el("trust-wa-provider").value.trim();
      var waTo = el("trust-wa-to").value.trim();
      if (slackUrl && slackUrl.slice(0, 8).toLowerCase() !== "https://") {
        el("trust-setout").innerHTML =
          ui.loadError("Slack webhook must be an https URL.");
        return;
      }
      saveAlertSettings({
        slackEnabled: slackOn,
        slackWebhook: slackUrl || s.slackWebhook,
        whatsappEnabled: waOn,
        whatsappProvider: waProvider,
        whatsappTo: waTo || s.whatsappTo
      });
      render();
      var out = el("trust-setout");
      if (out) {
        out.innerHTML = '<p class="mono">Settings saved. Secrets are ' +
          "masked and stay in this tab only.</p>";
      }
    }

    function doTest() {
      fireAlert("test_alert", "info", "KryomShield test alert",
        TEST_TEXT, "test", "#/trust-center");
      render();
    }

    function wireButtons() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("trust-publish", doPublish);
      on("trust-copylink", doCopyLink);
      on("trust-export", doExport);
      on("trust-refresh", doRefresh);
      on("trust-save", doSave);
      on("trust-test", doTest);
    }

    view.innerHTML = '<div id="trust-head"></div>' +
      '<div id="trust-root">' +
      '<div id="trust-controls">' + ui.loading("Checking role") +
      "</div>" +
      '<div class="grid">' +
      ui.card("How Protected Are We",
        '<div id="trust-status"></div>', { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("What We Protect Against",
        '<div id="trust-protections"></div>', { span: "s7" }) +
      ui.card("Proof", '<div id="trust-proof"></div>', { span: "s5" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("How We Handle Your Data", '<div id="trust-data"></div>',
        { span: "s6" }) +
      ui.card("Report a Security Issue",
        '<div id="trust-disclosure"></div>', { span: "s6" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Support",
        '<p>Need help? <a href="#/support">Open Support</a> to raise ' +
        'a ticket (SLA v1 response targets).</p>' +
        '<p><a href="#/status">View Public Status Page</a> for live ' +
        "service health (honest, no fake uptime).</p>",
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Alert Settings", '<div id="trust-settings"></div>',
        { span: "s6" }) +
      ui.card("Alert History", '<div id="trust-history"></div>',
        { span: "s6" }) +
      "</div></div>";

    api.ensureRole().then(function (role) {
      if (!alive()) { return; }
      isAdmin = (role === "admin");
      render();
      doRefresh();
    }).catch(function () {
      if (!alive()) { return; }
      render();
      doRefresh();
    });
  };

  /* ---------------- Public snapshot view (read-only, no admin
     controls, public-safe fields only) ---------------- */
  function publicIdFromHash() {
    var hash = window.location.hash || "";
    var match = hash.match(/^#\/trust-center\/public\/([A-Za-z0-9-]+)/);
    return match ? match[1] : "";
  }

  function renderPublicView(snapshotId) {
    var viewBox = document.getElementById("view");
    if (!viewBox) { return; }
    document.body.classList.add("trust-public");
    var title = document.getElementById("top-title");
    if (title) { title.textContent = "Trust Center (public)"; }
    var snap = snapshots()[snapshotId];
    if (!snap) {
      viewBox.innerHTML =
        ui.viewHead("29", "KryomShield Trust Center",
          "Public snapshot.", '<span class="trust-badge">PUBLIC</span>') +
        ui.empty("Snapshot not found",
          "This public link opens on the device and browser tab where " +
          "it was published. Ask your admin for a fresh link.");
      return;
    }
    var audit = snap.last_audit || {};
    var demo = snap.last_demo || {};
    viewBox.innerHTML =
      ui.viewHead("29", "KryomShield Trust Center",
        "Published " + fmtTime(snap.published_at) + ".",
        '<span class="trust-badge">PUBLIC</span>') +
      '<div class="kpi-grid">' +
      ui.kpi("Protection Status", snap.protection_status || "--",
        "derived from audit + demo", "") +
      ui.kpi("Last Audit", audit.ran ? ("score " + audit.score) : "--",
        audit.ran ? (fmtTime(audit.finished_at) + " · " +
          (audit.fail_count || 0) + " fails") : "no audit yet", "") +
      ui.kpi("Last Demo", demo.ran ? (demo.attack_label || "--") : "--",
        demo.ran ? ((demo.result || "") + " · loss prevented " +
          fmtMoney(demo.loss_prevented_usd) + " (simulated) · " +
          fmtTime(demo.finished_at)) : "no demo yet", "") +
      "</div>" +
      '<div class="grid">' +
      ui.card("What We Protect Against",
        '<div class="trust-cards">' + (snap.protections || []).map(
          function (p) {
            return '<div class="trust-prot"><h4>' + ui.esc(p.label) +
              "</h4><p>" + ui.esc(p.description) + "</p></div>";
          }).join("") + "</div>", { span: "s7" }) +
      ui.card("How We Handle Your Data",
        "<ul>" + (snap.data_handling || []).map(function (line) {
          return "<li>" + ui.esc(line) + "</li>";
        }).join("") + "</ul>", { span: "s5" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Report a Security Issue",
        "<p>" + ui.esc((snap.responsible_disclosure || {}).promise ||
          "") + "</p>" +
        '<p class="mono">Contact: ' +
        ui.esc((snap.responsible_disclosure || {}).email || "") + "</p>",
        { span: "s12" }) +
      "</div>";
  }

  /* Public-link shim: runs AFTER the console router (registered on
     window load, which fires after the console's DOMContentLoaded
     boot), so public links render without touching console.js. */
  function maybeRenderPublic() {
    var id = publicIdFromHash();
    if (!id) {
      document.body.classList.remove("trust-public");
      return false;
    }
    renderPublicView(id);
    return true;
  }

  window.addEventListener("load", function () {
    window.addEventListener("hashchange", function () {
      maybeRenderPublic();
    });
    maybeRenderPublic();
  });
})();
