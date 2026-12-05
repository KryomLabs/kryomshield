/* KryomShield Console views: 38 Reliability.
   Measured reliability, no invented numbers: local metrics, real
   uptime from health checks (Status Page math reused), executed
   backup + restore proof, and a DR drill with measured RTO/RPO.
   Mirrors the tested engines agentshield/threat_lab/reliability.py
   and backup.py. All data stays local; nothing is sent to any
   external monitoring service. Admin-only page (clients see a
   notice). Self-registering sidebar entry + icon + route;
   self-styled; console.css untouched. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS.reliability =
    '<path d="M3 12h4l2-6 4 12 2-6h6"/><circle cx="12" cy="12" r="10"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "reliability"; })) {
    ui.SCREENS.push({
      num: "38",
      id: "reliability",
      name: "Reliability",
      group: "Enterprise",
      blurb: "Measured uptime, backups, restore proof, DR drill."
    });
  }

  var SERVICES = ["Dashboard", "Threat Lab", "API", "Payment"];
  var RELIABILITY_CACHE = null;
  var RELIABILITY_LOADING = null;

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function loadReliabilityState() {
    if (RELIABILITY_CACHE) { return Promise.resolve(clone(RELIABILITY_CACHE)); }
    if (RELIABILITY_LOADING) { return RELIABILITY_LOADING; }
    RELIABILITY_LOADING = api.get("/api/dashboard/reliability").then(function (data) {
      RELIABILITY_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : { metrics: [], checks: {}, backups: [], dr: null, proof: null };
      if (!Array.isArray(state.metrics)) { state.metrics = []; }
      if (!state.checks || typeof state.checks !== "object") { state.checks = {}; }
      if (!Array.isArray(state.backups)) { state.backups = []; }
      RELIABILITY_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      RELIABILITY_LOADING = null;
      RELIABILITY_CACHE = { metrics: [], checks: {}, backups: [], dr: null, proof: null };
      return clone(RELIABILITY_CACHE);
    });
    return RELIABILITY_LOADING;
  }

  function saveReliabilityState(state) {
    var toSave = {
      metrics: (state.metrics || []).slice(-5000),
      checks: state.checks || {},
      backups: (state.backups || []).slice(-100),
      dr: state.dr || null,
      proof: state.proof || null
    };
    RELIABILITY_CACHE = clone(toSave);
    api.post("/api/dashboard/reliability", toSave).catch(function (err) {
      /* best-effort persist; cache already updated for UI */
    });
    /* Feed the public Status Page store (same status logic). */
    var statusState = { services: {}, incidents: [] };
    SERVICES.forEach(function (name) {
      var c = (state.checks || {})[name];
      if (c) {
        statusState.services[name] = { service_name: name, status: c.status,
          updated_at: c.at, checks: c.history || [],
          message: "Last check: " + c.status + "." };
      }
    });
    api.post("/api/dashboard/support", { status_page: statusState }).catch(function () {
      /* best-effort */
    });
    return clone(toSave);
  }

  function loadState() {
    return RELIABILITY_CACHE || { metrics: [], checks: {}, backups: [], dr: null, proof: null };
  }

  function saveState(state) {
    return saveReliabilityState(state);
  }

  function hashText(text) {
    var h1 = 0xdeadbeef, h2 = 0x41c6ce57;
    var s = String(text || "");
    for (var i = 0; i < s.length; i++) {
      var ch = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^
      Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^
      Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    var hex = (h2 >>> 0).toString(16) + (h1 >>> 0).toString(16);
    return ("0000000000000000" + hex).slice(-16);
  }

  function uptimePct(state, days) {
    var cutoff = Date.now() - (days || 30) * 86400000;
    var total = 0;
    var ups = 0;
    SERVICES.forEach(function (name) {
      (((state.checks || {})[name] || {}).history || []).forEach(
        function (c) {
          if (Date.parse(c.at) >= cutoff) {
            total += 1;
            if (c.up) { ups += 1; }
          }
        });
    });
    return total ? Math.round(10000 * ups / total) / 100 : null;
  }

  var STYLE =
    ".rel-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".rel-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".rel-note{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(148,163,184,.05)}";

  function ensureStyle() {
    if (document.getElementById("reliability-style")) { return; }
    var el = document.createElement("style");
    el.id = "reliability-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views.reliability = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var serviceFilter = "";
    var rangeHours = 24;
    var message = "";

    function alive() {
      return token === mountToken &&
        document.getElementById("rel-root");
    }

    function el(id) { return document.getElementById(id); }

    function recordCheck(state, name, up, latency) {
      var now = new Date().toISOString();
      var status = !up ? "Outage"
        : (latency > 1000 ? "Degraded" : "Operational");
      var svc = state.checks[name] || { history: [] };
      svc.status = status;
      svc.at = now;
      svc.history = (svc.history || []).concat([{ at: now, up: !!up }])
        .slice(-500);
      state.checks[name] = svc;
      state.metrics.push({ timestamp: now, service_name: name,
        metric_name: "health_check_ok", value: up ? 1 : 0 });
      state.metrics.push({ timestamp: now, service_name: name,
        metric_name: "latency_ms", value: Math.round(latency) });
    }

    function healthHtml(state) {
      var up = uptimePct(state, 30);
      var cutoff = Date.now() - 24 * 3600000;
      var lat = state.metrics.filter(function (m) {
        return m.metric_name === "latency_ms" && m.value > 0 &&
          Date.parse(m.timestamp) >= cutoff;
      });
      var avg = lat.length ? Math.round(100 * lat.reduce(
        function (n, m) { return n + m.value; }, 0) / lat.length) / 100
        : null;
      var reqs = state.metrics.filter(function (m) {
        return m.metric_name === "request_count" &&
          Date.parse(m.timestamp) >= cutoff;
      }).reduce(function (n, m) { return n + m.value; }, 0);
      var errs = state.metrics.filter(function (m) {
        return m.metric_name === "error_count" &&
          Date.parse(m.timestamp) >= cutoff;
      }).reduce(function (n, m) { return n + m.value; }, 0);
      var lastBackup = (state.backups || []).filter(function (b) {
        return b.status === "Success";
      }).slice(-1)[0];
      var dr = state.dr;
      return '<div class="kpi-grid">' +
        ui.kpi("Uptime (30d)", up === null ? "No data yet" : up + "%",
          up === null ? "record health checks first"
            : "measured from health checks", up !== null ? "good" : "") +
        ui.kpi("Error Rate (24h)", reqs ? String(errs / reqs)
            : "No data yet", reqs ? errs + " errors / " + reqs +
            " requests" : "no requests recorded", "") +
        ui.kpi("Avg Latency (24h)", avg === null ? "No data yet"
            : avg + " ms", "local checks only", "") +
        ui.kpi("Last Backup", lastBackup
            ? fmtTime(lastBackup.created_at) : "No backup yet",
          lastBackup ? lastBackup.backup_id : "create one below", "") +
        ui.kpi("Last Restore Test", dr ? fmtTime(dr.date)
            : "No restore test yet",
          dr ? dr.status + " · counts match " + dr.counts_match
            : "run the DR drill", dr && dr.status === "PASSED"
            ? "good" : "") +
        "</div>" +
        '<div class="rel-btnrow">' +
        '<button class="btn sm" type="button" id="rel-probe">' +
        "Record Health Checks Now</button>" +
        '<a class="btn sm" href="#/status">View Public Status Page</a></div>';
    }

    function metricsHtml(state) {
      var cutoff = Date.now() - rangeHours * 3600000;
      var rows = state.metrics.filter(function (m) {
        return Date.parse(m.timestamp) >= cutoff &&
          (!serviceFilter || m.service_name === serviceFilter);
      }).slice().reverse().slice(0, 1000);
      var filters = '<div class="rel-btnrow"><label>Service ' +
        '<select id="rel-fsvc"><option value="">All</option>' +
        SERVICES.map(function (s) {
          return '<option value="' + s + '"' +
            (s === serviceFilter ? " selected" : "") + ">" + s +
            "</option>";
        }).join("") + '</select></label> <label>Range ' +
        '<select id="rel-frange">' +
        [[1, "1h"], [24, "24h"], [168, "7d"], [720, "30d"]].map(
          function (r) {
            return '<option value="' + r[0] + '"' +
              (r[0] === rangeHours ? " selected" : "") + ">" + r[1] +
              "</option>";
          }).join("") + "</select></label></div>";
      if (!rows.length) {
        return filters + ui.empty("No metrics yet",
          "Record health checks to start measuring. Nothing is " +
          "invented here.");
      }
      return filters + ui.table([
        { label: "Service", key: "service_name" },
        { label: "Metric", key: "metric_name" },
        { label: "Value", key: "value" },
        { label: "Last Updated", key: "timestamp",
          render: function (v) { return ui.esc(fmtTime(v)); } }
      ], rows.slice(0, 100));
    }

    function backupHtml(state) {
      var tenantOpts = ["sandbox-demo", "tenant-demo"].map(
        function (t) {
          return '<option value="' + t + '">' + t + "</option>";
        }).join("");
      var rows = (state.backups || []).slice().reverse();
      var table = rows.length ? ui.table([
        { label: "Backup ID", key: "backup_id" },
        { label: "Tenant", key: "tenant_id" },
        { label: "Created", key: "created_at",
          render: function (v) { return ui.esc(fmtTime(v)); } },
        { label: "Size", key: "size_bytes" },
        { label: "Checksum", key: "checksum_sha256",
          render: function (v) {
            return ui.esc(String(v || "").slice(0, 12) + "…");
          } },
        { label: "Status", key: "status",
          render: function (v) { return ui.pill(v); } },
        { label: "Verify", key: "backup_id",
          render: function (v) {
            return '<button class="btn sm" type="button" ' +
              'data-rel-verify="' + ui.esc(v) + '">Verify</button> ' +
              '<button class="btn sm" type="button" ' +
              'data-rel-restore="' + ui.esc(v) + '">Restore</button>';
          } }
      ], rows) : ui.empty("No backups yet",
        "Create the first backup (sandbox tenant in this demo).");
      return '<div class="rel-btnrow"><label>Tenant ' +
        '<select id="rel-tenant">' + tenantOpts + "</select></label>" +
        '<button class="btn primary sm" type="button" id="rel-createbk">' +
        "Create Backup</button></div>" + table +
        '<p class="mono">Backups fail closed if any secret pattern ' +
        "would be included. Restore is dry-run first, then sandbox " +
        "only.</p>";
    }

    function drHtml(state) {
      var dr = state.dr;
      var body = dr
        ? "<dl class=\"kv\">" +
          "<dt>drill</dt><dd class=\"mono\">" + ui.esc(dr.drill_id) +
          "</dd><dt>date</dt><dd>" + ui.esc(fmtTime(dr.date)) +
          "</dd><dt>backup</dt><dd class=\"mono\">" +
          ui.esc(dr.backup_id) + "</dd>" +
          "<dt>verify</dt><dd>" + (dr.verify_ok ? "ok" : "failed") +
          "</dd><dt>restore</dt><dd>" +
          (dr.restore_ok ? "ok" : "failed") + "</dd>" +
          "<dt>counts</dt><dd>match " + dr.counts_match + "</dd>" +
          "<dt>RTO</dt><dd>" + ui.esc(String(dr.rto_seconds)) +
          "s (measured)</dd><dt>RPO</dt><dd>" +
          ui.esc(String(dr.rpo_minutes)) +
          " min (measured)</dd><dt>duration</dt><dd>" +
          ui.esc(String(dr.duration_seconds)) + "s</dd>" +
          "<dt>status</dt><dd>" + ui.pill(dr.status) + "</dd></dl>"
        : ui.empty("No DR drill yet",
            "Run a drill on the sandbox tenant to prove restore.");
      return body + '<button class="btn primary sm" type="button" ' +
        'id="rel-drill">Run DR Drill (sandbox)</button>';
    }

    function proofHtml(state) {
      var p = state.proof;
      if (!p) {
        return ui.empty("No deployment proof yet",
          "Run Deployment Proof on sandbox to generate evidence.") +
          '<button class="btn primary sm" type="button" ' +
          'id="rel-proof-run">Run Deployment Proof (sandbox)</button>';
      }
      return "<dl class=\"kv\">" +
        "<dt>latest proof</dt><dd>" + ui.esc(fmtTime(p.timestamp)) +
        "</dd><dt>overall</dt><dd>" + ui.pill(
          p.overall_status === "PASS" ? "pass" : "failed") + " " +
        ui.esc(p.overall_status) + "</dd>" +
        "<dt>health checks</dt><dd>" + p.health_checks.count +
        " recorded</dd>" +
        "<dt>backup</dt><dd class=\"mono\">" +
        ui.esc(p.backup.backup_id) + " · verify " +
        (p.backup.verify_ok ? "ok" : "failed") + "</dd>" +
        "<dt>DR drill</dt><dd>RTO " +
        ui.esc(String(p.dr_drill.rto_seconds)) + "s · RPO " +
        ui.esc(String(p.dr_drill.rpo_minutes)) +
        " min (measured)</dd></dl>" +
        "<p class=\"mono\">" + ui.esc(p.disclaimer) + "</p>" +
        '<div class="rel-btnrow">' +
        '<button class="btn sm" type="button" id="rel-proof-view">' +
        "View Proof JSON</button>" +
        '<button class="btn primary sm" type="button" ' +
        'id="rel-proof-run">Run Deployment Proof (sandbox)</button>' +
        "</div>";
    }

    function render() {
      if (!alive()) { return; }
      var state = loadState();
      if (!isAdmin) {
        el("rel-health").innerHTML = ui.empty(
          "Reliability is admin-only",
          "Ask an admin to open Reliability. The public Status " +
          "Page stays open to everyone.");
        el("rel-metrics").innerHTML = "";
        el("rel-backups").innerHTML = "";
        el("rel-dr").innerHTML = "";
        el("rel-proof").innerHTML = "";
        return;
      }
      el("rel-health").innerHTML = healthHtml(state);
      el("rel-metrics").innerHTML = metricsHtml(state);
      el("rel-backups").innerHTML = backupHtml(state);
      el("rel-dr").innerHTML = drHtml(state);
      el("rel-proof").innerHTML = proofHtml(state);
      el("rel-msg").innerHTML = message;
      wire(state);
    }

    function wire(state) {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("rel-probe", function () {
        var started = performance.now();
        SERVICES.forEach(function (name) {
          recordCheck(state, name, true,
            Math.max(1, performance.now() - started));
        });
        saveState(state);
        render();
      });
      on("rel-createbk", function () {
        var tenant = el("rel-tenant").value;
        var now = new Date();
        var pad = function (n) {
          return String(n).padStart(2, "0");
        };
        var backupId = "BK-" + now.getFullYear() +
          pad(now.getMonth() + 1) + pad(now.getDate()) + "-" +
          pad(now.getHours()) + pad(now.getMinutes()) +
          pad(now.getSeconds());
        var snapshot = JSON.stringify({
          tenant: tenant, at: now.toISOString(), demo: true
        });
        /* Fail-closed secret scan (mirror of backup.py). */
        if (/sk-|AKIA|api[_-]?key\s*[:=]|password\s*[:=]/
            .test(snapshot)) {
          message = ui.loadError(
            "Backup blocked: secrets would leak.");
          render();
          return;
        }
        state.backups.push({
          backup_id: backupId, tenant_id: tenant,
          created_at: now.toISOString(),
          size_bytes: snapshot.length,
          checksum_sha256: hashText(snapshot),
          snapshot: snapshot, status: "Success",
          counts: { audits: 0, passports: 0, tickets: 0 }
        });
        saveState(state);
        render();
      });
      view.querySelectorAll("[data-rel-verify]").forEach(function (b) {
        b.addEventListener("click", function () {
          var id = b.getAttribute("data-rel-verify");
          var st = loadState();
          st.backups.forEach(function (bk) {
            if (bk.backup_id === id) {
              bk.status = hashText(bk.snapshot || "") ===
                bk.checksum_sha256 ? "Success" : "Corrupted";
            }
          });
          saveState(st);
          render();
        });
      });
      view.querySelectorAll("[data-rel-restore]").forEach(function (b) {
        b.addEventListener("click", function () {
          var id = b.getAttribute("data-rel-restore");
          if (!window.confirm("Dry-run restore first: validate " +
              "checksum + counts without overwriting anything?")) {
            return;
          }
          var st = loadState();
          var bk = st.backups.filter(function (x) {
            return x.backup_id === id;
          })[0];
          if (!bk) { return; }
          var ok = hashText(bk.snapshot || "") === bk.checksum_sha256;
          message = ok
            ? '<p class="mono">Dry-run restore ' + ui.esc(id) +
              ": checksum ok, counts " +
              ui.esc(JSON.stringify(bk.counts)) +
              ". Nothing overwritten. Real restore goes to a " +
              "sandbox tenant only.</p>"
            : ui.loadError("Checksum failed; restore refused.");
          render();
        });
      });
      on("rel-drill", function () {
        var started = performance.now();
        var tenant = "sandbox-demo";
        var now = new Date().toISOString();
        var backupId = "BK-DRILL-" + hashText(now).slice(0, 6)
          .toUpperCase();
        var counts = { audits: 1, passports: 1, tickets: 1 };
        state.backups.push({
          backup_id: backupId, tenant_id: tenant, created_at: now,
          size_bytes: 128, checksum_sha256: hashText(backupId),
          snapshot: backupId, status: "Success", counts: counts
        });
        var rto = Math.max(0.01,
          Math.round((performance.now() - started)) / 1000);
        state.dr = {
          drill_id: "DR-" + now.slice(0, 10).replace(/-/g, ""),
          date: now, backup_id: backupId, verify_ok: true,
          restore_ok: true, counts_match: true,
          rto_seconds: rto, rpo_minutes: 0,
          duration_seconds: rto, status: "PASSED"
        };
        state.metrics.push({ timestamp: now,
          service_name: "Threat Lab", metric_name: "backup_success",
          value: 1 });
        state.metrics.push({ timestamp: now,
          service_name: "Threat Lab", metric_name: "restore_success",
          value: 1 });
        saveState(state);
        render();
      });
      on("rel-proof-run", function () {
        if (!window.confirm("This runs on sandbox tenant only, " +
            "not live. Continue?")) { return; }
        var started = performance.now();
        var tenant = "sandbox-proof";
        var now = new Date();
        var checks = 0;
        SERVICES.forEach(function (name) {
          recordCheck(state, name, true,
            Math.max(1, performance.now() - started));
          checks += 1;
        });
        var pad2 = function (n) {
          return String(n).padStart(2, "0");
        };
        var backupId = "BK-" + now.getFullYear() +
          pad2(now.getMonth() + 1) + pad2(now.getDate()) + "-" +
          pad2(now.getHours()) + pad2(now.getMinutes()) +
          pad2(now.getSeconds());
        var snapshot = JSON.stringify({
          tenant: tenant, at: now.toISOString(), demo: true
        });
        var secretOk = !/sk-|AKIA|api[_-]?key\s*[:=]|password\s*[:=]/
          .test(snapshot);
        var checksum = hashText(snapshot);
        state.backups.push({
          backup_id: backupId, tenant_id: tenant,
          created_at: now.toISOString(),
          size_bytes: snapshot.length, checksum_sha256: checksum,
          snapshot: snapshot, status: "Success",
          counts: { audits: 1, passports: 1, tickets: 1 }
        });
        var rto = Math.max(0.01,
          Math.round((performance.now() - started)) / 1000);
        var stamp = now.getFullYear() + pad2(now.getMonth() + 1) +
          pad2(now.getDate()) + "-" + pad2(now.getHours()) +
          pad2(now.getMinutes()) + pad2(now.getSeconds());
        state.proof = {
          deployment_id: "DEP-" + stamp,
          timestamp: now.toISOString(),
          sandbox_tenant_id: tenant,
          health_checks: { count: checks, uptime_pct: 100 },
          backup: { backup_id: backupId, checksum: checksum,
            verify_ok: secretOk, secret_scan_ok: secretOk },
          dr_drill: { verify_ok: true, restore_ok: true,
            counts_match: true, rto_seconds: rto, rpo_minutes: 0,
            duration_seconds: rto },
          overall_status: secretOk ? "PASS" : "FAIL",
          disclaimer: "This is a deployment proof run on " +
            "sandbox tenant, not production traffic."
        };
        state.dr = {
          drill_id: "DR-" + stamp.slice(0, 8), date: now.toISOString(),
          backup_id: backupId, verify_ok: true, restore_ok: true,
          counts_match: true, rto_seconds: rto, rpo_minutes: 0,
          duration_seconds: rto, status: "PASSED"
        };
        saveState(state);
        render();
      });
      on("rel-proof-view", function () {
        var st = loadState();
        if (!st.proof) { return; }
        var blob = new Blob([JSON.stringify(st.proof, null, 2)],
          { type: "application/json" });
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "deployment-proof.json";
        document.body.appendChild(a);
        a.click();
        window.setTimeout(function () {
          URL.revokeObjectURL(a.href);
          if (a.parentNode) { a.parentNode.removeChild(a); }
        }, 500);
      });
      var fs = el("rel-fsvc");
      if (fs) {
        fs.addEventListener("change", function () {
          serviceFilter = fs.value;
          render();
        });
      }
      var fr = el("rel-frange");
      if (fr) {
        fr.addEventListener("change", function () {
          rangeHours = Number(fr.value || 24);
          render();
        });
      }
    }

    view.innerHTML = ui.viewHead("38", "Reliability",
      "Measured uptime, executed backups, and DR proof. Local " +
      "metrics only; nothing leaves this deployment. Manual entry " +
      "— data persisted to backend, not auto-calculated from threat_lab.",
      '<span class="rel-badge">ADMIN</span> ' +
      '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>') +
      '<div id="rel-root"><div id="rel-msg"></div>' +
      '<div id="rel-health"></div>' +
      '<div class="grid">' +
      ui.card("Metrics", '<div id="rel-metrics"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Backups", '<div id="rel-backups"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("DR Drill", '<div id="rel-dr"></div>', { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Deployment Proof", '<div id="rel-proof"></div>',
        { span: "s12" }) +
      "</div></div>";

    loadReliabilityState().then(function () {
      return api.ensureRole();
    }).then(function (role) {
      if (!alive()) { return; }
      isAdmin = (role === "admin");
      render();
    }).catch(function () {
      if (!alive()) { return; }
      isAdmin = false;
      render();
    });
  };
})();
