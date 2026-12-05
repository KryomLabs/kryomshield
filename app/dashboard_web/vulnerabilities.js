/* KryomShield Console views: 40 Vulnerabilities.
   Dependency vulnerability tracking with a Patch SLA (Critical 7d,
   High 14d, Medium 30d, Low/Info 90d), scan import with dedupe, and
   a public counts-only status view. No zero-vulnerability claims:
   with no scan recorded, everything says "No vulnerabilities
   recorded yet". Mirrors the tested engine
   agentshield/threat_lab/vulnerability.py (same SLA, same gates:
   Fixed needs a version, Accepted Risk needs a 20+ char reason,
   exploit code is rejected). Self-registering sidebar entry + icon
   + routes; self-styled; console.css untouched. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + routes. */
  ui.ICONS.vulnerabilities =
    '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/>' +
    '<path d="M12 8v5"/><circle cx="12" cy="16.5" r=".5"/>';
  if (!ui.SCREENS.some(function (s) {
      return s.id === "vulnerabilities";
    })) {
    ui.SCREENS.push({
      num: "40",
      id: "vulnerabilities",
      name: "Vulnerabilities",
      group: "Enterprise",
      blurb: "Dependency findings, Patch SLA, scan import."
    });
  }

  var SLA = { Critical: 7, High: 14, Medium: 30, Low: 90, Info: 90 };
  var SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"];
  var STATUSES = ["Open", "In Progress", "Fixed", "Accepted Risk",
    "False Positive"];
  var VULN_CACHE = null;
  var VULN_LOADING = null;
  var NO_LABEL = "No vulnerabilities recorded yet";

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function loadVulnState() {
    if (VULN_CACHE) { return Promise.resolve(clone(VULN_CACHE)); }
    if (VULN_LOADING) { return VULN_LOADING; }
    VULN_LOADING = api.get("/api/dashboard/vulnerabilities").then(function (data) {
      VULN_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : { vulns: [], seq: 0, last_scan_at: "", last_scanner: "" };
      if (!Array.isArray(state.vulns)) { state.vulns = []; }
      if (typeof state.seq !== "number") { state.seq = 0; }
      VULN_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      VULN_LOADING = null;
      VULN_CACHE = { vulns: [], seq: 0, last_scan_at: "", last_scanner: "" };
      return clone(VULN_CACHE);
    });
    return VULN_LOADING;
  }

  function saveVulnState(state) {
    var toSave = { vulns: (state.vulns || []).slice(-1000),
                   seq: typeof state.seq === "number" ? state.seq : 0,
                   last_scan_at: state.last_scan_at || "",
                   last_scanner: state.last_scanner || "" };
    VULN_CACHE = clone(toSave);
    api.post("/api/dashboard/vulnerabilities", toSave).catch(function (err) {
      /* best-effort persist; cache already updated for UI */
    });
    return clone(toSave);
  }

  function state() {
    return VULN_CACHE || { vulns: [], seq: 0, last_scan_at: "", last_scanner: "" };
  }

  function save(s) {
    return saveVulnState(s);
  }

  function isOverdue(v, now) {
    return (v.status === "Open" || v.status === "In Progress") &&
      now > Date.parse(v.due_at);
  }

  function summary(s) {
    var now = Date.now();
    var open = s.vulns.filter(function (v) {
      return v.status === "Open" || v.status === "In Progress";
    });
    return {
      total: s.vulns.length, open: open.length,
      overdue: open.filter(function (v) {
        return isOverdue(v, now);
      }).length,
      critical: open.filter(function (v) {
        return v.severity === "Critical";
      }).length,
      last_scan_at: s.last_scan_at,
      label: s.vulns.length ? "" : NO_LABEL
    };
  }

  function sevPill(sev) {
    if (sev === "Critical") { return ui.pill("critical"); }
    if (sev === "High") { return ui.pill("high"); }
    if (sev === "Medium") { return ui.pill("medium"); }
    return ui.pill("info");
  }

  function looksLikeExploit(text) {
    var t = String(text || "").toLowerCase();
    var markers = ["```", "os.system", "subprocess", "<script",
      "curl -", "wget ", "eval(", "exec(", "__import__"];
    for (var i = 0; i < markers.length; i++) {
      if (t.indexOf(markers[i]) >= 0) { return true; }
    }
    var word = t.indexOf("exploit") >= 0 || t.indexOf("payload") >= 0 ||
      t.indexOf("poc") >= 0;
    var code = t.indexOf("def ") >= 0 || t.indexOf("import ") >= 0;
    return word && code;
  }

  var STYLE =
    ".vuln-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#3f2a10;color:#f5a524;border:1px solid #f5a524}" +
    ".vuln-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".vuln-note{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(245,165,36,.08)}" +
    ".vuln-field{margin:6px 0}" +
    ".vuln-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".vuln-field input[type=text],.vuln-field select," +
    ".vuln-field textarea{width:100%;max-width:560px}" +
    ".vuln-overdue{color:#f87171;font-weight:700}";

  function ensureStyle() {
    if (document.getElementById("vuln-style")) { return; }
    var el = document.createElement("style");
    el.id = "vuln-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views.vulnerabilities = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var selectedId = "";
    var statusFilter = "";
    var severityFilter = "";
    var message = "";

    function alive() {
      return token === mountToken &&
        document.getElementById("vuln-root");
    }

    function el(id) { return document.getElementById(id); }

    function summaryHtml(s) {
      var sum = summary(s);
      return '<div class="kpi-grid">' +
        ui.kpi("Total Open", String(sum.open),
          sum.label || "open + in progress",
          sum.open ? "warn" : "") +
        ui.kpi("Overdue", String(sum.overdue),
          "past Patch SLA due date",
          sum.overdue ? "bad" : "") +
        ui.kpi("Critical Open", String(sum.critical),
          "7-day Patch SLA", sum.critical ? "bad" : "") +
        ui.kpi("Last Scan",
          sum.last_scan_at ? fmtTime(sum.last_scan_at) : "No scan yet",
          s.last_scanner || "import a scan to populate", "") +
        "</div>";
    }

    function tableHtml(s) {
      var now = Date.now();
      var rows = s.vulns.filter(function (v) {
        if (statusFilter && v.status !== statusFilter) { return false; }
        if (severityFilter && v.severity !== severityFilter) {
          return false;
        }
        return true;
      }).slice().sort(function (a, b) {
        return a.discovered_at < b.discovered_at ? 1 : -1;
      });
      var filters = '<div class="vuln-btnrow">' +
        '<select id="vuln-statusfilter"><option value="">All statuses</option>' +
        STATUSES.map(function (st) {
          return '<option value="' + st + '"' +
            (st === statusFilter ? " selected" : "") + ">" + st +
            "</option>";
        }).join("") + "</select>" +
        '<select id="vuln-sevfilter"><option value="">All severities</option>' +
        SEVERITIES.map(function (sev) {
          return '<option value="' + sev + '"' +
            (sev === severityFilter ? " selected" : "") + ">" + sev +
            "</option>";
        }).join("") + "</select></div>";
      if (!rows.length) {
        return filters + ui.empty(
          s.vulns.length ? "No findings match" : NO_LABEL,
          s.vulns.length ? "Clear the filters."
            : "Import a scan or record a finding. This means no " +
              "data, not a guarantee of safety.");
      }
      return filters + ui.table([
        { label: "Vuln ID", key: "vuln_id" },
        { label: "Package", key: "package_name",
          render: function (v, row) {
            return ui.esc(row.package_name) + " " +
              ui.esc(row.package_version);
          } },
        { label: "Severity", key: "severity",
          render: function (v, row) {
            return sevPill(row.severity) + " " + ui.esc(row.severity);
          } },
        { label: "CVE", key: "cve_id" },
        { label: "Due Date", key: "due_at",
          render: function (v, row) {
            var overdue = isOverdue(row, now);
            return '<span class="' + (overdue
              ? "vuln-overdue" : "") + '">' +
              ui.esc(fmtTime(row.due_at)) +
              (overdue ? " (overdue)" : "") + "</span>";
          } },
        { label: "Status", key: "status" },
        { label: "Owner", key: "owner" },
        { label: "Detail", key: "vuln_id",
          render: function (v) {
            return '<button class="btn sm" type="button" ' +
              'data-vuln-view="' + ui.esc(v) + '">View</button>';
          } }
      ], rows);
    }

    function detailHtml(s) {
      var v = null;
      s.vulns.forEach(function (row) {
        if (row.vuln_id === selectedId) { v = row; }
      });
      if (!v) {
        return ui.empty("No finding selected",
          "Click View on a vulnerability row.");
      }
      var history = (v.history || []).map(function (h) {
        return "<li>" + ui.esc(fmtTime(h.at)) + " · " +
          ui.esc(h.status) + " · " + ui.esc(h.admin_id) +
          (h.reason ? " · " + ui.esc(h.reason) : "") + "</li>";
      }).join("");
      var admin = isAdmin
        ? '<div class="vuln-field"><label>New Status</label>' +
          '<select id="vuln-newstatus">' + STATUSES.map(
            function (st) {
              return '<option value="' + st + '">' + st + "</option>";
            }).join("") + "</select></div>" +
          '<div class="vuln-field"><label>Fixed in Version ' +
          "(required for Fixed)</label>" +
          '<input type="text" id="vuln-fixedver"></div>' +
          '<div class="vuln-field"><label>Reason (required for ' +
          "Accepted Risk / False Positive, 20+ chars)</label>" +
          '<input type="text" id="vuln-reason"></div>' +
          '<button class="btn primary sm" type="button" ' +
          'id="vuln-update">Update Status</button>'
        : '<p class="mono">Status changes are admin-only.</p>';
      return "<h4>" + ui.esc(v.vuln_id) + " · " + ui.esc(v.title) +
        "</h4><p>" + ui.esc(v.description || "") + "</p>" +
        "<p class=\"mono\">" + ui.esc(v.package_name) + " " +
        ui.esc(v.package_version) + " · " + ui.esc(v.cve_id) +
        " · source " + ui.esc(v.source) + "</p>" +
        (history ? "<ul>" + history + "</ul>" : "") + admin;
    }

    function importHtml() {
      if (!isAdmin) {
        return '<p class="mono">Scan import is admin-only.</p>';
      }
      return '<div class="vuln-field"><label>Scan JSON ' +
        "({scanner, scanned_at, findings[]})</label>" +
        '<textarea id="vuln-scanjson" rows="7"></textarea></div>' +
        '<button class="btn primary sm" type="button" ' +
        'id="vuln-import">Import Scan</button>' +
        '<div class="vuln-field"><label>Record manually: Package</label>' +
        '<input type="text" id="vuln-pkg"></div>' +
        '<div class="vuln-field"><label>Version</label>' +
        '<input type="text" id="vuln-ver"></div>' +
        '<div class="vuln-field"><label>Severity</label>' +
        '<select id="vuln-sev">' + SEVERITIES.map(function (sev) {
          return '<option value="' + sev + '">' + sev + "</option>";
        }).join("") + "</select></div>" +
        '<div class="vuln-field"><label>CVE / GHSA (or No CVE)</label>' +
        '<input type="text" id="vuln-cve"></div>' +
        '<div class="vuln-field"><label>Title</label>' +
        '<input type="text" id="vuln-title"></div>' +
        '<div class="vuln-field"><label>Description (sanitized, ' +
        "no exploit code)</label>" +
        '<input type="text" id="vuln-desc"></div>' +
        '<button class="btn sm" type="button" id="vuln-record">' +
        "Record Vulnerability</button>";
    }

    function slaHtml() {
      return "<p>The only patch timelines KryomShield commits to. " +
        "SLA.md response targets are support replies, not patches.</p>" +
        ui.table([
          { label: "Severity", key: "severity" },
          { label: "Fix due within", key: "days",
            render: function (v) { return v + " days"; } }
        ], SEVERITIES.map(function (sev) {
          return { severity: sev, days: SLA[sev] };
        })) +
        '<p><a href="#/vuln-status">View Public Vulnerability ' +
        "Status</a> (counts only). Policy: " +
        "docs/VULNERABILITY_MANAGEMENT.md</p>";
    }

    function render() {
      if (!alive()) { return; }
      var s = state();
      if (!isAdmin) {
        el("vuln-body").innerHTML = ui.empty(
          "Admins only",
          "Vulnerability detail is admin-only. Public counts are " +
          "on the Public Vulnerability Status view.") +
          '<p><a class="btn sm" href="#/vuln-status">' +
          "View Public Vulnerability Status</a></p>";
        return;
      }
      el("vuln-body").innerHTML = summaryHtml(s) +
        '<div class="grid">' +
        ui.card("Vulnerability Table",
          '<div id="vuln-table"></div>', { span: "s12" }) +
        "</div>" +
        '<div class="grid">' +
        ui.card("Finding Detail",
          '<div id="vuln-detail"></div>', { span: "s6" }) +
        ui.card("Import Scan / Record",
          '<div id="vuln-importbox"></div>', { span: "s6" }) +
        "</div>" +
        '<div class="grid">' +
        ui.card("Patch SLA", slaHtml(), { span: "s12" }) +
        "</div>";
      el("vuln-table").innerHTML = tableHtml(s);
      el("vuln-detail").innerHTML = detailHtml(s);
      el("vuln-importbox").innerHTML = importHtml();
      el("vuln-msg").innerHTML = message;
      wire(s);
    }

    function nextId(cur) {
      cur.seq += 1;
      var chars = String(cur.seq * 7919 + 104729);
      return "VULN-" + new Date().getFullYear() + "-" +
        ("0000" + chars).slice(-4);
    }

    function wire(s) {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      view.querySelectorAll("[data-vuln-view]").forEach(function (b) {
        b.addEventListener("click", function () {
          selectedId = b.getAttribute("data-vuln-view");
          render();
        });
      });
      var sf = el("vuln-statusfilter");
      if (sf) {
        sf.addEventListener("change", function () {
          statusFilter = sf.value;
          render();
        });
      }
      var sev = el("vuln-sevfilter");
      if (sev) {
        sev.addEventListener("change", function () {
          severityFilter = sev.value;
          render();
        });
      }
      on("vuln-import", function () {
        var parsed;
        try {
          parsed = JSON.parse(el("vuln-scanjson").value);
        } catch (err) {
          message = ui.loadError(
            "Malformed scan JSON: " + err.message);
          render();
          return;
        }
        if (!parsed || !Array.isArray(parsed.findings) ||
            ["pip-audit", "npm audit", "manual"].indexOf(
              parsed.scanner) < 0) {
          message = ui.loadError(
            "Malformed scan: need scanner (pip-audit / npm audit) " +
            "and a findings list.");
          render();
          return;
        }
        var cur = state();
        var seen = {};
        parsed.findings.forEach(function (f) {
          seen[(f.package || "").toLowerCase() + "|" + f.version +
            "|" + (f.cve_id || "No CVE").toUpperCase()] = true;
        });
        var added = 0, fixed = 0, unchanged = 0;
        parsed.findings.forEach(function (f) {
          var key = (f.package || "").toLowerCase() + "|" +
            f.version + "|" +
            (f.cve_id || "No CVE").toUpperCase();
          var exists = cur.vulns.some(function (v) {
            return (v.package_name.toLowerCase() + "|" +
              v.package_version + "|" +
              v.cve_id.toUpperCase()) === key;
          });
          if (exists) { unchanged += 1; return; }
          var now = new Date();
          var due = new Date(now.getTime() +
            SLA[f.severity] * 86400000);
          cur.vulns.push({
            vuln_id: nextId(cur), package_name: f.package,
            package_version: f.version, severity: f.severity,
            cve_id: f.cve_id || "No CVE", title: f.title,
            description: "Imported from " + parsed.scanner +
              " scan.", source: parsed.scanner, status: "Open",
            discovered_at: now.toISOString(),
            due_at: due.toISOString(), fixed_in_version: "",
            fixed_at: "", owner: "admin",
            history: [{ at: now.toISOString(), status: "Open",
              admin_id: "admin", reason: "Recorded" }]
          });
          added += 1;
        });
        cur.vulns.forEach(function (v) {
          var key = v.package_name.toLowerCase() + "|" +
            v.package_version + "|" + v.cve_id.toUpperCase();
          if (!seen[key] && (v.status === "Open" ||
              v.status === "In Progress")) {
            v.status = "Fixed";
            v.fixed_at = new Date().toISOString();
            v.fixed_in_version = "absent from latest scan";
            fixed += 1;
          }
        });
        cur.last_scan_at = parsed.scanned_at ||
          new Date().toISOString();
        cur.last_scanner = parsed.scanner;
        save(cur);
        message = '<p class="mono">' + added + " new, " + fixed +
          " fixed, " + unchanged + " unchanged</p>";
        render();
      });
      on("vuln-record", function () {
        var desc = el("vuln-desc").value;
        if (looksLikeExploit(desc)) {
          message = ui.loadError(
            "Description contains exploit code. Submit a " +
            "sanitized summary instead.");
          render();
          return;
        }
        var severity = el("vuln-sev").value;
        var pkg = el("vuln-pkg").value.trim();
        var ver = el("vuln-ver").value.trim();
        var title = el("vuln-title").value.trim();
        if (!pkg || !ver || !title) {
          message = ui.loadError(
            "Package, version, and title are required.");
          render();
          return;
        }
        var cur = state();
        var now = new Date();
        cur.vulns.push({
          vuln_id: nextId(cur), package_name: pkg,
          package_version: ver, severity: severity,
          cve_id: el("vuln-cve").value.trim() || "No CVE",
          title: title, description: desc, source: "manual",
          status: "Open", discovered_at: now.toISOString(),
          due_at: new Date(now.getTime() +
            SLA[severity] * 86400000).toISOString(),
          fixed_in_version: "", fixed_at: "", owner: "admin",
          history: [{ at: now.toISOString(), status: "Open",
            admin_id: "admin", reason: "Recorded" }]
        });
        save(cur);
        message = "";
        render();
      });
      on("vuln-update", function () {
        var next = el("vuln-newstatus").value;
        var fixedVer = el("vuln-fixedver").value.trim();
        var reason = el("vuln-reason").value.trim();
        if (next === "Fixed" && !fixedVer) {
          message = ui.loadError(
            "fixed_in_version is required when marking Fixed.");
          render();
          return;
        }
        if ((next === "Accepted Risk" ||
             next === "False Positive") && reason.length < 20) {
          message = ui.loadError(
            "A reason of at least 20 characters is required for " +
            "Accepted Risk / False Positive.");
          render();
          return;
        }
        var cur = state();
        cur.vulns.forEach(function (v) {
          if (v.vuln_id !== selectedId) { return; }
          v.status = next;
          if (next === "Fixed") {
            v.fixed_in_version = fixedVer;
            v.fixed_at = new Date().toISOString();
          }
          v.history.push({ at: new Date().toISOString(),
            status: next, admin_id: "admin", reason: reason });
        });
        save(cur);
        message = "";
        render();
      });
    }

    view.innerHTML = ui.viewHead("40", "Vulnerabilities",
      "Dependency findings tracked against the Patch SLA. " +
      "Counts are computed from real records. Manual entry — data " +
      "persisted to backend, not auto-calculated from threat_lab.",
      '<span class="vuln-badge">PATCH SLA</span> ' +
      '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>') +
      '<div id="vuln-root"><div id="vuln-msg"></div>' +
      '<div id="vuln-body">' + ui.loading("Loading vulnerabilities") +
      "</div></div>";

    loadVulnState().then(function () {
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

  /* Public counts-only view (#/vuln-status): no login required,
     no package names, no CVE detail, no exploit information. */
  Views["vuln-status"] = function (view) {
    ensureStyle();
    var s = state();

    function renderPublic(s) {
      var sum = summary(s);
      view.innerHTML = ui.viewHead("40", "Vulnerability Status",
        "Public summary. Counts only; no exploit details are " +
        "published.",
        '<span class="vuln-badge">PUBLIC</span>') +
        '<div class="kpi-grid">' +
        ui.kpi("Open", String(sum.open), sum.label || "open findings",
          sum.open ? "warn" : "") +
        ui.kpi("Overdue", String(sum.overdue), "past Patch SLA",
          sum.overdue ? "bad" : "") +
        ui.kpi("Last Scan",
          sum.last_scan_at ? fmtTime(sum.last_scan_at) : "No scan yet",
          sum.last_scan_at ? "" : "no scan recorded", "") +
        "</div>" +
        '<div class="grid">' +
        ui.card("Patch SLA",
          "<p>Critical 7 days · High 14 days · Medium 30 days · " +
          "Low 90 days · Info 90 days.</p>" +
          "<p>No exploit details are published.</p>" +
          (sum.label ? "<p>" + ui.esc(sum.label) +
            " This means no scan data yet, not a guarantee.</p>" : ""),
          { span: "s12" }) +
        "</div>";
    }

    renderPublic(s);

    /* Hydrate from backend so data survives refresh. */
    api.get("/api/dashboard/vulnerabilities").then(function (data) {
      var backendState = (data && data.state && typeof data.state === "object")
        ? data.state
        : {};
      if (backendState && Array.isArray(backendState.vulns)) {
        VULN_CACHE = clone(backendState);
        renderPublic(VULN_CACHE);
      }
    }).catch(function () { /* backend unavailable: keep local defaults */ });
  };
})();

