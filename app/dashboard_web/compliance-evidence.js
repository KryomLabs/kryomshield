/* KryomShield Console views: 39 Compliance Evidence Pack.
   Every compliance control links to real proof (file, test, log, or
   policy), with computed counts and honest statuses. This is
   evidence mapping, never certification: no auditor, no certificate,
   no compliance claim. Mirrors the tested engine
   agentshield/threat_lab/compliance.py (same seeds, same gates:
   Implemented requires evidence, status changes need a reason).
   Self-registering sidebar entry + icon + route; self-styled;
   console.css untouched. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["compliance-evidence"] =
    '<path d="M6 3h9l4 4v14H6z"/><path d="M9 12l2 2 4-4"/>';
  if (!ui.SCREENS.some(function (s) {
      return s.id === "compliance-evidence";
    })) {
    ui.SCREENS.push({
      num: "39",
      id: "compliance-evidence",
      name: "Compliance Evidence",
      group: "Enterprise",
      blurb: "Control-by-control evidence map. Not certification."
    });
  }

  var DISCLAIMER = "This pack is evidence mapping, not " +
    "certification. No audit has been performed by an external auditor.";
  var CARD_NOTE = "Evidence mapping - not certification";
  var COMPLIANCE_CACHE = null;
  var COMPLIANCE_LOADING = null;

  var SEEDS = {
    SOC2: { name: "SOC 2", controls: [
      ["SOC2-CC6.1", "Logical Access", "Implemented", "app/auth.py"],
      ["SOC2-CC6.6", "Encryption", "Implemented", "agentshield/threat_lab/identity.py"],
      ["SOC2-CC7.2", "Monitoring", "Implemented", "agentshield/threat_lab/reliability.py"],
      ["SOC2-CC8.1", "Change Management", "Partial", ".github/workflows/ci.yml"],
      ["SOC2-CC7.3", "Incident Response", "Partial", "agentshield/threat_lab/support.py"],
      ["SOC2-CC9.2", "Vendor Management", "Missing", ""],
      ["SOC2-A1.2", "Availability and Recovery", "Partial", "agentshield/threat_lab/backup.py"],
      ["SOC2-P6.1", "Privacy Notice", "Partial", "PRIVACY.md"]
    ]},
    ISO27001: { name: "ISO 27001", controls: [
      ["ISO-A.9.1", "Access Control Policy", "Implemented", "app/auth.py"],
      ["ISO-A.9.2", "User Access Management", "Implemented", "agentshield/threat_lab/identity.py"],
      ["ISO-A.10.1", "Cryptography", "Implemented", "agentshield/threat_lab/backup.py"],
      ["ISO-A.12.4", "Logging and Monitoring", "Implemented", "agentshield/threat_lab/agent_passport.py"],
      ["ISO-A.14.2", "Security in Development", "Partial", "scripts/ci_gate.py"],
      ["ISO-A.16.1", "Incident Management", "Partial", "agentshield/threat_lab/status.py"],
      ["ISO-A.15.1", "Supplier Relationships", "Missing", ""],
      ["ISO-A.18.1", "Compliance Review", "Partial", "agentshield/threat_lab/compliance.py"]
    ]},
    GDPR: { name: "GDPR", controls: [
      ["GDPR-Art32", "Security of Processing", "Implemented", "agentshield/threat_lab/scrubber.py"],
      ["GDPR-Art17", "Right to Erasure", "Implemented", "app/enterprise_api.py"],
      ["GDPR-Art33", "Breach Notification", "Partial", "DPA.md"],
      ["GDPR-Art25", "Data Protection by Design", "Partial", "agentshield/threat_lab/threat_intel.py"],
      ["GDPR-Art30", "Records of Processing", "Partial", "agentshield/threat_lab/compliance.py"],
      ["GDPR-Art28", "Processors", "Partial", "DPA.md"],
      ["GDPR-Art35", "Data Protection Impact Assessment", "Missing", ""],
      ["GDPR-Art15", "Right of Access", "Partial", "app/enterprise_api.py"]
    ]},
    DPDP: { name: "DPDP (India)", controls: [
      ["DPDP-Sec8", "Security Safeguards", "Implemented", "agentshield/threat_lab/identity.py"],
      ["DPDP-Sec12", "Data Breach Notification", "Partial", "DPA.md"],
      ["DPDP-Sec5", "Notice", "Partial", "PRIVACY.md"],
      ["DPDP-Sec6", "Consent", "Missing", ""],
      ["DPDP-Sec10", "Rights of Data Principals", "Partial", "app/enterprise_api.py"],
      ["DPDP-Sec11", "Grievance Redressal", "Partial", "agentshield/threat_lab/support.py"],
      ["DPDP-Sec16", "Cross-Border Transfer", "Missing", ""],
      ["DPDP-Sec9", "Children's Data", "Not_Applicable", ""]
    ]},
    NIST: { name: "NIST CSF", controls: [
      ["NIST-PR.AC", "Access Control (Protect)", "Implemented", "agentshield/threat_lab/identity.py"],
      ["NIST-PR.DS", "Data Security (Protect)", "Implemented", "agentshield/threat_lab/backup.py"],
      ["NIST-DE.CM", "Monitoring (Detect)", "Implemented", "agentshield/threat_lab/reliability.py"],
      ["NIST-DE.AE", "Event Analysis (Detect)", "Partial", "agentshield/threat_lab/alerts.py"],
      ["NIST-RS.AN", "Incident Analysis (Respond)", "Partial", "agentshield/threat_lab/support.py"],
      ["NIST-RS.RP", "Response Planning (Respond)", "Partial", "SLA.md"],
      ["NIST-RC.RP", "Recovery Planning (Recover)", "Implemented", "agentshield/threat_lab/reliability.py"],
      ["NIST-PR.AT", "Awareness and Training (Protect)", "Partial", "docs/ENTERPRISE_ADMINISTRATION.md"]
    ]},
    EU_AI_ACT: { name: "EU AI Act", controls: [
      ["EUAI-Transparency", "Transparency", "Implemented", "agentshield/threat_lab/live_attack_demo.py"],
      ["EUAI-RiskManagement", "Risk Management", "Partial", "agentshield/threat_lab/predictive.py"],
      ["EUAI-HumanOversight", "Human Oversight", "Implemented", "app/defense/api.py"],
      ["EUAI-RecordKeeping", "Record Keeping", "Implemented", "agentshield/threat_lab/audit_log.py"],
      ["EUAI-DataGovernance", "Data Governance", "Partial", "agentshield/threat_lab/threat_intel.py"],
      ["EUAI-Accuracy", "Accuracy and Robustness", "Partial", "agentshield/threat_lab/predictive.py"],
      ["EUAI-Registration", "Registration", "Missing", ""],
      ["EUAI-PostMarket", "Post-Market Monitoring", "Partial", "agentshield/threat_lab/alerts.py"]
    ]}
  };

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function loadComplianceState() {
    if (COMPLIANCE_CACHE) { return Promise.resolve(clone(COMPLIANCE_CACHE)); }
    if (COMPLIANCE_LOADING) { return COMPLIANCE_LOADING; }
    COMPLIANCE_LOADING = api.get("/api/dashboard/compliance-evidence").then(function (data) {
      COMPLIANCE_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : {};
      COMPLIANCE_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      COMPLIANCE_LOADING = null;
      COMPLIANCE_CACHE = {};
      return clone(COMPLIANCE_CACHE);
    });
    return COMPLIANCE_LOADING;
  }

  function saveComplianceState(state) {
    COMPLIANCE_CACHE = clone(state);
    api.post("/api/dashboard/compliance-evidence", state).catch(function (err) {
      /* best-effort persist; cache already updated for UI */
    });
    return clone(state);
  }

  function overrides() {
    return COMPLIANCE_CACHE || {};
  }

  function controlsFor(framework) {
    var over = overrides();
    return (SEEDS[framework].controls || []).map(function (row) {
      var key = framework + ":" + row[0];
      var o = over[key] || {};
      return {
        control_id: row[0], title: row[1],
        status: o.status || row[2],
        implementation: o.implementation || (
          "See engine seed in compliance.py for the full " +
          "implementation text."),
        evidence: (o.evidence || (row[3] ? [{
          type: row[3].indexOf("test_") >= 0 ? "Test" : "File",
          reference: row[3], description: "Seeded evidence (real file)",
          created_at: "", checksum: ""
        }] : [])),
        last_verified_at: o.last_verified_at || ""
      };
    });
  }

  function counts(rows) {
    return {
      total: rows.length,
      implemented: rows.filter(function (c) {
        return c.status === "Implemented";
      }).length,
      partial: rows.filter(function (c) {
        return c.status === "Partial";
      }).length,
      missing: rows.filter(function (c) {
        return c.status === "Missing";
      }).length
    };
  }

  function statusPill(status) {
    if (status === "Implemented") { return ui.pill("pass"); }
    if (status === "Partial") { return ui.pill("info"); }
    if (status === "Missing") { return ui.pill("failed"); }
    return ui.pill("unknown");
  }

  var STYLE =
    ".cev-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#3f2a10;color:#f5a524;border:1px solid #f5a524}" +
    ".cev-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".cev-note{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(245,165,36,.08)}" +
    ".cev-field{margin:6px 0}" +
    ".cev-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".cev-field input[type=text],.cev-field select{width:100%;" +
    "max-width:480px}";

  function ensureStyle() {
    if (document.getElementById("cev-style")) { return; }
    var el = document.createElement("style");
    el.id = "cev-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views["compliance-evidence"] = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var framework = "SOC2";
    var selectedId = "";
    var search = "";
    var statusFilter = "";
    var message = "";

    /* Deep link: read persisted framework from backend state. */
    if (COMPLIANCE_CACHE && COMPLIANCE_CACHE._framework &&
        SEEDS[COMPLIANCE_CACHE._framework]) {
      framework = COMPLIANCE_CACHE._framework;
    }

    function alive() {
      return token === mountToken &&
        document.getElementById("cev-root");
    }

    function el(id) { return document.getElementById(id); }

    function summaryHtml() {
      var cards = Object.keys(SEEDS).map(function (key) {
        var rows = controlsFor(key);
        var c = counts(rows);
        var verified = rows.map(function (r) {
          return r.last_verified_at;
        }).filter(Boolean).sort().slice(-1)[0] || "";
        return ui.card(SEEDS[key].name,
          "<p>Implemented " + c.implemented + " · Partial " +
          c.partial + " · Missing " + c.missing + " of " + c.total +
          "</p><p class=\"mono\">Last verified: " +
          (verified ? fmtTime(verified) : "seeded, not re-verified") +
          "</p><p class=\"mono\">" + CARD_NOTE + "</p>" +
          '<button class="btn sm" type="button" data-cev-pack="' +
          key + '">View Pack</button>',
          { span: "s4" });
      }).join("");
      return '<div class="grid">' + cards + "</div>";
    }

    function detailHtml() {
      var rows = controlsFor(framework).filter(function (c) {
        if (statusFilter && c.status !== statusFilter) { return false; }
        if (search && (c.control_id + " " + c.title).toLowerCase()
            .indexOf(search.toLowerCase()) < 0) { return false; }
        return true;
      });
      var filters = '<div class="cev-btnrow">' +
        '<select id="cev-framework">' + Object.keys(SEEDS).map(
          function (key) {
            return '<option value="' + key + '"' +
              (key === framework ? " selected" : "") + ">" +
              SEEDS[key].name + "</option>";
          }).join("") + "</select>" +
        '<input type="text" id="cev-search" placeholder="Search ID / title" value="' +
        ui.esc(search) + '">' +
        '<select id="cev-status"><option value="">All statuses</option>' +
        ["Implemented", "Partial", "Missing", "Not_Applicable"].map(
          function (s) {
            return '<option value="' + s + '"' +
              (s === statusFilter ? " selected" : "") + ">" + s +
              "</option>";
          }).join("") + "</select>" +
        '<button class="btn sm" type="button" id="cev-export">' +
        "Export Pack (JSON)</button></div>";
      if (!rows.length) {
        return filters + ui.empty("No controls match",
          "Clear the search or status filter.");
      }
      return filters + ui.table([
        { label: "Control ID", key: "control_id" },
        { label: "Title", key: "title" },
        { label: "Implementation", key: "implementation",
          render: function (v) { return ui.esc(String(v).slice(0, 90)); } },
        { label: "Evidence", key: "evidence",
          render: function (v) { return String((v || []).length); } },
        { label: "Status", key: "status",
          render: function (v, row) {
            return statusPill(row.status) + " " + ui.esc(row.status) +
              ' <span class="mono">' + CARD_NOTE + "</span>";
          } },
        { label: "Last Verified", key: "last_verified_at",
          render: function (v) { return ui.esc(v ? fmtTime(v) : "--"); } },
        { label: "Evidence", key: "control_id",
          render: function (v) {
            return '<button class="btn sm" type="button" ' +
              'data-cev-view="' + ui.esc(v) + '">View Evidence</button>';
          } }
      ], rows);
    }

    function controlHtml() {
      var rows = controlsFor(framework);
      var control = null;
      rows.forEach(function (c) {
        if (c.control_id === selectedId) { control = c; }
      });
      if (!control) {
        return ui.empty("No control selected",
          "Click View Evidence on a control row.");
      }
      var ev = (control.evidence || []).map(function (e) {
        return "<li><strong>" + ui.esc(e.type) + "</strong> · " +
          ui.esc(e.reference) + "<br>" + ui.esc(e.description) +
          (e.created_at ? " · " + ui.esc(fmtTime(e.created_at)) : "") +
          (e.checksum ? " · checksum " +
            ui.esc(String(e.checksum).slice(0, 12)) + "…" : "") +
          "</li>";
      }).join("");
      var admin = isAdmin
        ? '<div class="cev-field"><label>Evidence Type</label>' +
          '<select id="cev-evtype">' +
          ["File", "Test", "Log", "Policy", "Manual_Review"].map(
            function (t) {
              return '<option value="' + t + '">' + t + "</option>";
            }).join("") + "</select></div>" +
          '<div class="cev-field"><label>Reference (file path or test name)</label>' +
          '<input type="text" id="cev-evref"></div>' +
          '<div class="cev-field"><label>Description</label>' +
          '<input type="text" id="cev-evdesc"></div>' +
          '<button class="btn primary sm" type="button" id="cev-addev">' +
          "Add Evidence</button>" +
          '<div class="cev-field"><label>New Status</label>' +
          '<select id="cev-newstatus">' +
          ["Implemented", "Partial", "Missing", "Not_Applicable"].map(
            function (s) {
              return '<option value="' + s + '">' + s + "</option>";
            }).join("") + "</select></div>" +
          '<div class="cev-field"><label>Reason (required)</label>' +
          '<input type="text" id="cev-reason"></div>' +
          '<button class="btn sm" type="button" id="cev-updatestatus">' +
          "Update Status</button>"
        : '<p class="mono">Evidence and status changes are admin-only. ' +
          "Clients have read-only access.</p>";
      return "<h4>" + ui.esc(control.control_id) + " · " +
        ui.esc(control.title) + "</h4><p>" +
        ui.esc(control.implementation) + "</p>" +
        "<p>Status: " + statusPill(control.status) + " " +
        ui.esc(control.status) + "</p>" +
        (ev ? "<ul>" + ev + "</ul>"
          : "<p class=\"mono\">No evidence yet. Missing evidence " +
            "means the control cannot be Implemented.</p>") +
        admin + '<div class="cev-note">' + DISCLAIMER + "</div>";
    }

    function render() {
      if (!alive()) { return; }
      el("cev-summary").innerHTML = summaryHtml();
      el("cev-detail").innerHTML = detailHtml();
      el("cev-control").innerHTML = controlHtml();
      el("cev-msg").innerHTML = message;
      wire();
    }

    function exportPack() {
      var rows = controlsFor(framework);
      var pack = {
        framework: framework, name: SEEDS[framework].name,
        generated_at: new Date().toISOString(), controls: rows,
        summary: counts(rows), disclaimer: DISCLAIMER,
        evidence_mapping_only: true
      };
      var blob = new Blob([JSON.stringify(pack, null, 2)],
        { type: "application/json" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "evidence-pack-" + framework + ".json";
      document.body.appendChild(a);
      a.click();
      window.setTimeout(function () {
        URL.revokeObjectURL(a.href);
        if (a.parentNode) { a.parentNode.removeChild(a); }
      }, 500);
    }

    function wire() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      view.querySelectorAll("[data-cev-pack]").forEach(function (b) {
        b.addEventListener("click", function () {
          framework = b.getAttribute("data-cev-pack");
          selectedId = "";
          render();
        });
      });
      view.querySelectorAll("[data-cev-view]").forEach(function (b) {
        b.addEventListener("click", function () {
          selectedId = b.getAttribute("data-cev-view");
          render();
        });
      });
      on("cev-export", exportPack);
      var fw = el("cev-framework");
      if (fw) {
        fw.addEventListener("change", function () {
          framework = fw.value;
          selectedId = "";
          if (COMPLIANCE_CACHE) {
            COMPLIANCE_CACHE._framework = framework;
          }
          saveComplianceState(COMPLIANCE_CACHE || {});
          render();
        });
      }
      var se = el("cev-search");
      if (se) {
        se.addEventListener("change", function () {
          search = se.value;
          render();
        });
      }
      var st = el("cev-status");
      if (st) {
        st.addEventListener("change", function () {
          statusFilter = st.value;
          render();
        });
      }
      on("cev-addev", function () {
        var ref = el("cev-evref").value.trim();
        if (!ref) {
          message = ui.loadError("Evidence reference is required.");
          render();
          return;
        }
        var over = overrides();
        var key = framework + ":" + selectedId;
        var entry = over[key] || {};
        var rows = controlsFor(framework);
        var current = rows.filter(function (c) {
          return c.control_id === selectedId;
        })[0];
        var evidence = (current ? current.evidence.slice() : []);
        evidence.push({
          type: el("cev-evtype").value, reference: ref,
          description: el("cev-evdesc").value.trim(),
          created_at: new Date().toISOString(), checksum: ""
        });
        entry.evidence = evidence;
        entry.last_verified_at = new Date().toISOString();
        if (current && current.status === "Missing") {
          entry.status = "Partial";
        }
        over[key] = entry;
        saveComplianceState(over);
        message = "";
        render();
      });
      on("cev-updatestatus", function () {
        var reason = el("cev-reason").value.trim();
        var next = el("cev-newstatus").value;
        var rows = controlsFor(framework);
        var current = rows.filter(function (c) {
          return c.control_id === selectedId;
        })[0];
        if (!reason) {
          message = ui.loadError(
            "A reason is required for status changes.");
          render();
          return;
        }
        if (next === "Implemented" && current &&
            !(current.evidence || []).length) {
          message = ui.loadError(
            "Cannot mark Implemented without evidence");
          render();
          return;
        }
        var over = overrides();
        var key = framework + ":" + selectedId;
        var entry = over[key] || {};
        entry.status = next;
        entry.last_verified_at = new Date().toISOString();
        over[key] = entry;
        saveComplianceState(over);
        message = "";
        render();
      });
    }

    view.innerHTML = ui.viewHead("39", "Compliance Evidence Pack",
      "Control-by-control proof for auditors. Counts are computed " +
      "from real controls. Manual entry — data persisted to backend, " +
      "not auto-calculated from threat_lab.",
      '<span class="cev-badge">EVIDENCE MAPPING</span> ' +
      '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>') +
      '<div class="cev-note">' + DISCLAIMER + "</div>" +
      '<div id="cev-root"><div id="cev-msg"></div>' +
      '<div id="cev-summary"></div>' +
      '<div class="grid">' +
      ui.card("Framework Controls", '<div id="cev-detail"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Control Detail", '<div id="cev-control"></div>',
        { span: "s12" }) +
      "</div></div>";

    loadComplianceState().then(function () {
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

