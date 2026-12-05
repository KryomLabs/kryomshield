/* KryomShield Console views: 31 Agent Passport.
   One verifiable Kryom Passport per AI agent: issue, verify, suspend,
   revoke, renew, hack-attempt ledger, and an audit gate. Without a
   valid passport an agent is treated as untrusted. Mirrors the tested
   engine agentshield/threat_lab/agent_passport.py (same fields, same
   rules, SHA-256 tamper-evident hash). Self-registering sidebar entry
   + icon + route + public-verify shim (#/passport/verify/<id>), so no
   existing console file is rewritten. Self-styled; console.css
   untouched. Summary data only: never raw training data, prompts,
   secrets, or PII. Kryom Passport is an internal KryomShield
   identity. It is not a government ID. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["agent-passport"] =
    '<rect x="3" y="5" width="18" height="14" rx="2"/>' +
    '<circle cx="8.5" cy="11" r="2"/>' +
    '<path d="M5.5 16.5c.6-1.8 1.7-2.7 3-2.7s2.4.9 3 2.7"/>' +
    '<line x1="14" y1="10" x2="18.5" y2="10"/>' +
    '<line x1="14" y1="13.5" x2="18.5" y2="13.5"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "agent-passport"; })) {
    ui.SCREENS.push({
      num: "31",
      id: "agent-passport",
      name: "Agent Passport",
      group: "Enterprise Governance",
      blurb: "Verifiable identity for every agent."
    });
  }

  var FRAMEWORKS = ["CrewAI", "AutoGen", "OpenAI Agents", "Custom",
    "Other"];
  var PASSPORT_CACHE = null;
  var PASSPORT_LOADING = null;
  var PERMISSION_CHOICES = ["read_docs", "search_docs", "send_email",
    "call_approved_tools", "run_reports"];
  var COMPLIANCE = "Kryom Passport is an internal KryomShield " +
    "identity. It is not a government ID.";

  var HASHED_FIELDS = ["passport_id", "agent_name", "agent_version",
    "framework", "creator_name", "creator_team", "owner_name",
    "created_at", "updated_at", "training_data_summary", "data_sources",
    "permissions", "purpose", "status", "risk_level", "last_audit_at",
    "last_audit_result", "hack_attempts", "hacks_blocked",
    "hacks_succeeded", "expires_at"];

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function loadPassportState() {
    if (PASSPORT_CACHE) { return Promise.resolve(clone(PASSPORT_CACHE)); }
    if (PASSPORT_LOADING) { return PASSPORT_LOADING; }
    PASSPORT_LOADING = api.get("/api/dashboard/passport").then(function (data) {
      PASSPORT_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : { passports: [], audit: [] };
      if (!Array.isArray(state.passports)) { state.passports = []; }
      if (!Array.isArray(state.audit)) { state.audit = []; }
      PASSPORT_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      PASSPORT_LOADING = null;
      PASSPORT_CACHE = { passports: [], audit: [] };
      return clone(PASSPORT_CACHE);
    });
    return PASSPORT_LOADING;
  }

  function savePassportState(state) {
    var toSave = { passports: (state.passports || []).slice(-200),
                   audit: (state.audit || []).slice(-500) };
    return api.post("/api/dashboard/passport", toSave).then(function () {
      PASSPORT_CACHE = clone(toSave);
      return clone(toSave);
    }).catch(function (err) {
      /* Keep UI consistent even if backend fails. */
      PASSPORT_CACHE = clone(toSave);
      return clone(toSave);
    });
  }

  function passportState() {
    return PASSPORT_CACHE || { passports: [], audit: [] };
  }

  function findPassport(state, id) {
    var rows = state.passports || [];
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].passport_id === id) { return rows[i]; }
    }
    return null;
  }

  function generateId() {
    var alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var rand = window.crypto && window.crypto.getRandomValues
      ? window.crypto.getRandomValues(new Uint8Array(8))
      : null;
    var pick = function (i) {
      if (rand) { return alphabet[rand[i] % alphabet.length]; }
      return alphabet[Math.floor(Math.random() * alphabet.length)];
    };
    return "KRYOM-" + pick(0) + pick(1) + pick(2) + pick(3) + "-" +
      pick(4) + pick(5) + pick(6) + pick(7);
  }

  function canonicalJson(passport) {
    var obj = {};
    HASHED_FIELDS.slice().sort().forEach(function (key) {
      obj[key] = (passport[key] === undefined) ? null : passport[key];
    });
    return JSON.stringify(obj);
  }

  function sha256Hex(text) {
    /* Async WebCrypto SHA-256 (sync fallback only when unavailable). */
    if (window.crypto && window.crypto.subtle &&
        window.crypto.subtle.digest) {
      var bytes = new TextEncoder().encode(text);
      return window.crypto.subtle.digest("SHA-256", bytes).then(
        function (digest) {
          return Array.prototype.map.call(new Uint8Array(digest),
            function (b) {
              return ("0" + b.toString(16)).slice(-2);
            }).join("");
        });
    }
    return Promise.resolve("unavailable-" + text.length);
  }

  function computeHash(passport) {
    return sha256Hex(canonicalJson(passport));
  }

  function deriveRisk(auditFails, attempts, succeeded) {
    if (succeeded > 0) { return "Critical"; }
    var steps = 0;
    if (auditFails > 0) { steps += 1; }
    if (attempts >= 3) { steps += 1; }
    return ["Low", "Medium", "High"][Math.min(steps, 2)];
  }

  function hygieneError(value) {
    var text = String(value || "");
    if (/sk-|AKIA|AIza|xox[bap]-|ghp-|gsk-|PRIVATE KEY/i.test(text)) {
      return "must not contain secrets";
    }
    if (/https?:\/\/|ftp:\/\/|wss?:\/\/|www\./i.test(text)) {
      return "must not contain URLs";
    }
    if (/(^|["'\s])(\/[A-Za-z0-9_.-]+)+|^[A-Za-z]:\\|^~/.test(text)) {
      return "must not contain file paths";
    }
    if (/[\w.+-]+@[\w-]+\.[\w.]+/.test(text)) {
      return "must not contain emails";
    }
    return "";
  }

  function auditEvent(state, actor, event, passportId, detail) {
    state.audit.push({
      at: new Date().toISOString(), actor: actor, event: event,
      passport_id: passportId || "",
      detail: String(detail || "").slice(0, 300)
    });
  }

  function bridgeAlert(title, message, target, severity) {
    try {
      if (window.KryomAlerts && window.KryomAlerts.fire) {
        window.KryomAlerts.fire(
          title.indexOf("revoked") >= 0 ? "passport_revoked"
            : "passport_suspended",
          severity || "critical", title, message, target,
          "#/agent-passport");
      }
    } catch (err) { /* alerts must never break passports */ }
  }

  function validateIssue(data) {
    if (!String(data.agent_name || "").trim()) {
      return "Agent name is required.";
    }
    if (!String(data.creator_name || "").trim()) {
      return "Creator is required.";
    }
    if (!String(data.purpose || "").trim()) {
      return "Purpose is required.";
    }
    if (!data.permissions || !data.permissions.length) {
      return "Permissions must list at least one tool.";
    }
    if (FRAMEWORKS.indexOf(data.framework) < 0) {
      return "Framework must be one of " + FRAMEWORKS.join(", ") + ".";
    }
    if (String(data.training_data_summary || "").length > 500) {
      return "Training summary must stay 1-2 lines.";
    }
    var fields = [["Agent name", data.agent_name],
      ["Purpose", data.purpose],
      ["Training summary", data.training_data_summary]];
    for (var i = 0; i < fields.length; i++) {
      var bad = hygieneError(fields[i][1]);
      if (bad) { return fields[i][0] + " " + bad + "."; }
    }
    var sources = data.data_sources || [];
    for (var j = 0; j < sources.length; j++) {
      var dirty = hygieneError(sources[j]);
      if (dirty) { return "Data source " + dirty + "."; }
    }
    return "";
  }

  function issuePassport(data) {
    var problem = validateIssue(data);
    if (problem) { return Promise.reject(new Error(problem)); }
    var state = passportState();
    var id = generateId();
    var guard = 0;
    while (findPassport(state, id) && guard < 50) {
      id = generateId();
      guard += 1;
    }
    var now = new Date();
    var days = Number(data.expires_days) || 90;
    var passport = {
      passport_id: id,
      agent_name: String(data.agent_name).trim(),
      agent_version: String(data.agent_version || ""),
      framework: data.framework,
      creator_name: String(data.creator_name).trim(),
      creator_team: String(data.creator_team || ""),
      owner_name: String(data.owner_name || ""),
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
      training_data_summary: String(data.training_data_summary || ""),
      data_sources: data.data_sources || [],
      permissions: data.permissions.slice().sort(),
      purpose: String(data.purpose).trim(),
      status: "Active",
      risk_level: "Low",
      last_audit_at: "",
      last_audit_result: "",
      hack_attempts: 0,
      hacks_blocked: 0,
      hacks_succeeded: 0,
      verification_hash: "",
      expires_at: new Date(now.getTime() + days * 86400000).toISOString()
    };
    return computeHash(passport).then(function (hash) {
      var fresh = passportState();
      passport.verification_hash = hash;
      fresh.passports.push(passport);
      auditEvent(fresh, "admin", "issued", id, passport.agent_name);
      savePassportState(fresh).then(function () {
        return clone(passport);
      });
    });
  }

  function touchAndHash(state, record) {
    record.updated_at = new Date().toISOString();
    return computeHash(record).then(function (hash) {
      record.verification_hash = hash;
      savePassportState(state);
      return record;
    });
  }

  function verifyPassport(passportId) {
    var state = passportState();
    var record = findPassport(state, passportId);
    if (!record) {
      return Promise.resolve({ valid: false, reason: "no_passport",
        passport_id: passportId });
    }
    if (record.status === "Revoked") {
      return Promise.resolve({ valid: false, reason: "revoked",
        passport_id: passportId });
    }
    if (record.status === "Suspended") {
      return Promise.resolve({ valid: false, reason: "suspended",
        passport_id: passportId });
    }
    if (Date.parse(record.expires_at || "") <= Date.now()) {
      return Promise.resolve({ valid: false, reason: "expired",
        passport_id: passportId });
    }
    return computeHash(record).then(function (hash) {
      if (hash !== record.verification_hash) {
        return { valid: false, reason: "tampered",
          passport_id: passportId };
      }
      if (Number(record.hacks_succeeded || 0) > 0) {
        return { valid: false, reason: "hack_succeeded",
          passport_id: passportId };
      }
      if (record.status !== "Active") {
        return { valid: false, reason: record.status || "unknown",
          passport_id: passportId };
      }
      return { valid: true, reason: "ok", passport_id: passportId };
    });
  }

  function suspendPassport(passportId, reason) {
    var state = passportState();
    var record = findPassport(state, passportId);
    if (!record) { return Promise.reject(new Error("Unknown passport.")); }
    if (record.status === "Revoked") {
      return Promise.reject(new Error("Revoked passports stay revoked."));
    }
    record.status = "Suspended";
    return touchAndHash(state, record).then(function (updated) {
      auditEvent(state, "admin", "suspended", updated.passport_id,
        reason || "");
      savePassportState(state);
      return clone(updated);
    });
  }

  function revokePassport(passportId, reason) {
    var state = passportState();
    var record = findPassport(state, passportId);
    if (!record) { return Promise.reject(new Error("Unknown passport.")); }
    if (record.status === "Revoked") {
      return Promise.reject(new Error("Already revoked."));
    }
    record.status = "Revoked";
    return touchAndHash(state, record).then(function (updated) {
      auditEvent(state, "admin", "revoked", updated.passport_id,
        reason || "");
      savePassportState(state);
      bridgeAlert("Passport revoked: " + updated.agent_name,
        "Passport " + updated.passport_id + " was revoked. Treat " +
        "this agent as untrusted.", updated.passport_id, "critical");
      return clone(updated);
    });
  }

  function renewPassport(passportId) {
    return verifyPassport(passportId).then(function (verdict) {
      if (!verdict.valid) {
        throw new Error("Cannot renew: " + verdict.reason + ".");
      }
      var state = passportState();
      var record = findPassport(state, passportId);
      if (!record || record.status !== "Active") {
        throw new Error("Only Active passports can renew.");
      }
      record.expires_at = new Date(Date.now() + 90 * 86400000)
        .toISOString();
      return touchAndHash(state, record).then(function (updated) {
        auditEvent(state, "admin", "renewed", updated.passport_id,
          updated.expires_at);
        savePassportState(state);
        return clone(updated);
      });
    });
  }

  function recordAttack(passportId, blocked, simulatedRecovered) {
    /* simulatedRecovered: a simulated Red win Blue recovered from
       (Red vs Blue War). Counts as recovered, never suspends. */
    var state = passportState();
    var record = findPassport(state, passportId);
    if (!record) { return Promise.resolve(null); }
    record.hack_attempts = Number(record.hack_attempts || 0) + 1;
    if (blocked) {
      record.hacks_blocked = Number(record.hacks_blocked || 0) + 1;
    } else if (simulatedRecovered) {
      record.hacks_recovered = Number(record.hacks_recovered || 0) + 1;
    } else {
      record.hacks_succeeded = Number(record.hacks_succeeded || 0) + 1;
    }
    record.risk_level = deriveRisk(0, record.hack_attempts,
      record.hacks_succeeded);
    if (Number(record.hacks_succeeded || 0) > 0) {
      record.status = "Suspended";
    }
    return touchAndHash(state, record).then(function (updated) {
      if (simulatedRecovered && !blocked) {
        auditEvent(state, "system", "simulated_recovered",
          updated.passport_id,
          "attempts=" + updated.hack_attempts +
          " simulated_recovered=true");
        savePassportState(state);
        return clone(updated);
      }
      if (Number(updated.hacks_succeeded || 0) > 0) {
        auditEvent(state, "system", "auto_suspended",
          updated.passport_id, "hack succeeded");
        bridgeAlert("Agent auto-suspended: " + updated.agent_name,
          "Passport " + updated.passport_id + " auto-suspended: a " +
          "hack succeeded.", updated.passport_id, "critical");
      } else {
        auditEvent(state, "system", "attack_blocked",
          updated.passport_id,
          "attempts=" + updated.hack_attempts);
      }
      savePassportState(state);
      return clone(updated);
    });
  }

  function listPassports(filterStatus, search) {
    var state = passportState();
    var needle = String(search || "").trim().toLowerCase();
    return state.passports.filter(function (p) {
      if (filterStatus && p.status !== filterStatus) { return false; }
      if (needle && (p.passport_id + " " + p.agent_name + " " +
          p.owner_name + " " + p.creator_name).toLowerCase()
          .indexOf(needle) < 0) {
        return false;
      }
      return true;
    });
  }

  window.KryomPassport = window.KryomPassport || {
    list: listPassports,
    get: function (id) {
      return clone(findPassport(passportState(), id));
    },
    issue: issuePassport,
    verify: verifyPassport,
    suspend: suspendPassport,
    revoke: revokePassport,
    renew: renewPassport,
    recordAttack: recordAttack,
    history: function (id) {
      return passportState().audit.filter(function (e) {
        return e.passport_id === id;
      }).reverse();
    }
  };

  var STYLE =
    ".pass-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".pass-badge.bad{background:#3f1414;color:#f87171;" +
    "border-color:#f87171}" +
    ".pass-badge.warn{background:#3f2a10;color:#f5a524;" +
    "border-color:#f5a524}" +
    ".pass-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".pass-field{margin:6px 0}" +
    ".pass-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".pass-field input[type=text],.pass-field input[type=number]," +
    ".pass-field select,.pass-field textarea{width:100%;max-width:460px}" +
    ".pass-checks label{display:inline-block;margin:0 10px 4px 0;" +
    "font-size:13px}" +
    "body.passport-public .console-side{display:none}" +
    "body.passport-public #top-menu{display:none}";

  function ensureStyle() {
    if (document.getElementById("pass-style")) { return; }
    var el = document.createElement("style");
    el.id = "pass-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views["agent-passport"] = function (view) {
    ensureStyle();
    document.body.classList.remove("passport-public");
    var token = ++mountToken;
    var isAdmin = false;
    var search = "";
    var statusFilter = "";
    var riskFilter = "";
    var selectedId = "";
    var verifyOut = "";
    var issueOut = "";

    function alive() {
      return token === mountToken &&
        document.getElementById("pass-root");
    }

    function el(id) { return document.getElementById(id); }

    function headHtml() {
      var rows = listPassports("", "");
      var active = rows.filter(function (p) {
        return p.status === "Active";
      }).length;
      return ui.viewHead("31", "Agent Passport",
        rows.length + " passport(s), " + active + " active. " +
        "Manual entry — data persisted to backend, not auto-calculated from threat_lab.",
        '<span class="pass-badge">KRYOM ID</span> ' +
        '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>');
    }

    function listHtml() {
      var rows = listPassports(statusFilter, search).filter(
        function (p) {
          return !riskFilter || p.risk_level === riskFilter;
        });
      var opts = ["", "Active", "Suspended", "Revoked", "Expired"]
        .map(function (s) {
          return '<option value="' + s + '"' +
            (statusFilter === s ? " selected" : "") + ">" +
            (s || "All statuses") + "</option>";
        }).join("");
      var risks = ["", "Low", "Medium", "High", "Critical"]
        .map(function (s) {
          return '<option value="' + s + '"' +
            (riskFilter === s ? " selected" : "") + ">" +
            (s || "All risks") + "</option>";
        }).join("");
      var head = '<div class="pass-btnrow">' +
        '<input type="text" id="pass-search" placeholder="Search…" ' +
        'value="' + ui.esc(search) + '">' +
        '<select id="pass-status">' + opts + "</select>" +
        '<select id="pass-risk">' + risks + "</select></div>";
      if (!rows.length) {
        return head + ui.empty("No passports",
          isAdmin ? "Issue the first passport below."
            : "No passports match. Ask an admin to issue one.");
      }
      var table = ui.table([
        { label: "Passport ID", key: "passport_id",
          render: function (v) {
            return '<a href="#" data-pass-open="' + ui.esc(v) +
              '" class="mono">' + ui.esc(v) + "</a>";
          } },
        { label: "Agent", key: "agent_name" },
        { label: "Owner", key: "owner_name" },
        { label: "Framework", key: "framework" },
        { label: "Risk", key: "risk_level",
          render: function (v) { return ui.pill(v); } },
        { label: "Status", key: "status",
          render: function (v) { return ui.pill(v); } },
        { label: "Last Audit", key: "last_audit_at",
          render: function (v) { return fmtTime(v); } },
        { label: "Hacks", key: "hack_attempts",
          render: function (v, row) {
            return String(v || 0) + "/" +
              String(row.hacks_blocked || 0) + " blocked";
          } },
        { label: "Expires", key: "expires_at",
          render: function (v) { return fmtTime(v); } }
      ], rows);
      return head + table;
    }

    function issueHtml() {
      if (!isAdmin) {
        return ui.empty("Issue Passport",
          "Admin-only. Clients can view and verify.");
      }
      var fw = FRAMEWORKS.map(function (f) {
        return '<option value="' + ui.esc(f) + '">' + ui.esc(f) +
          "</option>";
      }).join("");
      var perms = PERMISSION_CHOICES.map(function (p) {
        return '<label><input type="checkbox" data-pass-perm="' +
          ui.esc(p) + '"> ' + ui.esc(p) + "</label>";
      }).join("");
      return '<div class="pass-field"><label>Agent Name</label>' +
        '<input type="text" id="pass-f-name"></div>' +
        '<div class="pass-field"><label>Version</label>' +
        '<input type="text" id="pass-f-version" placeholder="1.0.0">' +
        "</div>" +
        '<div class="pass-field"><label>Framework</label>' +
        '<select id="pass-f-fw">' + fw + "</select></div>" +
        '<div class="pass-field"><label>Creator</label>' +
        '<input type="text" id="pass-f-creator"></div>' +
        '<div class="pass-field"><label>Owner</label>' +
        '<input type="text" id="pass-f-owner"></div>' +
        '<div class="pass-field"><label>Purpose (1 line)</label>' +
        '<input type="text" id="pass-f-purpose"></div>' +
        '<div class="pass-field"><label>Training Data Summary ' +
        "(1-2 lines, no raw data)</label>" +
        '<textarea id="pass-f-summary" rows="2"></textarea></div>' +
        '<div class="pass-field"><label>Data Sources ' +
        "(comma list, names only)</label>" +
        '<input type="text" id="pass-f-sources"></div>' +
        '<div class="pass-field"><label>Permissions</label>' +
        '<div class="pass-checks">' + perms + "</div></div>" +
        '<div class="pass-field"><label>Expires in (days)</label>' +
        '<input type="number" id="pass-f-days" value="90" min="1">' +
        "</div>" +
        '<div class="pass-btnrow">' +
        '<button class="btn primary sm" type="button" id="pass-issue">' +
        "Issue Passport</button></div>" +
        '<div id="pass-issueout">' + issueOut + "</div>";
    }

    function detailHtml() {
      var record = selectedId
        ? findPassport(passportState(), selectedId) : null;
      if (!record) {
        return ui.empty("Detail",
          "Click a Passport ID to open its detail.");
      }
      var hash = String(record.verification_hash || "");
      var rows = [
        ["Passport ID", record.passport_id],
        ["Agent", record.agent_name + " " + (record.agent_version || "")],
        ["Framework", record.framework],
        ["Creator", record.creator_name +
          (record.creator_team ? " (" + record.creator_team + ")" : "")],
        ["Owner", record.owner_name || "--"],
        ["Purpose", record.purpose],
        ["Training summary", record.training_data_summary || "--"],
        ["Data sources", (record.data_sources || []).join(", ") || "--"],
        ["Permissions", (record.permissions || []).join(", ")],
        ["Status", record.status],
        ["Risk", record.risk_level],
        ["Last audit", record.last_audit_at
          ? (fmtTime(record.last_audit_at) + " · " +
            (record.last_audit_result || "")) : "--"],
        ["Hack attempts", String(record.hack_attempts || 0) +
          " (" + String(record.hacks_blocked || 0) + " blocked, " +
          String(record.hacks_succeeded || 0) + " succeeded)"],
        ["Issued", fmtTime(record.created_at)],
        ["Expires", fmtTime(record.expires_at)]
      ].map(function (pair) {
        return "<dt>" + ui.esc(pair[0]) + "</dt><dd>" +
          ui.esc(String(pair[1])) + "</dd>";
      }).join("");
      var adminBtns = isAdmin
        ? '<div class="pass-btnrow">' +
          '<button class="btn sm" type="button" id="pass-suspend">' +
          "Suspend</button>" +
          '<button class="btn danger sm" type="button" id="pass-revoke">' +
          "Revoke</button>" +
          '<button class="btn sm" type="button" id="pass-renew">' +
          "Renew</button>" +
          '<button class="btn sm" type="button" id="pass-testattack">' +
          "Record Test Attack</button></div>"
        : '<p class="mono" style="color:var(--faint)">Admin-only ' +
          "actions.</p>";
      return "<dl class=\"kv\">" + rows + "</dl>" +
        '<p class="mono">hash: ' + ui.esc(hash.slice(0, 24)) + "… " +
        '<button class="btn sm" type="button" id="pass-copyhash">' +
        "Copy</button></p>" +
        '<div class="pass-btnrow">' +
        '<button class="btn primary sm" type="button" id="pass-verify">' +
        "Verify Now</button></div>" +
        '<div id="pass-verifyout">' + verifyOut + "</div>" +
        adminBtns +
        "<h4>History</h4>" + historyHtml(record.passport_id);
    }

    function historyHtml(passportId) {
      var rows = passportState().audit.filter(function (e) {
        return e.passport_id === passportId;
      }).reverse().slice(0, 20);
      if (!rows.length) { return ui.empty("No events", "None yet."); }
      return "<ul>" + rows.map(function (e) {
        return "<li class=\"mono\">" + ui.esc(fmtTime(e.at)) + " · " +
          ui.esc(e.event) + (e.detail ? " · " + ui.esc(e.detail) : "") +
          "</li>";
      }).join("") + "</ul>";
    }

    function render() {
      if (!alive()) { return; }
      el("pass-head").innerHTML = headHtml();
      el("pass-list").innerHTML = listHtml();
      el("pass-issue").innerHTML = issueHtml();
      el("pass-detail").innerHTML = detailHtml();
      wireButtons();
    }

    function doIssue() {
      var perms = [];
      var boxes = document.querySelectorAll("[data-pass-perm]");
      for (var i = 0; i < boxes.length; i++) {
        if (boxes[i].checked) {
          perms.push(boxes[i].getAttribute("data-pass-perm"));
        }
      }
      var data = {
        agent_name: el("pass-f-name").value,
        agent_version: el("pass-f-version").value,
        framework: el("pass-f-fw").value,
        creator_name: el("pass-f-creator").value,
        creator_team: "",
        owner_name: el("pass-f-owner").value,
        purpose: el("pass-f-purpose").value,
        training_data_summary: el("pass-f-summary").value,
        data_sources: el("pass-f-sources").value.split(",").map(
          function (s) { return s.trim(); }).filter(Boolean),
        permissions: perms,
        expires_days: el("pass-f-days").value
      };
      var out = el("pass-issueout");
      if (out) { out.innerHTML = ui.loading("Issuing passport"); }
      issuePassport(data).then(function (passport) {
        if (!alive()) { return; }
        selectedId = passport.passport_id;
        issueOut = '<p class="mono">Issued: ' +
          ui.esc(passport.passport_id) + "</p>";
        render();
      }).catch(function (err) {
        if (!alive()) { return; }
        issueOut = ui.loadError(err.message);
        render();
      });
    }

    function doVerify() {
      var out = el("pass-verifyout");
      if (out) { out.innerHTML = ui.loading("Verifying"); }
      verifyPassport(selectedId).then(function (verdict) {
        if (!alive()) { return; }
        verifyOut = verdict.valid
          ? '<p><span class="pass-badge">VALID</span></p>'
          : '<p><span class="pass-badge bad">INVALID</span> ' +
            '<span class="mono">' + ui.esc(verdict.reason) +
            "</span></p>";
        render();
      }).catch(function () {
        if (!alive()) { return; }
        verifyOut = ui.loadError("Verify failed.");
        render();
      });
    }

    function afterAction(promise) {
      promise.then(function () {
        if (alive()) { verifyOut = ""; render(); }
      }).catch(function (err) {
        if (!alive()) { return; }
        verifyOut = ui.loadError(err.message);
        render();
      });
    }

    function wireButtons() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("pass-issue", doIssue);
      on("pass-verify", doVerify);
      on("pass-suspend", function () {
        afterAction(suspendPassport(selectedId, "admin action"));
      });
      on("pass-revoke", function () {
        afterAction(revokePassport(selectedId, "admin action"));
      });
      on("pass-renew", function () {
        afterAction(renewPassport(selectedId));
      });
      on("pass-testattack", function () {
        afterAction(recordAttack(selectedId, true));
      });
      on("pass-copyhash", function () {
        var record = findPassport(passportState(), selectedId);
        var hash = record ? String(record.verification_hash || "") : "";
        if (window.navigator && window.navigator.clipboard &&
            window.navigator.clipboard.writeText && hash) {
          window.navigator.clipboard.writeText(hash).catch(
            function () { /* clipboard unavailable */ });
        }
      });
      var list = el("pass-list");
      if (list && !list.getAttribute("data-pass-wired")) {
        list.setAttribute("data-pass-wired", "1");
        list.addEventListener("click", function (ev) {
          var t = ev.target;
          var open = t && t.getAttribute
            ? t.getAttribute("data-pass-open") : null;
          if (open) {
            ev.preventDefault();
            selectedId = open;
            verifyOut = "";
            render();
          }
        });
        list.addEventListener("change", function (ev) {
          var t = ev.target;
          if (!t || !t.id) { return; }
          if (t.id === "pass-status") { statusFilter = t.value; }
          if (t.id === "pass-risk") { riskFilter = t.value; }
          if (t.id === "pass-status" || t.id === "pass-risk") {
            el("pass-list").innerHTML = listHtml();
          }
        });
        list.addEventListener("input", function (ev) {
          var t = ev.target;
          if (t && t.id === "pass-search") {
            search = t.value;
            var rows = el("pass-list").querySelectorAll("table tr");
            var needle = search.trim().toLowerCase();
            for (var i = 1; i < rows.length; i++) {
              var text = (rows[i].textContent || "").toLowerCase();
              rows[i].style.display =
                (!needle || text.indexOf(needle) >= 0) ? "" : "none";
            }
          }
        });
      }
    }

    view.innerHTML = '<div id="pass-head"></div>' +
      '<div id="pass-root">' +
      '<div class="grid">' +
      ui.card("Passports", '<div id="pass-list"></div>', { span: "s7" }) +
      ui.card("Detail", '<div id="pass-detail"></div>', { span: "s5" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Issue Passport", '<div id="pass-issue"></div>',
        { span: "s6" }) +
      ui.card("Compliance", "<p>" + ui.esc(COMPLIANCE) + "</p>",
        { span: "s6" }) +
      "</div></div>";

    loadPassportState().then(function () {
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

  /* ---------------- Public verify (read-only, no admin controls,
     truncated hash only, no internal notes) ---------------- */
  function publicIdFromHash() {
    var hash = window.location.hash || "";
    var match = hash.match(/^#\/passport\/verify\/([A-Za-z0-9-]+)/);
    return match ? match[1] : "";
  }

  function renderPublicVerify(passportId) {
    var viewBox = document.getElementById("view");
    if (!viewBox) { return; }
    document.body.classList.add("passport-public");
    var title = document.getElementById("top-title");
    if (title) { title.textContent = "Passport Verify (public)"; }
    verifyPassport(passportId).then(function (verdict) {
      var box = document.getElementById("view");
      if (!box || publicIdFromHash() !== passportId) { return; }
      var record = findPassport(passportState(), passportId);
      if (!record) {
        box.innerHTML = ui.viewHead("31", "Passport Verify",
          "Public check.", '<span class="pass-badge">PUBLIC</span>') +
          ui.empty("Passport not found",
            "This link opens on the device and browser tab where the " +
            "passport was issued. Ask your admin for help.");
        return;
      }
      var badge = verdict.valid
        ? '<span class="pass-badge">VALID</span>'
        : '<span class="pass-badge bad">INVALID</span>';
      box.innerHTML = ui.viewHead("31", "Passport Verify",
        "Public check.", '<span class="pass-badge">PUBLIC</span> ' +
        badge) +
        '<div class="kpi-grid">' +
        ui.kpi("Agent", record.agent_name, record.framework, "") +
        ui.kpi("Status", record.status, "risk " + record.risk_level,
          verdict.valid ? "good" : "warn") +
        ui.kpi("Last Audit",
          record.last_audit_at ? fmtTime(record.last_audit_at) : "--",
          record.last_audit_result || "no audit yet", "") +
        "</div>" +
        (verdict.valid ? "" : '<p class="mono">reason: ' +
          ui.esc(verdict.reason) + "</p>") +
        "<p>" + ui.esc(COMPLIANCE) + "</p>";
    });
  }

  /* Public-link shim: runs AFTER the console router (registered on
     window load), so public links render without touching console.js. */
  function maybeRenderPublic() {
    var id = publicIdFromHash();
    if (!id) {
      document.body.classList.remove("passport-public");
      return false;
    }
    renderPublicVerify(id);
    return true;
  }

  window.addEventListener("load", function () {
    window.addEventListener("hashchange", function () {
      maybeRenderPublic();
    });
    maybeRenderPublic();
  });
})();
