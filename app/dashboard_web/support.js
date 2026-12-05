/* KryomShield Console views: 36 Support + Public Status Page.
   Tenant-isolated support tickets with SLA v1 response targets, and
   a public read-only status page that never invents uptime. Mirrors
   the tested engines agentshield/threat_lab/support.py and
   status.py (same ticket lifecycle, same honest No-data-yet rule).
   Self-registering sidebar entry + icon + routes; self-styled;
   console.css untouched. The #/status view is public: no admin
   controls, no secrets, no customer data. Placeholders below are
   clearly marked until the owner configures real addresses. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + routes. */
  ui.ICONS.support =
    '<path d="M4 6a8 6 0 0 1 16 0v8a4 4 0 0 1-4 4h-2"/>' +
    '<rect x="2" y="11" width="4" height="6" rx="1.5"/>' +
    '<rect x="18" y="11" width="4" height="6" rx="1.5"/>' +
    '<path d="M19 17v1a3 3 0 0 1-3 3h-3"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "support"; })) {
    ui.SCREENS.push({
      num: "36",
      id: "support",
      name: "Support",
      group: "Support",
      blurb: "Tickets, SLA v1 targets, and the public status page."
    });
  }
  ui.ICONS.status =
    '<path d="M3 12h4l2-6 4 12 2-6h6"/>';

  var SUPPORT_EMAIL = "support@kryomshield.example";
  var STATUS_PLACEHOLDER = "Status page URL placeholder - to be " +
    "configured by owner ([STATUS_PAGE_URL])";
  var SERVICES = ["Dashboard", "Threat Lab", "API", "Payment"];
  var SUPPORT_CACHE = null;
  var SUPPORT_LOADING = null;
  var STATUS_CACHE = null;
  var STATUS_LOADING = null;

  function profileKey() {
    try {
      var sess = api.session ? api.session() : {};
      return String(sess.email || sess.tenant_id || "profile");
    } catch (err) { return "profile"; }
  }

  function scrub(text) {
    return String(text || "")
      .replace(/sk-[A-Za-z0-9\-_]+|AKIA[A-Z0-9]+|AIza[A-Za-z0-9\-_]+|xox[bap]-[A-Za-z0-9\-]+|ghp_[A-Za-z0-9]+|Bearer\s+\S+|PRIVATE KEY|api[_-]?key\s*[:=]\s*\S+|secret\s*[:=]\s*\S+|password\s*[:=]\s*\S+|token\s*[:=]\s*\S+/gi, "[REDACTED]")
      .replace(/(?:https?:\/\/|ftp:\/\/|www\.)\S*/gi, "[REDACTED]")
      .replace(/[\w.+-]+@[\w-]+\.[\w.]+/g, "[REDACTED]")
      .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[REDACTED]");
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  function loadTickets() {
    return SUPPORT_CACHE && Array.isArray(SUPPORT_CACHE.tickets)
      ? SUPPORT_CACHE.tickets : [];
  }

  function saveTickets(rows) {
    var toSave = { tickets: (rows || []).slice(-500) };
    SUPPORT_CACHE = SUPPORT_CACHE || {};
    SUPPORT_CACHE.tickets = toSave.tickets;
    api.post("/api/dashboard/support", toSave).catch(function (err) {
      /* best-effort persist */
    });
    return toSave.tickets;
  }

  function loadStatusState() {
    if (STATUS_CACHE) { return clone(STATUS_CACHE); }
    var services = {};
    SERVICES.forEach(function (name) {
      services[name] = { service_name: name, status: "Unknown",
        updated_at: "", checks: [], message: "No monitoring data yet. " +
          "Health checks will populate this page." };
    });
    return { services: services, incidents: [] };
  }

  function saveStatusState(state) {
    STATUS_CACHE = clone(state);
    api.post("/api/dashboard/support", { status_page: state }).catch(function (err) {
      /* best-effort persist */
    });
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

  function newTicketId(user, subject) {
    var digest = hashText(user + "|" + subject + "|" + Date.now() +
      "|" + loadTickets().length);
    var alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var chars = "";
    for (var i = 0; i < digest.length && chars.length < 8; i++) {
      chars += alpha[digest.charCodeAt(i) % alpha.length];
    }
    while (chars.length < 8) { chars += "A"; }
    return "SUP-" + chars.slice(0, 4) + "-" + chars.slice(4, 8);
  }

  function statusOverall(state) {
    var names = Object.keys(state.services || {});
    var checked = names.filter(function (n) {
      return state.services[n].status !== "Unknown";
    });
    if (!checked.length) {
      return { overall: "Unknown", message: "No monitoring data yet. " +
        "Health checks will populate this page." };
    }
    if (names.some(function (n) {
        return state.services[n].status === "Outage"; })) {
      return { overall: "Outage",
        message: "One or more services are in outage." };
    }
    if (names.some(function (n) {
        return state.services[n].status !== "Operational"; })) {
      return { overall: "Degraded",
        message: "One or more services are degraded." };
    }
    return { overall: "Operational",
      message: "All services operational." };
  }

  function uptimeSummary(state, days) {
    var cutoff = Date.now() - (days || 30) * 86400000;
    var total = 0;
    var ups = 0;
    Object.keys(state.services || {}).forEach(function (name) {
      (state.services[name].checks || []).forEach(function (c) {
        if (Date.parse(c.at) >= cutoff) {
          total += 1;
          if (c.up) { ups += 1; }
        }
      });
    });
    return { pct: total ? Math.round(10000 * ups / total) / 100 : null,
      total: total };
  }

  var STYLE =
    ".sup-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".sup-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".sup-field{margin:6px 0}" +
    ".sup-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".sup-field input[type=text],.sup-field select," +
    ".sup-field textarea{width:100%;max-width:560px}" +
    ".sup-note{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(148,163,184,.05)}";

  function ensureStyle() {
    if (document.getElementById("support-style")) { return; }
    var el = document.createElement("style");
    el.id = "support-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var supportToken = 0;

  Views.support = function (view) {
    ensureStyle();
    var token = ++supportToken;
    var isAdmin = false;
    var selectedId = "";
    var formMsg = "";
    var statusFilter = "";
    var severityFilter = "";

    function alive() {
      return token === supportToken &&
        document.getElementById("sup-root");
    }

    function el(id) { return document.getElementById(id); }

    function visibleTickets() {
      var me = profileKey();
      var rows = loadTickets().filter(function (t) {
        return isAdmin || t.user_id === me;
      });
      if (statusFilter) {
        rows = rows.filter(function (t) {
          return t.status === statusFilter;
        });
      }
      if (severityFilter) {
        rows = rows.filter(function (t) {
          return t.severity === severityFilter;
        });
      }
      return rows.sort(function (a, b) {
        return String(b.created_at).localeCompare(String(a.created_at));
      });
    }

    function contactHtml() {
      return '<div class="sup-note"><p><strong>Email:</strong> ' +
        ui.esc(SUPPORT_EMAIL) + ' (placeholder until owner ' +
        'configures [SUPPORT_EMAIL])</p>' +
        '<p><strong>Status Page:</strong> <a href="#/status">View ' +
        'Public Status Page</a> · ' +
        ui.esc(STATUS_PLACEHOLDER) + "</p>" +
        '<p><strong>Support Hours:</strong> Business Hours ' +
        "[SUPPORT_HOURS] (placeholder). No 24/7 staffed support is " +
        'claimed in SLA v1.</p></div>' +
        "<table class=\"tbl\"><thead><tr><th>Severity</th>" +
        "<th>First Response Target</th></tr></thead><tbody>" +
        "<tr><td>Critical</td><td>4 business hours</td></tr>" +
        "<tr><td>High</td><td>8 business hours</td></tr>" +
        "<tr><td>Medium</td><td>24 business hours</td></tr>" +
        "<tr><td>Low</td><td>48 business hours</td></tr>" +
        "</tbody></table>" +
        '<p class="mono">First Response means a human reply, not an ' +
        "auto-reply. SLA v1 requires owner sign-off before offering.</p>";
    }

    function formHtml() {
      var sevs = ["Critical", "High", "Medium", "Low"].map(
        function (s) {
          return '<option value="' + s + '"' +
            (s === "Medium" ? " selected" : "") + ">" + s + "</option>";
        }).join("");
      var cats = ["Bug", "Billing", "Security", "Feature Request",
        "2FA Recovery", "Other"].map(function (c) {
          return '<option value="' + c + '">' + c + "</option>";
        }).join("");
      return '<div class="sup-field"><label>Subject</label>' +
        '<input type="text" id="sup-subject"></div>' +
        '<div class="sup-field"><label>Severity</label>' +
        '<select id="sup-severity">' + sevs + "</select></div>" +
        '<div class="sup-field"><label>Category</label>' +
        '<select id="sup-category">' + cats + "</select></div>" +
        '<div class="sup-field"><label>Description</label>' +
        '<textarea id="sup-desc" rows="3"></textarea></div>' +
        '<button class="btn primary sm" type="button" id="sup-create">' +
        "Create Ticket</button>" +
        (formMsg ? '<div id="sup-formmsg">' + formMsg + "</div>" : "");
    }

    function ticketsHtml() {
      var rows = visibleTickets();
      var filters = "";
      if (isAdmin) {
        filters = '<div class="sup-btnrow"><label>Status ' +
          '<select id="sup-fstatus"><option value="">All</option>' +
          ["Open", "In Progress", "Waiting on Customer", "Resolved",
            "Closed"].map(function (s) {
              return '<option value="' + s + '"' +
                (s === statusFilter ? " selected" : "") + ">" + s +
                "</option>";
            }).join("") + '</select></label> <label>Severity ' +
          '<select id="sup-fsev"><option value="">All</option>' +
          ["Critical", "High", "Medium", "Low"].map(function (s) {
            return '<option value="' + s + '"' +
              (s === severityFilter ? " selected" : "") + ">" + s +
              "</option>";
          }).join("") + "</select></label></div>";
      }
      if (!rows.length) {
        return filters + ui.empty(
          isAdmin ? "No tickets" : "No tickets yet",
          isAdmin ? "The admin queue is empty. No fake stats shown."
            : "Create your first ticket above.");
      }
      var openCrit = rows.filter(function (t) {
        return t.severity === "Critical" &&
          t.status !== "Resolved" && t.status !== "Closed";
      }).length;
      var html = filters + ui.table([
        { label: "Ticket ID", key: "ticket_id" },
        { label: "Subject", key: "subject" },
        { label: "Severity", key: "severity" },
        { label: "Status", key: "status",
          render: function (v) { return ui.pill(v); } },
        { label: "Created", key: "created_at",
          render: function (v) { return ui.esc(fmtTime(v)); } },
        { label: "Last Update", key: "updated_at",
          render: function (v) { return ui.esc(fmtTime(v)); } },
        { label: "First Response", key: "first_response_at",
          render: function (v) {
            return ui.esc(v ? fmtTime(v) : "No data yet");
          } }
      ], rows);
      if (isAdmin) {
        html += '<p class="mono">Admin Support Queue · open ' +
          "Critical: " + openCrit + "</p>";
      }
      return html + '<p class="mono">Click a ticket for detail.</p>';
    }

    function detailHtml() {
      var me = profileKey();
      var rows = loadTickets();
      var ticket = null;
      rows.forEach(function (t) {
        if (t.ticket_id === selectedId) { ticket = t; }
      });
      if (!ticket || (!isAdmin && ticket.user_id !== me)) {
        return ui.empty("No ticket selected",
          "Click a row in My Tickets / the admin queue.");
      }
      var resp = (ticket.responses || []).map(function (r) {
        return "<li><strong>" + ui.esc(r.responder) + "</strong> · " +
          ui.esc(fmtTime(r.created_at)) + "<br>" +
          ui.esc(r.message) + "</li>";
      }).join("");
      var closeBtn = isAdmin && ticket.status !== "Resolved" &&
        ticket.status !== "Closed"
        ? '<button class="btn danger sm" type="button" id="sup-close">' +
          "Close Ticket (Resolve)</button>" : "";
      return "<dl class=\"kv\">" +
        "<dt>ticket</dt><dd class=\"mono\">" +
        ui.esc(ticket.ticket_id) + "</dd>" +
        "<dt>severity</dt><dd>" + ui.esc(ticket.severity) + "</dd>" +
        "<dt>status</dt><dd>" + ui.pill(ticket.status) + "</dd>" +
        "<dt>first response</dt><dd>" +
        ui.esc(ticket.first_response_at
          ? fmtTime(ticket.first_response_at) : "No data yet") +
        "</dd></dl><p>" + ui.esc(ticket.description) + "</p>" +
        (resp ? "<ul>" + resp + "</ul>"
          : "<p class=\"mono\">No responses yet.</p>") +
        '<div class="sup-field"><label>Reply</label>' +
        '<textarea id="sup-reply" rows="2"></textarea></div>' +
        '<div class="sup-btnrow">' +
        '<button class="btn primary sm" type="button" id="sup-send">' +
        "Reply</button>" + closeBtn + "</div>";
    }

    function render() {
      if (!alive()) { return; }
      el("sup-contact").innerHTML = contactHtml();
      el("sup-form").innerHTML = formHtml();
      el("sup-tickets").innerHTML = ticketsHtml();
      el("sup-detail").innerHTML = detailHtml();
      wire();
    }

    function createTicket() {
      var subject = el("sup-subject").value.trim();
      var body = el("sup-desc").value.trim();
      if (!subject || !body) {
        formMsg = ui.loadError("Subject and description are required.");
        render();
        return;
      }
      var sev = el("sup-severity").value;
      var now = new Date().toISOString();
      var ticket = {
        ticket_id: newTicketId(profileKey(), subject),
        user_id: profileKey(), tenant_id: profileKey(),
        subject: scrub(subject), description: scrub(body),
        severity: sev, category: el("sup-category").value,
        status: "Open", created_at: now, updated_at: now,
        first_response_at: "", resolved_at: "", responses: []
      };
      var rows = loadTickets();
      rows.push(ticket);
      saveTickets(rows);
      selectedId = ticket.ticket_id;
      formMsg = "";
      if (sev === "Critical" && window.KryomAlerts &&
          window.KryomAlerts.fire) {
        try {
          window.KryomAlerts.fire("support_critical_ticket",
            "critical", "Critical support ticket " + ticket.ticket_id,
            "A Critical ticket was opened: " + ticket.subject,
            ticket.ticket_id, "#/support");
        } catch (err) { /* alerts never break create */ }
      }
      render();
    }

    function replyTicket() {
      var area = el("sup-reply");
      var rows = loadTickets();
      rows.forEach(function (t) {
        if (t.ticket_id !== selectedId) { return; }
        var msg = area ? area.value.trim() : "";
        if (!msg) { return; }
        t.responses.push({ responder: isAdmin ? "admin" : "client",
          user_id: profileKey(), message: scrub(msg),
          created_at: new Date().toISOString() });
        if (isAdmin && !t.first_response_at) {
          t.first_response_at = new Date().toISOString();
        }
        t.status = isAdmin ? "In Progress" : "Waiting on Customer";
        t.updated_at = new Date().toISOString();
      });
      saveTickets(rows);
      render();
    }

    function closeTicket() {
      var rows = loadTickets();
      rows.forEach(function (t) {
        if (t.ticket_id !== selectedId) { return; }
        t.status = "Resolved";
        t.resolution = "Resolved by support (see responses).";
        t.resolved_at = new Date().toISOString();
        t.updated_at = t.resolved_at;
      });
      saveTickets(rows);
      try {
        if (window.KryomAlerts && window.KryomAlerts.fire) {
          window.KryomAlerts.fire("support_ticket_resolved", "info",
            "Support ticket resolved " + selectedId,
            "Ticket " + selectedId + " was resolved by support.",
            selectedId, "#/support");
        }
      } catch (err) { /* alerts never break close */ }
      render();
    }

    function wire() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("sup-create", createTicket);
      on("sup-send", replyTicket);
      on("sup-close", closeTicket);
      var wrap = el("sup-tickets");
      if (wrap) {
        wrap.querySelectorAll("tbody tr").forEach(function (row) {
          row.addEventListener("click", function () {
            var cells = row.querySelectorAll("td");
            if (!cells.length) { return; }
            var id = (cells[0].textContent || "").trim();
            if (id.indexOf("SUP-") === 0) {
              selectedId = id;
              render();
            }
          });
        });
      }
      var fs = el("sup-fstatus");
      if (fs) {
        fs.addEventListener("change", function () {
          statusFilter = fs.value;
          render();
        });
      }
      var fv = el("sup-fsev");
      if (fv) {
        fv.addEventListener("change", function () {
          severityFilter = fv.value;
          render();
        });
      }
    }

    view.innerHTML = ui.viewHead("36", "Support",
      "Raise a ticket, see SLA v1 response targets, and check the " +
      "public status page. Manual entry — data persisted to backend, " +
      "not auto-calculated from threat_lab.",
      '<span class="sup-badge">SLA v1</span> ' +
      '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>') +
      '<div id="sup-root">' +
      '<div class="grid">' +
      ui.card("Support Contact", '<div id="sup-contact"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Create Ticket", '<div id="sup-form"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card(isAdmin ? "Admin Support Queue" : "My Tickets",
        '<div id="sup-tickets"></div>', { span: "s7" }) +
      ui.card("Ticket Detail", '<div id="sup-detail"></div>',
        { span: "s5" }) +
      "</div>" +
      '<p><a class="btn sm" href="#/status">View Public Status Page</a></p>' +
      "</div>";

    api.ensureRole().then(function (role) {
      if (!alive()) { return; }
      isAdmin = (role === "admin");
      return api.get("/api/dashboard/support").then(function (data) {
        if (!alive()) { return; }
        var backendState = (data && data.state && typeof data.state === "object")
          ? data.state : {};
        SUPPORT_CACHE = { tickets: Array.isArray(backendState.tickets)
          ? backendState.tickets : [] };
        render();
      });
    }).catch(function () {
      if (!alive()) { return; }
      isAdmin = false;
      SUPPORT_CACHE = { tickets: [] };
      render();
    });
  };

  /* Public Status Page: read-only, no login required, no admin UI. */
  Views.status = function (view) {
    ensureStyle();
    var state = loadStatusState();
    var overall = statusOverall(state);
    var up = uptimeSummary(state, 30);
    var rows = SERVICES.map(function (name) {
      var svc = state.services[name] || {};
      return "<tr><td>" + ui.esc(name) + "</td><td>" +
        ui.pill(svc.status || "Unknown") + "</td><td>" +
        ui.esc(svc.updated_at ? fmtTime(svc.updated_at) : "--") +
        "</td><td>" + ui.esc(svc.message || "") + "</td></tr>";
    }).join("");
    var incidents = (state.incidents || []).slice(-10).reverse()
      .map(function (inc) {
        return "<li><strong>" + ui.esc(inc.title) + "</strong> · " +
          ui.pill(inc.status) + ' <span class="mono">' +
          ui.esc(fmtTime(inc.created_at)) + "</span><br>" +
          ui.esc(inc.impact || "") + "</li>";
      }).join("");
    view.innerHTML = ui.viewHead("", "Public Status Page",
      "Is KryomShield up? Honest health from recorded checks only.",
      '<span class="sup-badge">PUBLIC</span>') +
      '<div class="grid">' +
      ui.card("Overall Status",
        "<p><strong>" + ui.esc(overall.overall) + "</strong></p><p>" +
        ui.esc(overall.message) + "</p><p><strong>Uptime (30d):</strong> " +
        (up.pct === null ? "No data yet" : up.pct + "%") +
        ' <span class="mono">(' + up.total +
        " checks counted; never invented)</span></p>",
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Services",
        "<table class=\"tbl\"><thead><tr><th>Service</th>" +
        "<th>Status</th><th>Updated</th><th>Note</th></tr></thead>" +
        "<tbody>" + rows + "</tbody></table>", { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Recent Incidents",
        incidents ? "<ul>" + incidents + "</ul>"
          : ui.empty("No incidents", "No public incidents recorded."),
        { span: "s12" }) +
      "</div>" +
      '<p class="mono">Public-safe page: no logins, no customer ' +
      "data, no secrets. " + STATUS_PLACEHOLDER + "</p>";

    /* Hydrate from backend so data survives refresh. */
    api.get("/api/dashboard/support?state_key=status_page").then(function (data) {
      var backendState = (data && data.state && typeof data.state === "object")
        ? data.state : {};
      if (backendState && backendState.services) {
        state.services = backendState.services;
        state.incidents = backendState.incidents || [];
        renderStatus(view, state);
      }
    }).catch(function () { /* backend unavailable: keep local defaults */ });

    function renderStatus(v, s) {
      var ov = statusOverall(s);
      var up2 = uptimeSummary(s, 30);
      var r2 = SERVICES.map(function (name) {
        var svc = s.services[name] || {};
        return "<tr><td>" + ui.esc(name) + "</td><td>" +
          ui.pill(svc.status || "Unknown") + "</td><td>" +
          ui.esc(svc.updated_at ? fmtTime(svc.updated_at) : "--") +
          "</td><td>" + ui.esc(svc.message || "") + "</td></tr>";
      }).join("");
      var inc2 = (s.incidents || []).slice(-10).reverse()
        .map(function (inc) {
          return "<li><strong>" + ui.esc(inc.title) + "</strong> · " +
            ui.pill(inc.status) + ' <span class="mono">' +
            ui.esc(fmtTime(inc.created_at)) + "</span><br>" +
            ui.esc(inc.impact || "") + "</li>";
        }).join("");
      v.innerHTML = ui.viewHead("", "Public Status Page",
        "Is KryomShield up? Honest health from recorded checks only.",
        '<span class="sup-badge">PUBLIC</span>') +
        '<div class="grid">' +
        ui.card("Overall Status",
          "<p><strong>" + ui.esc(ov.overall) + "</strong></p><p>" +
          ui.esc(ov.message) + "</p><p><strong>Uptime (30d):</strong> " +
          (up2.pct === null ? "No data yet" : up2.pct + "%") +
          ' <span class="mono">(' + up2.total +
          " checks counted; never invented)</span></p>",
          { span: "s12" }) +
        "</div>" +
        '<div class="grid">' +
        ui.card("Services",
          "<table class=\"tbl\"><thead><tr><th>Service</th>" +
          "<th>Status</th><th>Updated</th><th>Note</th></tr></thead>" +
          "<tbody>" + r2 + "</tbody></table>", { span: "s12" }) +
        "</div>" +
        '<div class="grid">' +
        ui.card("Recent Incidents",
          inc2 ? "<ul>" + inc2 + "</ul>"
            : ui.empty("No incidents", "No public incidents recorded."),
          { span: "s12" }) +
        "</div>" +
        '<p class="mono">Public-safe page: no logins, no customer ' +
        "data, no secrets. " + STATUS_PLACEHOLDER + "</p>";
    }
  };
})();

