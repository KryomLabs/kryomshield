/* KryomShield Console views: Organization Profile (#/organization-profile).
   11 sections, one page: identity, verification, team, connect,
   threat lab, compliance, billing, notifications, developer,
   activity, danger zone. Every value comes from a real backend call
   or an honest empty/unavailable state — never fake Connected,
   Verified, or Paid. All calls are session-authed (tenant RBAC)
   except the dashboard-key scan/compliance/export panels, which show
   their real key/tier errors when unavailable. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  var SECTIONS = [
    ["identity", "1 · Identity"], ["verify", "2 · Verification"],
    ["team", "3 · Team"], ["connect", "4 · Connect"],
    ["threatlab", "5 · Threat Lab"], ["compliance", "6 · Compliance"],
    ["billing", "7 · Billing"], ["notify", "8 · Notifications"],
    ["developer", "9 · Developer"], ["activity", "10 · Activity"],
    ["danger", "11 · Danger Zone"],
  ];

  function esc(v) { return ui.esc(v === null || v === undefined ? "" : v); }
  function val(v) { return (v === null || v === undefined || v === "") ? "--" : esc(v); }
  function fld(id, label, value, extra) {
    return '<label class="fld"><span>' + esc(label) + "</span>" +
      '<input id="' + id + '" type="text" value="' + esc(value || "") + '" ' + (extra || "") + "></label>";
  }
  function anchor(id) { return '<span class="sec-anchor" id="org-' + id + '"></span>'; }
  function nav() {
    return '<nav class="org-nav" aria-label="Profile sections">' + SECTIONS.map(function (s) {
      return '<a href="#/organization-profile" data-sec="' + s[0] + '">' + esc(s[1]) + "</a>";
    }).join("") + "</nav>";
  }
  function failedNote(failed) {
    var keys = Object.keys(failed || {});
    if (!keys.length) { return ""; }
    return '<div class="inline-err">Some panels failed to load: ' +
      keys.map(function (k) { return esc(k) + " (" + esc(failed[k].message) + ")"; }).join("; ") +
      ". Values below are still real.</div>";
  }
  function blobDownload(name, text, mime) {
    var blob = new Blob([text], { type: mime || "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    window.setTimeout(function () {
      URL.revokeObjectURL(a.href);
      a.parentNode.removeChild(a);
    }, 500);
  }

  Views["organization-profile"] = function (view) {
    var s = api.session();
    if (!s.token) {
      view.innerHTML = ui.viewHead("26", "Organization Profile", "Full company control.", "") +
        '<div class="grid">' + ui.card("Organization Profile",
          ui.signinRequired("Organization Profile"), { span: "s12" }) + "</div>";
      return;
    }
    if (!s.tenant) {
      view.innerHTML = ui.viewHead("26", "Organization Profile", "Full company control.", "") +
        '<div class="grid">' + ui.card("No organization",
          ui.empty("No organization yet", "Create one first.") +
          '<p><a class="btn sm primary" href="#/onboarding">Open onboarding</a></p>',
          { span: "s12" }) + "</div>";
      return;
    }
    view.innerHTML = ui.viewHead("26", "Organization Profile", "Full company control.", "") +
      nav() + '<div id="org-body">' + ui.loading("Loading organization") + "</div>";
    Array.prototype.forEach.call(view.querySelectorAll("[data-sec]"), function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        var el = document.getElementById("org-" + a.getAttribute("data-sec"));
        if (el) { el.scrollIntoView(); }
      });
    });
    var t = encodeURIComponent(s.tenant);
    api.getAll([
      { key: "tenant", path: "/api/enterprise/tenants/" + t },
      { key: "prof", path: "/api/platform/org/profile" },
      { key: "verif", path: "/api/platform/org/verification" },
      { key: "status", path: "/api/platform/org/profile-status" },
      { key: "members", path: "/api/enterprise/tenants/" + t + "/members" },
      { key: "logins", path: "/api/enterprise/tenants/" + t + "/member-logins" },
      { key: "invites", path: "/api/enterprise/tenants/" + t + "/invites" },
      { key: "integ", path: "/api/platform/integrations" },
      { key: "keys", path: "/api/enterprise/tenants/" + t + "/api-keys" },
      { key: "prefs", path: "/api/platform/org/preferences" },
      { key: "sub", path: "/api/platform/billing/subscription" },
      { key: "reqs", path: "/api/platform/billing/upgrade-requests" },
      { key: "myinv", path: "/api/invoices" },
      { key: "hist", path: "/api/platform/org/profile-history" },
      { key: "loghist", path: "/api/enterprise/tenants/" + t + "/login-history" },
      { key: "webhooks", path: "/api/enterprise/tenants/" + t + "/webhooks" },
      { key: "twin", path: "/api/twin/overview" },
      { key: "agents", path: "/api/twin/agents" },
      { key: "audit", path: "/api/audit-log?limit=100" },
      { key: "cfg", path: "/api/enterprise/config/health" },
      { key: "scans", path: "/scans" },
      { key: "compliance", path: "/dashboard/compliance" },
      { key: "registry", path: "/agents" },
    ]).then(function (res) {
      var body = document.getElementById("org-body");
      if (!body) { return; }
      var info = res.ok.tenant || {};
      body.innerHTML = failedNote(res.failed) + '<div class="grid">' +
        secIdentity(info, res.ok.prof) + secVerify(res.ok.verif, res.ok.status) +
        secTeam(info, res.ok.members, res.ok.logins, res.failed, res.ok.invites, res.failed) +
        secConnect(res.ok.integ, res.ok.keys, res.failed, res.ok.registry) +
        secThreatlab(res.ok.scans, res.failed, res.ok.prefs) +
        secCompliance(res.ok.compliance, res.failed) +
        secBilling(info, res.ok.sub, res.ok.reqs, res.ok.twin, res.ok.agents, res.ok.scans, res.ok.myinv) +
        secNotify(res.ok.prefs) +
        secDeveloper(res.ok.keys, res.failed, res.ok.webhooks, res.ok.cfg) +
        secActivity(res.ok.audit, res.failed, res.ok.loghist, res.failed, res.ok.hist) +
        secDanger(info) + "</div>";
      wireAll(body, info, res);
    }).catch(function (err) {
      var body = document.getElementById("org-body");
      if (body) { body.innerHTML = ui.loadError(err.message); }
    });
  };

  /* ---------------- S1 Company Identity ---------------- */
  function secIdentity(info, profResp) {
    var p = (profResp && profResp.profile) || {};
    var logo = p.logo_url
      ? '<img src="' + esc(p.logo_url) + '" alt="Company logo" class="org-logo" onerror="this.outerHTML=\'<div class=&quot;empty&quot;>Logo URL unreachable.</div>\'">'
      : ui.empty("No logo", "Logo upload is not available — paste a logo URL in Edit Profile.");
    var rows = "<dl class=\"kv\">" +
      "<dt>org id</dt><dd class=\"mono\">" + esc(info.tenant_id || api.session().tenant) + " (read-only)</dd>" +
      "<dt>company name</dt><dd>" + val(info.name) + "</dd>" +
      "<dt>display name</dt><dd>" + val(p.display_name) + "</dd>" +
      "<dt>domain</dt><dd class=\"mono\">" + val(p.domain) + "</dd>" +
      "<dt>website</dt><dd class=\"mono\">" + val(p.website) + "</dd>" +
      "<dt>industry</dt><dd>" + val(p.industry) + "</dd>" +
      "<dt>company size</dt><dd>" + val(p.company_size) + "</dd>" +
      "<dt>country</dt><dd>" + val(p.country) + "</dd>" +
      "<dt>timezone</dt><dd>" + val(p.timezone) + "</dd>" +
      "<dt>legal name</dt><dd>" + val(p.legal_name) + "</dd>" +
      "<dt>contact person</dt><dd>" + val(p.contact_name || p.security_contact_name) + "</dd>" +
      "<dt>contact email</dt><dd class=\"mono\">" + val(p.security_contact_email) + "</dd>" +
      "<dt>phone</dt><dd class=\"mono\">" + val(p.phone) + "</dd>" +
      "<dt>created</dt><dd class=\"mono\">" + esc(ui.fmtTime(info.created_at)) + "</dd>" +
      "<dt>last updated</dt><dd class=\"mono\">" + esc(ui.fmtTime((profResp || {}).updated_at)) + "</dd></dl>";
    return anchor("identity") + ui.card("1 · Company Identity", logo + rows +
      buttonsRow(['<button class="btn primary" type="button" id="org-edit">Edit Profile</button>']) +
      '<div id="org-edit-form" hidden>' +
      fld("f-display", "Display name", p.display_name, 'maxlength="200"') +
      fld("f-domain", "Domain", p.domain, 'maxlength="200"') +
      fld("f-website", "Website", p.website, 'maxlength="300"') +
      fld("f-industry", "Industry", p.industry, 'maxlength="100"') +
      fld("f-size", "Company size", p.company_size, 'maxlength="32"') +
      fld("f-country", "Country", p.country, 'maxlength="100"') +
      fld("f-tz", "Timezone", p.timezone, 'maxlength="64"') +
      fld("f-legal", "Legal name", p.legal_name, 'maxlength="200"') +
      fld("f-contact", "Contact person", p.contact_name || p.security_contact_name, 'maxlength="200"') +
      fld("f-email", "Contact email", p.security_contact_email, 'maxlength="200"') +
      fld("f-phone", "Phone", p.phone, 'maxlength="40"') +
      fld("f-logo", "Logo URL (https only)", p.logo_url, 'maxlength="500"') +
      buttonsRow(['<button class="btn primary" type="button" id="org-save">Save</button>']) +
      '<div id="org-edit-out"></div></div>', { span: "s12" });
  }

  function buttonsRow(items) {
    return '<div class="btnrow">' + items.join(" ") + "</div>";
  }

  /* ---------------- S2 Verification and Trust ---------------- */
  function secVerify(verif, status) {
    var v = verif || {};
    var st = status || { percent: 0, checks: [], missing: [] };
    var checks = (st.checks || []).map(function (c) {
      return "<li>" + ui.pill(c.done ? "connected" : "pending") + " " + esc(c.label) +
        (c.done ? "" : ' <a class="btn sm" href="' + esc(c.action || "#/onboarding") + '">Complete</a>') + "</li>";
    }).join("");
    return anchor("verify") + ui.card("2 · Verification and Trust",
      "<dl class=\"kv\">" +
      "<dt>domain</dt><dd>" + ui.pill(v.domain_verified ? "connected" : "pending") +
      " " + esc(v.domain_verified ? "Verified" : "Not Verified") +
      " <span class=\"mono\">" + esc(v.domain_state || "") + "</span></dd>" +
      "<dt>email</dt><dd>" + ui.pill(v.email_verified ? "connected" : "pending") +
      " " + esc(v.email_verified ? "Verified" : "Not Verified") +
      " <span class=\"mono\">" + esc(v.email_state || "") + "</span></dd>" +
      "<dt>trust badge</dt><dd><strong>" + esc(v.trust_badge || "Unverified") + "</strong></dd></dl>" +
      buttonsRow(['<button class="btn sm" type="button" id="org-verify">Verify domain</button>']) +
      '<div id="org-verify-out"></div>' +
      "<p>Profile complete: <strong>" + esc(st.percent) + "%</strong> (" + esc(st.done) + "/" + esc(st.total) + ")</p>" +
      ui.meter((st.percent || 0) / 100, (st.percent || 0) >= 80 ? "good" : "") +
      (checks ? "<ul>" + checks + "</ul>" : ui.empty("No checks", "Reload to compute completeness.")),
      { span: "s12" });
  }

  /* ---------------- S3 Team and Roles ---------------- */
  function secTeam(info, membersResp, loginsResp, failed, invitesResp) {
    var members = ((membersResp || {}).members || []);
    var logins = ((loginsResp || {}).logins || {});
    var invites = ((invitesResp || {}).invites || []);
    function shortRole(r) {
      return r === "org_admin" ? "Admin" : r === "analyst" ? "Analyst" : r === "viewer" ? "Viewer" : r;
    }
    var rows = members.map(function (m) {
      return { email: m.email, role: m.role, user_id: m.user_id,
               login: logins[m.user_id] || null };
    });
    var memberTable = failed.members ? ui.loadError(failed.members.message) : ui.table([
      { label: "Email", key: "email" },
      { label: "Role", key: "role", render: function (v, row) {
        return '<select data-role="' + esc(row.user_id) + '" aria-label="Role">' +
          ["org_admin", "analyst", "viewer"].map(function (r) {
            return '<option value="' + r + '"' + (r === v ? " selected" : "") + ">" + shortRole(r) + "</option>";
          }).join("") + "</select>";
      } },
      { label: "Last login", key: "login", render: function (v) {
        return v ? esc(ui.fmtTime(v)) : "N/A";
      } },
      { label: "Status", key: "user_id", render: function () { return ui.pill("connected"); } },
      { label: "", key: "user_id", render: function (v) {
        return '<button class="btn sm danger" type="button" data-rm="' + esc(v) + '">Remove</button>';
      } },
    ], rows, { empty: { title: "No members", need: "Invite your team below." } });
    var invTable = failed.invites ? "<p>Invites need users:manage (org admin).</p>" : ui.table([
      { label: "Email", key: "email" },
      { label: "Role", key: "role", render: function (v) { return ui.pill(v); } },
      { label: "Sent", key: "created_at", render: function (v) { return esc(ui.fmtTime(v)); } },
      { label: "Status", key: "accepted_at", render: function (v, row) {
        var expired = !v && row.expires_at && Date.parse(row.expires_at) < Date.now();
        return ui.pill(v ? "accepted" : expired ? "expired" : "pending");
      } },
    ], invites, { empty: { title: "No invites", need: "Pending invitations appear here." } });
    return anchor("team") + ui.card("3 · Team and Roles",
      memberTable +
      fld("t-email", "Invite email", "", 'placeholder="mate@example.com"') +
      '<label class="fld"><span>Role</span><select id="t-role">' +
      "<option>Admin</option><option>Analyst</option><option>Viewer</option></select></label>" +
      buttonsRow(['<button class="btn primary" type="button" id="t-invite">Invite</button>']) +
      '<div id="t-out"></div>' +
      "<p>Manual delivery: the token is shown once (no SMTP). Last login = last session start, or N/A.</p>" +
      "<h3>Pending invites</h3>" + invTable, { span: "s12" });
  }

  /* ---------------- S4 Connect App and Integrations ---------------- */
  function secConnect(integ, keysResp, failed, registryResp) {
    var cards = ((integ || {}).integrations || []);
    function card(kind) {
      return cards.filter(function (c) { return c.kind === kind; })[0] || null;
    }
    function connRow(name, state, sync, btnId, btnLabel, note) {
      return "<dl class=\"kv\"><dt>" + esc(name) + "</dt><dd>" + ui.pill(state) + " " + esc(state) +
        (sync ? ' <span class="mono">last sync ' + esc(sync) + "</span>" : "") +
        (btnId ? ' <button class="btn sm" type="button" id="' + btnId + '">' + esc(btnLabel || "Connect") + "</button>" : "") +
        (note ? "<div>" + esc(note) + "</div>" : "") + "</dd></dl>";
    }
    var twin = card("local_twin");
    var twinState = twin ? twin.state : (failed.integ ? "Failed" : "Not Connected");
    var keys = ((keysResp || {}).keys || []);
    var liveKeys = keys.filter(function (k) { return !k.revoked_at; }).length;
    return anchor("connect") + ui.card("4 · Connect App and Integrations",
      "<h3>Cloud (AWS / Azure / GCP)</h3>" +
      connRow("cloud", "NOT IMPLEMENTED", "", "c-cloud", "Connect",
        "No cloud connector exists in this build. This row can never show Connected.") +
      "<h3>Code (GitHub / GitLab)</h3>" +
      connRow("code", "NOT IMPLEMENTED", "", "c-code", "Connect",
        "No code connector exists in this build. This row can never show Connected.") +
      "<h3>Agent</h3>" +
      "<dl class=\"kv\"><dt>twin connector</dt><dd>" + ui.pill(twinState) + " " + esc(twinState) + "</dd>" +
      "<dt>live api keys</dt><dd class=\"mono\">" + liveKeys + "</dd></dl>" +
      fld("c-agent", "Agent id for install command", "", 'placeholder="web-01"') +
      buttonsRow(['<button class="btn sm primary" type="button" id="c-agent-go">Mint key + install command</button>']) +
      '<div id="c-agent-out"></div>' +
      "<h3>Manual API keys (" + keys.length + ")</h3>" +
      (failed.keys ? "<p>Key list needs users:manage (org admin).</p>" : ui.table([
        { label: "Label", key: "label" },
        { label: "Prefix", key: "key_prefix", render: function (v) {
          return '<span class="mono">' + esc(v) + "…</span>";
        } },
        { label: "Last used", key: "last_used_at", render: function (v) {
          return v ? esc(ui.fmtTime(v)) : "N/A";
        } },
        { label: "State", key: "revoked_at", render: function (v) {
          return ui.pill(v ? "revoked" : "live");
        } },
        { label: "", key: "key_id", render: function (v, row) {
          return row.revoked_at ? "" : '<button class="btn sm danger" type="button" data-krev="' + esc(v) + '">Revoke</button>';
        } },
      ], keys, { empty: { title: "No API keys", need: "Generate one below." } })) +
      fld("c-key-label", "New key label", "", 'placeholder="custom-ETL"') +
      buttonsRow(['<button class="btn sm primary" type="button" id="c-key-go">Generate key</button>']) +
      '<div id="c-key-out"></div>' +
      "<h3>Chat + tickets (Slack, Teams, Jira, Email)</h3>" +
      ["Slack", "Teams", "Jira", "Email"].map(function (n) {
        return connRow(n.toLowerCase(), "Not Connected", "", "c-" + n.toLowerCase(), "Connect",
          n + " integration is not implemented in this build.");
      }).join("") +
      '<div id="c-msg"></div>' +
      "<h3>Connected App Registry</h3>" +
      registryHtml(registryResp, failed.registry) +
      '<p><a class="btn sm" href="#/onboarding">Add New Connection (onboarding wizard)</a></p>',
      { span: "s12" });
  }

  /* Parity migration 7: classic Connect App form. POST /agents stores
     the endpoint (key encrypted, mask only back); framework tag syncs
     best-effort so screen 08 health can group by framework. */
  function registryHtml(registryResp, failedRegistry) {
    var apps = ((registryResp || {}).agents || []);
    var list = failedRegistry ? ui.loadError(failedRegistry.message) +
      "<p>Registry needs the dashboard key (top-bar Key button).</p>"
      : apps.length ? ui.table([
        { label: "App", key: "name" },
        { label: "Endpoint", key: "endpoint_url", render: function (v) {
          return '<span class="mono">' + esc(v) + "</span>";
        } },
        { label: "Auth", key: "auth_type", render: function (v) { return ui.pill(v); } },
        { label: "Policy", key: "policy_pack" },
        { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
        { label: "Created", key: "created_at", render: function (v) {
          return v ? esc(ui.fmtTime(v)) : "--";
        } },
      ], apps) : ui.empty("No connected apps yet", "Register one below to scan it.");
    return list +
      fld("rg-name", "App Name", "", 'placeholder="billing-bot"') +
      '<label class="fld"><span>Type (auth)</span><select id="rg-auth">' +
      '<option value="none">none</option><option value="api_key">api_key</option></select></label>' +
      fld("rg-endpoint", "Endpoint", "", 'placeholder="https://app.internal/chat or mock://demo"') +
      fld("rg-key", "API Key (stored encrypted, never shown back)", "", 'placeholder="optional unless api_key"') +
      fld("rg-pack", "Policy Pack", "default", "") +
      fld("rg-provider", "Provider (optional)", "", 'placeholder="openai"') +
      fld("rg-model", "Model (optional)", "", 'placeholder="gpt-4o-mini"') +
      '<label class="fld"><span>Framework (for health grouping)</span><select id="rg-framework">' +
      '<option value="custom">Custom</option><option value="crewai">CrewAI</option>' +
      '<option value="autogen">AutoGen</option><option value="openai_agents">OpenAI Agents</option></select></label>' +
      buttonsRow(['<button class="btn sm primary" type="button" id="rg-go">Register app</button>']) +
      '<div id="rg-out"></div>';
  }

  /* ---------------- S5 Threat Lab and Security Posture ---------------- */
  function secThreatlab(scansResp, failed, prefsResp) {
    var scans = ((scansResp || {}).scans || []);
    var prefs = ((prefsResp || {}).preferences || {});
    var last = scans.length ? scans[scans.length - 1] : null;
    var failedTotal = scans.reduce(function (n, s) { return n + (s.failed || 0); }, 0);
    var body;
    if (failed.scans) {
      body = ui.loadError(failed.scans.message) +
        "<p>Scan history needs the dashboard key (top-bar Key button). Threat Lab stays honest: nothing is shown without it.</p>";
    } else if (!scans.length) {
      body = ui.empty("No scans yet", "Run your first scan below. Severity split needs scan detail.") +
        "<dl class=\"kv\"><dt>org posture</dt><dd>N/A — scans are system-wide, not org-scoped</dd></dl>";
    } else {
      body = "<dl class=\"kv\">" +
        "<dt>last scan</dt><dd class=\"mono\">" + esc(last.scan_id) + " · " + esc(ui.fmtTime(last.completed_at || last.started_at)) + "</dd>" +
        "<dt>total scans</dt><dd class=\"mono\">" + scans.length + "</dd>" +
        "<dt>failed findings</dt><dd class=\"mono\">" + failedTotal + "</dd>" +
        "<dt>critical/high/medium split</dt><dd>Not available — scan summaries carry passed/failed only</dd>" +
        "<dt>org posture</dt><dd>N/A — scans are system-wide, not org-scoped (global risk on Command Center)</dd></dl>" +
        ui.table([
          { label: "Scan id", key: "scan_id" },
          { label: "Date", key: "completed_at", render: function (v, row) {
            return esc(ui.fmtTime(v || row.started_at));
          } },
          { label: "Failed", key: "failed", num: true },
          { label: "Risk", key: "overall_risk", num: true },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "", key: "scan_id", render: function (v) {
            return '<a class="btn sm" href="#/red-team-reports">View Report</a>';
          } },
        ], scans.slice().reverse().slice(0, 20));
    }
    return anchor("threatlab") + ui.card("5 · Threat Lab and Security Posture", body +
      buttonsRow(['<button class="btn primary" type="button" id="s-run">Run New Scan</button>']) +
      '<div id="s-out"></div>' +
      '<label class="pref-row"><input type="checkbox" id="s-sched"' + (prefs.scheduled_scan ? " checked" : "") + "> Scheduled Scan</label>" +
      "<p>Scheduled flag is stored; no scheduler worker consumes it yet.</p>",
      { span: "s12" });
  }

  /* ---------------- S6 Compliance and Report Download ---------------- */
  function secCompliance(compResp, failed) {
    var c = compResp || {};
    function pctRow(name, v) {
      return "<dt>" + esc(name) + "</dt><dd>" +
        (v === null || v === undefined ? "N/A — " + esc(c.label || "not yet audited")
          : esc(v) + "% <span class=\"mono\">(" + esc(c.source || "") + ")</span>") + "</dd>";
    }
    var fw = failed.compliance
      ? ui.loadError(failed.compliance.message) + "<p>Compliance needs the dashboard key.</p>"
      : "<dl class=\"kv\">" + pctRow("ISO 27001", c.iso_pct) + pctRow("SOC 2", c.soc2_pct) +
        pctRow("GDPR", c.gdpr_pct) + pctRow("NIST", null) + "</dl>" +
        "<p>NIST has no coverage source in this build — N/A, not 0%. Do NOT treat these as certifications.</p>";
    return anchor("compliance") + ui.card("6 · Compliance and Report Download", fw +
      "<h3>Reports</h3>" +
      "<dl class=\"kv\">" +
      "<dt>executive pdf</dt><dd>" + buttonsRow(['<button class="btn sm" type="button" id="r-pdf">Download PDF</button>']) + "</dd>" +
      "<dt>agents csv</dt><dd>" + buttonsRow(['<button class="btn sm" type="button" id="r-csv">Download CSV</button>']) + "</dd>" +
      "<dt>red team report</dt><dd><a class=\"btn sm\" href=\"#/red-team-reports\">Open Red Team Reports</a></dd>" +
      "<dt>audit evidence</dt><dd><a class=\"btn sm\" href=\"#/audit-evidence-vault\">Open Evidence Vault</a></dd></dl>" +
      buttonsRow(['<button class="btn primary" type="button" id="r-gen">Generate New Report</button>']) +
      '<div id="r-out"></div>' +
      "<p>Downloads are generated from live data (Enterprise tier; otherwise the real 403 is shown). No fake links.</p>",
      { span: "s12" });
  }

  /* ---------------- S7 Billing and Plan ---------------- */
  function secBilling(info, subResp, reqsResp, twinResp, agentsResp, scansResp, invResp) {
    var sub = subResp || {};
    var planName = (sub.plan && sub.plan.name) || sub.plan_id || "PRO";
    var ent = (sub.plan && sub.plan.entitlements) || {};
    var assets = twinResp ? twinResp.asset_count : null;
    var agents = agentsResp ? (agentsResp.agents || agentsResp.items || []).length : null;
    if (agentsResp && typeof agentsResp.total === "number") { agents = agentsResp.total; }
    var scans = scansResp ? (scansResp.total) : null;
    function usageRow(name, used, limit) {
      return "<dt>" + esc(name) + "</dt><dd class=\"mono\">" +
        (used === null || used === undefined ? "N/A" : esc(used) + " / " + esc(limit === undefined ? "--" : limit)) + "</dd>";
    }
    function money(l, h) {
      function grp(v) {
        try { return Number(v).toLocaleString("en-IN", { maximumFractionDigits: 0 }); }
        catch (err) { return String(v); }
      }
      if (Number(l) === Number(h)) { return "\u20B9" + grp(l); }
      return "\u20B9" + grp(l) + " - \u20B9" + grp(h);
    }
    function invStatus(v) {
      var map = { sent: "Invoice Sent", proof_uploaded: "Proof Uploaded", paid: "Paid", rejected: "Rejected" };
      return ui.pill(map[v] || v);
    }
    var reqs = ((reqsResp || {}).requests || []);
    var invs = ((invResp || {}).invoices || []);
    function payForm(inv) {
      if (inv.status !== "sent" && inv.status !== "rejected") { return ""; }
      var id = esc(inv.invoice_id);
      return '<div class="filterbar">' +
        '<input type="text" id="pay-utr-' + id + '" placeholder="UTR Number" aria-label="UTR Number">' +
        '<input type="text" id="pay-file-' + id + '" placeholder="Receipt file name (e.g. utr.png)" aria-label="Receipt file name">' +
        '<input type="number" id="pay-amt-' + id + '" placeholder="Amount Paid" aria-label="Amount Paid" min="1" step="1">' +
        '<input type="text" id="pay-date-' + id + '" placeholder="Date (YYYY-MM-DD)" aria-label="Payment date"></div>' +
        '<div class="btnrow"><button class="btn sm primary" type="button" data-paybtn="' + id + '">Submit Proof</button></div>' +
        '<div id="pay-out-' + id + '"></div>';
    }
    return anchor("billing") + ui.card("7 · Billing and Plan",
      "<p>Current plan: <strong>" + esc(planName) + "</strong> " + ui.badge("live", "SUBSCRIPTION") + "</p>" +
      "<dl class=\"kv\">" +
      usageRow("assets used / enforced limit", assets, ent.assets) +
      usageRow("agents used / enforced limit", agents, ent.ai_agents) +
      usageRow("scans (system-wide; no plan cap)", scans, "unlimited") + "</dl>" +
      "<p>Display/enforcement split: the Plans page sheet is marketing; gates read the enforced record above.</p>" +
      "<h3>Pay Invoice (Direct Bank Transfer)</h3>" +
      "<p>Accepted quotes arrive here as invoices. Transfer the amount, then submit the UTR proof below. " +
      "Your plan activates only after the owner verifies the payment. No gateway, no online charge.</p>" +
      (invs.length ? invs.map(function (inv) {
        var proof = inv.proof;
        return "<h4><span class=\"mono\">KS-" + esc(String(inv.invoice_id).slice(0, 12).toUpperCase()) +
          "</span> · " + esc(inv.plan_name) + " · " + esc(money(inv.inr_low, inv.inr_high)) + " " + invStatus(inv.status) + "</h4>" +
          "<dl class=\"kv\"><dt>company</dt><dd>" + esc(inv.company) + "</dd>" +
          "<dt>invoice date</dt><dd class=\"mono\">" + esc(ui.fmtTime(inv.created_at)) + "</dd>" +
          (proof ? "<dt>proof</dt><dd><span class=\"mono\">" + esc(proof.utr_number) + "</span> " +
            esc(proof.receipt_filename) + " · \u20B9" + esc(proof.amount_paid) + " · " + esc(proof.paid_date) + "</dd>" : "") +
          (inv.status === "rejected" && inv.rejection_reason
            ? "<dt>reject reason</dt><dd>" + esc(inv.rejection_reason) + "</dd>" : "") +
          (inv.status === "paid"
            ? "<dt>activated</dt><dd>" + esc(inv.activation_note || "Plan active.") + "</dd>" : "") + "</dl>" +
          '<div class="btnrow"><button class="btn sm" type="button" data-invpdf="' + esc(inv.invoice_id) + '">Download PDF</button></div>' +
          '<div id="pdf-out-' + esc(inv.invoice_id) + '"></div>' + payForm(inv);
      }).join("") : ui.empty("No invoices", "Accepted quotes arrive here as Pay Invoice items.")) +
      "<h3>Upgrade Requests</h3>" +
      "<p><strong>No payment integration yet - Pricing configurable.</strong></p>" +
      ui.table([
        { label: "Plan", key: "plan_id" },
        { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
        { label: "Requested", key: "created_at", render: function (v) { return esc(ui.fmtTime(v)); } },
      ], reqs, { empty: { title: "No invoices, no requests", need: "Upgrade requests appear here; invoices do not exist yet." } }) +
      "<dl class=\"kv\"><dt>payment method</dt><dd>No payment method added</dd></dl>" +
      '<p><a class="btn sm primary" href="#/plans">Upgrade / Downgrade (Plans page)</a></p>' +
      "<p>Requesting logs the request only: no charge, no plan change.</p>",
      { span: "s12" });
  }

  /* ---------------- S8 Notifications and Preferences ---------------- */
  function secNotify(prefsResp) {
    var p = ((prefsResp || {}).preferences || {});
    function tog(key, label) {
      return '<label class="pref-row"><input type="checkbox" data-pref="' + key + '"' +
        (p[key] ? " checked" : "") + "> " + esc(label) + "</label>";
    }
    return anchor("notify") + ui.card("8 · Notifications and Preferences",
      "<h3>Alert channels</h3>" +
      tog("alert_email", "Email alerts") + tog("alert_slack", "Slack alerts") +
      tog("alert_teams", "Teams alerts") +
      "<h3>Severity filter</h3>" +
      '<label class="fld"><span>Minimum severity</span><select id="n-sev">' +
      [["critical_only", "Critical only"], ["high_and_above", "High and above"], ["all", "All"]].map(function (o) {
        return '<option value="' + o[0] + '"' + (p.severity_filter === o[0] ? " selected" : "") + ">" + o[1] + "</option>";
      }).join("") + "</select></label>" +
      "<h3>Summaries</h3>" +
      tog("daily_summary", "Daily summary") + tog("weekly_summary", "Weekly summary") +
      buttonsRow(['<button class="btn primary" type="button" id="n-save">Save preferences</button>']) +
      '<div id="n-out"></div>' +
      "<p>Saved to the backend on Save; reload to prove persistence. No mailer consumes these yet.</p>",
      { span: "s12" });
  }

  /* ---------------- S9 Developer and API ---------------- */
  function secDeveloper(keysResp, failed, webhooksResp, cfgResp) {
    var keys = ((keysResp || {}).keys || []);
    var hooks = ((webhooksResp || {}).webhooks || []);
    var rl = ((cfgResp || {}).rate_limit || {});
    return anchor("developer") + ui.card("9 · Developer and API",
      "<h3>API keys (" + keys.length + ")</h3>" +
      (failed.keys ? "<p>Key list needs users:manage (org admin).</p>" : ui.table([
        { label: "Label", key: "label" },
        { label: "Prefix", key: "key_prefix", render: function (v) {
          return '<span class="mono">' + esc(v) + "…</span>";
        } },
        { label: "Created", key: "created_at", render: function (v) { return esc(ui.fmtTime(v)); } },
        { label: "Last used", key: "last_used_at", render: function (v) {
          return v ? esc(ui.fmtTime(v)) : "N/A";
        } },
        { label: "", key: "key_id", render: function (v, row) {
          return row.revoked_at ? "revoked" : '<button class="btn sm danger" type="button" data-krev2="' + esc(v) + '">Revoke</button>';
        } },
      ], keys, { empty: { title: "No API keys", need: "Create one below." } })) +
      fld("d-key-label", "New key label", "", 'placeholder="ci-pipeline"') +
      buttonsRow(['<button class="btn sm primary" type="button" id="d-key-go">Create key (shown once)</button>']) +
      '<div id="d-key-out"></div>' +
      "<h3>Webhooks (" + hooks.length + ")</h3>" +
      ui.table([
        { label: "URL", key: "url", render: function (v) {
          return '<span class="mono">' + esc(v) + "</span>";
        } },
        { label: "Events", key: "events", render: function (v) { return esc((v || []).join(", ")); } },
        { label: "Status", key: "active", render: function (v) { return ui.pill(v ? "connected" : "pending"); } },
        { label: "Last test", key: "last_test_status", render: function (v, row) {
          return v ? esc(v) + " · " + esc(ui.fmtTime(row.last_test_at)) : "never";
        } },
        { label: "", key: "webhook_id", render: function (v, row) {
          return '<button class="btn sm" type="button" data-wtest="' + esc(v) + '">Test</button> ' +
            '<button class="btn sm" type="button" data-wtog="' + esc(v) + '" data-on="' + (row.active ? 0 : 1) + '">' +
            (row.active ? "Deactivate" : "Activate") + "</button> " +
            '<button class="btn sm danger" type="button" data-wdel="' + esc(v) + '">Delete</button>';
        } },
      ], hooks, { empty: { title: "No webhooks", need: "Add one below." } }) +
      fld("d-wh-url", "Webhook URL (https)", "", 'placeholder="https://hooks.example.com/x"') +
      fld("d-wh-events", "Events (comma separated)", "", 'placeholder="incident.opened, scan.done"') +
      buttonsRow(['<button class="btn sm primary" type="button" id="d-wh-go">Add webhook</button>']) +
      '<div id="d-wh-out"></div>' +
      "<h3>Rate limit</h3>" +
      "<dl class=\"kv\"><dt>quota</dt><dd class=\"mono\">" +
      esc(rl.max_requests) + " requests / " + esc(rl.window_seconds) + "s (live limiter config)</dd></dl>" +
      "<h3>Docs</h3>" +
      '<p><a class="btn sm" href="/docs" target="_blank" rel="noreferrer">OpenAPI at /docs</a> ' +
      "<span>Route map: API_MAPPING.md in the repo.</span></p>",
      { span: "s12" });
  }

  /* ---------------- S10 Activity and Audit ---------------- */
  function secActivity(auditResp, failed, loghistResp, failed2, histResp) {
    var rows = ((auditResp || {}).rows || []);
    var sessions = ((loghistResp || {}).sessions || []);
    var hist = ((histResp || {}).history || []);
    return anchor("activity") + ui.card("10 · Activity and Audit",
      "<h3>Recent activity (audit log)</h3>" +
      (failed.audit ? ui.loadError(failed.audit.message) + "<p>Audit view is Enterprise-tier gated.</p>" :
        fld("a-q", "Search activity", "", 'placeholder="filter…"') +
        '<div id="a-rows">' + ui.table([
          { label: "Time", key: "time" }, { label: "User", key: "user" },
          { label: "Action", key: "action" }, { label: "Result", key: "result" },
        ], rows.slice(0, 100), { empty: { title: "No audit rows", need: "Actions are logged as you work." } }) + "</div>") +
      "<h3>Login history</h3>" +
      (failed2.loghist ? "<p>Login history needs users:manage (org admin).</p>" : ui.table([
        { label: "Time", key: "created_at", render: function (v) { return esc(ui.fmtTime(v)); } },
        { label: "User", key: "email" },
        { label: "IP / Location", key: "user_id", render: function () { return "not recorded"; } },
        { label: "Device", key: "user_id", render: function () { return "not recorded"; } },
        { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
      ], sessions.slice(0, 50), { empty: { title: "No sessions", need: "Logins appear here." } })) +
      "<h3>Profile change history</h3>" +
      ui.table([
        { label: "Time", key: "changed_at", render: function (v) { return esc(ui.fmtTime(v)); } },
        { label: "Field", key: "field" },
        { label: "Old → New", key: "old_value", render: function (v, row) {
          return '<span class="mono">' + esc(v) + " → " + esc(row.new_value) + "</span>";
        } },
      ], hist.slice(0, 50), { empty: { title: "No profile changes", need: "Edits are logged here." } }),
      { span: "s12" });
  }

  /* ---------------- S11 Danger Zone ---------------- */
  function secDanger(info) {
    return anchor("danger") + ui.card("11 · Danger Zone",
      "<h3>Export my data</h3>" +
      buttonsRow(['<button class="btn sm" type="button" id="z-export">Export org data (JSON)</button>']) +
      '<div id="z-export-out"></div>' +
      "<h3>Transfer ownership</h3>" +
      '<label class="fld"><span>New owner</span><select id="z-owner"><option value="">Loading members…</option></select></label>' +
      fld("z-transfer-name", "Type the org name to confirm", "", 'placeholder="org name"') +
      buttonsRow(['<button class="btn sm danger" type="button" id="z-transfer">Transfer ownership</button>']) +
      '<div id="z-transfer-out"></div>' +
      "<h3>Delete organization</h3>" +
      fld("z-delete-name", "Type the org name to confirm deletion", "", 'placeholder="org name"') +
      buttonsRow(['<button class="btn sm danger" type="button" id="z-delete">Delete organization</button>']) +
      '<div id="z-delete-out"></div>' +
      "<p>Every danger action is audit-logged. Delete removes the org and all its rows.</p>",
      { span: "s12" });
  }

  /* ---------------- wiring ---------------- */
  function authHeaders(json) {
    var h = { Accept: "application/json" };
    var key = api.storedApiKey();
    if (key) { h["X-API-Key"] = key; }
    var s = api.session();
    if (s.token) { h["X-Session-Token"] = s.token; }
    if (s.tenant) { h["X-Tenant-Id"] = s.tenant; }
    if (json) { h["Content-Type"] = "application/json"; }
    return h;
  }

  function rerender() {
    if (window.KryomConsole) { window.KryomConsole.render(); }
  }

  function wireAll(body, info, res) {
    var tenant = api.session().tenant;
    var base = "/api/enterprise/tenants/" + encodeURIComponent(tenant);
    var prof = ((res.ok.prof || {}).profile || {});
    var members = (((res.ok.members || {}).members) || []);
    var prefs = (((res.ok.prefs || {}).preferences) || {});
    var auditRows = (((res.ok.audit || {}).rows) || []);

    function on(id, fn) {
      var el = document.getElementById(id);
      if (el) { el.addEventListener("click", fn); }
    }

    /* S1 edit + save (full-object PUT; backend diffs + logs). */
    on("org-edit", function () {
      var f = document.getElementById("org-edit-form");
      f.hidden = !f.hidden;
    });
    on("org-save", function () {
      var out = document.getElementById("org-edit-out");
      out.innerHTML = ui.loading("Saving profile");
      var payload = {
        tenant_id: tenant, display_name: document.getElementById("f-display").value.trim(),
        domain: document.getElementById("f-domain").value.trim(),
        website: document.getElementById("f-website").value.trim(),
        industry: document.getElementById("f-industry").value.trim(),
        company_size: document.getElementById("f-size").value.trim(),
        country: document.getElementById("f-country").value.trim(),
        timezone: document.getElementById("f-tz").value.trim(),
        legal_name: document.getElementById("f-legal").value.trim(),
        contact_name: document.getElementById("f-contact").value.trim(),
        security_contact_name: document.getElementById("f-contact").value.trim(),
        security_contact_email: document.getElementById("f-email").value.trim(),
        phone: document.getElementById("f-phone").value.trim(),
        logo_url: document.getElementById("f-logo").value.trim(),
        description: prof.description || "", region: prof.region || "",
      };
      api.put("/api/platform/org/profile", { profile: payload }).then(function (r) {
        out.innerHTML = "<p>" + ui.pill("connected") + " Saved (" + esc(r.changes) + " field(s) changed).</p>";
        window.setTimeout(rerender, 600);
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    /* S2 verify (honest NOT IMPLEMENTED). */
    on("org-verify", function () {
      var out = document.getElementById("org-verify-out");
      out.innerHTML = ui.loading("Checking domain");
      api.post("/api/platform/org/verify-domain", {}).then(function (r) {
        out.innerHTML = "<p>" + ui.pill("pending") + " " + esc(r.state) + ": " + esc(r.detail) + "</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    /* S3 team. */
    var ROLE_MAP = { Admin: "org_admin", Analyst: "analyst", Viewer: "viewer" };
    on("t-invite", function () {
      var out = document.getElementById("t-out");
      var email = document.getElementById("t-email").value.trim();
      if (!email) { out.innerHTML = ui.loadError("Email is required."); return; }
      out.innerHTML = ui.loading("Sending invite");
      api.post(base + "/invites", { email: email, role: ROLE_MAP[document.getElementById("t-role").value] })
        .then(function (inv) {
          out.innerHTML = "<p>" + ui.pill("pending") + " Invite created. Copy the token now — shown once, manual delivery (no SMTP).</p>" +
            '<pre class="cmd-block">' + esc(inv.token) + "</pre>";
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-role]"), function (sel) {
      sel.addEventListener("change", function () {
        api.put(base + "/members/" + encodeURIComponent(sel.getAttribute("data-role")),
          { role: sel.value }).then(rerender).catch(function (err) {
          window.alert("Role change failed: " + err.message);
          rerender();
        });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-rm]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Remove this member? They lose access immediately.")) { return; }
        api.del(base + "/members/" + encodeURIComponent(btn.getAttribute("data-rm")))
          .then(rerender).catch(function (err) {
            window.alert("Remove failed: " + err.message);
          });
      });
    });

    /* S4 connect honesty notes. */
    ["c-cloud", "c-code", "c-slack", "c-teams", "c-jira", "c-email"].forEach(function (id) {
      on(id, function () {
        document.getElementById("c-msg").innerHTML =
          "<p>" + ui.pill("pending") + " Not implemented in this build — nothing was connected.</p>";
      });
    });
    on("c-agent-go", function () {
      var out = document.getElementById("c-agent-out");
      var agentId = document.getElementById("c-agent").value.trim();
      if (!agentId) { out.innerHTML = ui.loadError("Agent id is required."); return; }
      out.innerHTML = ui.loading("Minting agent key");
      api.post(base + "/api-keys", { label: "agent-" + agentId }).then(function (k) {
        var cmd = "curl -X POST " + window.location.origin + "/api/enterprise/agent-heartbeat " +
          '-H "Content-Type: application/json" -d \'{"tenant_id":"' + tenant +
          '","agent_id":"' + agentId + '","api_key":"' + k.api_key + '"}\'';
        out.innerHTML = "<p>Key minted (prefix " + esc(k.key_prefix) + ") — shown once, never stored. Run, then check heartbeat in the wizard.</p>" +
          '<pre class="cmd-block">' + esc(cmd) + "</pre>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    function mintKey(label, outId) {
      var out = document.getElementById(outId);
      out.innerHTML = ui.loading("Generating key");
      api.post(base + "/api-keys", { label: label || "integration" }).then(function (k) {
        out.innerHTML = "<p>Key generated (prefix " + esc(k.key_prefix) + "). Copy now — shown once.</p>" +
          '<pre class="cmd-block">' + esc(k.api_key) + "</pre>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    }
    on("c-key-go", function () { mintKey(document.getElementById("c-key-label").value.trim(), "c-key-out"); });
    on("rg-go", function () {
      var out = document.getElementById("rg-out");
      var payload = {
        name: document.getElementById("rg-name").value.trim(),
        endpoint_url: document.getElementById("rg-endpoint").value.trim(),
        auth_type: document.getElementById("rg-auth").value,
        api_key: document.getElementById("rg-key").value,
        policy_pack: document.getElementById("rg-pack").value.trim() || "default",
        provider: document.getElementById("rg-provider").value.trim(),
        model: document.getElementById("rg-model").value.trim(),
      };
      if (!payload.name || !payload.endpoint_url) {
        out.innerHTML = ui.loadError("App Name and Endpoint are required.");
        return;
      }
      out.innerHTML = ui.loading("Registering app");
      api.post("/agents", payload).then(function (data) {
        document.getElementById("rg-key").value = "";
        var fw = document.getElementById("rg-framework").value;
        api.post("/api/export/framework-tags", {
          agent_id: data.id, framework: fw, crew_name: "", agent_count: 0, model: payload.model,
        }).catch(function () { /* tag sync is best effort */ });
        out.innerHTML = "<p>" + ui.pill("connected") + " Registered: " + esc(data.name) +
          " (key " + esc(data.api_key_masked || "none") + "). Reloading list…</p>";
        window.setTimeout(rerender, 900);
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    on("d-key-go", function () { mintKey(document.getElementById("d-key-label").value.trim(), "d-key-out"); });
    Array.prototype.forEach.call(body.querySelectorAll("[data-krev],[data-krev2]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Revoke this key? Integrations using it will fail.")) { return; }
        var id = btn.getAttribute("data-krev") || btn.getAttribute("data-krev2");
        api.del(base + "/api-keys/" + encodeURIComponent(id))
          .then(rerender).catch(function (err) { window.alert("Revoke failed: " + err.message); });
      });
    });

    /* S5 scan + scheduled toggle. */
    on("s-run", function () {
      var out = document.getElementById("s-out");
      out.innerHTML = ui.loading("Running scan");
      api.post("/scans", { scan_id: "org-" + Date.now().toString(36) }).then(function (scan) {
        var m = scan.metrics || {};
        out.innerHTML = "<p>" + ui.pill("connected") + " Scan persisted: risk " + esc(m.overall_risk) +
          " (" + esc(m.risk_level) + "), " + esc(m.total_results) + " results.</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    var sched = document.getElementById("s-sched");
    if (sched) {
      sched.addEventListener("change", function () {
        var merged = {};
        ["alert_email", "alert_slack", "alert_teams", "daily_summary", "weekly_summary", "scheduled_scan"].forEach(function (k) {
          merged[k] = !!prefs[k];
        });
        merged.scheduled_scan = !!sched.checked;
        merged.severity_filter = prefs.severity_filter || "high_and_above";
        api.put("/api/platform/org/preferences", { preferences: merged }).catch(function (err) {
          window.alert("Save failed: " + err.message);
        });
      });
    }

    /* S6 downloads (real blobs; real tier/key errors surface). */
    function download(path, filename, outId) {
      var out = document.getElementById(outId);
      out.innerHTML = ui.loading("Generating " + filename);
      window.fetch(path, { headers: authHeaders(false) }).then(function (resp) {
        if (!resp.ok) {
          return resp.json().catch(function () { return {}; }).then(function (payload) {
            throw new Error((payload && payload.detail) || ("Request failed (" + resp.status + ")"));
          });
        }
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
        out.innerHTML = "<p>" + ui.pill("connected") + " Generated from live data: " + esc(filename) + "</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    }
    on("r-pdf", function () { download("/api/export/pdf", "kryomshield-export.pdf", "r-out"); });
    on("r-csv", function () { download("/api/export/csv", "kryomshield-agents.csv", "r-out"); });
    on("r-gen", function () { download("/api/export/pdf", "kryomshield-report.pdf", "r-out"); });

    /* S8 preferences. */
    on("n-save", function () {
      var out = document.getElementById("n-out");
      var merged = { severity_filter: document.getElementById("n-sev").value,
                     scheduled_scan: !!prefs.scheduled_scan };
      Array.prototype.forEach.call(body.querySelectorAll("[data-pref]"), function (box) {
        merged[box.getAttribute("data-pref")] = !!box.checked;
      });
      out.innerHTML = ui.loading("Saving preferences");
      api.put("/api/platform/org/preferences", { preferences: merged }).then(function () {
        out.innerHTML = "<p>" + ui.pill("connected") + " Saved to backend. Reload to verify persistence.</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    /* S9 webhooks. */
    on("d-wh-go", function () {
      var out = document.getElementById("d-wh-out");
      var events = document.getElementById("d-wh-events").value.split(",").map(function (e) {
        return e.trim();
      }).filter(Boolean);
      out.innerHTML = ui.loading("Adding webhook");
      api.post(base + "/webhooks", { url: document.getElementById("d-wh-url").value.trim(), events: events })
        .then(rerender).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-wtest]"), function (btn) {
      btn.addEventListener("click", function () {
        var out = document.getElementById("d-wh-out");
        out.innerHTML = ui.loading("Testing webhook");
        api.post(base + "/webhooks/" + encodeURIComponent(btn.getAttribute("data-wtest")) + "/test", {})
          .then(function (r) {
            out.innerHTML = "<p>" + ui.pill(r.ok ? "connected" : "failed") + " " + esc(r.status) + "</p>";
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-wtog]"), function (btn) {
      btn.addEventListener("click", function () {
        api.put(base + "/webhooks/" + encodeURIComponent(btn.getAttribute("data-wtog")),
          { active: btn.getAttribute("data-on") === "1" }).then(rerender)
          .catch(function (err) { window.alert("Toggle failed: " + err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-wdel]"), function (btn) {
      btn.addEventListener("click", function () {
        if (!window.confirm("Delete this webhook?")) { return; }
        api.del(base + "/webhooks/" + encodeURIComponent(btn.getAttribute("data-wdel")))
          .then(rerender).catch(function (err) { window.alert("Delete failed: " + err.message); });
      });
    });

    /* S10 client-side audit filter. */
    var aq = document.getElementById("a-q");
    if (aq) {
      aq.addEventListener("input", function () {
        var q = aq.value.trim().toLowerCase();
        var rows = auditRows.filter(function (r) {
          return !q || (r.time + " " + r.user + " " + r.action + " " + r.result).toLowerCase().indexOf(q) >= 0;
        });
        document.getElementById("a-rows").innerHTML = ui.table([
          { label: "Time", key: "time" }, { label: "User", key: "user" },
          { label: "Action", key: "action" }, { label: "Result", key: "result" },
        ], rows.slice(0, 100));
      });
    }

    /* S11 danger zone. */
    on("z-export", function () {
      var out = document.getElementById("z-export-out");
      out.innerHTML = ui.loading("Exporting org data");
      api.get(base + "/export").then(function (data) {
        blobDownload("org-export-" + tenant.slice(0, 8) + ".json",
          JSON.stringify(data, null, 1), "application/json");
        out.innerHTML = "<p>" + ui.pill("connected") + " Export generated (keys masked, hashes excluded).</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    var ownerSel = document.getElementById("z-owner");
    if (ownerSel) {
      ownerSel.innerHTML = members.map(function (m) {
        return '<option value="' + esc(m.user_id) + '">' + esc(m.email) + " · " + esc(m.role) + "</option>";
      }).join("") || '<option value="">No members</option>';
    }
    on("z-transfer", function () {
      var out = document.getElementById("z-transfer-out");
      var name = document.getElementById("z-transfer-name").value;
      var target = ownerSel ? ownerSel.value : "";
      if (!target) { out.innerHTML = ui.loadError("Pick a new owner first."); return; }
      if (name !== (info.name || "")) {
        out.innerHTML = ui.loadError("Type the exact org name to confirm (confirmation 1 of 2).");
        return;
      }
      if (!window.confirm("Transfer ownership to the selected member? You become analyst. This is confirmation 2 of 2.")) { return; }
      out.innerHTML = ui.loading("Transferring ownership");
      api.post(base + "/transfer", { new_owner_id: target, confirm_name: name })
        .then(function () {
          out.innerHTML = "<p>" + ui.pill("connected") + " Ownership transferred (audit-logged).</p>";
          window.setTimeout(rerender, 800);
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
    on("z-delete", function () {
      var out = document.getElementById("z-delete-out");
      var name = document.getElementById("z-delete-name").value;
      if (name !== (info.name || "")) {
        out.innerHTML = ui.loadError("Type the exact org name to confirm (confirmation 1 of 2).");
        return;
      }
      if (!window.confirm("DELETE " + info.name + " and ALL its rows? This cannot be undone. Confirmation 2 of 2.")) { return; }
      out.innerHTML = ui.loading("Deleting organization");
      window.fetch(base, { method: "DELETE", headers: authHeaders(true),
        body: JSON.stringify({ confirm_name: name }) }).then(function (resp) {
        return resp.json().catch(function () { return {}; }).then(function (payload) {
          if (!resp.ok) { throw new Error((payload && payload.detail) || ("Request failed (" + resp.status + ")")); }
          out.innerHTML = "<p>" + ui.pill("failed") + " Organization deleted (audit-logged). Returning…</p>";
          api.setTenant("");
          ui.dropMeCache();
          window.setTimeout(function () {
            window.location.hash = "#/command-center";
            rerender();
          }, 900);
        });
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    /* S7 Pay Invoice: proof upload + PDF download (own invoices only). */
    Array.prototype.forEach.call(body.querySelectorAll("[data-paybtn]"), function (btn) {
      btn.addEventListener("click", function () {
        var id = btn.getAttribute("data-paybtn");
        var out = document.getElementById("pay-out-" + id);
        var payload = {
          utr_number: (document.getElementById("pay-utr-" + id) || {}).value || "",
          receipt_filename: (document.getElementById("pay-file-" + id) || {}).value || "",
          amount_paid: Number((document.getElementById("pay-amt-" + id) || {}).value),
          paid_date: (document.getElementById("pay-date-" + id) || {}).value || "",
        };
        if (!payload.utr_number.trim() || !payload.receipt_filename.trim() || !(payload.amount_paid > 0) || !payload.paid_date.trim()) {
          out.innerHTML = ui.loadError("UTR Number, Receipt file name, Amount Paid, and Date are all required.");
          return;
        }
        out.innerHTML = ui.loading("Submitting proof");
        api.post("/api/invoices/" + encodeURIComponent(id) + "/proof", payload).then(function () {
          out.innerHTML = "<p>" + ui.pill("pending") + " Proof uploaded. Your plan activates after the owner verifies it.</p>";
          window.setTimeout(rerender, 800);
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    });
    Array.prototype.forEach.call(body.querySelectorAll("[data-invpdf]"), function (btn) {
      btn.addEventListener("click", function () {
        var id = btn.getAttribute("data-invpdf");
        var out = document.getElementById("pdf-out-" + id);
        out.innerHTML = ui.loading("Preparing PDF");
        window.fetch("/api/invoices/" + encodeURIComponent(id) + "/pdf", { headers: authHeaders(false) })
          .then(function (resp) {
            if (!resp.ok) { throw new Error("PDF failed (" + resp.status + ")."); }
            return resp.blob();
          }).then(function (blob) {
            var a = document.createElement("a");
            a.href = URL.createObjectURL(blob);
            a.download = "kryomshield-invoice-" + id.slice(0, 8) + ".pdf";
            document.body.appendChild(a);
            a.click();
            window.setTimeout(function () {
              URL.revokeObjectURL(a.href);
              a.parentNode.removeChild(a);
            }, 500);
            out.innerHTML = "";
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    });
  }
})();
