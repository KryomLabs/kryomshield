/* KryomShield Console views: Organization onboarding wizard (hidden
   route #/onboarding, not in the sidebar). 5 steps: create org, invite
   team, connect company, verify connection, run first audit.

   Every status shown is a live backend verdict. Cloud and code
   connectors are NOT implemented: the wizard says so and never shows
   a fake Connected. Invite tokens and tenant API keys are rendered
   once for copy and never written to any browser storage. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  var ROLE_MAP = { Admin: "org_admin", Analyst: "analyst", Viewer: "viewer" };
  var W = null;

  function freshState() {
    return {
      step: 1, tenant: "", orgName: "", agents: [],
      lastKey: "", lastInvite: "", scan: null, verify: [],
    };
  }

  function stepsBar(current) {
    var names = ["Create Organization", "Invite Team", "Connect Company",
      "Verify Connection", "Run First Audit"];
    return '<ol class="steps">' + names.map(function (n, i) {
      var cls = i + 1 === current ? "current" : (i + 1 < current ? "done" : "");
      return '<li class="' + cls + '">' + esc(n) + "</li>";
    }).join("") + "</ol>";
  }

  function esc(v) { return ui.esc(v === null || v === undefined ? "" : v); }

  function field(id, label, type, extra) {
    return '<label class="fld"><span>' + esc(label) + "</span>" +
      '<input id="' + id + '" type="' + (type || "text") + '" ' + (extra || "") + "></label>";
  }

  function buttonsRow(items) {
    return '<div class="btnrow">' + items.join(" ") + "</div>";
  }

  function backBtn(step) {
    return '<button class="btn sm" type="button" data-go="' + step + '">Back</button>';
  }

  function skipBtn(step) {
    return '<button class="btn sm" type="button" data-go="' + step + '">Skip for now</button>';
  }

  function wireNav(root) {
    Array.prototype.forEach.call(root.querySelectorAll("[data-go]"), function (btn) {
      btn.addEventListener("click", function () { go(parseInt(btn.getAttribute("data-go"), 10)); });
    });
  }

  function setCrumb() {
    document.getElementById("top-title").innerHTML =
      '<span class="crumb-icon">' + ui.icon("onboarding", 16) + "</span> Onboarding";
  }

  Views.onboarding = function (view) {
    setCrumb();
    if (!api.session().token) {
      view.innerHTML = ui.viewHead("", "Onboarding", "Create an organization and connect it.", ui.badge("live", "SETUP"), "onboarding") +
        '<div class="grid">' + ui.card("Sign in first",
          ui.signinRequired("Onboarding") +
          "<p>Register or sign in with the top-bar button, then come back here. No organization exists yet, so nothing is shown.</p>",
          { span: "s12" }) + "</div>";
      return;
    }
    if (!W) { W = freshState(); }
    go(W.step, view);
  };

  function go(step, view) {
    W.step = step;
    W.lastKey = "";
    W.lastInvite = "";
    var host = view || document.getElementById("view");
    setCrumb();
    var renderers = { 1: stepOrg, 2: stepTeam, 3: stepConnect, 4: stepVerify, 5: stepAudit };
    host.innerHTML = ui.viewHead("", "Onboarding", "Create an organization and connect it.", ui.badge("live", "SETUP"), "onboarding") +
      stepsBar(step) + '<div id="ob-body">' + ui.loading("Loading step") + "</div>";
    renderers[step](document.getElementById("ob-body"));
    wireNav(host);
  }

  /* ---------------- Step 1: Create Organization ---------------- */
  function stepOrg(body) {
    api.get("/api/enterprise/me").then(function (me) {
      var tenants = (me && me.tenants) || [];
      var existing = tenants.length ? ui.card("Your organizations (" + tenants.length + ")",
        ui.table([
          { label: "Name", key: "name" },
          { label: "Role", key: "role", render: function (v) { return ui.pill(v); } },
          { label: "", key: "tenant_id", render: function (v, row) {
            return '<button class="btn sm" type="button" data-use-org="' + esc(v) +
              '" data-org-name="' + esc(row.name || v) + '">Continue with this org</button>';
          } },
        ], tenants), { span: "s12" }) : "";
      body.innerHTML = '<div class="grid">' + existing +
        ui.card("Create Organization",
          field("ob-name", "Organization name", "text", 'placeholder="Acme Inc" maxlength="120"') +
          field("ob-domain", "Domain", "text", 'placeholder="acme.example.com" maxlength="300"') +
          field("ob-industry", "Industry", "text", 'placeholder="Fintech" maxlength="100"') +
          '<label class="fld"><span>Company size</span><select id="ob-size">' +
          ["1-10", "11-50", "51-200", "201-1000", "1000+"].map(function (s) {
            return "<option>" + s + "</option>";
          }).join("") + "</select></label>" +
          field("ob-contact", "Security contact email (optional)", "email", 'placeholder="security@acme.example.com" maxlength="200"') +
          buttonsRow(['<button class="btn primary" type="button" id="ob-create">Create &amp; continue</button>']) +
          '<div id="ob-out"></div>' +
          "<p>Creates a tenant (you become org_admin) and saves the company profile. No demo org is ever invented.</p>",
          { span: "s12" }) + "</div>";
      wireNav(body);
      Array.prototype.forEach.call(body.querySelectorAll("[data-use-org]"), function (btn) {
        btn.addEventListener("click", function () {
          W.tenant = btn.getAttribute("data-use-org");
          W.orgName = btn.getAttribute("data-org-name");
          api.setTenant(W.tenant);
          ui.dropMeCache();
          go(2);
        });
      });
      document.getElementById("ob-create").addEventListener("click", function () {
        var out = document.getElementById("ob-out");
        var name = document.getElementById("ob-name").value.trim();
        if (!name) { out.innerHTML = ui.loadError("Organization name is required."); return; }
        out.innerHTML = ui.loading("Creating organization");
        api.post("/api/enterprise/tenants", { name: name }).then(function (t) {
          W.tenant = t.tenant_id;
          W.orgName = name;
          api.setTenant(t.tenant_id);
          return api.put("/api/platform/org/profile", { profile: {
            tenant_id: t.tenant_id,
            display_name: name,
            legal_name: name,
            website: document.getElementById("ob-domain").value.trim(),
            industry: document.getElementById("ob-industry").value.trim(),
            company_size: document.getElementById("ob-size").value,
            security_contact_email: document.getElementById("ob-contact").value.trim(),
          } });
        }).then(function () {
          ui.dropMeCache();
          go(2);
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  }

  /* ---------------- Step 2: Invite Team ---------------- */
  function stepTeam(body) {
    var base = "/api/enterprise/tenants/" + encodeURIComponent(W.tenant);
    api.getAll([
      { key: "members", path: base + "/members" },
      { key: "invites", path: base + "/invites" },
    ]).then(function (res) {
      var members = ((res.ok.members || {}).members || []);
      var invites = ((res.ok.invites || {}).invites || []);
      var invitesNote = res.failed.invites
        ? "<p>Pending invites need the users:manage permission (org admin).</p>"
        : ui.table([
          { label: "Email", key: "email" },
          { label: "Role", key: "role", render: function (v) { return ui.pill(v); } },
          { label: "Status", key: "accepted_at", render: function (v) {
            return ui.pill(v ? "accepted" : "pending");
          } },
        ], invites, { empty: { title: "No invites yet", need: "Invitations you send appear here." } });
      body.innerHTML = '<div class="grid">' +
        ui.card("Invite Team — " + W.orgName,
          field("ob-email", "Email", "email", 'placeholder="teammate@example.com" maxlength="200"') +
          '<label class="fld"><span>Role</span><select id="ob-role">' +
          Object.keys(ROLE_MAP).map(function (r) { return "<option>" + r + "</option>"; }).join("") +
          "</select></label>" +
          buttonsRow([
            '<button class="btn primary" type="button" id="ob-invite">Send invite</button>',
            backBtn(1), skipBtn(3),
          ]) +
          '<div id="ob-out"></div>' +
          "<p>No email is sent (no SMTP configured): the invite token is shown once for you to share out of band. " +
          "Admin maps to org_admin, Analyst to analyst, Viewer to viewer.</p>",
          { span: "s6" }) +
        ui.card("Members (" + members.length + ")",
          ui.table([
            { label: "Email", key: "email" },
            { label: "Role", key: "role", render: function (v) { return ui.pill(v); } },
          ], members),
          { span: "s6" }) +
        ui.card("Pending invites", invitesNote, { span: "s12" }) + "</div>";
      wireNav(body);
      document.getElementById("ob-invite").addEventListener("click", function () {
        var out = document.getElementById("ob-out");
        var email = document.getElementById("ob-email").value.trim();
        if (!email) { out.innerHTML = ui.loadError("Email is required."); return; }
        out.innerHTML = ui.loading("Sending invite");
        api.post(base + "/invites", { email: email, role: ROLE_MAP[document.getElementById("ob-role").value] })
          .then(function (inv) {
            W.lastInvite = inv.token;
            out.innerHTML = "<p>" + ui.pill("pending") + " Invite created for " + esc(inv.email) +
              ". Copy the token now — it is shown once and never stored in the browser.</p>" +
              '<pre class="cmd-block" id="ob-inv-token">' + esc(inv.token) + "</pre>" +
              buttonsRow(['<button class="btn sm" type="button" id="ob-inv-copy">Copy token</button>',
                '<button class="btn sm primary" type="button" data-go="3">Continue</button>']);
            wireNav(out);
            document.getElementById("ob-inv-copy").addEventListener("click", function () {
              copyText(inv.token, "ob-inv-copy");
            });
          }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    }).catch(function (err) { body.innerHTML = ui.loadError(err.message); });
  }

  function copyText(text, btnId) {
    function done(btn, label) {
      var b = document.getElementById(btn);
      if (b) { b.textContent = label; }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(btnId, "Copied"); },
        function () { done(btnId, "Copy failed — select manually"); });
    } else {
      done(btnId, "Copy failed — select manually");
    }
  }

  /* ---------------- Step 3: Connect Company ---------------- */
  function stepConnect(body) {
    var base = "/api/enterprise/tenants/" + encodeURIComponent(W.tenant);
    body.innerHTML = '<div class="grid">' +
      ui.card("Cloud Connector",
        "<p>AWS / Azure / GCP connectors do not exist in this build. When one ships, setup will be: " +
        "create a read-only IAM role for KryomShield, paste the role ARN / client ID here, and the verify step " +
        "will call the provider read-only before reporting Connected.</p>" +
        "<p>Status: " + ui.pill("unavailable") + " This option cannot report Connected today.</p>",
        { span: "s6", headRight: ui.badge("unav", "NOT IMPLEMENTED") }) +
      ui.card("Code Connector",
        "<p>GitHub / GitLab connectors do not exist in this build. When one ships, setup will be OAuth App " +
        "install or a read-only personal token, and the verify step will list one repository before reporting Connected.</p>" +
        "<p>Status: " + ui.pill("unavailable") + " This option cannot report Connected today.</p>",
        { span: "s6", headRight: ui.badge("unav", "NOT IMPLEMENTED") }) +
      ui.card("Agent Install",
        field("ob-agent", "Agent id", "text", 'placeholder="web-01" maxlength="64"') +
        buttonsRow(['<button class="btn primary" type="button" id="ob-agent-key">Generate install command</button>']) +
        '<div id="ob-agent-out"></div>' +
        "<p>Mints a tenant API key and prints a copy-paste heartbeat command. Run it on the host, then check the heartbeat below. " +
        "The key is shown once and never stored in the browser.</p>",
        { span: "s6" }) +
      ui.card("Manual API Key",
        field("ob-key-label", "Key label", "text", 'placeholder="custom-ETL" maxlength="80"') +
        buttonsRow(['<button class="btn primary" type="button" id="ob-key-gen">Generate key</button>']) +
        '<div id="ob-key-out"></div><div id="ob-key-list">' + ui.loading("Loading keys") + "</div>",
        { span: "s6" }) +
      ui.card("Continue", buttonsRow([backBtn(2),
        '<button class="btn primary" type="button" data-go="4">Continue to verify</button>',
        skipBtn(4)]), { span: "s12" }) + "</div>";
    wireNav(body);

    document.getElementById("ob-agent-key").addEventListener("click", function () {
      var out = document.getElementById("ob-agent-out");
      var agentId = document.getElementById("ob-agent").value.trim();
      if (!agentId) { out.innerHTML = ui.loadError("Agent id is required."); return; }
      out.innerHTML = ui.loading("Minting agent key");
      api.post(base + "/api-keys", { label: "agent-" + agentId }).then(function (k) {
        W.lastKey = k.api_key;
        if (W.agents.indexOf(agentId) < 0) { W.agents.push(agentId); }
        var cmd = "curl -X POST " + window.location.origin + "/api/enterprise/agent-heartbeat " +
          '-H "Content-Type: application/json" -d \'{"tenant_id":"' + W.tenant +
          '","agent_id":"' + agentId + '","api_key":"' + k.api_key + '","hostname":"' + agentId + '"}\'';
        out.innerHTML = "<p>Key minted (prefix " + esc(k.key_prefix) + "). Copy the command now — " +
          "the key is shown once. Re-run it at least every 5 minutes to stay Connected.</p>" +
          '<pre class="cmd-block">' + esc(cmd) + "</pre>" +
          buttonsRow(['<button class="btn sm" type="button" id="ob-cmd-copy">Copy command</button>',
            '<button class="btn sm primary" type="button" id="ob-hb">Check heartbeat</button>']) +
          '<div id="ob-hb-out"></div>';
        document.getElementById("ob-cmd-copy").addEventListener("click", function () {
          copyText(cmd, "ob-cmd-copy");
        });
        document.getElementById("ob-hb").addEventListener("click", function () {
          var hb = document.getElementById("ob-hb-out");
          hb.innerHTML = ui.loading("Checking heartbeat");
          api.get(base + "/agent-heartbeat?agent_id=" + encodeURIComponent(agentId)).then(function (st) {
            hb.innerHTML = "<p>Status: " + ui.pill(st.state === "connected" ? "connected" : "pending") +
              " <span class=\"mono\">" + esc(st.state) +
              (st.last_seen_at ? (" · last seen " + esc(st.last_seen_at)) : " · no heartbeat yet") +
              "</span></p>";
          }).catch(function (err) { hb.innerHTML = ui.loadError(err.message); });
        });
        refreshKeyList();
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    document.getElementById("ob-key-gen").addEventListener("click", function () {
      var out = document.getElementById("ob-key-out");
      out.innerHTML = ui.loading("Generating key");
      api.post(base + "/api-keys", {
        label: document.getElementById("ob-key-label").value.trim() || "integration",
      }).then(function (k) {
        W.lastKey = k.api_key;
        out.innerHTML = "<p>Key generated (prefix " + esc(k.key_prefix) + "). Copy it now — shown once, never stored.</p>" +
          '<pre class="cmd-block">' + esc(k.api_key) + "</pre>" +
          buttonsRow(['<button class="btn sm" type="button" id="ob-key-copy">Copy key</button>']);
        document.getElementById("ob-key-copy").addEventListener("click", function () {
          copyText(k.api_key, "ob-key-copy");
        });
        refreshKeyList();
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    function refreshKeyList() {
      var host = document.getElementById("ob-key-list");
      api.get(base + "/api-keys").then(function (data) {
        var keys = data.keys || [];
        host.innerHTML = ui.table([
          { label: "Label", key: "label" },
          { label: "Prefix", key: "key_prefix", render: function (v) {
            return '<span class="mono">' + esc(v) + "…</span>";
          } },
          { label: "State", key: "revoked_at", render: function (v) {
            return ui.pill(v ? "revoked" : "live");
          } },
          { label: "", key: "key_id", render: function (v, row) {
            return row.revoked_at ? "" : '<button class="btn sm danger" type="button" data-revoke="' + esc(v) + '">Revoke</button>';
          } },
        ], keys, { empty: { title: "No API keys", need: "Generate one above for a custom integration." } });
        Array.prototype.forEach.call(host.querySelectorAll("[data-revoke]"), function (btn) {
          btn.addEventListener("click", function () {
            if (!window.confirm("Revoke this key? Heartbeats using it will fail.")) { return; }
            api.del(base + "/api-keys/" + encodeURIComponent(btn.getAttribute("data-revoke")))
              .then(refreshKeyList)
              .catch(function (err) { host.innerHTML = ui.loadError(err.message); });
          });
        });
      }).catch(function (err) {
        host.innerHTML = "<p>Key list needs the users:manage permission (org admin).</p>";
      });
    }
    refreshKeyList();
  }

  /* ---------------- Step 4: Verify Connection ---------------- */
  function stepVerify(body) {
    var base = "/api/enterprise/tenants/" + encodeURIComponent(W.tenant);
    body.innerHTML = '<div class="grid">' +
      ui.card("Verify Connection — " + W.orgName,
        "<p>Each row is a live check against stored state. Nothing here is assumed.</p>" +
        buttonsRow(['<button class="btn primary" type="button" id="ob-run">Run checks</button>',
          backBtn(3), '<button class="btn sm" type="button" data-go="5">Continue</button>']) +
        '<div id="ob-out"></div>',
        { span: "s7" }) +
      ui.card("Verify an API key",
        field("ob-verify-key", "Paste key", "password", 'placeholder="ks_…" maxlength="200"') +
        buttonsRow(['<button class="btn sm" type="button" id="ob-verify-go">Verify</button>']) +
        '<div id="ob-verify-out"></div>' +
        "<p>The paste box is memory-only: the key is sent once for verification and never stored.</p>",
        { span: "s5" }) + "</div>";
    wireNav(body);

    document.getElementById("ob-verify-go").addEventListener("click", function () {
      var out = document.getElementById("ob-verify-out");
      var key = document.getElementById("ob-verify-key").value;
      document.getElementById("ob-verify-key").value = "";
      if (!key) { out.innerHTML = ui.loadError("Paste a key first."); return; }
      out.innerHTML = ui.loading("Verifying key");
      api.post(base + "/api-keys/verify", { api_key: key }).then(function (r) {
        out.innerHTML = r.valid
          ? "<p>" + ui.pill("connected") + " Valid key <span class=\"mono\">" + esc((r.key || {}).label || "") + "</span></p>"
          : "<p>" + ui.pill("failed") + " Invalid or revoked key.</p>";
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });

    document.getElementById("ob-run").addEventListener("click", function () {
      var out = document.getElementById("ob-out");
      out.innerHTML = ui.loading("Running checks");
      var calls = [{ key: "integ", path: "/api/platform/integrations" }];
      W.agents.forEach(function (a) {
        calls.push({ key: "hb:" + a, path: base + "/agent-heartbeat?agent_id=" + encodeURIComponent(a) });
      });
      api.getAll(calls).then(function (res) {
        var rows = [];
        var cards = ((res.ok.integ || {}).integrations || []);
        var twin = cards.filter(function (c) { return c.kind === "local_twin"; })[0];
        rows.push({
          source: "Local Twin connector",
          status: twin && twin.state === "CONNECTED" ? "Connected"
            : res.failed.integ ? "Failed" : "Pending",
          detail: twin ? (twin.state + " · " + ((twin.status || {}).detail || twin.data_freshness || ""))
            : (res.failed.integ ? res.failed.integ.message : "not registered for tenant"),
        });
        W.agents.forEach(function (a) {
          var st = res.ok["hb:" + a];
          rows.push({
            source: "Agent " + a,
            status: !st ? "Failed" : st.state === "connected" ? "Connected" : "Pending",
            detail: !st ? "check failed" : (st.state +
              (st.last_seen_at ? (" · last seen " + st.last_seen_at) : " · no heartbeat yet")),
          });
        });
        if (!W.agents.length) {
          rows.push({ source: "Agent heartbeat", status: "Pending", detail: "no agent configured in step 3" });
        }
        rows.push({ source: "Cloud connector", status: "Unavailable", detail: "not implemented in this build" });
        rows.push({ source: "Code connector", status: "Unavailable", detail: "not implemented in this build" });
        out.innerHTML = ui.table([
          { label: "Source", key: "source" },
          { label: "Status", key: "status", render: function (v) { return ui.pill(v); } },
          { label: "Detail", key: "detail" },
        ], rows);
      });
    });
  }

  /* ---------------- Step 5: Run First Audit ---------------- */
  function stepAudit(body) {
    body.innerHTML = '<div class="grid">' +
      ui.card("Run First Audit — " + W.orgName,
        "<p>Runs a real scan (POST /scans) and shows its persisted metrics. The scan needs the dashboard key: " +
        "set it with the top-bar Key button if you have not already.</p>" +
        buttonsRow(['<button class="btn primary" type="button" id="ob-scan">Run first audit</button>',
          backBtn(4),
          '<a class="btn sm" href="#/command-center">Open Command Center</a>']) +
        '<div id="ob-out"></div>',
        { span: "s12" }) + "</div>";
    wireNav(body);
    document.getElementById("ob-scan").addEventListener("click", function () {
      var out = document.getElementById("ob-out");
      out.innerHTML = ui.loading("Running audit");
      var scanId = "onboarding-" + Date.now().toString(36);
      api.post("/scans", { scan_id: scanId }).then(function (scan) {
        W.scan = scan;
        var metrics = scan.metrics || {};
        var run = scan.scan || {};
        out.innerHTML = "<p>" + ui.pill("connected") + " Audit complete and persisted.</p>" +
          '<dl class="kv"><dt>scan id</dt><dd class="mono">' + esc(run.scan_id || scanId) + "</dd>" +
          "<dt>overall risk</dt><dd class=\"mono\">" + esc(metrics.overall_risk) + " (" + esc(metrics.risk_level) + ")</dd>" +
          "<dt>results</dt><dd class=\"mono\">" + esc(metrics.total_results) + "</dd>" +
          "<dt>evaluation</dt><dd>" + esc(scan.note || "") + "</dd></dl>" +
          '<p><a class="btn sm primary" href="#/command-center">Open Command Center</a></p>';
      }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
    });
  }
})();
