/* KryomShield Console router: hash routing (#/screen-id), one shell,
   lazy render per view. Deep links work on load and reload. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var timers = [];

  function registerTimer(id) {
    timers.push(id);
  }

  function clearTimers() {
    timers.forEach(function (id) {
      try { window.clearInterval(id); } catch (err) { /* already gone */ }
    });
    timers = [];
  }

  /* Hidden routes: reachable by hash, not listed in the sidebar.
     admin-command-center is the Admin landing page; dashboard/console
     is the Client home alias (own org only, never Command Center). */
  var EXTRA_ROUTES = ["onboarding", "admin-command-center", "dashboard/console"];

  function currentId() {
    var hash = window.location.hash || "#/command-center";
    var id = hash.replace(/^#\//, "").replace(/\/$/, "");
    var known = ui.SCREENS.some(function (s) { return s.id === id; }) ||
      EXTRA_ROUTES.indexOf(id) >= 0;
    return known ? id : "command-center";
  }

  function render() {
    clearTimers();
    ui.closeDrawer();
    ui.closeTopDrop();
    var id = currentId();
    ui.renderShell(id);
    updateAuthLabel();
    var view = document.getElementById("view");
    view.innerHTML = ui.loading("Loading view");
    var allViews = (window.KryomConsoleViews || {});
    var fn = allViews[id];
    if (!fn && id === "admin-command-center") {
      fn = allViews["enterprise-admin"];
    }
    if (id === "dashboard/console") {
      fn = allViews["organization-profile"];
    }
    if (!fn) {
      view.innerHTML = ui.loadError("Unknown screen: " + id);
      return;
    }
    try {
      var out = fn(view);
      if (out && typeof out.catch === "function") {
        out.catch(function (err) {
          view.innerHTML = ui.loadError(err && err.message);
        });
      }
    } catch (err) {
      view.innerHTML = ui.loadError(err && err.message);
    }
    view.focus({ preventScroll: true });
  }

  function wireTopbar() {
    document.getElementById("top-menu").addEventListener("click", function () {
      document.body.classList.toggle("side-min");
      document.getElementById("side-nav").classList.toggle("min");
    });
    var env = document.getElementById("top-env");
    try {
      var saved = window.sessionStorage.getItem("kryomshield_console_env");
      if (saved) { env.value = saved; }
    } catch (err) { /* storage unavailable */ }
    env.addEventListener("change", function () {
      try { window.sessionStorage.setItem("kryomshield_console_env", env.value); } catch (err) { /* ignore */ }
    });
    env.title = "Deployment environment: labels twin simulation + import calls (real parameter, not a theme).";
    document.getElementById("top-search-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      var q = document.getElementById("top-search").value.trim();
      if (!api.hasSession()) {
        ui.openDrawer("Search", ui.signinRequired("Global search") +
          "<p>Search is tenant-scoped server-side; anonymous search would leak across tenants, so it is refused.</p>");
        return;
      }
      ui.openDrawer("Search", ui.loading("Searching tenant"));
      api.get("/api/platform/search?q=" + encodeURIComponent(q)).then(function (data) {
        var rows = data.results || [];
        ui.openDrawer("Search (" + rows.length + ")", rows.length ? ui.table([
          { label: "Type", key: "type" },
          { label: "Label", key: "label" },
          { label: "Id", key: "id" },
        ], rows) : ui.empty("No matches", (data.note || "") + " Try assets, incidents, or findings text."));
      }).catch(function (err) {
        ui.openDrawer("Search", ui.loadError(err.message));
      });
    });
    document.getElementById("top-bell").addEventListener("click", function () {
      openNotifications(document.getElementById("top-bell"));
    });
    document.getElementById("top-avatar").addEventListener("click", function () {
      openProfile(document.getElementById("top-avatar"));
    });
    document.getElementById("top-key").addEventListener("click", function () {
      var has = Boolean(api.storedApiKey());
      ui.openDrawer("Dashboard key", '<div class="filterbar"><input type="password" id="key-input" placeholder="X-API-Key value" aria-label="Dashboard key" style="flex:1"></div>' +
        '<button class="btn primary" type="button" id="key-save">Save for this tab (12h)</button> ' +
        '<button class="btn danger" type="button" id="key-clear">Clear</button><div id="key-out"></div>' +
        '<p class="mono" style="color:var(--faint)">' + (has ? "A key is set for this tab." : "No key set; open endpoints still work.") + "</p>");
      document.getElementById("key-save").addEventListener("click", function () {
        var v = document.getElementById("key-input").value;
        if (!v) { return; }
        api.setApiKey(v);
        ui.closeDrawer(); render();
      });
      document.getElementById("key-clear").addEventListener("click", function () {
        api.setApiKey("");
        ui.closeDrawer(); render();
      });
    });
    document.getElementById("top-auth").addEventListener("click", function () {
      var s = api.session();
      if (s.token) {
        if (window.confirm("Sign out and clear this tab's secrets?")) {
          api.logout().then(function () { ui.dropMeCache(); render(); }, function () { ui.dropMeCache(); render(); });
        }
        return;
      }
      ui.openDrawer("Sign in", '<div class="filterbar"><input type="text" id="li-name" placeholder="Name" aria-label="Name" style="flex:1"></div>' +
        '<div class="filterbar"><input type="text" id="li-email" placeholder="Personal Email" aria-label="Personal Email" style="flex:1"></div>' +
        '<div class="filterbar"><input type="password" id="li-pass" placeholder="Password (12+ chars for new accounts)" aria-label="Password" style="flex:1"></div>' +
        '<div class="filterbar"><input type="text" id="li-company" placeholder="Company Name (optional, e.g. KryomShield Admin / KryomLabs)" aria-label="Company Name" style="flex:1"></div>' +
        '<button class="btn primary" type="button" id="li-go">Sign in</button> ' +
        '<button class="btn" type="button" id="li-register">Create account</button><div id="li-out"></div>' +
        '<p class="mono" style="color:var(--faint)">Tab-scoped session (12h server TTL). Nothing persists after the tab closes. First personal signup becomes Admin; later signups become Client.</p>');
      document.getElementById("li-go").addEventListener("click", function () {
        var out = document.getElementById("li-out");
        out.innerHTML = ui.loading("Signing in");
        api.login(document.getElementById("li-email").value, document.getElementById("li-pass").value).then(function (me) {
          ui.dropMeCache(); ui.closeDrawer();
          if (me && me.global_role === "admin") {
            window.location.hash = "#/admin-command-center";
          } else {
            window.location.hash = "#/dashboard/console";
          }
          render();
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
      document.getElementById("li-register").addEventListener("click", function () {
        var out = document.getElementById("li-out");
        var name = document.getElementById("li-name").value;
        var email = document.getElementById("li-email").value;
        var pass = document.getElementById("li-pass").value;
        var company = document.getElementById("li-company").value;
        out.innerHTML = ui.loading("Creating account");
        api.post("/api/enterprise/auth/register", { email: email, password: pass, name: name, company: company }).then(function (reg) {
          return api.login(email, pass).then(function (me) {
            me = me || {};
            if (!me.global_role && reg && reg.global_role) { me.global_role = reg.global_role; }
            return me;
          });
        }).then(function (me) {
          ui.dropMeCache(); ui.closeDrawer();
          if (me && me.global_role === "admin") {
            window.location.hash = "#/admin-command-center";
          } else {
            window.location.hash = "#/onboarding";
          }
          render();
        }).catch(function (err) { out.innerHTML = ui.loadError(err.message); });
      });
    });
    document.getElementById("top-org").addEventListener("change", function (ev) {
      var tenant = ev.target.value;
      /* Placeholder options carry display text, not a tenant id. */
      if (!tenant || tenant.indexOf("Demo Org") === 0 ||
          tenant.indexOf("No organization") === 0 ||
          tenant.indexOf("Resolving") === 0 ||
          tenant.indexOf("Sign-in expired") === 0) { return; }
      api.setTenant(tenant);
      ui.dropMeCache();
      render();
    });
    /* Org options are populated by ui.refreshTopMeta (real names from
       /api/enterprise/me); nothing to do here at boot. */
  }

  /* Task 5: notifications dropdown (live tenant items + deep links). */
  function openNotifications(anchor) {
    if (!api.hasSession()) {
      ui.openTopDrop(anchor, "Notifications", ui.signinRequired("Notifications"));
      return;
    }
    var panel = ui.openTopDrop(anchor, "Notifications", ui.loading("Loading notifications"));
    if (!panel) { return; }
    api.get("/api/platform/notifications").then(function (data) {
      var items = (data && data.notifications) || [];
      if (!items.length) {
        panel.innerHTML = ui.empty("All clear", "No pending approvals or open incidents.");
        return;
      }
      panel.innerHTML = "<ul>" + items.map(function (n) {
        var href = n.kind === "approval_pending" ? "#/autonomous-remediation"
          : n.kind === "incident_open" ? "#/incident-response" : "#/live-activity";
        return '<li><a href="' + href + '">' + ui.pill(n.kind) + " " + ui.esc(n.label) + "</a></li>";
      }).join("") + "</ul>";
    }).catch(function (err) { panel.innerHTML = ui.loadError(err.message); });
  }

  /* Task 5: profile dropdown (org, plan, sign out). Never mixes the
     open-data and signed-in states: one branch or the other. */
  function openProfile(anchor) {
    if (!api.hasSession()) {
      ui.openTopDrop(anchor, "Profile",
        "<p><strong>Demo Org - Open Data.</strong> Global data only; tenant panels need a session.</p>" +
        "<p>Use the top-bar Sign in button (or Create account) to load your organization.</p>");
      return;
    }
    var panel = ui.openTopDrop(anchor, "Profile", ui.loading("Loading profile"));
    if (!panel) { return; }
    api.getAll([
      { key: "me", path: "/api/enterprise/me" },
      { key: "sub", path: "/api/platform/billing/subscription" },
    ]).then(function (res) {
      var me = res.ok.me || {};
      var tenants = (me.tenants || []);
      var cur = tenants.filter(function (t) { return t.tenant_id === api.session().tenant; })[0] || {};
      var sub = res.ok.sub || {};
      var planName = (sub.plan && sub.plan.name) || sub.plan_id || "--";
      panel.innerHTML = "<dl class=\"kv\">" +
        "<dt>user</dt><dd class=\"mono\">" + ui.esc(me.email || "--") + "</dd>" +
        "<dt>org</dt><dd>" + ui.esc(cur.name || cur.tenant_id || "--") +
        (cur.role ? " · " + ui.esc(cur.role) : "") + "</dd>" +
        "<dt>plan</dt><dd><strong>" + ui.esc(planName) + "</strong></dd></dl>" +
        '<div class="btnrow"><a class="btn sm" href="#/onboarding">Onboarding</a> ' +
        '<a class="btn sm" href="#/plans">Plans</a> ' +
        '<button class="btn sm danger" type="button" id="prof-signout">Sign out</button></div>';
      document.getElementById("prof-signout").addEventListener("click", function () {
        if (window.confirm("Sign out and clear this tab's secrets?")) {
          api.logout().then(function () { ui.dropMeCache(); render(); },
            function () { ui.dropMeCache(); render(); });
        }
      });
    }).catch(function (err) { panel.innerHTML = ui.loadError(err.message); });
  }

  window.KryomConsole = {
    render: render,
    rerender: render,
    registerTimer: registerTimer,
    currentId: currentId,
  };

  function updateAuthLabel() {
    var btn = document.getElementById("top-auth");
    if (btn) { btn.textContent = api.session().token ? "Sign out" : "Sign in"; }
  }

  function boot() {
    wireTopbar();
    updateAuthLabel();
    var s = api.session();
    if (s.token) {
      /* Resolve role BEFORE first render so clients never flash the
         admin sidebar; unknown roles render the restricted view. */
      api.ensureRole().then(function () {
        if (!api.session().tenant) { return api.ensureTenant(); }
        return api.session().tenant;
      }).then(render, render);
    }
    else { render(); }
  }

  window.addEventListener("hashchange", render);
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
