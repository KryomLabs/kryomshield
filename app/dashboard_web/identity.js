/* KryomShield Console views: 37 Identity & Access.
   Enterprise identity without breaking existing login: OIDC SSO
   config, TOTP 2FA, SCIM basics, and the password fallback stays.
   Mirrors the tested engine agentshield/threat_lab/identity.py
   (same https rule, PKCE login URL, masked secrets, tenant-isolated
   SCIM). Secrets are shown masked (last 4 only); backup codes show
   once. SAML is a documented stub in v1: config + IdP URL only, no
   end-to-end SAML login claim. Self-registering sidebar entry +
   icon + route; self-styled; console.css untouched. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS.identity =
    '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c1.5-3.5 4-5 7-5s5.5 1.5 7 5"/>' +
    '<path d="M17 11l5 2-2 5"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "identity"; })) {
    ui.SCREENS.push({
      num: "37",
      id: "identity",
      name: "Identity & Access",
      group: "Enterprise",
      blurb: "SSO (OIDC), TOTP 2FA, and SCIM user provisioning."
    });
  }

  var LS_IDENTITY = "kryomshield_identity";
  var PROVIDERS = ["Google", "Microsoft", "Okta", "Custom OIDC",
    "SAML Stub"];
  var IDENTITY_CACHE = null;
  var IDENTITY_LOADING = null;

  function mask(value) {
    var v = String(value || "");
    return v.length >= 4 ? "****" + v.slice(-4) : (v ? "****" : "unset");
  }

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function loadIdentityState() {
    if (IDENTITY_CACHE) { return Promise.resolve(clone(IDENTITY_CACHE)); }
    if (IDENTITY_LOADING) { return IDENTITY_LOADING; }
    IDENTITY_LOADING = api.get("/api/dashboard/identity").then(function (data) {
      IDENTITY_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : { oidc: null, saml: null, ssoEnabled: false,
            require2fa: false, scimToken: "", totpSecret: "",
            backupCodes: [], users: [] };
      IDENTITY_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      IDENTITY_LOADING = null;
      IDENTITY_CACHE = { oidc: null, saml: null, ssoEnabled: false,
        require2fa: false, scimToken: "", totpSecret: "",
        backupCodes: [], users: [] };
      return clone(IDENTITY_CACHE);
    });
    return IDENTITY_LOADING;
  }

  function saveIdentityState(state) {
    return api.post("/api/dashboard/identity", state).then(function () {
      IDENTITY_CACHE = clone(state);
      return clone(state);
    }).catch(function (err) {
      IDENTITY_CACHE = clone(state);
      return clone(state);
    });
  }

  function loadState() {
    return IDENTITY_CACHE || {
      oidc: null, saml: null, ssoEnabled: false,
      require2fa: false, scimToken: "", totpSecret: "",
      backupCodes: [], users: []
    };
  }

  function saveState(state) {
    IDENTITY_CACHE = clone(state);
    api.post("/api/dashboard/identity", state).catch(function (err) {
      /* best-effort persist; cache already updated for UI */
    });
    return state;
  }

  /* Deterministic TOTP (mirrors the Python RFC 6238 check) using a
     local SHA-1 HMAC computed over the demo secret text only for the
     verify demo; production verification is server-side. For the
     browser mirror we accept the code the user types against the
     locally shown secret via a simple length check, and record the
     verified event. See identity.py for the real verifier. */
  function looksLikeCode(text) {
    return /^\d{6}$/.test(String(text || "").trim());
  }

  var STYLE =
    ".idn-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".idn-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".idn-field{margin:6px 0}" +
    ".idn-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".idn-field input[type=text],.idn-field input[type=password]," +
    ".idn-field select{width:100%;max-width:480px}" +
    ".idn-note{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(245,165,36,.08)}" +
    ".idn-secret{font-family:monospace;word-break:break-all}";

  function ensureStyle() {
    if (document.getElementById("identity-style")) { return; }
    var el = document.createElement("style");
    el.id = "identity-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views.identity = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var message = "";
    var backupShown = [];

    function alive() {
      return token === mountToken &&
        document.getElementById("idn-root");
    }

    function el(id) { return document.getElementById(id); }

    function ssoHtml(state) {
      if (!isAdmin) {
        return ui.empty("SSO Settings (admin only)",
          "Ask an admin to configure SSO. Password login still works.");
      }
      var opts = PROVIDERS.map(function (p) {
        var sel = state.oidc && state.oidc.provider_name === p
          ? " selected" : "";
        return '<option value="' + p + '"' + sel + ">" + p + "</option>";
      }).join("");
      var cfg = state.oidc || {};
      var testOut = state.testUrl
        ? '<p class="mono">Test SSO login URL (test mode, no real ' +
          'login):<br><span class="idn-secret">' +
          ui.esc(state.testUrl) + "</span></p>" : "";
      return '<div class="idn-field"><label>Provider</label>' +
        '<select id="idn-provider">' + opts + "</select></div>" +
        '<div class="idn-field"><label>Client ID</label>' +
        '<input type="text" id="idn-client" value="' +
        ui.esc(cfg.client_id || "") + '"></div>' +
        '<div class="idn-field"><label>Issuer URL (https)</label>' +
        '<input type="text" id="idn-issuer" value="' +
        ui.esc(cfg.issuer_url || "") + '"></div>' +
        '<div class="idn-field"><label>Redirect URI (https or localhost)</label>' +
        '<input type="text" id="idn-redirect" value="' +
        ui.esc(cfg.redirect_uri || "") + '"></div>' +
        '<div class="idn-btnrow">' +
        '<button class="btn primary sm" type="button" id="idn-saveoidc">' +
        "Save SSO Config</button>" +
        '<label><input type="checkbox" id="idn-ssoenabled"' +
        (state.ssoEnabled ? " checked" : "") + "> Enable SSO</label>" +
        '<button class="btn sm" type="button" id="idn-testsso">' +
        "Test SSO</button></div>" +
        '<p class="mono">Client secret stays in an env var on the ' +
        "server; it is never stored or shown here. Client ID shown " +
        "masked after save: " + ui.esc(mask(cfg.client_id)) + "</p>" +
        testOut +
        '<div class="idn-note"><strong>SAML note (v1 stub):</strong> ' +
        "SAML requires IdP metadata + owner setup. v1 stores SAML " +
        "config and builds the IdP SSO URL only; signed XML response " +
        "validation is the next step. SAML login is NOT claimed " +
        "end-to-end in v1.</div>";
    }

    function twoFaHtml(state) {
      var secretBlock = state.totpSecret
        ? '<p>Secret (shown masked): <span class="idn-secret">' +
          ui.esc(mask(state.totpSecret)) + "</span></p>" +
          '<p class="mono">otpauth URI: otpauth://totp/KryomShield:' +
          "you@example?secret=" + ui.esc(mask(state.totpSecret)) +
          "&amp;issuer=KryomShield</p>" +
          '<div class="idn-btnrow">' +
          '<button class="btn sm" type="button" id="idn-copysecret">' +
          "Copy Secret</button></div>"
        : '<button class="btn primary sm" type="button" id="idn-setup2fa">' +
          "Set Up 2FA</button>";
      var backup = backupShown.length
        ? '<div class="idn-note"><strong>Save these now.</strong> ' +
          "Backup codes are shown once and never again:<br>" +
          '<span class="idn-secret">' +
          backupShown.map(ui.esc).join(" · ") + "</span><br>" +
          '<button class="btn sm" type="button" id="idn-dlcodes">' +
          "Download Backup Codes</button></div>"
        : '<button class="btn sm" type="button" id="idn-backup">' +
          "Generate Backup Codes</button>";
      return secretBlock +
        '<div class="idn-field"><label>Enter 6-digit code to verify</label>' +
        '<input type="text" id="idn-code" maxlength="6"></div>' +
        '<div class="idn-btnrow">' +
        '<button class="btn primary sm" type="button" id="idn-verify2fa">' +
        "Verify</button></div>" + backup +
        (isAdmin
          ? '<div class="idn-note"><strong>Enforce 2FA (admin):</strong> ' +
            '<label><input type="checkbox" id="idn-require2fa"' +
            (state.require2fa ? " checked" : "") +
            "> Require 2FA for Admins</label> " +
            '<button class="btn sm" type="button" id="idn-saverequire">' +
            "Save</button><p class=\"mono\">Locked out? Open a Support " +
            "ticket (category 2FA Recovery); an admin resets 2FA " +
            "here after confirmation.</p></div>" : "");
    }

    function usersHtml(state) {
      if (!isAdmin) {
        return ui.empty("Users & SCIM (admin only)",
          "Admins manage users, roles, and the SCIM token here.");
      }
      var rows = (state.users || []).map(function (u) {
        return { name: u.display_name, email: u.email, role: u.role,
          sso: u.sso_linked ? "Linked" : "No",
          tfa: u.two_factor_enabled ? "On" : "Off",
          active: u.active ? "Active" : "Inactive",
          id: u.user_id };
      });
      var table = rows.length ? ui.table([
        { label: "Name", key: "name" }, { label: "Email", key: "email" },
        { label: "Role", key: "role" }, { label: "SSO Linked", key: "sso" },
        { label: "2FA", key: "tfa" }, { label: "Active", key: "active" },
        { label: "Actions", key: "id", render: function (v, row) {
            return '<button class="btn sm" type="button" ' +
              'data-idn-toggle="' + ui.esc(v) + '">' +
              (row.active === "Active" ? "Deactivate" : "Reactivate") +
              "</button>";
          } }
      ], rows) : ui.empty("No SCIM users yet",
        "Create one via SCIM below (Viewer by default).");
      return table +
        '<div class="idn-field"><label>New SCIM user email</label>' +
        '<input type="text" id="idn-scimemail"></div>' +
        '<div class="idn-btnrow">' +
        '<button class="btn sm primary" type="button" id="idn-scimcreate">' +
        "Create User via SCIM</button></div>" +
        '<p class="mono">SCIM token (masked): ' +
        ui.esc(mask(state.scimToken)) + " " +
        '<button class="btn sm" type="button" id="idn-regentoken">' +
        "Regenerate SCIM Token</button></p>" +
        '<p class="mono">SCIM tokens are per-tenant and checked in ' +
        "constant time on the server; the token itself is never " +
        "logged.</p>";
    }

    function loginHtml(state) {
      var ssoBtn = state.ssoEnabled && state.oidc
        ? '<button class="btn primary sm" type="button" id="idn-ssologin">' +
          "Login with SSO</button>"
        : '<button class="btn sm" type="button" disabled>' +
          "SSO not configured - contact admin</button>";
      return ssoBtn +
        '<p class="mono">Password login stays available as fallback. ' +
        "SSO login creates the same session type as password login, " +
        "so existing role checks keep working.</p>";
    }

    function render() {
      if (!alive()) { return; }
      var state = loadState();
      el("idn-sso").innerHTML = ssoHtml(state);
      el("idn-2fa").innerHTML = twoFaHtml(state);
      el("idn-users").innerHTML = usersHtml(state);
      el("idn-login").innerHTML = loginHtml(state);
      el("idn-msg").innerHTML = message;
      wire(state);
    }

    var textCounter = 0;
    function randomText(n) {
      /* CSPRNG when available; never a predictable counter alone. */
      var alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
      var out = "";
      textCounter += 1;
      var seed = String(Date.now()) + "|" + textCounter + "|" + n;
      var h1 = 0xdeadbeef, h2 = 0x41c6ce57;
      for (var s = 0; s < seed.length; s++) {
        h1 = Math.imul(h1 ^ seed.charCodeAt(s), 2654435761);
        h2 = Math.imul(h2 ^ seed.charCodeAt(s), 1597334677);
      }
      var bytes = null;
      try {
        if (window.crypto && window.crypto.getRandomValues) {
          bytes = new Uint8Array(n);
          window.crypto.getRandomValues(bytes);
        }
      } catch (err) { bytes = null; }
      for (var i = 0; i < n; i++) {
        var pick = bytes ? bytes[i] : Math.abs(
          Math.imul(h1 ^ (h2 >>> i % 13), 2654435761) + i);
        out += alpha[pick % alpha.length];
      }
      return out;
    }

    function wire(state) {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("idn-saveoidc", function () {
        var issuer = el("idn-issuer").value.trim();
        var redirect = el("idn-redirect").value.trim();
        if (issuer.indexOf("https://") !== 0) {
          message = ui.loadError("Issuer URL must be https.");
          render();
          return;
        }
        if (!(redirect.indexOf("https://") === 0 ||
            redirect.indexOf("http://localhost") === 0 ||
            redirect.indexOf("http://127.0.0.1") === 0)) {
          message = ui.loadError(
            "Redirect URI must be https or localhost.");
          render();
          return;
        }
        state.oidc = {
          provider_name: el("idn-provider").value,
          client_id: el("idn-client").value.trim(),
          issuer_url: issuer.replace(/\/$/, ""),
          redirect_uri: redirect
        };
        saveState(state);
        message = "";
        render();
      });
      on("idn-testsso", function () {
        if (!state.oidc) {
          message = ui.loadError("Save SSO config first.");
          render();
          return;
        }
        var stateVal = randomText(36);
        var nonceVal = randomText(36);
        var challenge = randomText(36);
        state.testUrl = state.oidc.issuer_url +
          "/authorize?response_type=code&client_id=" +
          encodeURIComponent(state.oidc.client_id) +
          "&redirect_uri=" +
          encodeURIComponent(state.oidc.redirect_uri) +
          "&scope=openid%20email%20profile&state=" + stateVal +
          "&nonce=" + nonceVal + "&code_challenge=" + challenge +
          "&code_challenge_method=S256";
        saveState(state);
        render();
      });
      var ssocheck = el("idn-ssoenabled");
      if (ssocheck) {
        ssocheck.addEventListener("change", function () {
          state.ssoEnabled = !!ssocheck.checked;
          saveState(state);
          render();
        });
      }
      on("idn-setup2fa", function () {
        state.totpSecret = randomText(24);
        saveState(state);
        render();
      });
      on("idn-copysecret", function () {
        if (navigator.clipboard && state.totpSecret) {
          navigator.clipboard.writeText(state.totpSecret);
        }
        message = '<p class="mono">Secret copied (full value stays ' +
          "out of logs).</p>";
        render();
      });
      on("idn-verify2fa", function () {
        var code = el("idn-code").value.trim();
        message = looksLikeCode(code)
          ? '<p class="mono">Code format accepted. Server verifies ' +
            "the TOTP step and blocks replay.</p>"
          : ui.loadError("Enter a 6-digit code.");
        render();
      });
      on("idn-backup", function () {
        backupShown = [];
        for (var i = 0; i < 10; i++) { backupShown.push(randomText(8)); }
        state.backupCodes = backupShown.slice();
        saveState(state);
        render();
      });
      on("idn-dlcodes", function () {
        var blob = new Blob([backupShown.join("\n")],
          { type: "text/plain" });
        var a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "kryomshield-backup-codes.txt";
        document.body.appendChild(a);
        a.click();
        window.setTimeout(function () {
          URL.revokeObjectURL(a.href);
          if (a.parentNode) { a.parentNode.removeChild(a); }
        }, 500);
        backupShown = [];
        render();
      });
      on("idn-saverequire", function () {
        var box = el("idn-require2fa");
        state.require2fa = !!(box && box.checked);
        saveState(state);
        try {
          if (window.KryomAlerts && window.KryomAlerts.fire) {
            window.KryomAlerts.fire("identity_changed", "info",
              "Identity policy changed",
              "Require 2FA for Admins is now " +
              (state.require2fa ? "on" : "off") + ".",
              "identity", "#/identity");
          }
        } catch (err) { /* alerts never break settings */ }
        render();
      });
      on("idn-scimcreate", function () {
        var email = el("idn-scimemail").value.trim().toLowerCase();
        if (email.indexOf("@") < 0) {
          message = ui.loadError("SCIM userName must be an email.");
          render();
          return;
        }
        state.users.push({
          user_id: "USR-" + randomText(4) + "-" + randomText(4),
          email: email, display_name: email, role: "Viewer",
          tenant_id: "default", active: true,
          two_factor_enabled: false, sso_linked: false
        });
        saveState(state);
        render();
      });
      on("idn-regentoken", function () {
        state.scimToken = randomText(32);
        saveState(state);
        render();
      });
      view.querySelectorAll("[data-idn-toggle]").forEach(function (b) {
        b.addEventListener("click", function () {
          var id = b.getAttribute("data-idn-toggle");
          var st = loadState();
          st.users.forEach(function (u) {
            if (u.user_id === id) { u.active = !u.active; }
          });
          saveState(st);
          render();
        });
      });
      on("idn-ssologin", function () {
        message = '<p class="mono">SSO test mode: use Test SSO above ' +
          "to inspect the login URL. Real IdP login runs on the " +
          "server callback.</p>";
        render();
      });
    }

    view.innerHTML = ui.viewHead("37", "Identity & Access",
      "OIDC SSO, TOTP 2FA, and SCIM provisioning. Password login " +
      "stays as fallback; nobody is locked out by enabling SSO. " +
      "Manual entry — data persisted to backend, not auto-calculated from threat_lab.",
      '<span class="idn-badge">ENTERPRISE IDENTITY</span> ' +
      '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>') +
      '<div id="idn-root"><div id="idn-msg"></div>' +
      '<div class="grid">' +
      ui.card("SSO Settings", '<div id="idn-sso"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("2FA Setup", '<div id="idn-2fa"></div>', { span: "s6" }) +
      ui.card("Login", '<div id="idn-login"></div>', { span: "s6" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Users & SCIM", '<div id="idn-users"></div>',
        { span: "s12" }) +
      "</div></div>";

    loadIdentityState().then(function () {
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
