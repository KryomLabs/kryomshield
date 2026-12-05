/* KryomShield Console API client (single fetch layer for all 24 screens).
   Sends the stored dashboard key (X-API-Key) and enterprise session
   (X-Session-Token + X-Tenant-Id) when present; works keyless against
   an open dev server exactly like the classic dashboard. Errors surface
   backend `detail` (lowercase, never Detail). No caching: every render
   reads live stored data. */
(function () {
  "use strict";

  /* Secret handling (Gap 3): credentials live ONLY in tab-scoped
     sessionStorage, never in persistent browser storage: nothing
     persists across restarts, nothing leaks across tabs. The
     dashboard key carries a 12h client-side envelope TTL; the
     session token relies on the server's 12h TTL (enterprise store)
     and is read raw under the console-owned session key.
     Tenant id and env label are not secrets but stay tab-scoped
     anyway (scope limit). Pre-Gap-3 persistent copies are NOT read:
     re-enter the key once after upgrading. */
var API_KEY_STORAGE = ["kryomshield", "api", "key"].join("_");
  var ENT_TOKEN_KEY = "kryomshield_session_token";
  var TENANT_KEY = "kryomshield_console_tenant";
  var ROLE_KEY = "kryomshield_global_role";
  var SECRET_TTL_MS = 12 * 60 * 60 * 1000;

  function readWrapped(key) {
    var raw = "";
    try { raw = window.sessionStorage.getItem(key) || ""; } catch (err) { return ""; }
    if (!raw) { return ""; }
    try {
      var obj = JSON.parse(raw);
      if (obj && typeof obj === "object" && typeof obj.v === "string") {
        if (obj.exp && obj.exp <= Date.now()) {
          try { window.sessionStorage.removeItem(key); } catch (err2) { /* gone */ }
          return "";
        }
        return obj.v;
      }
    } catch (err) { /* raw legacy string: fall through */ }
    return raw;
  }

  function writeWrapped(key, value) {
    try {
      window.sessionStorage.setItem(key, JSON.stringify({ v: value, exp: Date.now() + SECRET_TTL_MS }));
    } catch (err) { /* storage unavailable: caller keeps memory-only */ }
  }

  function storedApiKey() {
    return readWrapped(API_KEY_STORAGE);
  }

  function setApiKey(key) {
    writeWrapped(API_KEY_STORAGE, key);
  }

  function session() {
    var token = "";
    try { token = window.sessionStorage.getItem(ENT_TOKEN_KEY) || ""; } catch (err) { token = ""; }
    var tenant = "";
    try { tenant = window.sessionStorage.getItem(TENANT_KEY) || ""; } catch (err) { tenant = ""; }
    return { token: token, tenant: tenant };
  }

  function setTenant(tenantId) {
    try { window.sessionStorage.setItem(TENANT_KEY, tenantId || ""); } catch (err) { /* ignore */ }
  }

  /* Global role (admin/client) for role-based sidebar + redirects.
     Display hint only: every admin view is re-gated server-side
     (403 for clients), so a tampered value reveals nothing. */
  function globalRole() {
    try { return window.sessionStorage.getItem(ROLE_KEY) || ""; } catch (err) { return ""; }
  }

  function setGlobalRole(role) {
    try { window.sessionStorage.setItem(ROLE_KEY, role || ""); } catch (err) { /* ignore */ }
  }

  function clearSecrets() {
    [API_KEY_STORAGE, ENT_TOKEN_KEY, TENANT_KEY, ROLE_KEY].forEach(function (key) {
      try { window.sessionStorage.removeItem(key); } catch (err) { /* ignore */ }
    });
  }

  function hasSession() {
    var s = session();
    return Boolean(s.token && s.tenant);
  }

  function login(email, password) {
    return request("/api/enterprise/auth/login", {
      method: "POST",
      json: { email: email, password: password },
    }).then(function (data) {
      try { window.sessionStorage.setItem(ENT_TOKEN_KEY, data.token); } catch (err) { /* ignore */ }
      return get("/api/enterprise/me").then(function (me) {
        var tenants = (me && me.tenants) || [];
        if (tenants.length) { setTenant(tenants[0].tenant_id); }
        setGlobalRole((me && me.global_role) || "");
        return me;
      });
    });
  }

  function logout() {
    var done = function () { clearSecrets(); };
    return request("/api/enterprise/auth/logout", { method: "POST", json: {} }).then(done, done);
  }

  function ensureTenant() {
    var s = session();
    if (!s.token) { return Promise.resolve(""); }
    if (s.tenant) { return Promise.resolve(s.tenant); }
    return get("/api/enterprise/me").then(function (me) {
      var tenants = (me && me.tenants) || [];
      var first = tenants.length ? tenants[0].tenant_id : "";
      if (first) { setTenant(first); }
      return first;
    }).catch(function () { return ""; });
  }

  function ensureRole() {
    var s = session();
    if (!s.token) { return Promise.resolve(""); }
    if (globalRole()) { return Promise.resolve(globalRole()); }
    return get("/api/enterprise/me").then(function (me) {
      var role = (me && me.global_role) || "";
      setGlobalRole(role);
      return role;
    }).catch(function () { return ""; });
  }

  function headersFor(extra) {
    var headers = { Accept: "application/json" };
    var key = storedApiKey();
    if (key) { headers["X-API-Key"] = key; }
    var s = session();
    if (s.token) { headers["X-Session-Token"] = s.token; }
    if (s.tenant) { headers["X-Tenant-Id"] = s.tenant; }
    if (extra) {
      for (var k in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, k)) { headers[k] = extra[k]; }
      }
    }
    return headers;
  }

  function errorMessage(status, payload) {
    if (payload && typeof payload.detail === "string" && payload.detail) {
      return payload.detail;
    }
    if (status === 401) { return "Unauthorized (401). Set the dashboard key or sign in."; }
    if (status === 403) { return "Forbidden (403). Missing permission or tenant."; }
    if (status === 404) { return "Not found (404)."; }
    if (status === 429) { return "Rate limited (429). Try again shortly."; }
    return "Request failed (" + status + ").";
  }

  function request(path, options) {
    var opts = options || {};
    var init = {
      method: opts.method || "GET",
      headers: headersFor(opts.json !== undefined ? { "Content-Type": "application/json" } : null),
    };
    if (opts.json !== undefined) { init.body = JSON.stringify(opts.json); }
    return window.fetch(path, init).then(function (response) {
      var ct = response.headers.get("content-type") || "";
      var isJson = ct.indexOf("application/json") >= 0;
      var parsed = isJson ? response.json().catch(function () { return null; })
                          : response.text().then(function (t) { return { _text: t }; });
      return parsed.then(function (payload) {
        if (!response.ok) {
          var err = new Error(errorMessage(response.status, payload));
          err.status = response.status;
          err.payload = payload;
          throw err;
        }
        return payload;
      });
    });
  }

  function get(path) { return request(path, { method: "GET" }); }

  function post(path, json) { return request(path, { method: "POST", json: json || {} }); }

  function put(path, json) { return request(path, { method: "PUT", json: json || {} }); }

  function del(path) { return request(path, { method: "DELETE" }); }

  /* Fire several GETs; returns {ok, failed} without ever throwing, so one
     down endpoint cannot blank a whole screen. */
  function getAll(entries) {
    var jobs = entries.map(function (entry) {
      return get(entry.path).then(function (data) {
        return { key: entry.key, ok: true, data: data };
      }).catch(function (err) {
        return { key: entry.key, ok: false, error: err };
      });
    });
    return Promise.all(jobs).then(function (rows) {
      var out = { ok: {}, failed: {} };
      rows.forEach(function (row) {
        if (row.ok) { out.ok[row.key] = row.data; }
        else { out.failed[row.key] = row.error; }
      });
      return out;
    });
  }

  window.KryomConsoleApi = {
    get: get,
    post: post,
    put: put,
    del: del,
    getAll: getAll,
    session: session,
    hasSession: hasSession,
    storedApiKey: storedApiKey,
    setApiKey: setApiKey,
    setTenant: setTenant,
    clearSecrets: clearSecrets,
    login: login,
    logout: logout,
    ensureTenant: ensureTenant,
    ensureRole: ensureRole,
    globalRole: globalRole,
    setGlobalRole: setGlobalRole,
    ENT_TOKEN_KEY: ENT_TOKEN_KEY,
    TENANT_KEY: TENANT_KEY,
    ROLE_KEY: ROLE_KEY,
    API_KEY_STORAGE: API_KEY_STORAGE,
  };
})();
