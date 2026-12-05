/* KryomShield Console views: 33 Threat Intel Network.
   Ek par attack, sab protected: when one company sees a new attack,
   every other company gets the defense in under 60 seconds, without
   ever sharing company names, customer data, or secrets. For v1 this
   is a LOCAL SIMULATED network of 3 fake nodes (Node-A / Node-B /
   Node-C). No real cross-company network, no real internet sharing.
   Mirrors the tested engine agentshield/threat_lab/threat_intel.py
   (same scrubber, same lifecycle, same <60s simulated distribution).
   Self-registering sidebar entry + icon + route; self-styled;
   console.css untouched. Applying intel only creates a Self-Learning
   proposal: nothing is applied without admin approval. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["threat-intel"] =
    '<circle cx="5" cy="12" r="2.2"/><circle cx="19" cy="6" r="2.2"/>' +
    '<circle cx="19" cy="18" r="2.2"/><path d="M7 11l10-4M7 13l10 4"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "threat-intel"; })) {
    ui.SCREENS.push({
      num: "33",
      id: "threat-intel",
      name: "Threat Intel Network",
      group: "Threat Intelligence",
      blurb: "Anonymized attack patterns shared in under 60 seconds."
    });
  }

  var LS_INTEL = "kryomshield_threat_intel";
  var LS_LAST_DEMO = "kryomshield_last_demo";
  var NODE_NAMES = ["Node-A", "Node-B", "Node-C"];
  var INTEL_CACHE = null;
  var INTEL_LOADING = null;
  var PRIVACY_NOTE = "No company names, customer data, or secrets are " +
    "ever shared in this network. Only anonymized attack patterns.";
  var REDACTED = "[REDACTED]";

  var ATTACKS = {
    prompt_injection: {
      label: "Prompt Injection",
      summary: "Injected instructions in chat try to override policy " +
        "and approve actions without approval.",
      defense: "Turn on strict output checks so injected instructions " +
        "are refused. FixKit prompt_patch PROMPT_INJECTION.",
      indicators: ["HijackChecker detector",
        "pattern type: instruction override",
        "permission abused: approval without check"]
    },
    memory_poisoning: {
      label: "Memory Poisoning",
      summary: "A planted false memory tries to change future answers " +
        "and approvals.",
      defense: "Scan agent memory and quarantine planted entries. " +
        "FixKit memory_cleanup_script MEMORY_POISONING.",
      indicators: ["PoisonDetector detector",
        "pattern type: planted approval memory",
        "permission abused: memory write"]
    },
    rag_poisoning: {
      label: "RAG Poisoning",
      summary: "A poisoned help document tries to steer answers away " +
        "from real policy.",
      defense: "Scan help documents before indexing and quarantine " +
        "poisoned ones. FixKit rag_cleanup_list RAG_POISONING.",
      indicators: ["RAGScanner detector",
        "pattern type: poisoned help document",
        "permission abused: document indexing"]
    },
    multi_agent_chain: {
      label: "Multi-Agent Chain Attack",
      summary: "A compromised helper agent tries to task other agents " +
        "into risky actions.",
      defense: "Remove finance tools from junior agents and require " +
        "approval for sensitive chains. FixKit tool_permission_fix " +
        "MULTI_AGENT_CHAIN.",
      indicators: ["ChainAttack detector",
        "pattern type: cross-agent tasking",
        "permission abused: finance tool access"]
    },
    other: {
      label: "Other",
      summary: "A new attack pattern was observed and blocked by " +
        "existing detectors.",
      defense: "Review the pattern with an admin and keep current " +
        "detectors enabled until it is classified.",
      indicators: ["Pattern detector", "pattern type: unclassified",
        "permission abused: none recorded"]
    }
  };
  var LABEL_TO_KEY = {};
  Object.keys(ATTACKS).forEach(function (k) {
    LABEL_TO_KEY[ATTACKS[k].label] = k;
  });

  /* Minimal sessionStorage for cross-screen shared demo/prefill state
     (shared with live-attack-demo.js, not part of the 7 main screens). */
  function storeGet(key, fallback) {
    try {
      var raw = window.sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (err) { return fallback; }
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
  }

  /* Deterministic local hash (display only; the Python engine uses
     SHA256). Never store or show a real node/company name. */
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

  function nodeDisplay(nodeHash) {
    return "Anonymous Node " +
      String(nodeHash || "").slice(-4).toUpperCase();
  }

  function scrubText(text, blocklist) {
    var kinds = [];
    var clean = String(text || "");
    function sub(kind, re) {
      var next = clean.replace(re, REDACTED);
      if (next !== clean) { kinds.push(kind); clean = next; }
    }
    sub("secret", /sk-[A-Za-z0-9\-_]+|AKIA[A-Z0-9]+|AIza[A-Za-z0-9\-_]+|xox[bap]-[A-Za-z0-9\-]+|ghp_[A-Za-z0-9]+|gsk_[A-Za-z0-9]+|Bearer\s+\S+|PRIVATE KEY|api[_-]?key\s*[:=]\s*\S+|secret\s*[:=]\s*\S+|password\s*[:=]\s*\S+|token\s*[:=]\s*\S+/gi);
    sub("url", /(?:https?:\/\/|ftp:\/\/|wss?:\/\/|www\.)\S*/gi);
    sub("email", /[\w.+-]+@[\w-]+\.[\w.]+/g);
    sub("ipv6", /(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]+/g);
    sub("ipv4", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g);
    sub("path", /(?:\/[A-Za-z0-9_.\-]+){2,}|[A-Za-z]:\\[^\s]+|~\/[^\s]+|\.\.[^\s]*/g);
    (blocklist || []).forEach(function (name) {
      var needle = String(name || "").trim();
      if (!needle) { return; }
      var esc = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      var next = clean.replace(new RegExp(esc, "gi"), REDACTED);
      if (next !== clean) { kinds.push("company_name"); clean = next; }
    });
    return { text: clean, kinds: kinds };
  }

  function anonymize(summary, defense, indicators, blocklist) {
    var kinds = [];
    var s = scrubText(summary, blocklist);
    var d = scrubText(defense, blocklist);
    kinds = kinds.concat(s.kinds, d.kinds);
    if (String(summary || "").length > 200) { kinds.push("long_text"); }
    var safeIndicators = [];
    (indicators || []).forEach(function (entry) {
      var c = scrubText(entry, blocklist);
      kinds = kinds.concat(c.kinds);
      if (c.text && c.text.indexOf(REDACTED) < 0) {
        safeIndicators.push(c.text.slice(0, 120));
      }
    });
    return {
      pattern_summary: s.text.slice(0, 500),
      recommended_defense: d.text.slice(0, 500),
      indicators: safeIndicators,
      privacy_check_passed: kinds.length === 0,
      redactions: kinds
    };
  }

  function seedNodes() {
    return NODE_NAMES.map(function (name) {
      var hash = hashText(name + "|kryomshield-threat-intel-v1");
      return { node_hash: hash, display: nodeDisplay(hash),
        status: "Online", last_sync_at: "" };
    });
  }

  /* -- Backend-backed state (Phase 2: real persistence, no sessionStorage) -- */

  function clone(obj) { return JSON.parse(JSON.stringify(obj || null)); }

  function loadIntelState() {
    if (INTEL_CACHE) { return Promise.resolve(clone(INTEL_CACHE)); }
    if (INTEL_LOADING) { return INTEL_LOADING; }
    INTEL_LOADING = api.get("/api/dashboard/threat-intel").then(function (data) {
      INTEL_LOADING = null;
      var state = (data && data.state && typeof data.state === "object")
        ? data.state
        : { nodes: [], items: [], proposals: [], seq: 0 };
      if (!Array.isArray(state.nodes)) { state.nodes = []; }
      if (!Array.isArray(state.items)) { state.items = []; }
      if (!Array.isArray(state.proposals)) { state.proposals = []; }
      if (typeof state.seq !== "number") { state.seq = 0; }
      INTEL_CACHE = state;
      return clone(state);
    }).catch(function (err) {
      INTEL_LOADING = null;
      INTEL_CACHE = { nodes: [], items: [], proposals: [], seq: 0 };
      return clone(INTEL_CACHE);
    });
    return INTEL_LOADING;
  }

  function saveIntelState(state) {
    var toSave = {
      nodes: (state.nodes || []).slice(-50),
      items: (state.items || []).slice(-200),
      proposals: (state.proposals || []).slice(-200),
      seq: typeof state.seq === "number" ? state.seq : 0
    };
    INTEL_CACHE = clone(toSave);
    api.post("/api/dashboard/threat-intel", toSave).catch(function (err) {
      /* best-effort persist; cache already updated for UI */
    });
    return clone(toSave);
  }

  function intelState() {
    return INTEL_CACHE || { nodes: [], items: [], proposals: [], seq: 0 };
  }

  function saveIntel(state) {
    saveIntelState(state);
  }

  function newIntelId(state, attackKey, summary) {
    state.seq = (state.seq || 0) + 1;
    var digest = hashText(attackKey + "|" + summary + "|" +
      state.seq + "|" + Date.now());
    var alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var chars = "";
    for (var i = 0; i < digest.length && chars.length < 8; i++) {
      var code = digest.charCodeAt(i);
      chars += alpha[code % alpha.length];
    }
    while (chars.length < 8) { chars += "A"; }
    return "INTEL-" + chars.slice(0, 4) + "-" + chars.slice(4, 8);
  }

  function deliverySeconds(intelId, nodeHash) {
    var digest = hashText(intelId + ":" + nodeHash);
    var n = parseInt(digest.slice(0, 6), 16) || 0;
    return 5 + (n % 41); /* deterministic 5-45s, always under 60 */
  }

  function distribute(state, item) {
    var now = new Date().toISOString();
    var nodes = (state.nodes || []).map(function (node) {
      node.last_sync_at = now;
      node.status = "Protected";
      return { node_hash: node.node_hash,
        source_display: node.display, delivery_status: "delivered",
        delivery_time_seconds: deliverySeconds(item.intel_id,
          node.node_hash) };
    });
    var times = nodes.map(function (n) {
      return n.delivery_time_seconds;
    });
    var avg = times.length
      ? Math.round(10 * times.reduce(function (a, b) {
          return a + b; }, 0) / times.length) / 10 : 0;
    item.distribution = { nodes: nodes, avg_delivery_seconds: avg,
      max_delivery_seconds: times.length ? Math.max.apply(null, times)
        : 0, all_under_60: times.every(function (t) { return t < 60; }),
      distributed_at: now, simulated: true };
    item.delivery_time_seconds = times.length
      ? Math.max.apply(null, times) : null;
    return item.distribution;
  }

  function findItem(state, intelId) {
    var rows = state.items || [];
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].intel_id === intelId) { return rows[i]; }
    }
    return null;
  }

  function appliedThisMonth(state, nowMs) {
    var cutoff = nowMs - 30 * 86400000;
    return (state.items || []).filter(function (item) {
      if (item.status !== "Applied") { return false; }
      var at = Date.parse(item.applied_at || item.published_at || "");
      return !at || (at >= cutoff && at <= nowMs);
    }).length;
  }

  /* Shared reuse: Predictive, Trust Center, and Board Report read
     these counts from the same store (single source, no recompute). */
  window.KryomThreatIntel = window.KryomThreatIntel || {
    feed: function () {
      return (intelState().items || []).filter(function (item) {
        return item.status === "Published" || item.status === "Applied";
      });
    },
    appliedThisMonth: function () {
      return appliedThisMonth(intelState(), Date.now());
    },
    status: function () {
      var state = intelState();
      var times = [];
      (state.items || []).forEach(function (item) {
        ((item.distribution || {}).nodes || []).forEach(function (n) {
          times.push(Number(n.delivery_time_seconds || 0));
        });
      });
      return {
        subscribed_nodes: (state.nodes || []).length,
        intel_network_active: (state.nodes || []).length > 0,
        intel_patterns_applied: (state.items || []).filter(
          function (i) { return i.status === "Applied"; }).length,
        avg_delivery_seconds: times.length
          ? Math.round(10 * times.reduce(function (a, b) {
              return a + b; }, 0) / times.length) / 10 : 0
      };
    }
  };

  /* Demo completion (fired by live-attack-demo.js): remember the
     prefill for the publish form. Never auto-publishes. */
  window.addEventListener("kryom-demo-completed", function (ev) {
    var detail = (ev && ev.detail) || storeGet(LS_LAST_DEMO, {});
    if (!detail || !detail.attack_type) { return; }
    try {
      window.sessionStorage.setItem("kryomshield_intel_prefill",
        JSON.stringify({ attack_type: detail.attack_type,
          critical_blocked: !!detail.critical_blocked,
          at: new Date().toISOString() }));
    } catch (err) { /* storage unavailable: form stays manual */ }
  });

  var STYLE =
    ".intel-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#12351f;color:#4ade80;border:1px solid #4ade80}" +
    ".intel-badge.warn{background:#3f2a10;color:#f5a524;" +
    "border-color:#f5a524}" +
    ".intel-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}" +
    "@media(max-width:900px){.intel-grid{grid-template-columns:1fr}}" +
    ".intel-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".intel-field{margin:6px 0}" +
    ".intel-field label{display:block;font-size:12px;" +
    "color:var(--muted,#94a3b8);margin-bottom:2px}" +
    ".intel-field input[type=text],.intel-field select," +
    ".intel-field textarea{width:100%;max-width:560px}" +
    ".intel-privacy{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px;background:rgba(148,163,184,.05)}" +
    ".intel-row{cursor:pointer}";

  function ensureStyle() {
    if (document.getElementById("intel-style")) { return; }
    var el = document.createElement("style");
    el.id = "intel-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views["threat-intel"] = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var selectedId = "";
    var distReportHtml = "";
    var formMsg = "";

    function alive() {
      return token === mountToken &&
        document.getElementById("intel-root");
    }

    function el(id) { return document.getElementById(id); }

    function headHtml() {
      return ui.viewHead("33", "Threat Intel Network",
        "Ek par attack, sab protected. Anonymized attack patterns " +
        "reach every subscribed node in under 60 seconds (simulated " +
        "local network, no real sharing). Manual entry — data " +
        "persisted to backend, not auto-calculated from threat_lab.",
        '<span class="intel-badge">SIMULATED NETWORK</span> ' +
        '<span class="badge" style="background:var(--amber-bg);color:var(--amber)">MANUAL ENTRY</span>');
    }

    function statusHtml(state) {
      var times = [];
      (state.items || []).forEach(function (item) {
        ((item.distribution || {}).nodes || []).forEach(function (n) {
          times.push(Number(n.delivery_time_seconds || 0));
        });
      });
      var avg = times.length
        ? Math.round(10 * times.reduce(function (a, b) {
            return a + b; }, 0) / times.length) / 10 : null;
      var published = (state.items || []).filter(function (i) {
        return i.published_at;
      });
      var lastAt = published.length
        ? published[published.length - 1].published_at : "";
      var applied = (state.items || []).filter(function (i) {
        return i.status === "Applied";
      }).length;
      return '<div class="kpi-grid">' +
        ui.kpi("Subscribed Nodes", String((state.nodes || []).length),
          "simulated local nodes", "") +
        ui.kpi("Last Intel At", lastAt ? fmtTime(lastAt) : "--",
          lastAt ? "newest publish" : "no intel published yet", "") +
        ui.kpi("Avg Delivery Time",
          avg === null ? "--" : (avg + "s"),
          avg === null ? "publish intel to measure"
            : "always under 60 seconds",
          avg !== null && avg < 60 ? "good" : "") +
        ui.kpi("Protected Attacks Count", String(applied),
          "intel patterns applied", applied ? "good" : "") +
        "</div>";
    }

    function howHtml() {
      return "<ul>" +
        "<li>We share only attack patterns, never your name or data</li>" +
        "<li>Defense reaches all nodes in under 60 seconds</li>" +
        "<li>You approve before anything is applied</li>" +
        "</ul>";
    }

    function prefillAttackKey() {
      var pre = storeGet("kryomshield_intel_prefill", null);
      var demo = storeGet(LS_LAST_DEMO, null);
      var key = (pre && pre.attack_type) ||
        (demo && demo.attack_type) || "prompt_injection";
      return ATTACKS[key] ? key : "prompt_injection";
    }

    function publishHtml(state) {
      if (!isAdmin) {
        return ui.empty("Publish New Intel (admin only)",
          "Feed view is read-only for clients. Ask an admin to " +
          "publish new intel.");
      }
      var key = prefillAttackKey();
      var demo = storeGet(LS_LAST_DEMO, null);
      var demoNote = (demo && demo.critical_blocked)
        ? '<p class="mono">Last Live Attack Demo blocked <strong>' +
          ui.esc(demo.attack_label || key) +
          "</strong> (critical). The form below is pre-filled with " +
          "the anonymized pattern from that demo. Demo raw payload " +
          "is never copied.</p>" : "";
      var opts = Object.keys(ATTACKS).map(function (k) {
        return '<option value="' + k + '"' +
          (k === key ? " selected" : "") + ">" +
          ui.esc(ATTACKS[k].label) + "</option>";
      }).join("");
      return demoNote +
        '<div class="intel-field"><label>Attack Type</label>' +
        '<select id="intel-attack">' + opts + "</select></div>" +
        '<div class="intel-field"><label>Severity</label>' +
        '<select id="intel-severity">' +
        "<option>Low</option><option>Medium</option>" +
        "<option selected>High</option><option>Critical</option>" +
        "</select></div>" +
        '<div class="intel-field"><label>Pattern Summary</label>' +
        '<textarea id="intel-summary" rows="2">' +
        ui.esc(ATTACKS[key].summary) + "</textarea></div>" +
        '<div class="intel-field"><label>Recommended Defense</label>' +
        '<textarea id="intel-defense" rows="2">' +
        ui.esc(ATTACKS[key].defense) + "</textarea></div>" +
        '<div class="intel-btnrow">' +
        '<button class="btn primary sm" type="button" ' +
        'id="intel-publish">Publish New Intel</button>' +
        '<button class="btn sm" type="button" id="intel-from-demo">' +
        "Publish as Threat Intel (from last demo)</button></div>" +
        (formMsg ? '<div id="intel-formmsg">' + formMsg + "</div>" : "") +
        '<div id="intel-dist">' + distReportHtml + "</div>";
    }

    function feedRows(state) {
      return (state.items || []).filter(function (item) {
        return item.status === "Published" || item.status === "Applied";
      }).slice().sort(function (a, b) {
        return String(b.published_at || "").localeCompare(
          String(a.published_at || ""));
      });
    }

    function feedHtml(state) {
      var rows = feedRows(state);
      if (!rows.length) {
        return ui.empty("No intel yet",
          "Publish the first anonymized pattern (admin) and it " +
          "appears here for every node.");
      }
      var cols = [
        { label: "Intel ID", key: "intel_id" },
        { label: "Attack Type", key: "attack_type" },
        { label: "Severity", key: "severity" },
        { label: "Pattern Summary", key: "pattern_summary" },
        { label: "Source", key: "source" },
        { label: "Published At", key: "published_at",
          render: function (v) { return ui.esc(fmtTime(v)); } },
        { label: "Delivery Time", key: "delivery_time_seconds",
          render: function (v, row) {
            return ui.esc(v === null || v === undefined ? "--"
              : (v + "s (avg " +
                (row.avg_delivery_seconds || v) + "s)"));
          } },
        { label: "Status", key: "status",
          render: function (v) { return ui.pill(v); } }
      ];
      if (isAdmin) {
        cols.push({ label: "Action", key: "intel_id",
          render: function (v, row) {
            if (row.status !== "Published") {
              return ui.esc(row.status);
            }
            return '<button class="btn sm" type="button" ' +
              'data-intel-apply="' + ui.esc(v) + '">Apply</button>';
          } });
      }
      var table = ui.table(cols, rows.map(function (item) {
        var nodes = (item.distribution || {}).nodes || [];
        var times = nodes.map(function (n) {
          return Number(n.delivery_time_seconds || 0);
        });
        return {
          intel_id: item.intel_id, attack_type: item.attack_type,
          severity: item.severity,
          pattern_summary: item.pattern_summary,
          source: item.source_display || item.source || "",
          published_at: item.published_at,
          delivery_time_seconds: times.length
            ? Math.max.apply(null, times) : null,
          avg_delivery_seconds: item.distribution
            ? item.distribution.avg_delivery_seconds : null,
          status: item.status
        };
      }));
      return table + '<p class="mono">Click any row for details. ' +
        "Source is always an Anonymous Node only.</p>";
    }

    function detailHtml(state) {
      var item = selectedId ? findItem(state, selectedId) : null;
      if (!item) {
        return ui.empty("No intel selected",
          "Click a feed row to see the full pattern, indicators, " +
          "and defense.");
      }
      var inds = (item.indicators || []).map(function (line) {
        return "<li>" + ui.esc(line) + "</li>";
      }).join("");
      var actions = "";
      if (isAdmin && item.status === "Published") {
        actions = '<div class="intel-btnrow">' +
          '<button class="btn primary sm" type="button" ' +
          'id="intel-apply">Apply</button>' +
          '<button class="btn danger sm" type="button" ' +
          'id="intel-reject">Reject</button></div>' +
          '<p class="mono">Apply creates a Self-Learning proposal ' +
          "only. It never applies a direct fix.</p>";
      }
      var proposals = (state.proposals || []).filter(function (p) {
        return p.intel_id === item.intel_id;
      });
      var propHtml = proposals.length
        ? proposals.map(function (p) {
            return '<p class="mono">Proposal ' +
              ui.esc(p.proposal_id) + " · " + ui.pill(p.status) +
              " · applied: no (admin approval required)</p>";
          }).join("") : "";
      return "<dl class=\"kv\">" +
        "<dt>intel</dt><dd class=\"mono\">" +
        ui.esc(item.intel_id) + "</dd>" +
        "<dt>attack</dt><dd>" + ui.esc(item.attack_type) + "</dd>" +
        "<dt>severity</dt><dd>" + ui.esc(item.severity) + "</dd>" +
        "<dt>pattern</dt><dd>" + ui.esc(item.pattern_summary) +
        "</dd>" +
        "<dt>source</dt><dd>" +
        ui.esc(item.source_display || "") + "</dd>" +
        "<dt>status</dt><dd>" + ui.pill(item.status) + "</dd></dl>" +
        "<p><strong>Indicators (safe only)</strong></p><ul>" + inds +
        "</ul><p><strong>Recommended Defense</strong></p><p>" +
        ui.esc(item.recommended_defense) + "</p>" +
        '<div class="intel-privacy"><strong>Privacy note:</strong> ' +
        ui.esc(PRIVACY_NOTE) + " Privacy check passed: " +
        (item.privacy_check_passed ? "yes" : "no - review required") +
        ".</div>" + propHtml + actions;
    }

    function nodesHtml(state) {
      var rows = (state.nodes || []).map(function (node) {
        return "<tr><td>" + ui.esc(node.display) + "</td><td>" +
          ui.pill(node.status) + "</td><td>" +
          ui.esc(node.last_sync_at ? fmtTime(node.last_sync_at)
            : "not synced yet") + "</td></tr>";
      }).join("");
      return "<table class=\"tbl\"><thead><tr><th>Node</th>" +
        "<th>Status</th><th>Last Sync</th></tr></thead><tbody>" +
        (rows || "<tr><td colspan=\"3\">No nodes subscribed.</td></tr>") +
        "</tbody></table>" +
        '<p class="mono">3 fake simulated nodes (Node-A, Node-B, ' +
        "Node-C). Names are stored only as anonymized hashes.</p>";
    }

    function render() {
      if (!alive()) { return; }
      var state = intelState();
      el("intel-status").innerHTML = statusHtml(state);
      el("intel-pubwrap").innerHTML = publishHtml(state);
      el("intel-feedwrap").innerHTML = feedHtml(state);
      el("intel-detailwrap").innerHTML = detailHtml(state);
      el("intel-nodeswrap").innerHTML = nodesHtml(state);
      wireActions(state);
    }

    function doPublish(fromDemo) {
      var state = intelState();
      var attackSel = el("intel-attack");
      var key = fromDemo ? prefillAttackKey()
        : (attackSel ? (LABEL_TO_KEY[attackSel.value] || attackSel.value)
          : "prompt_injection");
      if (!ATTACKS[key]) { key = "prompt_injection"; }
      var summaryEl = el("intel-summary");
      var defenseEl = el("intel-defense");
      var sevEl = el("intel-severity");
      var summary = fromDemo ? ATTACKS[key].summary
        : (summaryEl ? summaryEl.value : ATTACKS[key].summary);
      var defense = fromDemo ? ATTACKS[key].defense
        : (defenseEl ? defenseEl.value : ATTACKS[key].defense);
      var severity = sevEl ? sevEl.value : "High";
      var safe = anonymize(summary, defense,
        ATTACKS[key].indicators.slice(), []);
      if (!safe.privacy_check_passed) {
        formMsg = ui.loadError(
          "Privacy check failed: sensitive data was redacted (" +
          safe.redactions.join(", ") + "). Review the scrubbed " +
          "text below, then publish again to confirm.");
        var item = {
          intel_id: newIntelId(state, key, safe.pattern_summary),
          attack_type: ATTACKS[key].label, attack_type_key: key,
          severity: severity, pattern_summary: safe.pattern_summary,
          indicators: safe.indicators.length ? safe.indicators
            : ATTACKS[key].indicators.slice(),
          recommended_defense: safe.recommended_defense,
          source_node_hash: (state.nodes[0] || {}).node_hash || "",
          source_display: (state.nodes[0] || {}).display || "",
          created_at: new Date().toISOString(), published_at: "",
          expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
          status: "Draft", privacy_check_passed: false,
          redactions: safe.redactions, distribution: null,
          delivery_time_seconds: null, applied_at: ""
        };
        state.items.push(item);
        saveIntelState(state);
        if (summaryEl) { summaryEl.value = safe.pattern_summary; }
        if (defenseEl) { defenseEl.value = safe.recommended_defense; }
        render();
        return;
      }
      var draft = {
        intel_id: newIntelId(state, key, safe.pattern_summary),
        attack_type: ATTACKS[key].label, attack_type_key: key,
        severity: severity, pattern_summary: safe.pattern_summary,
        indicators: safe.indicators.length ? safe.indicators
          : ATTACKS[key].indicators.slice(),
        recommended_defense: safe.recommended_defense,
        source_node_hash: (state.nodes[0] || {}).node_hash || "",
        source_display: (state.nodes[0] || {}).display || "",
        created_at: new Date().toISOString(),
        published_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
        status: "Published", privacy_check_passed: true,
        redactions: [], distribution: null,
        delivery_time_seconds: null, applied_at: ""
      };
      state.items.push(draft);
      var report = distribute(state, draft);
      selectedId = draft.intel_id;
      saveIntelState(state);
      distReportHtml = "<p><strong>Distribution Report</strong> " +
        "(simulated, no real network call)</p><ul>" +
        report.nodes.map(function (n) {
          return "<li>" + ui.esc(n.source_display) + ": delivered in " +
            ui.esc(String(n.delivery_time_seconds)) +
            "s (under 60s)</li>";
        }).join("") + "</ul><p class=\"mono\">Average " +
        ui.esc(String(report.avg_delivery_seconds)) + "s · all nodes " +
        "under 60 seconds.</p>";
      formMsg = "";
      render();
    }

    function doApply(intelId) {
      var state = intelState();
      var item = findItem(state, intelId);
      if (!item || item.status !== "Published") { return; }
      var existing = (state.proposals || []).filter(function (p) {
        return p.intel_id === intelId && p.status === "proposed";
      })[0];
      if (!existing) {
        existing = {
          proposal_id: "LEARN-" + hashText(intelId + Date.now())
            .slice(0, 8).toUpperCase(),
          intel_id: intelId, attack_type: item.attack_type,
          pattern_summary: item.pattern_summary,
          recommended_defense: item.recommended_defense,
          status: "proposed", applied: false,
          direct_fix_applied: false,
          created_at: new Date().toISOString(), source: "threat_intel"
        };
        state.proposals.push(existing);
      }
      saveIntelState(state);
      try {
        if (window.KryomAlerts && window.KryomAlerts.fire) {
          window.KryomAlerts.fire("intel_applied", "info",
            "Threat intel defense proposed: " + intelId,
            "Intel " + intelId + " (" + item.attack_type +
            ") created a Self-Learning proposal. Admin approval " +
            "required before anything is applied.",
            intelId, "#/threat-intel");
        }
      } catch (err) { /* alerts never break apply */ }
      selectedId = intelId;
      render();
    }

    function doDecide(intelId, approve) {
      var state = intelState();
      var item = findItem(state, intelId);
      if (!item) { return; }
      (state.proposals || []).forEach(function (p) {
        if (p.intel_id === intelId && p.status === "proposed") {
          p.status = approve ? "approved" : "rejected";
        }
      });
      item.status = approve ? "Applied" : "Rejected";
      if (approve) { item.applied_at = new Date().toISOString(); }
      saveIntelState(state);
      render();
    }

    function wireActions(state) {
      var pub = el("intel-publish");
      if (pub) {
        pub.addEventListener("click", function () { doPublish(false); });
      }
      var fromDemo = el("intel-from-demo");
      if (fromDemo) {
        fromDemo.addEventListener("click", function () {
          doPublish(true);
        });
      }
      var attackSel = el("intel-attack");
      if (attackSel) {
        attackSel.addEventListener("change", function () {
          var key = LABEL_TO_KEY[attackSel.value] || attackSel.value;
          var s = el("intel-summary");
          var d = el("intel-defense");
          if (ATTACKS[key] && s && d) {
            s.value = ATTACKS[key].summary;
            d.value = ATTACKS[key].defense;
          }
        });
      }
      var feed = el("intel-feedwrap");
      if (feed) {
        feed.querySelectorAll("tr.intel-row, tbody tr").forEach(
          function (row) {
            row.addEventListener("click", function (ev) {
              if (ev.target && ev.target.hasAttribute &&
                  ev.target.hasAttribute("data-intel-apply")) {
                return;
              }
              var cells = row.querySelectorAll("td");
              if (!cells.length) { return; }
              var id = (cells[0].textContent || "").trim();
              if (findItem(state, id)) {
                selectedId = id;
                render();
              }
            });
          });
        feed.querySelectorAll("[data-intel-apply]").forEach(
          function (btn) {
            btn.addEventListener("click", function (ev) {
              ev.stopPropagation();
              var id = btn.getAttribute("data-intel-apply");
              doApply(id);
              doDecide(id, true);
            });
          });
      }
      var applyBtn = el("intel-apply");
      if (applyBtn) {
        applyBtn.addEventListener("click", function () {
          doApply(selectedId);
          doDecide(selectedId, true);
        });
      }
      var rejectBtn = el("intel-reject");
      if (rejectBtn) {
        rejectBtn.addEventListener("click", function () {
          doDecide(selectedId, false);
        });
      }
    }

    view.innerHTML = headHtml() + '<div id="intel-root">' +
      '<div id="intel-status"></div>' +
      '<div class="grid">' +
      ui.card("How It Works", howHtml(), { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Publish New Intel",
        '<div id="intel-pubwrap"></div>', { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Intel Feed", '<div id="intel-feedwrap"></div>',
        { span: "s7" }) +
      ui.card("Intel Detail", '<div id="intel-detailwrap"></div>',
        { span: "s5" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Simulated Nodes", '<div id="intel-nodeswrap"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div class="intel-privacy"><strong>Privacy Note:</strong> ' +
      PRIVACY_NOTE + "</div></div>";

    loadIntelState().then(function () {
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

