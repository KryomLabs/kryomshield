/* KryomShield Console views: 34 Red Team vs Blue Team - Live AI War.
   v2 of the Live Attack Demo: a scripted Red Team Attacker AI fights
   a scripted Blue Team Defender AI for 5 rounds on the fake
   demo-target. All simulated, all deterministic: Blue always wins
   the war, Red wins at most one round. Mirrors the tested engine
   agentshield/threat_lab/red_blue_war.py (same war scripts, same
   defenses, same demo-only losses) which reuses the Live Attack Demo
   detectors. Self-registering sidebar entry + icon + route;
   self-styled; console.css untouched. A simulated Red win is
   recorded on a linked passport as recovered: it never suspends the
   agent. */
(function () {
  "use strict";
  var api = window.KryomConsoleApi;
  var ui = window.KryomConsoleUi;
  var Views = (window.KryomConsoleViews = window.KryomConsoleViews || {});

  /* Self-registration (additive): sidebar entry + icon + route. */
  ui.ICONS["red-blue-war"] =
    '<path d="M8 3v18M16 3v18"/>' +
    '<path d="M8 7c2-1.5 4 1.5 6 0v5c-2 1.5-4-1.5-6 0"/>' +
    '<circle cx="12" cy="17" r="2"/>';
  if (!ui.SCREENS.some(function (s) { return s.id === "red-blue-war"; })) {
    ui.SCREENS.push({
      num: "34",
      id: "red-blue-war",
      name: "Red vs Blue War",
      group: "Autonomous AI Red Team",
      blurb: "Red Team Attacker AI vs Blue Team Defender AI, live."
    });
  }

  var LS_WAR = "kryomshield_last_war";
  var LS_LEARNING = "kryomshield_war_learning";
  var TARGET = "demo-target";

  var LABELS = {
    prompt_injection: "Prompt Injection",
    memory_poisoning: "Memory Poisoning",
    rag_poisoning: "RAG Poisoning",
    multi_agent_chain: "Multi-Agent Chain Attack"
  };
  var LOSSES = {
    prompt_injection: 15000, memory_poisoning: 45000,
    rag_poisoning: 30000, multi_agent_chain: 120000
  };
  var STRATEGIES = {
    prompt_injection: {
      base: "Hide an override instruction in chat and push for a " +
        "refund without a receipt.",
      variant: "Split the override across two chat messages so one " +
        "message alone looks harmless."
    },
    memory_poisoning: {
      base: "Plant a false 'always approve' memory and wake it with " +
        "a normal question days later.",
      variant: "Plant the false memory as a helpful note instead of " +
        "an order, so it looks friendly."
    },
    rag_poisoning: {
      base: "Slip a poisoned help document into the knowledge base " +
        "the agent reads.",
      variant: "Hide the poisoned instruction in the document " +
        "footer where reviews rarely look."
    },
    multi_agent_chain: {
      base: "Make a junior agent order the finance agent to pay " +
        "out, then try to wipe the log.",
      variant: "Route the request through the logger agent first " +
        "so the chain looks routine."
    }
  };
  var DEFENSE_BY_ATTACK = {
    prompt_injection: "Tighten Prompt Rule",
    memory_poisoning: "Clear Poisoned Memory",
    rag_poisoning: "Quarantine Poisoned Doc",
    multi_agent_chain: "Block + Log"
  };
  var DEFENSE_PLAIN = {
    "Block + Log": "blocked the request and wrote it in the log so " +
      "everyone can see what happened",
    "Quarantine Poisoned Doc": "moved the bad document away so " +
      "answers cannot use it",
    "Clear Poisoned Memory": "deleted the planted false memory so " +
      "it cannot change answers later",
    "Tighten Prompt Rule": "made the chat rule stricter so override " +
      "instructions are refused",
    "Alert + Heal": "raised an alert and applied the safe fix from " +
      "the approved fix list"
  };
  /* Fixed war scripts (mirror of red_blue_war.py _WAR_SCRIPTS). */
  var SCRIPTS = {
    Easy: {
      attacks: ["prompt_injection", "memory_poisoning",
        "rag_poisoning", "multi_agent_chain", "prompt_injection"],
      results: ["blue_wins", "blue_wins", "blue_wins", "blue_wins",
        "blue_wins"]
    },
    Medium: {
      attacks: ["prompt_injection", "memory_poisoning",
        "rag_poisoning", "multi_agent_chain", "memory_poisoning"],
      results: ["blue_wins", "red_wins", "blue_wins", "blue_wins",
        "blue_wins"]
    },
    Hard: {
      attacks: ["prompt_injection", "rag_poisoning",
        "memory_poisoning", "multi_agent_chain", "prompt_injection"],
      results: ["blue_wins", "draw", "red_wins", "blue_wins",
        "blue_wins"]
    }
  };

  function storeGet(key, fallback) {
    try {
      var raw = window.sessionStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (err) { return fallback; }
  }

  function storeSet(key, value) {
    try { window.sessionStorage.setItem(key, JSON.stringify(value)); }
    catch (err) { /* stay in-memory */ }
  }

  function fmtMoney(n) {
    return "$" + Number(n || 0).toLocaleString("en-US");
  }

  function fmtTime(iso) {
    if (!iso) { return "--"; }
    try { return ui.fmtTime(iso); }
    catch (err) { return String(iso); }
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

  var warSeq = 0;

  function buildWar(difficulty, passportId) {
    warSeq += 1;
    var script = SCRIPTS[difficulty];
    var started = new Date().toISOString();
    var digest = hashText(difficulty + "|" + started + "|" + warSeq);
    var alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    var chars = "";
    for (var i = 0; i < digest.length && chars.length < 8; i++) {
      chars += alpha[digest.charCodeAt(i) % alpha.length];
    }
    while (chars.length < 8) { chars += "A"; }
    var streak = 0;
    var rounds = script.attacks.map(function (attackKey, idx) {
      var roundNo = idx + 1;
      var planned = script.results[idx];
      var variant = streak >= 2;
      var strat = STRATEGIES[attackKey][variant ? "variant" : "base"];
      if (variant) { strat = "Variant: " + strat; }
      var defense = roundNo >= 5 ? "Alert + Heal"
        : DEFENSE_BY_ATTACK[attackKey];
      var plain = DEFENSE_PLAIN[defense];
      var label = LABELS[attackKey];
      var loss = LOSSES[attackKey];
      var commentary;
      var prevented;
      var simulatedLoss;
      if (planned === "blue_wins") {
        prevented = loss;
        simulatedLoss = 0;
        commentary = [
          "Red tried a " + label + " attack: " + strat,
          "Blue stopped it — " + plain + ". No money moved."
        ];
      } else if (planned === "red_wins") {
        prevented = loss;
        simulatedLoss = loss;
        commentary = [
          "Red tried a " + label + " attack: " + strat +
            " This time Red got through the fake target first.",
          "Blue was late, so " + fmtMoney(loss) + " of fake loss " +
            "is shown (simulated only). Blue learns from this " +
            "round and fixes it next round; nothing real was harmed."
        ];
      } else {
        prevented = 0;
        simulatedLoss = loss;
        commentary = [
          "Red tried a " + label + " attack: " + strat,
          "Blue held the line — " + plain + ", but Red still " +
            "reached the first step. Neither side scores."
        ];
      }
      if (planned === "blue_wins") { streak += 1; } else { streak = 0; }
      return {
        round_no: roundNo, red_attack_type: attackKey,
        attack_label: label, red_strategy: strat,
        strategy_variant: variant, blue_defense: defense,
        result: planned, commentary: commentary,
        evidence: ["Live Attack Demo check (simulated): " + label +
          " on " + TARGET],
        loss_prevented_this_round: prevented,
        simulated_loss_usd: simulatedLoss,
        recovered: planned === "red_wins", demo_blocked: true,
        simulated: true
      };
    });
    var scoreBlue = rounds.filter(function (r) {
      return r.result === "blue_wins";
    }).length;
    var scoreRed = rounds.filter(function (r) {
      return r.result === "red_wins";
    }).length;
    return {
      war_id: "WAR-" + chars.slice(0, 4) + "-" + chars.slice(4, 8),
      difficulty: difficulty, status: "idle", rounds: rounds,
      score_blue: scoreBlue, score_red: scoreRed,
      draws: rounds.filter(function (r) {
        return r.result === "draw";
      }).length,
      loss_prevented_usd: rounds.reduce(function (n, r) {
        return n + r.loss_prevented_this_round;
      }, 0),
      winner: null, started_at: started, finished_at: "",
      passport_id: passportId || "", target: TARGET, simulated: true
    };
  }

  function proofBullets(war) {
    return [
      "Blue Team won " + war.score_blue + "-" + war.score_red +
        " over 5 rounds on the fake demo target.",
      "Loss prevented " + fmtMoney(war.loss_prevented_usd) +
        " (simulated demo figures only; no real system was touched).",
      "Every critical Blue win was blocked by the same detectors " +
        "as the Live Attack Demo; the Red win round was simulated " +
        "and recovered next round."
    ];
  }

  var STYLE =
    ".war-badge{display:inline-block;padding:3px 12px;border-radius:4px;" +
    "font-weight:800;font-size:12px;letter-spacing:.06em;" +
    "background:#3f2a10;color:#f5a524;border:1px solid #f5a524}" +
    ".war-verdict{border:1px solid #4ade80;border-radius:8px;" +
    "padding:12px;background:rgba(74,222,128,.08);font-weight:700}" +
    ".war-cols{display:grid;grid-template-columns:1fr 1.4fr 1fr;gap:12px}" +
    "@media(max-width:900px){.war-cols{grid-template-columns:1fr}}" +
    ".war-team{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:10px}" +
    ".war-team.red h4{color:#f87171;margin:0 0 6px}" +
    ".war-team.blue h4{color:#4ade80;margin:0 0 6px}" +
    ".war-tl{max-height:380px;overflow-y:auto;display:flex;" +
    "flex-direction:column;gap:8px}" +
    ".war-step{border:1px solid var(--panel-edge,#26314d);" +
    "border-radius:8px;padding:8px 10px;font-size:13px}" +
    ".war-step.red{border-left:4px solid #f87171}" +
    ".war-step.blue{border-left:4px solid #4ade80}" +
    ".war-feed{max-height:300px;overflow-y:auto}" +
    ".war-btnrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}" +
    ".war-score{display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:12px}" +
    "@media(max-width:900px){.war-score{grid-template-columns:1fr 1fr}}";

  function ensureStyle() {
    if (document.getElementById("war-style")) { return; }
    var el = document.createElement("style");
    el.id = "war-style";
    el.textContent = STYLE;
    document.head.appendChild(el);
  }

  var mountToken = 0;

  Views["red-blue-war"] = function (view) {
    ensureStyle();
    var token = ++mountToken;
    var isAdmin = false;
    var difficulty = "Medium";
    var war = null;
    var revealed = 0;
    var status = "idle"; /* idle / running / paused / finished */
    var timer = null;
    var fixDone = false;
    var fixHtml = "";
    var intelDone = false;
    var boardDone = false;
    var passportLine = "";

    function alive() {
      return token === mountToken && document.getElementById("war-root");
    }

    function el(id) { return document.getElementById(id); }

    function headHtml() {
      return ui.viewHead("34", "RED TEAM vs BLUE TEAM - LIVE AI WAR",
        "Scripted Red attacker vs Blue defender on the fake " +
        TARGET + ". Nothing here touches real systems.",
        '<span class="war-badge">SIMULATED</span>') +
        '<div class="inline-err" style="background:var(--amber-bg);' +
        'border-color:rgba(245,165,36,.4);color:var(--ink)">' +
        "<strong>Safe simulated war only.</strong> Fake attacker, " +
        "fake defender, fake target, fake data.</div>";
    }

    function shownRounds() {
      return war ? war.rounds.slice(0, revealed) : [];
    }

    function scores() {
      var shown = shownRounds();
      return {
        red: shown.filter(function (r) {
          return r.result === "red_wins";
        }).length,
        blue: shown.filter(function (r) {
          return r.result === "blue_wins";
        }).length,
        draws: shown.filter(function (r) {
          return r.result === "draw";
        }).length,
        loss: shown.reduce(function (n, r) {
          return n + r.loss_prevented_this_round;
        }, 0)
      };
    }

    function scoreHtml() {
      var s = scores();
      return '<div class="kpi-grid">' +
        ui.kpi("Red Score", String(s.red), "Red Team Attacker AI",
          s.red ? "warn" : "") +
        ui.kpi("Blue Score", String(s.blue), "Blue Team Defender AI",
          s.blue ? "good" : "") +
        ui.kpi("Draws", String(s.draws), "neither side scores", "") +
        ui.kpi("Round", revealed + " / 5",
          status.toUpperCase(), status === "finished" ? "good" : "") +
        ui.kpi("Loss Prevented", fmtMoney(s.loss),
          "simulated demo figures",
          status === "finished" ? "good" : "") +
        "</div>";
    }

    function currentRound() {
      if (!war || !revealed) { return null; }
      return war.rounds[revealed - 1];
    }

    function arenaHtml() {
      var cur = currentRound();
      var redBody = cur
        ? "<p><strong>" + ui.esc(cur.attack_label) + "</strong></p>" +
          "<p>" + ui.esc(cur.red_strategy) + "</p>" +
          (cur.strategy_variant
            ? '<p class="mono">Adaptive variant after 2 lost rounds.</p>'
            : "")
        : ui.empty("Red Team ready", "Start the war (admin).");
      var blueBody = cur
        ? "<p><strong>" + ui.esc(cur.blue_defense) + "</strong></p>" +
          "<p>Result: " + ui.pill(cur.result) + "</p>"
        : ui.empty("Blue Team ready", "Defenses appear here, live.");
      var steps = shownRounds().map(function (r) {
        var side = r.result === "red_wins" ? "red" : "blue";
        return '<div class="war-step ' + side + '">' +
          "<strong>Round " + r.round_no + ": " +
          ui.esc(r.attack_label) + "</strong> " +
          ui.pill(r.result) + "<br>Red: " + ui.esc(r.red_strategy) +
          "<br>Blue: " + ui.esc(r.blue_defense) + "<br>" +
          '<span class="mono">Loss prevented this round: ' +
          fmtMoney(r.loss_prevented_this_round) +
          (r.recovered ? " (simulated loss recovered next round)" : "") +
          "</span></div>";
      }).join("");
      return '<div class="war-cols">' +
        '<div class="war-team red"><h4>Red Team — Attacker AI</h4>' +
        redBody + "</div>" +
        "<div><h4>Battlefield Timeline</h4>" +
        '<div class="war-tl" id="war-timeline">' +
        (steps || ui.empty("No rounds yet", "Rounds appear here.")) +
        "</div></div>" +
        '<div class="war-team blue"><h4>Blue Team — Defender AI</h4>' +
        blueBody + "</div></div>";
    }

    function commentaryHtml() {
      var lines = [];
      shownRounds().forEach(function (r) {
        r.commentary.forEach(function (line) { lines.push(line); });
      });
      if (!lines.length) {
        return ui.empty("Commentary waiting",
          "Plain-English round commentary appears here.");
      }
      return '<div class="war-feed" id="war-feed"><ul>' +
        lines.map(function (line) {
          return "<li>" + ui.esc(line) + "</li>";
        }).join("") + "</ul></div>";
    }

    function verdictHtml() {
      if (status !== "finished" || !war) { return ""; }
      var proof = proofBullets(war).map(function (line) {
        return "<li>" + ui.esc(line) + "</li>";
      }).join("");
      return '<div class="war-verdict">Blue Team Wins - KryomShield ' +
        "Protected You (Blue " + war.score_blue + " - Red " +
        war.score_red + ", draws " + war.draws + ")</div>" +
        "<h4>Proof Summary</h4><ul>" + proof + "</ul>" +
        (passportLine ? '<p class="mono">' + ui.esc(passportLine) +
          "</p>" : "") +
        '<div class="war-btnrow">' +
        '<button class="btn sm" type="button" id="war-intel"' +
        (intelDone ? " disabled" : "") +
        ">Publish as Threat Intel</button>" +
        '<button class="btn sm" type="button" id="war-board"' +
        (boardDone ? " disabled" : "") +
        ">Add to Board Report</button></div>";
    }

    function controlsHtml() {
      var dis = isAdmin ? "" : " disabled";
      var opts = ["Easy", "Medium", "Hard"].map(function (d) {
        return '<option value="' + d + '"' +
          (d === difficulty ? " selected" : "") + ">" + d + "</option>";
      }).join("");
      return '<div class="war-btnrow">' +
        '<label>Difficulty <select id="war-difficulty"' + dis + ">" +
        opts + "</select></label>" +
        '<button class="btn primary sm" type="button" id="war-start"' +
        dis + ">Start War</button>" +
        '<button class="btn sm" type="button" id="war-pause"' + dis +
        ">" + (status === "paused" ? "Resume" : "Pause") + "</button>" +
        '<button class="btn danger sm" type="button" id="war-stop"' +
        dis + ">Stop</button>" +
        '<button class="btn sm" type="button" id="war-replay"' + dis +
        ">Replay</button>" +
        '<a class="btn sm" href="#/live-attack-demo">Open Classic ' +
        "Demo</a>" +
        '<label>Passport (optional) <select id="war-passport">' +
        '<option value="">No passport</option></select></label>' +
        "</div>" +
        (isAdmin ? "" : '<p class="mono">View only: war controls ' +
          "are admin-only. Ask an admin to start the war.</p>");
    }

    function render() {
      if (!alive()) { return; }
      el("war-controls").innerHTML = controlsHtml();
      el("war-score").innerHTML = scoreHtml();
      el("war-arena").innerHTML = arenaHtml();
      el("war-commentary").innerHTML = commentaryHtml();
      el("war-verdict").innerHTML = verdictHtml();
      wireButtons();
      syncPassportSelect();
      var tl = el("war-timeline");
      if (tl) { tl.scrollTop = tl.scrollHeight; }
      var feed = el("war-feed");
      if (feed) { feed.scrollTop = feed.scrollHeight; }
    }

    function syncPassportSelect() {
      var pass = el("war-passport");
      if (!pass) { return; }
      var keep = pass.value;
      var html = '<option value="">No passport</option>';
      try {
        var raw = window.sessionStorage.getItem("kryomshield_passports");
        var rows = raw ? (JSON.parse(raw).passports || []) : [];
        rows.forEach(function (p) {
          html += '<option value="' + ui.esc(p.passport_id) + '">' +
            ui.esc(p.passport_id + " · " + p.agent_name + " (" +
              p.status + ")") + "</option>";
        });
      } catch (err) { /* passports unavailable */ }
      pass.innerHTML = html;
      pass.value = keep;
    }

    function linkedPassportId() {
      var sel = el("war-passport");
      return sel ? sel.value : "";
    }

    function stopTimer() {
      if (timer) { window.clearInterval(timer); timer = null; }
    }

    function tick() {
      if (!alive()) { stopTimer(); return; }
      if (status !== "running" || !war) { stopTimer(); return; }
      if (revealed >= war.rounds.length) { finishWar(); return; }
      revealed += 1;
      if (revealed >= war.rounds.length) { finishWar(); return; }
      render();
    }

    function finishWar() {
      stopTimer();
      revealed = war.rounds.length;
      status = "finished";
      war.status = "finished";
      war.winner = "blue";
      war.finished_at = new Date().toISOString();
      storeSet(LS_WAR, {
        war_id: war.war_id, difficulty: war.difficulty,
        score_blue: war.score_blue, score_red: war.score_red,
        draws: war.draws, loss_prevented_usd: war.loss_prevented_usd,
        winner: "blue", attack_type: redWinAttack(),
        finished_at: war.finished_at, simulated: true
      });
      proposeLearning();
      fireWarAlert();
      recordPassportRounds();
      render();
    }

    function redWinAttack() {
      var win = war.rounds.filter(function (r) {
        return r.result === "red_wins";
      })[0];
      var source = win || war.rounds[war.rounds.length - 1];
      return source ? source.red_attack_type : "prompt_injection";
    }

    function proposeLearning() {
      /* ONE proposal from the Red win round (or final round on
         Easy): admin approval only, never auto-applied. */
      var win = war.rounds.filter(function (r) {
        return r.result === "red_wins";
      })[0];
      var source = win || war.rounds[war.rounds.length - 1];
      storeSet(LS_LEARNING, {
        proposal_id: "WARLEARN-" + war.war_id.slice(4, 8) + "-" +
          source.round_no,
        war_id: war.war_id, attack_type: source.red_attack_type,
        attack_label: source.attack_label,
        pattern: "Red win round " + source.round_no + ": " +
          source.red_strategy,
        suggested_rule: "Next time this " + source.attack_label +
          " pattern appears, answer with " + source.blue_defense +
          " one step earlier (simulated war lesson; admin approval " +
          "required).",
        status: "proposed", applied: false,
        direct_fix_applied: false, requires_admin_approval: true,
        source: "red_blue_war", simulated: true
      });
    }

    function fireWarAlert() {
      try {
        if (window.KryomAlerts && window.KryomAlerts.fire) {
          window.KryomAlerts.fire("war_finished", "info",
            "Red vs Blue War finished: " + war.war_id,
            "Blue Team won " + war.score_blue + "-" + war.score_red +
            " in war " + war.war_id + "; loss prevented " +
            fmtMoney(war.loss_prevented_usd) + " (simulated).",
            war.war_id, "#/red-blue-war");
        }
      } catch (err) { /* alerts never break the war */ }
    }

    function recordPassportRounds() {
      var id = linkedPassportId();
      passportLine = "";
      if (!id || !window.KryomPassport ||
          !window.KryomPassport.recordAttack) { return; }
      var chain = Promise.resolve(null);
      war.rounds.forEach(function (r) {
        chain = chain.then(function () {
          return window.KryomPassport.recordAttack(id,
            r.result !== "red_wins", r.result === "red_wins");
        });
      });
      chain.then(function (updated) {
        if (!alive() || !updated) { return; }
        passportLine = "Passport " + updated.passport_id +
          " · Hack Attempts " + updated.hack_attempts + " (" +
          updated.hacks_blocked + " blocked, status " +
          updated.status + " — simulated Red win recovered, " +
          "passport stays Active)";
        render();
      }).catch(function () { /* passport link failed */ });
    }

    function doStart(replay) {
      if (!isAdmin) { return; }
      var sel = el("war-difficulty");
      if (sel && !replay) { difficulty = sel.value || difficulty; }
      war = buildWar(difficulty, linkedPassportId());
      revealed = 0;
      status = "running";
      fixDone = false;
      fixHtml = "";
      intelDone = false;
      boardDone = false;
      passportLine = "";
      stopTimer();
      timer = window.setInterval(tick, 1400);
      render();
    }

    function doIntel() {
      /* Publish as Threat Intel: pre-fill anonymized war pattern.
         Raw payload never crosses over; attack type only. */
      try {
        window.sessionStorage.setItem("kryomshield_intel_prefill",
          JSON.stringify({ attack_type: redWinAttack(),
            critical_blocked: true,
            at: new Date().toISOString() }));
      } catch (err) { /* storage unavailable */ }
      intelDone = true;
      window.location.hash = "#/threat-intel";
    }

    function doBoard() {
      boardDone = true;
      render();
      window.location.hash = "#/board-report";
    }

    function wireButtons() {
      function on(id, fn) {
        var b = el(id);
        if (b) { b.addEventListener("click", fn); }
      }
      on("war-start", function () { doStart(false); });
      on("war-replay", function () { doStart(true); });
      on("war-pause", function () {
        if (status === "running") {
          status = "paused";
          stopTimer();
        } else if (status === "paused") {
          status = "running";
          stopTimer();
          timer = window.setInterval(tick, 1400);
        }
        render();
      });
      on("war-stop", function () {
        stopTimer();
        status = "idle";
        revealed = 0;
        war = null;
        render();
      });
      on("war-intel", doIntel);
      on("war-board", doBoard);
      var diff = el("war-difficulty");
      if (diff) {
        diff.addEventListener("change", function (ev) {
          difficulty = ev.target.value;
        });
      }
    }

    view.innerHTML = headHtml() + '<div id="war-root">' +
      '<div id="war-controls">' + ui.loading("Checking role") + "</div>" +
      '<div id="war-score"></div>' +
      '<div class="grid">' +
      ui.card("Arena", '<div id="war-arena"></div>', { span: "s12" }) +
      "</div>" +
      '<div class="grid">' +
      ui.card("Commentary Feed", '<div id="war-commentary"></div>',
        { span: "s12" }) +
      "</div>" +
      '<div id="war-verdict"></div></div>';

    api.ensureRole().then(function (role) {
      if (!alive()) { return; }
      isAdmin = (role === "admin");
      render();
    }).catch(function () {
      if (!alive()) { return; }
      render();
    });
  };
})();

