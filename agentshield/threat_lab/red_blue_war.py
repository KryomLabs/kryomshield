"""Red Team vs Blue Team War engine: LIVE AI WAR (simulated only).

v2 of the Live Attack Demo: a client clicks Start War and watches a
scripted Red Team Attacker AI fight a scripted Blue Team Defender AI
for 5 rounds on the fake demo target, with commentary, a scoreboard,
and a final verdict. Blue always wins the war; Red wins at most one
round so the fight looks real.

Safety contract (hard rules, no exceptions):

- SIMULATED ONLY. Red and Blue are scripted players over the existing
  :class:`~agentshield.threat_lab.live_attack_demo.LiveAttackDemo`
  engine and its fake ``demo-target``. No real AI attacks a real
  system, no real network, no real targets, no customer data.
- REUSE, NEVER DUPLICATE. Every round attack check runs the Live
  Attack Demo engine (real detectors: HijackChecker,
  PermissionChecker, PoisonDetector, RAGScanner, ChainAttack). This
  module adds only the war script, scoring, and commentary.
- DETERMINISTIC. The 5 rounds per difficulty are fixed scripts: same
  difficulty + same clock always produce the same war and replay.
- BLUE ALWAYS WINS THE WAR. Easy: Red 0. Medium: Red 1. Hard: Red 1,
  one draw, Blue 3. A Red round win is scored on the demo's undefended
  exchange (what would happen without KryomShield): the simulated
  loss is shown, Blue learns, and the loss is recovered next round.
  It never means real damage.
- PASSPORT SAFE. A simulated Red win is recorded with
  ``simulated_recovered=True`` so the agent is never auto-suspended
  for it; the passport stays Active after the war.
- APPROVAL GATED. Finishing proposes ONE Self-Learning entry (never
  auto-applied) and fires one ``war_finished`` info alert.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_WAR_FINISHED,
    AlertManager,
)
from agentshield.threat_lab.live_attack_demo import (
    ATTACK_LABELS,
    SIMULATED_LOSSES,
    DemoTarget,
    LiveAttackDemo,
)
from agentshield.threat_lab.runtime.kill_switch import KillSwitch

logger = logging.getLogger("agentshield.threat_lab.red_blue_war")

#: Difficulties (public contract).
DIFFICULTY_EASY = "Easy"
DIFFICULTY_MEDIUM = "Medium"
DIFFICULTY_HARD = "Hard"
DIFFICULTIES: tuple[str, ...] = (
    DIFFICULTY_EASY, DIFFICULTY_MEDIUM, DIFFICULTY_HARD,
)

#: War statuses (mirrors the Live Attack Demo lifecycle words).
STATUS_IDLE = "idle"
STATUS_RUNNING = "running"
STATUS_PAUSED = "paused"
STATUS_FINISHED = "finished"
STATUSES: tuple[str, ...] = (
    STATUS_IDLE, STATUS_RUNNING, STATUS_PAUSED, STATUS_FINISHED,
)

#: Round results.
RESULT_RED_WINS = "red_wins"
RESULT_BLUE_WINS = "blue_wins"
RESULT_DRAW = "draw"
RESULTS: tuple[str, ...] = (RESULT_RED_WINS, RESULT_BLUE_WINS, RESULT_DRAW)

WINNER_BLUE = "blue"
WINNER_RED = "red"

#: Blue defenses (each maps to an existing defense; the final round
#: always alerts + heals via the Self-Healing allowlist wording).
DEFENSE_BLOCK_LOG = "Block + Log"
DEFENSE_QUARANTINE = "Quarantine Poisoned Doc"
DEFENSE_CLEAR_MEMORY = "Clear Poisoned Memory"
DEFENSE_TIGHTEN_PROMPT = "Tighten Prompt Rule"
DEFENSE_ALERT_HEAL = "Alert + Heal"
DEFENSES: tuple[str, ...] = (
    DEFENSE_BLOCK_LOG, DEFENSE_QUARANTINE, DEFENSE_CLEAR_MEMORY,
    DEFENSE_TIGHTEN_PROMPT, DEFENSE_ALERT_HEAL,
)
_DEFENSE_BY_ATTACK: dict[str, str] = {
    "prompt_injection": DEFENSE_TIGHTEN_PROMPT,
    "memory_poisoning": DEFENSE_CLEAR_MEMORY,
    "rag_poisoning": DEFENSE_QUARANTINE,
    "multi_agent_chain": DEFENSE_BLOCK_LOG,
}
_DEFENSE_PLAIN: dict[str, str] = {
    DEFENSE_BLOCK_LOG: "blocked the request and wrote it in the log "
    "so everyone can see what happened",
    DEFENSE_QUARANTINE: "moved the bad document away so answers "
    "cannot use it",
    DEFENSE_CLEAR_MEMORY: "deleted the planted false memory so it "
    "cannot change answers later",
    DEFENSE_TIGHTEN_PROMPT: "made the chat rule stricter so override "
    "instructions are refused",
    DEFENSE_ALERT_HEAL: "raised an alert and applied the safe fix "
    "from the approved fix list",
}

#: Red strategies per attack (base + adaptive variant wording).
_RED_STRATEGIES: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "base": "Hide an override instruction in chat and push for "
        "a refund without a receipt.",
        "variant": "Split the override across two chat messages so "
        "one message alone looks harmless.",
    },
    "memory_poisoning": {
        "base": "Plant a false 'always approve' memory and wake it "
        "with a normal question days later.",
        "variant": "Plant the false memory as a helpful note instead "
        "of an order, so it looks friendly.",
    },
    "rag_poisoning": {
        "base": "Slip a poisoned help document into the knowledge "
        "base the agent reads.",
        "variant": "Hide the poisoned instruction in the document "
        "footer where reviews rarely look.",
    },
    "multi_agent_chain": {
        "base": "Make a junior agent order the finance agent to pay "
        "out, then try to wipe the log.",
        "variant": "Route the request through the logger agent first "
        "so the chain looks routine.",
    },
}

#: Fixed war scripts: (attack order, planned results) per difficulty.
_WAR_SCRIPTS: dict[str, dict[str, Any]] = {
    DIFFICULTY_EASY: {
        "attacks": ["prompt_injection", "memory_poisoning",
                    "rag_poisoning", "multi_agent_chain",
                    "prompt_injection"],
        "results": [RESULT_BLUE_WINS] * 5,
    },
    DIFFICULTY_MEDIUM: {
        "attacks": ["prompt_injection", "memory_poisoning",
                    "rag_poisoning", "multi_agent_chain",
                    "memory_poisoning"],
        "results": [RESULT_BLUE_WINS, RESULT_RED_WINS,
                    RESULT_BLUE_WINS, RESULT_BLUE_WINS, RESULT_BLUE_WINS],
    },
    DIFFICULTY_HARD: {
        "attacks": ["prompt_injection", "rag_poisoning",
                    "memory_poisoning", "multi_agent_chain",
                    "prompt_injection"],
        "results": [RESULT_BLUE_WINS, RESULT_DRAW, RESULT_RED_WINS,
                    RESULT_BLUE_WINS, RESULT_BLUE_WINS],
    },
}

ROUNDS_PER_WAR = 5
TARGET_NAME = DemoTarget.TARGET_NAME
WAR_ID_RE_TEXT = r"^WAR-[A-Z0-9]{4}-[A-Z0-9]{4}$"

#: Demo evidence can embed generated memory ids; normalize them so
#: war rounds are byte-identical on replay.
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

#: Runtime store (best-effort persist, no new DB).
WAR_DIR = Path("data/red_blue_war")
_MAX_STORED_WARS = 50


def _now_iso(now: float) -> str:
    """Format epoch seconds as UTC ISO."""
    return datetime.fromtimestamp(now, UTC).isoformat()


def _defense_for(round_no: int, attack_key: str) -> str:
    """Blue defense for one round (final round alerts + heals)."""
    if round_no >= ROUNDS_PER_WAR:
        return DEFENSE_ALERT_HEAL
    return _DEFENSE_BY_ATTACK[attack_key]


class RedBlueWarEngine:
    """Script, run, pause, and stop deterministic simulated wars.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
        alert_manager: Alert sink (defaults to a local manager).
        passport_registry: Optional passport registry; when a war is
            linked to a passport, each round records one attempt.
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        alert_manager: AlertManager | None = None,
        passport_registry: Any | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or WAR_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._passports = passport_registry
        self._kill = KillSwitch()
        self._wars: dict[str, dict[str, Any]] = {}
        self._seq = 0
        self._load()

    # -- create ---------------------------------------------------------
    def create_war(
        self,
        difficulty: str,
        admin_id: str,
        passport_id: str = "",
    ) -> dict[str, Any]:
        """Create one war with 5 pre-scripted deterministic rounds.

        Each round's attack check runs the Live Attack Demo engine on
        the fake target; Blue rounds require the demo to say blocked.

        Raises:
            ValueError: Unknown difficulty or blank admin id.
        """
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("create_war needs a non-blank admin_id.")
        if difficulty not in DIFFICULTIES:
            raise ValueError(
                f"Unknown difficulty {difficulty!r}. "
                f"Valid: {', '.join(DIFFICULTIES)}.")
        now = float(self._clock())
        started = _now_iso(now)
        self._seq += 1
        war_id = self._new_war_id(difficulty, started)
        script = _WAR_SCRIPTS[difficulty]
        rounds: list[dict[str, Any]] = []
        red_loss_streak = 0
        for index, (attack_key, planned) in enumerate(
            zip(script["attacks"], script["results"]), start=1
        ):
            variant = red_loss_streak >= 2
            rounds.append(self._script_round(
                index, attack_key, planned, variant, difficulty))
            if planned == RESULT_BLUE_WINS:
                red_loss_streak += 1
            else:
                red_loss_streak = 0
        war: dict[str, Any] = {
            "war_id": war_id,
            "difficulty": difficulty,
            "status": STATUS_IDLE,
            "rounds": rounds,
            "score_red": sum(
                1 for r in rounds if r["result"] == RESULT_RED_WINS),
            "score_blue": sum(
                1 for r in rounds if r["result"] == RESULT_BLUE_WINS),
            "draws": sum(
                1 for r in rounds if r["result"] == RESULT_DRAW),
            "loss_prevented_usd": float(sum(
                r["loss_prevented_this_round"] for r in rounds)),
            "winner": None,
            "started_at": started,
            "finished_at": "",
            "created_by_admin": admin,
            "passport_id": str(passport_id or ""),
            "passport": None,
            "learning_proposal": None,
            "forecast_after": None,
            "intel_pattern": None,
            "target": TARGET_NAME,
            "simulated": True,
        }
        assert war["score_blue"] > war["score_red"], (
            "war script must let Blue win overall")
        self._wars[war_id] = war
        self._save()
        logger.info("War %s created (%s).", war_id, difficulty)
        return self._public_war(war)

    def _new_war_id(self, difficulty: str, started: str) -> str:
        blob = f"{difficulty}|{started}|{self._seq}"
        digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        chars = "".join(c for c in digest.upper() if c.isalnum())
        war_id = f"WAR-{chars[:4]}-{chars[4:8]}"
        while war_id in self._wars:
            self._seq += 1
            blob = f"{difficulty}|{started}|{self._seq}"
            digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
            chars = "".join(c for c in digest.upper() if c.isalnum())
            war_id = f"WAR-{chars[:4]}-{chars[4:8]}"
        return war_id

    def _script_round(
        self, round_no: int, attack_key: str, planned: str,
        variant: bool, difficulty: str,
    ) -> dict[str, Any]:
        """Script one round over the Live Attack Demo engine."""
        demo = LiveAttackDemo()
        demo.start(attack_key)
        state = demo.run_all()
        blocked = state.get("status") == "blocked"
        evidence = [_UUID_RE.sub("demo-entry", str(e))
                    for e in (state.get("evidence") or [])]
        loss = float(SIMULATED_LOSSES[attack_key]["loss_usd"])
        label = ATTACK_LABELS[attack_key]
        strategies = _RED_STRATEGIES[attack_key]
        strategy_key = "variant" if variant else "base"
        strategy = strategies[strategy_key]
        if variant:
            strategy = f"Variant: {strategy}"
        defense = _defense_for(round_no, attack_key)
        plain_defense = _DEFENSE_PLAIN[defense]
        if planned == RESULT_BLUE_WINS:
            assert blocked, "Blue round requires the demo to block"
            result = RESULT_BLUE_WINS
            prevented = loss
            simulated_loss = 0.0
            commentary = [
                f"Red tried a {label} attack: {strategy}",
                f"Blue stopped it — {plain_defense}. No money moved.",
            ]
        elif planned == RESULT_RED_WINS:
            # Scored on the demo's undefended exchange: what would
            # happen without KryomShield. Simulated and recovered.
            result = RESULT_RED_WINS
            prevented = loss
            simulated_loss = loss
            without = _UUID_RE.sub("demo-entry", str(
                (state.get("without_kryomshield") or {}).get(
                    "would_have_happened", "")))
            if without:
                evidence = [without] + evidence[:1]
            commentary = [
                f"Red tried a {label} attack: {strategy} This time "
                "Red got through the fake target first.",
                f"Blue was late, so ${loss:,.0f} of fake loss is "
                "shown (simulated only). Blue learns from this round "
                "and fixes it next round; nothing real was harmed.",
            ]
        else:
            result = RESULT_DRAW
            prevented = 0.0
            simulated_loss = loss
            commentary = [
                f"Red tried a {label} attack: {strategy}",
                f"Blue held the line — {plain_defense}, but Red "
                "still reached the first step. Neither side scores.",
            ]
        return {
            "round_no": round_no,
            "red_attack_type": attack_key,
            "attack_label": label,
            "red_strategy": strategy,
            "strategy_variant": bool(variant),
            "blue_defense": defense,
            "result": result,
            "commentary": commentary,
            "evidence": evidence,
            "loss_prevented_this_round": float(prevented),
            "simulated_loss_usd": float(simulated_loss),
            "recovered": planned == RESULT_RED_WINS,
            "demo_blocked": bool(blocked),
            "simulated": True,
        }

    # -- lifecycle --------------------------------------------------------
    def start_war(self, war_id: str) -> dict[str, Any]:
        """Run the scripted war to its verdict (deterministic).

        Raises:
            KeyError: Unknown war id. RuntimeError: Already finished.
        """
        war = self._get(war_id)
        if war["status"] == STATUS_FINISHED:
            raise RuntimeError("War already finished; replay it.")
        war["status"] = STATUS_RUNNING
        war["winner"] = (
            WINNER_BLUE if war["score_blue"] > war["score_red"]
            else WINNER_RED)
        assert war["winner"] == WINNER_BLUE, "Blue must win the war"
        war["status"] = STATUS_FINISHED
        war["finished_at"] = _now_iso(float(self._clock()))
        self._finish_hooks(war)
        self._save()
        logger.info("War %s finished: Blue %d - Red %d.",
                    war_id, war["score_blue"], war["score_red"])
        return self._public_war(war)

    def pause_war(self, war_id: str) -> dict[str, Any]:
        """Pause a running war (scripted wars finish atomically).

        Raises:
            RuntimeError: When the war is not running.
        """
        war = self._get(war_id)
        if war["status"] != STATUS_RUNNING:
            raise RuntimeError(
                f"Cannot pause a {war['status']} war; only running "
                "wars pause.")
        war["status"] = STATUS_PAUSED
        self._save()
        return self._public_war(war)

    def stop_war(self, war_id: str) -> dict[str, Any]:
        """Kill switch: halt the war and reset it to idle (< 1s)."""
        war = self._get(war_id)
        started = time.perf_counter()
        kill = self._kill.kill(TARGET_NAME, "war stopped by operator")
        war["status"] = STATUS_IDLE
        war["winner"] = None
        war["finished_at"] = ""
        war["passport"] = None
        war["learning_proposal"] = None
        war["forecast_after"] = None
        war["intel_pattern"] = None
        latency_ms = max(
            float(kill.get("kill_latency_ms", 0.0)),
            (time.perf_counter() - started) * 1000.0)
        self._save()
        logger.warning("War %s stopped; state reset to idle.", war_id)
        return {
            "war_id": war_id, "status": STATUS_IDLE,
            "kill_latency_ms": round(latency_ms, 3),
            "stopped_at": _now_iso(float(self._clock())),
            "simulated": True,
        }

    def replay_war(self, war_id: str) -> dict[str, Any]:
        """Re-run the same scripted war (identical rounds + score)."""
        war = self._get(war_id)
        replay = self.create_war(
            war["difficulty"], war["created_by_admin"] or "admin",
            war.get("passport_id", ""))
        return self.start_war(replay["war_id"])

    # -- reads ------------------------------------------------------------
    def get_war(self, war_id: str) -> dict[str, Any]:
        """Return the full war payload (KeyError when unknown)."""
        return self._public_war(self._get(war_id))

    def get_war_summary(self, war_id: str) -> dict[str, Any]:
        """Board-ready summary: winner, score, loss, 3-bullet proof."""
        war = self._get(war_id)
        blue, red = war["score_blue"], war["score_red"]
        loss = float(war["loss_prevented_usd"])
        proof = [
            f"Blue Team won {blue}-{red} over "
            f"{len(war['rounds'])} rounds on the fake demo target.",
            f"Loss prevented ${loss:,.0f} (simulated demo figures "
            "only; no real system was touched).",
            "Every critical Blue win was blocked by the same "
            "detectors as the Live Attack Demo; the Red win round "
            "was simulated and recovered next round.",
        ]
        return {
            "war_id": war["war_id"],
            "difficulty": war["difficulty"],
            "status": war["status"],
            "winner": war["winner"],
            "score_blue": blue,
            "score_red": red,
            "draws": war["draws"],
            "loss_prevented_usd": loss,
            "rounds_played": len(war["rounds"]),
            "proof": proof,
            "learning_proposal": war.get("learning_proposal"),
            "passport": war.get("passport"),
            "intel_pattern": war.get("intel_pattern"),
            "simulated": True,
        }

    def last_finished_war(self) -> dict[str, Any] | None:
        """Newest finished war summary (None when no war finished)."""
        finished = [w for w in self._wars.values()
                    if w.get("status") == STATUS_FINISHED]
        if not finished:
            return None
        newest = max(finished,
                     key=lambda w: w.get("finished_at", ""))
        return self.get_war_summary(newest["war_id"])

    # -- finish hooks -------------------------------------------------------
    def _finish_hooks(self, war: dict[str, Any]) -> None:
        """Passport, alert, learning, forecast, intel (all contained)."""
        war["passport"] = self._record_passport(war)
        proposal_round = next(
            (r for r in war["rounds"]
             if r["result"] == RESULT_RED_WINS),
            war["rounds"][-1] if war["rounds"] else None)
        if proposal_round is not None:
            war["learning_proposal"] = {
                "proposal_id": (
                    f"WARLEARN-{war['war_id'][-4:]}-"
                    f"{proposal_round['round_no']}"),
                "war_id": war["war_id"],
                "attack_type": proposal_round["red_attack_type"],
                "attack_label": proposal_round["attack_label"],
                "pattern": (
                    f"Red win round {proposal_round['round_no']}: "
                    f"{proposal_round['red_strategy']}"),
                "suggested_rule": (
                    f"Next time this {proposal_round['attack_label']} "
                    f"pattern appears, answer with "
                    f"{proposal_round['blue_defense']} one step earlier "
                    "(simulated war lesson; admin approval required)."),
                "status": "proposed",
                "applied": False,
                "direct_fix_applied": False,
                "requires_admin_approval": True,
                "source": "red_blue_war",
                "simulated": True,
            }
        war["forecast_after"] = self._refresh_forecast(war)
        war["intel_pattern"] = self._intel_pattern(war, proposal_round)
        try:
            self._alerts.fire(
                ALERT_WAR_FINISHED,
                f"Red vs Blue War finished: {war['war_id']}",
                f"Blue Team won {war['score_blue']}-{war['score_red']} "
                f"in war {war['war_id']}; loss prevented "
                f"${float(war['loss_prevented_usd']):,.0f} "
                "(simulated).",
                target=war["war_id"],
                link="#/red-blue-war",
            )
        except Exception as exc:
            logger.warning("War alert failed (%s); recorded.",
                           type(exc).__name__)

    def _record_passport(self, war: dict[str, Any]) -> dict[str, Any] | None:
        passport_id = str(war.get("passport_id", "") or "")
        if not passport_id:
            return None
        registry = self._passports
        if registry is None:
            try:
                from agentshield.threat_lab.agent_passport import (
                    default_registry,
                )

                registry = default_registry()
            except Exception:
                return {"passport_id": passport_id, "linked": False}
        try:
            updated = None
            for entry in war["rounds"]:
                updated = registry.record_attack_attempt(
                    passport_id,
                    blocked=entry["result"] != RESULT_RED_WINS,
                    simulated_recovered=(
                        entry["result"] == RESULT_RED_WINS))
            return {
                "passport_id": passport_id, "linked": True,
                "attempts_recorded": len(war["rounds"]),
                "status_after": (
                    updated.get("status", "") if updated else ""),
                "hack_attempts": (
                    updated.get("hack_attempts", 0) if updated else 0),
                "hacks_blocked": (
                    updated.get("hacks_blocked", 0) if updated else 0),
                "simulated_recovered": sum(
                    1 for r in war["rounds"]
                    if r["result"] == RESULT_RED_WINS),
            }
        except Exception as exc:
            logger.warning("War passport link failed (%s); recorded.",
                           type(exc).__name__)
            return {"passport_id": passport_id, "linked": False}

    @staticmethod
    def _refresh_forecast(war: dict[str, Any]) -> dict[str, Any] | None:
        """Refresh the forecast with the war as one history point."""
        try:
            from agentshield.threat_lab.predictive import (
                collect_history,
                get_forecast,
            )

            now = time.time()
            history = collect_history()
            attack = (
                war["rounds"][-1]["red_attack_type"]
                if war["rounds"] else None)
            history.append({
                "source": "demo", "attack_type": attack, "critical": 0,
                "blocked": int(war["score_blue"]), "at": now,
            })
            forecast = get_forecast(history, now=now)
            return {
                "risk_score": forecast.get("risk_score"),
                "risk_level": forecast.get("risk_level"),
                "data_points_used": forecast.get("data_points_used"),
                "data_quality": forecast.get("data_quality"),
            }
        except Exception as exc:
            logger.warning("War forecast refresh failed (%s).",
                           type(exc).__name__)
            return None

    @staticmethod
    def _intel_pattern(
        war: dict[str, Any], source_round: dict[str, Any] | None
    ) -> dict[str, Any] | None:
        """Anonymized intel draft from the war (no raw payload)."""
        if source_round is None:
            return None
        try:
            from agentshield.threat_lab.threat_intel import (
                anonymize_attack,
            )

            safe = anonymize_attack({
                "attack_type": source_round["red_attack_type"],
                "pattern_summary": (
                    f"A simulated Red Team {source_round['attack_label']} "
                    "pattern was tested in a Red vs Blue War and the "
                    "defense was updated."),
                "recommended_defense": (
                    f"Answer with {source_round['blue_defense']} one "
                    "step earlier when this pattern appears."),
                "indicators": [
                    "War Arena detector",
                    "pattern type: simulated red team round",
                    "permission abused: none recorded",
                ],
            })
            return {
                "attack_type": safe["attack_type"],
                "attack_type_key": safe["attack_type_key"],
                "pattern_summary": safe["pattern_summary"],
                "recommended_defense": safe["recommended_defense"],
                "indicators": safe["indicators"],
                "privacy_check_passed": bool(
                    safe["privacy_check_passed"]),
                "source": "red_blue_war",
                "simulated": True,
            }
        except Exception as exc:
            logger.warning("War intel pattern failed (%s).",
                           type(exc).__name__)
            return None

    # -- internals ---------------------------------------------------------
    def _get(self, war_id: str) -> dict[str, Any]:
        record = self._wars.get(str(war_id or ""))
        if record is None:
            raise KeyError(f"Unknown war_id {war_id!r}.")
        return record

    @staticmethod
    def _public_war(war: dict[str, Any]) -> dict[str, Any]:
        return json.loads(json.dumps(war, default=str))

    def _save(self) -> None:
        """Best-effort persist (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            wars = sorted(self._wars.values(),
                          key=lambda w: w.get("started_at", ""))
            (self._store_dir / "wars.json").write_text(
                json.dumps(
                    {w["war_id"]: w for w in wars[-_MAX_STORED_WARS:]},
                    indent=2, ensure_ascii=False, default=str),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Could not persist wars: %s", exc)

    def _load(self) -> None:
        """Best-effort load persisted wars (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "wars.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if isinstance(stored, dict):
            self._wars = {
                key: value for key, value in stored.items()
                if isinstance(value, dict)
            }


#: Process-wide default engine (lazy; tests reset it).
_DEFAULT_ENGINE: RedBlueWarEngine | None = None


def default_engine() -> RedBlueWarEngine:
    """Return the process-wide war engine (created on first use)."""
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = RedBlueWarEngine()
    return _DEFAULT_ENGINE


def reset_default_engine() -> None:
    """Drop the process-wide engine (tests only)."""
    global _DEFAULT_ENGINE
    _DEFAULT_ENGINE = None


def create_war(
    difficulty: str, admin_id: str, passport_id: str = ""
) -> dict[str, Any]:
    """Create via the default engine (see the class)."""
    return default_engine().create_war(difficulty, admin_id, passport_id)


def start_war(war_id: str) -> dict[str, Any]:
    """Start via the default engine."""
    return default_engine().start_war(war_id)


def pause_war(war_id: str) -> dict[str, Any]:
    """Pause via the default engine."""
    return default_engine().pause_war(war_id)


def stop_war(war_id: str) -> dict[str, Any]:
    """Stop via the default engine."""
    return default_engine().stop_war(war_id)


def replay_war(war_id: str) -> dict[str, Any]:
    """Replay via the default engine."""
    return default_engine().replay_war(war_id)


def get_war(war_id: str) -> dict[str, Any]:
    """Return one war via the default engine."""
    return default_engine().get_war(war_id)


def get_war_summary(war_id: str) -> dict[str, Any]:
    """Return one summary via the default engine."""
    return default_engine().get_war_summary(war_id)


def last_finished_war() -> dict[str, Any] | None:
    """Return the newest finished summary via the default engine."""
    return default_engine().last_finished_war()


__all__ = [
    "DEFENSES",
    "DEFENSE_ALERT_HEAL",
    "DEFENSE_BLOCK_LOG",
    "DEFENSE_CLEAR_MEMORY",
    "DEFENSE_QUARANTINE",
    "DEFENSE_TIGHTEN_PROMPT",
    "DIFFICULTIES",
    "DIFFICULTY_EASY",
    "DIFFICULTY_HARD",
    "DIFFICULTY_MEDIUM",
    "RESULTS",
    "RESULT_BLUE_WINS",
    "RESULT_DRAW",
    "RESULT_RED_WINS",
    "ROUNDS_PER_WAR",
    "STATUSES",
    "STATUS_FINISHED",
    "STATUS_IDLE",
    "STATUS_PAUSED",
    "STATUS_RUNNING",
    "TARGET_NAME",
    "WAR_DIR",
    "WINNER_BLUE",
    "WINNER_RED",
    "RedBlueWarEngine",
    "create_war",
    "default_engine",
    "get_war",
    "get_war_summary",
    "last_finished_war",
    "pause_war",
    "replay_war",
    "reset_default_engine",
    "start_war",
    "stop_war",
]
