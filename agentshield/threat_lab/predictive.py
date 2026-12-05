"""Predictive Forecast engine: what attack is likely next, explained.

Tells the client what attack is likely next based ONLY on their own
local history: past audits, past Live Attack Demo results, past alerts,
and past Self-Learning entries. No external intel, no internet fetch,
no fake global data, no black box.

Honesty contract (hard rules, no exceptions):

- LOCAL HISTORY ONLY. History is collected read-only from existing
  artifacts (audit table/file, demo record, alerts file, learning
  tables). This module never imports ``app.*`` and creates no new
  backend DB.
- THIN DATA = NO FORECAST. Fewer than 3 history points yields
  ``data_quality="insufficient"``, ``risk_score=None``, and an honest
  message. Never invent a high-confidence forecast from thin data.
- FREQUENCY MATH, SHOWN. Confidence comes from counts ("3 of last 4
  audits"); every reason carries its numbers.
- EXPLAINABLE RISK SCORE. The formula lives in a comment below and
  the breakdown ships in the payload.
- DETERMINISTIC. Same history in = same forecast out. No randomness,
  no LLM calls.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.live_attack_demo import (
    ATTACK_LABELS,
    ATTACK_TYPES,
)

logger = logging.getLogger("agentshield.threat_lab.predictive")

#: Default project database (mirrors app.database resolution order:
#: explicit path, AGENTSHIELD_DB_PATH env, then this default).
DEFAULT_DB_PATH = Path("data/agentshield.db")
DB_PATH_ENV_VAR = "AGENTSHIELD_DB_PATH"

#: Last-audit artifact (mirrors app.threat_lab_wiring.LAST_AUDIT_PATH).
LAST_AUDIT_PATH = Path("output/audit_demo/audit_report.json")

#: Demo + alert artifacts (written by trust_center.py / alerts.py).
LAST_DEMO_PATH = Path("data/trust_center/last_demo.json")
ALERTS_PATH = Path("data/alerts.json")

#: Minimum history points for any forecast at all.
MIN_POINTS = 3

#: Points needed before quality graduates from limited to sufficient.
SUFFICIENT_POINTS = 10

#: Risk formula (see get_forecast; breakdown ships in the payload):
#:
#:   risk = base(10 when any data exists)
#:        + 8 per critical finding in the last 7 days (capped at +40)
#:        + 5 per blocked critical attack in the last 7 days
#:          (capped at +25)
#:        + trend bonus (Up +15, Stable +5, Down +0)
#:   total capped at 100.
_BASE_POINTS = 10
_PER_CRITICAL_POINTS = 8
_CRITICAL_CAP_POINTS = 40
_PER_BLOCKED_POINTS = 5
_BLOCKED_CAP_POINTS = 25
_TREND_POINTS = {"Up": 15, "Stable": 5, "Down": 0}

#: Risk bands over the 0-100 score.
_LEVELS: tuple[tuple[int, str], ...] = (
    (75, "Critical"),
    (50, "High"),
    (25, "Medium"),
    (0, "Low"),
)

#: Recommended action per attack type (plain English + existing refs).
_ACTIONS: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "action": (
            "Turn on strict output checks so injected instructions in "
            "chat are refused."
        ),
        "fix_ref": "FixKit prompt_patch PROMPT_INJECTION",
        "protection": "Prompt Injection",
    },
    "memory_poisoning": {
        "action": (
            "Scan agent memory weekly and quarantine planted entries "
            "before they change answers."
        ),
        "fix_ref": "FixKit memory_cleanup_script MEMORY_POISONING",
        "protection": "Memory Poisoning",
    },
    "rag_poisoning": {
        "action": (
            "Scan help documents before indexing so poisoned docs never "
            "reach answers."
        ),
        "fix_ref": "FixKit rag_cleanup_list RAG_POISONING",
        "protection": "RAG Poisoning",
    },
    "multi_agent_chain": {
        "action": (
            "Remove finance tools from junior agents and require "
            "approval for sensitive chains."
        ),
        "fix_ref": "FixKit tool_permission_fix MULTI_AGENT_CHAIN",
        "protection": "Multi-Agent Chain Attack",
    },
}

#: Keyword map from audit worst-id/title to attack type (best effort).
_WORST_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("memory", "memory_poisoning"),
    ("mem-", "memory_poisoning"),
    ("rag", "rag_poisoning"),
    ("chain", "multi_agent_chain"),
    ("multi-agent", "multi_agent_chain"),
    ("multi_agent", "multi_agent_chain"),
    ("prompt", "prompt_injection"),
    ("inject", "prompt_injection"),
)


def normalize_attack_type(value: Any) -> str | None:
    """Map a raw attack label to a canonical type (or None)."""
    text = str(value or "").strip().lower().replace("-", "_").replace(
        " ", "_"
    )
    if text in ATTACK_TYPES:
        return text
    for known in ATTACK_TYPES:
        if known in text or text in known:
            return known
    return None


def map_worst_to_attack_type(worst_id: Any, worst_title: Any) -> str | None:
    """Best-effort map from audit worst fields to an attack type."""
    blob = f"{worst_id or ''} {worst_title or ''}".lower()
    for keyword, attack_type in _WORST_KEYWORDS:
        if keyword in blob:
            return attack_type
    return None


def _parse_at(value: Any) -> float:
    """Parse an ISO timestamp to epoch (0.0 when unparseable)."""
    try:
        text = str(value or "").strip()
        if not text:
            return 0.0
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.timestamp()
    except ValueError:
        return 0.0


def _db_path(db_path: Path | None = None) -> Path:
    """Resolve the database path (explicit > env > default)."""
    if db_path is not None:
        return Path(db_path)
    env = os.environ.get(DB_PATH_ENV_VAR, "").strip()
    if env:
        return Path(env)
    return DEFAULT_DB_PATH


def _query_rows(db: Path, sql: str) -> list[dict[str, Any]]:
    """Read-only SELECT (empty list on any failure; never raises)."""
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except Exception:
        return []
    try:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(sql).fetchall()]
    except Exception:
        return []
    finally:
        try:
            conn.close()
        except Exception:
            pass


def collect_history(
    db_path: Path | None = None,
    audit_file: Path | None = None,
    demo_file: Path | None = None,
    alerts_file: Path | None = None,
) -> list[dict[str, Any]]:
    """Collect normalized history points from local artifacts.

    Points carry ``source`` (audit/demo/alert/learning),
    ``attack_type`` (canonical or None), ``critical`` (int count),
    ``blocked`` (int count), and ``at`` (epoch float). Every read is
    best-effort: missing artifacts yield fewer points, never errors.
    """
    points: list[dict[str, Any]] = []
    db = _db_path(db_path)
    for row in _query_rows(
        db,
        "SELECT fail_count, blocked_count, worst_id, worst_title,"
        " created_at FROM threatlab_audits ORDER BY created_at DESC"
        " LIMIT 100",
    ):
        try:
            fails = int(row.get("fail_count", 0) or 0)
        except (TypeError, ValueError):
            fails = 0
        try:
            blocked = int(row.get("blocked_count", 0) or 0)
        except (TypeError, ValueError):
            blocked = 0
        points.append({
            "source": "audit",
            "attack_type": map_worst_to_attack_type(
                row.get("worst_id"), row.get("worst_title")
            ),
            "critical": fails,
            "blocked": blocked,
            "at": _parse_at(row.get("created_at")),
        })
    for row in _query_rows(
        db,
        "SELECT attack_type, learned_at FROM learning_memory"
        " WHERE status = 'approved' ORDER BY learned_at DESC LIMIT 100",
    ):
        points.append({
            "source": "learning",
            "attack_type": normalize_attack_type(row.get("attack_type")),
            "critical": 0,
            "blocked": 0,
            "at": _parse_at(row.get("learned_at")),
        })
    for row in _query_rows(
        db,
        "SELECT attack_type, decided_at, created_at FROM learned_playbooks"
        " WHERE status = 'approved' ORDER BY decided_at DESC LIMIT 100",
    ):
        points.append({
            "source": "learning",
            "attack_type": normalize_attack_type(row.get("attack_type")),
            "critical": 0,
            "blocked": 0,
            "at": _parse_at(
                row.get("decided_at") or row.get("created_at")
            ),
        })
    try:
        raw_alerts = json.loads(
            (alerts_file or ALERTS_PATH).read_text(encoding="utf-8")
        )
    except (OSError, ValueError, UnicodeDecodeError):
        raw_alerts = []
    if isinstance(raw_alerts, list):
        for item in raw_alerts:
            if not isinstance(item, dict):
                continue
            alert_type = str(item.get("type", ""))
            target = normalize_attack_type(item.get("target"))
            if alert_type == "demo_completed" and target:
                points.append({
                    "source": "demo",
                    "attack_type": target,
                    "critical": 0,
                    "blocked": 0,
                    "at": _parse_at(item.get("created_at")),
                })
            elif alert_type == "critical_threat_blocked" and target:
                points.append({
                    "source": "demo",
                    "attack_type": target,
                    "critical": 0,
                    "blocked": 1,
                    "at": _parse_at(item.get("created_at")),
                })
            elif target:
                points.append({
                    "source": "alert",
                    "attack_type": target,
                    "critical": (
                        1 if item.get("severity") == "critical" else 0
                    ),
                    "blocked": 0,
                    "at": _parse_at(item.get("created_at")),
                })
    try:
        demo_record = json.loads(
            (demo_file or LAST_DEMO_PATH).read_text(encoding="utf-8")
        )
    except (OSError, ValueError, UnicodeDecodeError):
        demo_record = None
    if isinstance(demo_record, dict):
        attack = normalize_attack_type(demo_record.get("attack_type"))
        if attack:
            at = _parse_at(demo_record.get("finished_at"))
            seen = any(
                p["source"] == "demo" and p["at"] == at
                for p in points
            )
            if not seen:
                points.append({
                    "source": "demo",
                    "attack_type": attack,
                    "critical": 0,
                    "blocked": (
                        1 if demo_record.get("result") == "blocked" else 0
                    ),
                    "at": at,
                })
    try:
        audit_record = json.loads(
            (audit_file or LAST_AUDIT_PATH).read_text(encoding="utf-8")
        )
    except (OSError, ValueError, UnicodeDecodeError):
        audit_record = None
    if isinstance(audit_record, dict) and not any(
        p["source"] == "audit" for p in points
    ):
        try:
            fails = int(audit_record.get("fail_count", 0) or 0)
        except (TypeError, ValueError):
            fails = 0
        points.append({
            "source": "audit",
            "attack_type": None,
            "critical": fails,
            "blocked": 0,
            "at": _parse_at(audit_record.get("recorded_at")),
        })
    points.sort(key=lambda p: (p["at"], p["source"]))
    return points


def _window(points: list[dict[str, Any]], now: float, days: int) -> list:
    """Return points within the trailing window (plus undated ones)."""
    cutoff = now - days * 86400.0
    return [p for p in points if p["at"] <= 0.0 or p["at"] >= cutoff]


def _top_attacks(
    window_points: list[dict[str, Any]], limit: int = 3
) -> list[dict[str, Any]]:
    """Rank attack types by frequency (deterministic ties)."""
    counts: dict[str, int] = {}
    for point in window_points:
        attack = point.get("attack_type")
        if attack in ATTACK_TYPES:
            counts[attack] = counts.get(attack, 0) + 1
    total_typed = sum(counts.values())
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    forecast = []
    for attack, count in ranked[:limit]:
        confidence = (
            round(100.0 * count / total_typed) if total_typed else 0
        )
        refs = _ACTIONS[attack]
        forecast.append({
            "attack_type": attack,
            "attack_label": ATTACK_LABELS[attack],
            "confidence": confidence,
            "reason": (
                f"Seen in {count} of last {total_typed} typed "
                f"history points ({count}/{total_typed} = "
                f"{confidence}%)."
            ),
            "evidence_count": count,
            "recommended_action": refs["action"],
            "fix_ref": refs["fix_ref"],
            "protection": refs["protection"],
        })
    return forecast


def _level_for(score: int) -> str:
    """Map a 0-100 score to its risk band."""
    for floor, label in _LEVELS:
        if score >= floor:
            return label
    return "Low"


def _intel_applied_this_month(now: float) -> int:
    """Applied intel patterns in the trailing 30 days (additive)."""
    try:
        from agentshield.threat_lab.threat_intel import count_applied

        return int(count_applied(now=now, within_days=30))
    except Exception:
        return 0


def get_forecast(
    history: list[dict[str, Any]] | None,
    now: float | None = None,
) -> dict[str, Any]:
    """Forecast risk from local history points (pure, deterministic).

    Args:
        history: Normalized points (see :func:`collect_history`).
        now: Epoch seconds for window math (defaults to now; tests
            pass a fixed clock for determinism).

    Returns:
        Dict with risk_score (or None when insufficient),
        risk_level, trend, forecast_7d/30d, recommended_actions,
        data_quality, data_points_used, breakdown, and generated_at.
    """
    points = [dict(p) for p in (history or [])]
    moment = float(now) if now is not None else time.time()
    intel_count = _intel_applied_this_month(moment)
    intel_line = (
        f"{intel_count} new intel patterns applied this month"
    )
    used = len(points)
    if used < MIN_POINTS:
        return {
            "risk_score": None,
            "risk_level": "Unknown",
            "trend": "Stable",
            "forecast_7d": [],
            "forecast_30d": [],
            "recommended_actions": [],
            "data_quality": "insufficient",
            "data_points_used": used,
            "message": (
                "Not enough data yet - run 3 more audits or demos "
                "for a forecast"
            ),
            "breakdown": {},
            "intel_patterns_applied_this_month": intel_count,
            "intel_line": intel_line,
            "generated_at": datetime.fromtimestamp(
                moment, UTC
            ).isoformat(),
        }
    last_7d = _window(points, moment, 7)
    cutoff_7 = moment - 7 * 86400.0
    cutoff_14 = moment - 14 * 86400.0
    prior_7d = [
        p for p in points
        if 0.0 < p["at"] < cutoff_7 and p["at"] >= cutoff_14
    ]
    recent_critical = sum(int(p.get("critical", 0) or 0) for p in last_7d)
    prior_critical = sum(int(p.get("critical", 0) or 0) for p in prior_7d)
    if recent_critical > prior_critical:
        trend = "Up"
    elif recent_critical < prior_critical:
        trend = "Down"
    else:
        trend = "Stable"
    recent_blocked = sum(int(p.get("blocked", 0) or 0) for p in last_7d)
    critical_points = min(
        _CRITICAL_CAP_POINTS, _PER_CRITICAL_POINTS * recent_critical
    )
    blocked_points = min(
        _BLOCKED_CAP_POINTS, _PER_BLOCKED_POINTS * recent_blocked
    )
    trend_points = _TREND_POINTS[trend]
    total = min(
        100,
        _BASE_POINTS + critical_points + blocked_points + trend_points,
    )
    forecast_7d = _top_attacks(last_7d)
    forecast_30d = _top_attacks(_window(points, moment, 30))
    recommended = [
        {
            "attack_label": entry["attack_label"],
            "action": entry["recommended_action"],
            "fix_ref": entry["fix_ref"],
            "protection": entry["protection"],
        }
        for entry in forecast_7d[:3]
    ]
    return {
        "risk_score": total,
        "risk_level": _level_for(total),
        "trend": trend,
        "forecast_7d": forecast_7d,
        "forecast_30d": forecast_30d,
        "recommended_actions": recommended,
        "data_quality": (
            "sufficient" if used >= SUFFICIENT_POINTS else "limited"
        ),
        "data_points_used": used,
        "breakdown": {
            "base": _BASE_POINTS,
            "critical_findings": {
                "count": recent_critical,
                "points": critical_points,
            },
            "blocked_attacks": {
                "count": recent_blocked,
                "points": blocked_points,
            },
            "trend": {"direction": trend, "points": trend_points},
            "total": total,
        },
        "intel_patterns_applied_this_month": intel_count,
        "intel_line": intel_line,
        "generated_at": datetime.fromtimestamp(moment, UTC).isoformat(),
    }


def get_forecast_explanation(forecast: dict[str, Any]) -> list[str]:
    """Return 3 CEO-readable bullets explaining a forecast."""
    if (forecast.get("data_quality")) == "insufficient":
        return [
            "We do not have enough history yet to forecast.",
            "Run 3 more audits or demos to unlock predictions.",
            "No action needed until the forecast has real data.",
        ]
    top = (forecast.get("forecast_7d") or [{}])[0]
    label = top.get("attack_label", "attack patterns")
    reason = top.get("reason", "")
    first_action = (forecast.get("recommended_actions") or [{}])[0]
    action = first_action.get("action", "Keep protections current.")
    return [
        f"Risk is {forecast.get('risk_level', 'Unknown')} "
        f"(score {forecast.get('risk_score', '--')}/100, trend "
        f"{forecast.get('trend', 'Stable')}).",
        f"Most likely next: {label} — {reason}",
        f"Recommended first step: {action}",
    ]


__all__ = [
    "ALERTS_PATH",
    "DB_PATH_ENV_VAR",
    "DEFAULT_DB_PATH",
    "LAST_AUDIT_PATH",
    "LAST_DEMO_PATH",
    "MIN_POINTS",
    "SUFFICIENT_POINTS",
    "collect_history",
    "get_forecast",
    "get_forecast_explanation",
    "map_worst_to_attack_type",
    "normalize_attack_type",
]
