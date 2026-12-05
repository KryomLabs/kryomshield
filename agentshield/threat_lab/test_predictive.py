"""Predictive Forecast tests: honest gates, frequency math, determinism."""

from __future__ import annotations

import json
import sqlite3

from agentshield.threat_lab.predictive import (
    collect_history,
    get_forecast,
    get_forecast_explanation,
    map_worst_to_attack_type,
    normalize_attack_type,
)

NOW = 1_700_000_000.0
DAY = 86400.0


def _pt(source, attack=None, critical=0, blocked=0, days_ago=1.0):
    """Build one normalized history point at a fixed age."""
    return {
        "source": source,
        "attack_type": attack,
        "critical": critical,
        "blocked": blocked,
        "at": NOW - days_ago * DAY,
    }


def test_insufficient_data_returns_no_fake_forecast() -> None:
    """Fewer than 3 points: no score, honest message, empty lists."""
    for history in ([], [_pt("demo", "prompt_injection")],
                    [_pt("demo", "prompt_injection"),
                     _pt("audit", None, critical=1)]):
        forecast = get_forecast(history, now=NOW)
        assert forecast["data_quality"] == "insufficient"
        assert forecast["risk_score"] is None
        assert forecast["forecast_7d"] == []
        assert forecast["forecast_30d"] == []
        assert "Not enough data yet" in forecast["message"]


def test_same_history_gives_same_forecast() -> None:
    """Forecast is fully deterministic for fixed inputs."""
    history = [
        _pt("audit", "prompt_injection", critical=2, days_ago=1.0),
        _pt("demo", "prompt_injection", blocked=1, days_ago=2.0),
        _pt("demo", "memory_poisoning", blocked=1, days_ago=3.0),
        _pt("learning", "prompt_injection", days_ago=4.0),
    ]
    first = get_forecast(history, now=NOW)
    second = get_forecast(history, now=NOW)
    assert first == second


def test_confidence_matches_frequency_math() -> None:
    """3 of 4 typed points -> 75% with the counts in the reason."""
    history = [
        _pt("audit", "prompt_injection", days_ago=1.0),
        _pt("demo", "prompt_injection", days_ago=2.0),
        _pt("learning", "prompt_injection", days_ago=3.0),
        _pt("demo", "memory_poisoning", days_ago=4.0),
    ]
    forecast = get_forecast(history, now=NOW)
    top = forecast["forecast_7d"][0]
    assert top["attack_type"] == "prompt_injection"
    assert top["confidence"] == 75
    assert top["evidence_count"] == 3
    assert "3 of last 4" in top["reason"]
    assert top["recommended_action"]
    assert top["fix_ref"]
    assert top["protection"] == "Prompt Injection"


def test_risk_breakdown_sums_correctly() -> None:
    """Breakdown parts add to the total; level follows bands."""
    history = [
        _pt("audit", None, critical=2, days_ago=1.0),
        _pt("demo", "prompt_injection", blocked=1, days_ago=2.0),
        _pt("demo", "memory_poisoning", days_ago=3.0),
    ]
    forecast = get_forecast(history, now=NOW)
    parts = forecast["breakdown"]
    expect = (parts["base"] + parts["critical_findings"]["points"]
              + parts["blocked_attacks"]["points"]
              + parts["trend"]["points"])
    assert expect == parts["total"] == forecast["risk_score"]
    # base 10 + 2 criticals*8=16 + 1 blocked*5=5 + Up 15 = 46.
    assert forecast["trend"] == "Up"
    assert forecast["risk_score"] == 46
    assert forecast["risk_level"] == "Medium"


def test_trend_up_down_stable() -> None:
    """Trend compares last 7d criticals against the prior 7d."""
    rising = [
        _pt("audit", None, critical=1, days_ago=10.0),
        _pt("audit", None, critical=3, days_ago=1.0),
        _pt("demo", "prompt_injection", days_ago=2.0),
    ]
    assert get_forecast(rising, now=NOW)["trend"] == "Up"
    falling = [
        _pt("audit", None, critical=3, days_ago=10.0),
        _pt("audit", None, critical=1, days_ago=1.0),
        _pt("demo", "prompt_injection", days_ago=2.0),
    ]
    assert get_forecast(falling, now=NOW)["trend"] == "Down"
    flat = [
        _pt("demo", "prompt_injection", days_ago=1.0),
        _pt("demo", "memory_poisoning", days_ago=2.0),
        _pt("demo", "rag_poisoning", days_ago=3.0),
    ]
    assert get_forecast(flat, now=NOW)["trend"] == "Stable"


def test_data_quality_limited_vs_sufficient() -> None:
    """3-9 points limited, 10+ sufficient, counts reported."""
    few = [_pt("demo", "prompt_injection", days_ago=float(i + 1))
           for i in range(3)]
    assert get_forecast(few, now=NOW)["data_quality"] == "limited"
    many = [_pt("demo", "prompt_injection", days_ago=float(i + 1))
            for i in range(10)]
    full = get_forecast(many, now=NOW)
    assert full["data_quality"] == "sufficient"
    assert full["data_points_used"] == 10


def test_windows_7d_vs_30d() -> None:
    """Old points leave the 7d view but stay in the 30d view."""
    history = [
        _pt("demo", "memory_poisoning", days_ago=20.0),
        _pt("demo", "memory_poisoning", days_ago=21.0),
        _pt("demo", "prompt_injection", days_ago=1.0),
    ]
    forecast = get_forecast(history, now=NOW)
    assert [e["attack_type"] for e in forecast["forecast_7d"]] == [
        "prompt_injection"
    ]
    assert forecast["forecast_30d"][0]["attack_type"] == (
        "memory_poisoning"
    )


def test_explanation_is_three_ceo_bullets() -> None:
    """Both forecast states explain in exactly 3 plain bullets."""
    thin = get_forecast([], now=NOW)
    thin_lines = get_forecast_explanation(thin)
    assert len(thin_lines) == 3
    assert any("not have enough history" in line for line in thin_lines)
    history = [
        _pt("audit", "prompt_injection", critical=1, days_ago=1.0),
        _pt("demo", "prompt_injection", days_ago=2.0),
        _pt("demo", "prompt_injection", days_ago=3.0),
    ]
    lines = get_forecast_explanation(get_forecast(history, now=NOW))
    assert len(lines) == 3
    assert "Prompt Injection" in lines[1]
    assert "Risk is" in lines[0]


def test_collect_history_reads_real_artifacts(tmp_path) -> None:
    """Collector reads sqlite + json artifacts without new stores."""
    db = tmp_path / "t.db"
    conn = sqlite3.connect(str(db))
    conn.execute(
        "CREATE TABLE threatlab_audits(fail_count INT, blocked_count"
        " INT, worst_id TEXT, worst_title TEXT, created_at TEXT)"
    )
    conn.execute(
        "INSERT INTO threatlab_audits VALUES (2, 1, 'TL-MEM-001',"
        " 'memory poison', '2026-12-01T10:00:00+00:00')"
    )
    conn.execute(
        "CREATE TABLE learning_memory(attack_type TEXT, learned_at"
        " TEXT, status TEXT)"
    )
    conn.execute(
        "INSERT INTO learning_memory VALUES ('MEMORY_POISONING',"
        " '2026-12-02T10:00:00+00:00', 'approved')"
    )
    conn.execute(
        "CREATE TABLE learned_playbooks(attack_type TEXT, decided_at"
        " TEXT, created_at TEXT, status TEXT)"
    )
    conn.commit()
    conn.close()
    alerts_file = tmp_path / "alerts.json"
    alerts_file.write_text(json.dumps([{
        "type": "demo_completed", "target": "prompt_injection",
        "severity": "info", "created_at": "2026-12-02T11:00:00+00:00",
    }]), encoding="utf-8")
    points = collect_history(
        db_path=db, audit_file=tmp_path / "nope.json",
        demo_file=tmp_path / "nope2.json", alerts_file=alerts_file,
    )
    by_source = {}
    for point in points:
        by_source.setdefault(point["source"], []).append(point)
    assert by_source["audit"][0]["critical"] == 2
    assert by_source["audit"][0]["attack_type"] == "memory_poisoning"
    assert by_source["learning"][0]["attack_type"] == "memory_poisoning"
    assert by_source["demo"][0]["attack_type"] == "prompt_injection"


def test_collect_history_missing_everything_is_empty(tmp_path) -> None:
    """Missing artifacts yield zero points, never errors."""
    points = collect_history(
        db_path=tmp_path / "missing.db",
        audit_file=tmp_path / "a.json", demo_file=tmp_path / "d.json",
        alerts_file=tmp_path / "al.json",
    )
    assert points == []


def test_normalize_and_worst_mapping() -> None:
    """Attack-type normalization covers known spellings."""
    assert normalize_attack_type("MEMORY_POISONING") == "memory_poisoning"
    assert normalize_attack_type("prompt-injection") == "prompt_injection"
    assert normalize_attack_type("zero-day") is None
    assert map_worst_to_attack_type("TL-RAG-3", "") == "rag_poisoning"
    assert map_worst_to_attack_type("", "chain hop") == (
        "multi_agent_chain"
    )
    assert map_worst_to_attack_type("TL-X-1", "weird") is None
