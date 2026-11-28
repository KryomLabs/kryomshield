"""Threat Map visualization tests (inline SVG, no external tiles)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import database, security, threat_lab_wiring as wiring
from app.main import app
from app.threat_lab_page import run_quick_demo

client = TestClient(app)

APP_JS = Path("app/dashboard_web/app.js").read_text(encoding="utf-8")
STYLE_CSS = Path("app/dashboard_web/style.css").read_text(encoding="utf-8")
INDEX_HTML = Path("app/dashboard_web/index.html").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    """Isolate last-audit store, DB, and rate limiter per test."""
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_map_visual.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def test_map_svg_elements_present() -> None:
    for needle in (
        '"svg"',
        "threat-map-svg",
        "threat-map-world",
        "threat-map-edges",
        "threat-map-nodes",
        "viewBox",
        "createElementNS",
    ):
        assert needle in APP_JS, needle


def test_world_background_has_continents() -> None:
    assert "WORLD_MAP_PATHS" in APP_JS
    assert APP_JS.count('"M ') >= 6


def test_fail_maps_to_red() -> None:
    assert "threatNodeColor" in APP_JS
    assert '"FAIL"' in APP_JS
    assert "#ff5d5d" in APP_JS  # same red as --red
    assert "threat-glow" in APP_JS


def test_pass_and_blocked_colors() -> None:
    assert '"BLOCKED"' in APP_JS
    assert '"PASS"' in APP_JS
    assert "#00FF9D" in APP_JS  # same green as --neon
    assert "#ffb020" in APP_JS  # same amber as --amber


def test_empty_nodes_safe() -> None:
    assert "(data.nodes || [])" in APP_JS
    assert "data.edges || []" in APP_JS


def test_edges_drawn_from_api_shape() -> None:
    assert "edge.from_id" in APP_JS
    assert "edge.to_id" in APP_JS
    assert '"line"' in APP_JS


def test_deterministic_layout_by_type() -> None:
    assert "threatMapLayout" in APP_JS
    assert "MAP_LANES" in APP_JS
    for lane in ("entry: 120", "agent: 420", "tool: 780", "data: 780"):
        assert lane in APP_JS, lane
    assert "(index + 0.5)" in APP_JS
    layout = re.search(
        r"function threatMapLayout\(nodes\) \{.*?\n\}",
        APP_JS,
        re.DOTALL,
    )
    assert layout is not None
    assert "Math.random" not in layout.group(0)


def test_legend_present() -> None:
    for needle in (
        "threat-map-legend",
        "Attack succeeded",
        "Blocked / Safe",
        "Blocked by guardrail",
    ):
        assert needle in APP_JS, needle
    assert "#threat-map-legend" in STYLE_CSS


def test_tooltip_present() -> None:
    assert '"title"' in APP_JS
    assert "tip.textContent" in APP_JS


def test_fixed_height_no_collapse() -> None:
    assert "height: 280px" in STYLE_CSS
    assert "min-height: 280px" in STYLE_CSS
    assert 'id="threat-map"' in INDEX_HTML


def test_no_external_map_urls() -> None:
    scrubbed = APP_JS.replace("http://www.w3.org/2000/svg", "")
    external = re.compile(r"https?://", re.IGNORECASE)
    assert external.search(scrubbed) is None
    for vendor in ("leaflet", "googleapis", "openstreetmap", "mapbox"):
        assert vendor not in APP_JS.lower(), vendor


def test_api_shape_unchanged(tmp_path: Path) -> None:
    audit = run_quick_demo(output_dir=str(tmp_path / "audit"))
    wiring.record_last_audit(audit)
    payload = client.get("/api/threat-map").json()
    assert set(payload) >= {
        "nodes",
        "edges",
        "last_audit_at",
        "total_playbooks",
        "fail_count",
        "worst_attack",
    }
    assert payload["total_playbooks"] == 5
    node = payload["nodes"][0]
    assert set(node) >= {"id", "type", "label", "compromised"}


def test_empty_state_pins() -> None:
    assert "ensureWorldBackground" in APP_JS
    assert "Run Quick Demo" in APP_JS
    payload = client.get("/api/threat-map").json()
    assert payload == {"empty": True, "message": "Run Quick Demo"}
