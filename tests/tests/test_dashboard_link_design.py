"""Link-design dashboard tests: demo styling, real data, tile map."""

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
ALL_FRONTEND = INDEX_HTML + "\n" + STYLE_CSS + "\n" + APP_JS


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_link_design.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def test_leaflet_cdn_pinned_194() -> None:
    assert "leaflet@1.9.4" in INDEX_HTML
    assert "leaflet.css" in INDEX_HTML
    assert "leaflet.js" in INDEX_HTML
    assert "1.9.4" in INDEX_HTML


def test_layer_tile_urls_present() -> None:
    for needle in (
        "dark_matter",
        "dark_all",
        "basemaps.cartocdn.com",
        "positron",
        "light_all",
        "World_Imagery",
        "server.arcgisonline.com",
        "OpenStreetMap contributors",
        "CARTO",
    ):
        assert needle in ALL_FRONTEND, needle
    for label in ("Map", "Satellite", "Dark"):
        assert label in INDEX_HTML, label


def test_fallback_svg_world_map_present() -> None:
    assert "threat-map-leaflet" in INDEX_HTML
    assert "tile-fallback" in APP_JS + STYLE_CSS
    assert "showTileFallback" in APP_JS
    assert "ensureWorldBackground" in APP_JS
    assert "threat-map-svg" in APP_JS
    assert "threat-map-world" in APP_JS
    assert "WORLD_LAND" in APP_JS
    assert '"0 0 1000 500"' in APP_JS


def test_search_location_box_and_cities() -> None:
    assert 'id="threat-map-search"' in INDEX_HTML
    assert "Search location..." in INDEX_HTML
    assert "threat-map-search-box" in INDEX_HTML
    for city in ("Delhi", "Mumbai", "New York", "London", "Singapore"):
        assert city in APP_JS, city
    assert "searchThreatMap" in APP_JS
    assert "flyTo" in APP_JS
    assert "Not found" in APP_JS


def test_tile_map_interactions() -> None:
    for needle in (
        "window.L",
        "scrollWheelZoom: true",
        "doubleClickZoom: true",
        "dragging: true",
        "zoomIn",
        "zoomOut",
        "setView",
        "tileerror",
        "tileload",
        "invalidateSize()",
        "scheduleTileMapSizeRefresh",
        "fullscreenchange",
    ):
        assert needle in APP_JS, needle
    assert 'id="threat-map-fullscreen"' in INDEX_HTML
    assert 'id="threat-map-zoom-in"' in INDEX_HTML
    assert 'id="threat-map-zoom-out"' in INDEX_HTML


def test_resize_handles_maximize_lock_min() -> None:
    assert INDEX_HTML.count("data-resize-handle") >= 9
    assert "resize-br" in STYLE_CSS + APP_JS
    assert "resize-r" in STYLE_CSS
    assert "resize-b" in STYLE_CSS
    assert "data-resize-edge" in APP_JS
    assert "ensureCardChrome" in APP_JS
    assert "maximize-btn" in APP_JS + STYLE_CSS
    assert "toggleCardMaximize" in APP_JS
    assert "CARD_MIN_WIDTH = 220" in APP_JS
    assert "CARD_MIN_HEIGHT = 140" in APP_JS
    assert "min-width: 220px" in STYLE_CSS
    assert "min-height: 140px" in STYLE_CSS


def test_layout_v2_localstorage_and_lock() -> None:
    assert "kryomshield_dashboard_layout_v2" in APP_JS
    assert "localStorage.setItem(DASHBOARD_LAYOUT_KEY" in APP_JS
    assert "localStorage.getItem(DASHBOARD_LAYOUT_KEY" in APP_JS
    assert 'id="reset-layout-btn"' in INDEX_HTML
    assert "Reset Layout" in INDEX_HTML
    assert 'id="lock-layout-btn"' in INDEX_HTML
    assert "Lock Layout" in INDEX_HTML
    assert "Unlock Layout" in APP_JS
    assert "layoutLocked" in APP_JS
    assert "layout-locked" in STYLE_CSS


def test_demo_design_tokens_applied() -> None:
    for needle in (
        "--bg: #0A1226",
        "--surface: #111C33",
        "--surface2: #0E1830",
        "--border: #1E2A4A",
        "--text: #EAF0FF",
        "--muted: #8FA3C8",
        "--green: #00E676",
        "--red: #FF2D55",
        "--cyan: #22D3EE",
        "--amber: #FFB020",
        "'Sora'",
        "'JetBrains Mono'",
        "border-radius: 16px",
        "0 14px 40px rgba(0,0,0,.28)",
        ".sidebar",
        ".btn-green",
        ".btn-ghost",
        ".chip",
    ):
        assert needle in STYLE_CSS, needle


def test_real_data_endpoints_not_demo_numbers() -> None:
    for endpoint in (
        "/api/threat-map",
        "/scans",
        "/dashboard/layers",
        "/dashboard/providers",
        "/dashboard/compliance",
        "/dashboard/agent-risk",
        "/gateway/logs",
        "/agents",
    ):
        assert endpoint in APP_JS, endpoint
    assert 'id="kpi-agents"' in INDEX_HTML
    assert 'id="kpi-blocked"' in INDEX_HTML
    assert 'id="kpi-risk"' in INDEX_HTML
    assert 'id="kpi-uptime"' in INDEX_HTML


def test_no_dummy_demo_numbers_remain() -> None:
    for dummy in (
        "45.12.",
        "45.12.88",
        "Blocked Jailbreak from 45",
        "Demo data",
        "No real user traffic is monitored",
        "Billing support agent",
        "m.length+96",
        "Threats: ",
    ):
        assert dummy not in ALL_FRONTEND, dummy


def test_threat_arcs_popup_block_and_simulation() -> None:
    for needle in (
        "curvedArcPoints",
        "attack-arc",
        "dashArray",
        "buildThreatPopupHtml",
        "Attack Type",
        "Risk Score",
        "Blocked/Allowed",
        "threat-block-btn",
        "Blocked (demo)",
        "handleThreatBlock",
        "simulateLiveThreat",
        "startLiveThreatSimulation",
        "3500",
        "prependIncidentFeedItem",
        "incident-feed",
    ):
        assert needle in APP_JS, needle
    assert "stroke-dasharray" in STYLE_CSS
    assert "tile-threat-dot" in STYLE_CSS


def test_api_threat_map_shape_unchanged(tmp_path: Path) -> None:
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
    assert payload["fail_count"] == audit["fail_count"]
    assert payload["nodes"]
    assert set(payload["nodes"][0]) >= {
        "id",
        "type",
        "label",
        "compromised",
    }


def test_api_threat_map_empty_shape() -> None:
    payload = client.get("/api/threat-map").json()
    assert payload == {"empty": True, "message": "Run Quick Demo"}
    html = client.get("/dashboard").text
    assert "leaflet@1.9.4" in html
    assert "Search location..." in html
