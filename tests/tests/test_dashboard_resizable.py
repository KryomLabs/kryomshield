"""Resizable dashboard grid + interactive threat map tests."""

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

CARD_IDS = [
    "agents-panel",
    "kpi-protected-panel",
    "kpi-threats-panel",
    "kpi-risk-panel",
    "kpi-uptime-panel",
    "layers-panel",
    "threat-map-panel",
    "provider-health-panel",
    "agent-risk-panel",
    "incident-feed-panel",
    "trend-panel",
    "compliance-panel",
]

CARD_TITLES = [
    "My Agents",
    "Protected Agents",
    "Threats Blocked",
    "Avg Risk",
    "Provider Uptime",
    "7-Layer Defense",
    "Real-time Threat Map",
    "Provider Gateway Health",
    "Live Incident Feed",
    "Agent Risk &amp; Trust Scores",
    "Attacks Blocked 30-Day Trend",
    "Compliance",
]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_resizable.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def test_dashboard_grid_is_12_columns() -> None:
    assert 'id="dashboard-grid"' in INDEX_HTML
    assert "dashboard-grid" in STYLE_CSS
    assert "grid-template-columns: repeat(12, 1fr)" in STYLE_CSS
    assert "gap: 12px" in STYLE_CSS
    assert "grid-auto-rows: auto" in STYLE_CSS


def test_all_dashboard_cards_present() -> None:
    for card_id in CARD_IDS:
        assert f'id="{card_id}"' in INDEX_HTML, card_id
        assert f'data-card-id="{card_id}"' in INDEX_HTML, card_id
    for title in CARD_TITLES:
        assert title in INDEX_HTML, title
    assert INDEX_HTML.count("dashboard-card") >= 12


def test_all_cards_have_resize_drag_collapse() -> None:
    assert INDEX_HTML.count("data-resize-handle") >= 12
    assert INDEX_HTML.count("data-drag-handle") >= 12
    assert INDEX_HTML.count("collapse-btn") >= 12
    assert INDEX_HTML.count("card-header") >= 12
    assert INDEX_HTML.count("resize-handle") >= 12
    assert INDEX_HTML.count("card-icon") >= 12
    assert INDEX_HTML.count("resize-hint") >= 12
    for needle in (
        "initCardResize",
        "initCardDrag",
        "setCardCollapsed",
        "[data-resize-handle]",
        "[data-drag-handle]",
        ".collapse-btn",
    ):
        assert needle in APP_JS, needle


def test_resize_css_and_js_grid_drag() -> None:
    assert "resize: both" in STYLE_CSS
    assert "overflow: auto" in STYLE_CSS
    assert "nwse-resize" in STYLE_CSS
    assert "gridColumn" in APP_JS
    assert '"span " + span' in APP_JS
    assert "pointerdown" in APP_JS
    assert "saveDashboardLayout" in APP_JS


def test_drag_reorder_handles() -> None:
    for needle in (
        "dragstart",
        "dragover",
        "drop",
        "dragend",
        "dataTransfer",
        "insertBefore",
    ):
        assert needle in APP_JS, needle
    assert "cursor: grab" in STYLE_CSS
    assert "grabbing" in STYLE_CSS


def test_collapse_expand() -> None:
    assert ".collapsed" in STYLE_CSS
    assert ".card.collapsed .card-body" in STYLE_CSS
    assert "collapsed" in APP_JS
    assert "aria-expanded" in APP_JS
    assert "aria-expanded" in INDEX_HTML


def test_layout_localstorage_save_load_reset() -> None:
    assert "kryomshield_dashboard_layout" in APP_JS
    assert "DASHBOARD_LAYOUT_KEY" in APP_JS
    assert "localStorage.setItem(DASHBOARD_LAYOUT_KEY" in APP_JS
    assert "localStorage.getItem(DASHBOARD_LAYOUT_KEY" in APP_JS
    assert "localStorage.removeItem(DASHBOARD_LAYOUT_KEY" in APP_JS
    for needle in (
        "saveDashboardLayout",
        "restoreDashboardLayout",
        "loadDashboardLayout",
        "resetDashboardLayout",
        "order",
        "width",
        "height",
        "collapsed",
    ):
        assert needle in APP_JS, needle
    assert 'id="reset-layout-btn"' in INDEX_HTML
    assert "Reset Layout" in INDEX_HTML
    assert "resetDashboardLayout" in APP_JS


def test_mobile_stack_and_card_polish() -> None:
    assert "@media (max-width: 640px)" in STYLE_CSS
    assert "grid-template-columns: 1fr" in STYLE_CSS
    assert "border-radius: 10px" in STYLE_CSS
    assert "box-shadow" in STYLE_CSS
    assert "translateY(-2px)" in STYLE_CSS


def test_map_controls_in_html() -> None:
    for needle in (
        'id="threat-map"',
        'id="threat-map-viewport"',
        'id="threat-map-zoom-in"',
        'id="threat-map-zoom-out"',
        'id="threat-map-reset"',
        'id="threat-map-fullscreen"',
        'id="threat-map-search"',
        'id="threat-map-search-btn"',
        'id="threat-map-search-result"',
        'id="threat-map-layer"',
        'id="threat-map-zoom-level"',
        'id="threat-map-cluster"',
        'id="threat-map-info"',
        'id="threat-map-info-content"',
        "Zoom: 1x",
        "Reset View",
        "Fullscreen",
    ):
        assert needle in INDEX_HTML, needle
    assert INDEX_HTML.count("layer-btn") >= 3


def test_map_ids_and_viewbox_preserved() -> None:
    assert 'id="threat-map"' in INDEX_HTML
    assert "threat-map-svg" in APP_JS
    assert "threat-map-world" in APP_JS
    assert 'viewBox: "0 0 1000 500"' in APP_JS or 'viewBox="0 0 1000 500"' in APP_JS or '"0 0 1000 500"' in APP_JS
    assert "WORLD_LAND" in APP_JS
    assert "/api/threat-map" in APP_JS


def test_map_zoom_functions_and_range() -> None:
    for needle in (
        "zoomInThreatMap",
        "zoomOutThreatMap",
        "setThreatMapZoom",
        "applyThreatMapTransform",
        "threat-map-zoom-in",
        "threat-map-zoom-out",
        "Zoom: ",
        "scale(",
    ):
        assert needle in APP_JS, needle
    assert "Math.max(1, Math.min(4" in APP_JS
    assert "threatMapState.zoom" in APP_JS


def test_map_pan_by_drag() -> None:
    for needle in (
        "initThreatMapPan",
        "mousedown",
        "touchstart",
        "pointerdown",
        "grabbing",
        "panX",
        "panY",
    ):
        assert needle in APP_JS, needle
    assert "cursor: grab" in STYLE_CSS
    assert "cursor: grabbing" in STYLE_CSS


def test_map_reset_and_fullscreen() -> None:
    assert "resetThreatMapView" in APP_JS
    assert "toggleThreatMapFullscreen" in APP_JS
    assert "requestFullscreen" in APP_JS
    assert "fullscreenElement" in APP_JS
    assert "threat-map-reset" in APP_JS
    assert "threat-map-fullscreen" in APP_JS


def test_map_search_and_not_found() -> None:
    for needle in (
        "searchThreatMap",
        "MAP_SEARCH_LOCATIONS",
        "centerThreatMapOn",
        "Not found",
        "threat-map-search",
        "threat-map-search-result",
    ):
        assert needle in APP_JS, needle


def test_map_layer_toggle_changes_css_only() -> None:
    for layer in ("dark", "light", "satellite"):
        assert layer in INDEX_HTML, layer
        assert layer in APP_JS, layer
    assert "setThreatMapLayer" in APP_JS
    assert "data-layer" in APP_JS
    assert "map-layer-light" in STYLE_CSS
    assert "map-layer-satellite" in STYLE_CSS
    start = APP_JS.index("function setThreatMapLayer")
    end = APP_JS.index("function updateThreatMapCluster")
    body = APP_JS[start:end]
    assert "fetch(" not in body
    assert "getJSON" not in body


def test_map_markers_and_info_window() -> None:
    for needle in (
        "threat-marker",
        "marker-fail",
        "marker-pass",
        "marker-blocked",
        "showThreatMapInfo",
        "openThreatMapInfoWindow",
        "onThreatMarkerClick",
        "threat-map-info",
        "Fix in Threat Lab",
        "/dashboard/threat-lab",
        "Blast radius",
        "Playbook",
        "Rs ",
    ):
        assert needle in APP_JS, needle
    assert "marker-pulse" in STYLE_CSS
    assert 'addEventListener("click"' in APP_JS


def test_map_cluster_and_zoom_indicator() -> None:
    for needle in (
        "updateThreatMapCluster",
        "threat-map-cluster",
        "threat-map-zoom-level",
        "FAILs",
        "Zoom: ",
        "clustered",
    ):
        assert needle in APP_JS, needle
    assert "map-cluster-badge" in STYLE_CSS


def test_map_allows_approved_leaflet_cdn() -> None:
    # a) Leaflet 1.9.4 CSS + JS from unpkg or cdnjs (owner-approved CDN).
    assert "leaflet@1.9.4" in INDEX_HTML
    assert "leaflet.css" in INDEX_HTML
    assert "leaflet.js" in INDEX_HTML
    assert ("unpkg.com" in INDEX_HTML) or ("cdnjs.cloudflare.com" in INDEX_HTML)
    # b) CartoDB basemaps: dark_matter + positron.
    frontend = INDEX_HTML + "\n" + APP_JS
    assert "basemaps.cartocdn.com" in frontend
    assert "dark_matter" in frontend
    assert "positron" in frontend
    # c) Esri World Imagery for Satellite layer.
    assert "World_Imagery" in frontend
    assert "server.arcgisonline.com" in frontend or "Esri" in frontend
    # d) OpenStreetMap attribution link.
    assert "OpenStreetMap" in frontend
    # Still blocked: any other map vendor.
    for vendor in (
        "googleapis",
        "maps.googleapis",
        "maps.google",
        "mapbox",
        "mapboxgl",
        "bingmaps",
        "virtualearth",
        "bing.com/maps",
        "hereapi",
        "developer.here",
    ):
        assert vendor not in APP_JS.lower(), vendor
        assert vendor not in INDEX_HTML.lower(), vendor
    # Fallback SVG world map must exist so offline never shows a blank box.
    assert "threat-map-svg" in APP_JS
    assert "threat-map-world" in APP_JS
    assert "WORLD_LAND" in APP_JS
    assert '"0 0 1000 500"' in APP_JS
    assert "showTileFallback" in APP_JS or "tile-fallback" in frontend


def test_modals_resizable_and_draggable() -> None:
    assert INDEX_HTML.count("draggable-modal") >= 2
    assert INDEX_HTML.count("data-modal-drag-handle") >= 2
    assert INDEX_HTML.count("data-modal-resize-handle") >= 2
    assert "initDraggableModals" in APP_JS
    assert "draggable-modal" in STYLE_CSS
    assert ".modal-header" in STYLE_CSS
    assert "cursor: move" in STYLE_CSS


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
    assert isinstance(payload["nodes"], list)
    assert payload["nodes"]
    node = payload["nodes"][0]
    assert set(node) >= {"id", "type", "label", "compromised"}


def test_api_threat_map_empty_shape() -> None:
    payload = client.get("/api/threat-map").json()
    assert payload == {"empty": True, "message": "Run Quick Demo"}
