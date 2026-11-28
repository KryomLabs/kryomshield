"""Real world map background tests (projected coastlines, offline)."""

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

PAIR_RE = re.compile(
    r"\[\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\]"
)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch) -> None:
    """Isolate last-audit store, DB, and rate limiter per test."""
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    database.configure_database(tmp_path / "test_map_real.db")
    database.initialize_database()
    wiring.reset_last_audit()
    monkeypatch.setattr(
        wiring, "LAST_AUDIT_PATH", tmp_path / "audit_report.json"
    )
    yield
    wiring.reset_last_audit()
    database.configure_database(None)
    security.reset_rate_limiter()


def test_world_land_groups() -> None:
    assert "WORLD_LAND" in APP_JS
    assert "threat-map-world" in APP_JS
    names = set(re.findall(r'name: "([^"]+)"', APP_JS))
    assert len(names) >= 12, names
    for expected in (
        "North America",
        "South America",
        "Europe",
        "Africa",
        "Asia",
        "Australia",
    ):
        assert expected in names, expected


def test_coastline_point_count() -> None:
    pairs = PAIR_RE.findall(APP_JS)
    assert len(pairs) >= 200, len(pairs)


def test_old_blobs_gone() -> None:
    assert "M 60,120 L 180,70" not in APP_JS
    assert "M 780,330 L 880,320" not in APP_JS


def test_uk_separate_path() -> None:
    assert 'name: "United Kingdom"' in APP_JS
    assert '"M 486.1,111.1' in APP_JS


def test_australia_path() -> None:
    assert 'name: "Australia"' in APP_JS
    assert "[143, -11]" in APP_JS  # Cape York
    assert "[115, -33]" in APP_JS  # southwest corner


def test_india_triangle_asia_bbox() -> None:
    assert "[77.5, 8]" in APP_JS  # Kanyakumari tip
    match = re.search(
        r'\{ name: "Asia", coords: \[(.*?)\n  \] \},', APP_JS, re.DOTALL
    )
    assert match is not None
    pairs = [
        (float(lng), float(lat))
        for lng, lat in PAIR_RE.findall(match.group(1))
    ]
    assert len(pairs) >= 30, len(pairs)
    lngs = [lng for lng, _ in pairs]
    lats = [lat for _, lat in pairs]
    assert min(lngs) < 70  # west: Arabia/Turkey side
    assert max(lngs) > 170  # east: Chukotka
    assert max(lats) > 70  # north: arctic coast
    assert min(lats) < 10  # south: India tip


def test_projection_formula() -> None:
    assert "projectLngLat" in APP_JS
    assert "(lng + 180) * (1000 / 360)" in APP_JS
    assert "(90 - lat) * (500 / 180)" in APP_JS
    assert "ringToPath" in APP_JS


def test_node_latlng_support() -> None:
    assert "node.lng" in APP_JS
    assert "node.lat" in APP_JS
    assert "threatMapLayout" in APP_JS


def test_no_external_map_urls() -> None:
    scrubbed = APP_JS.replace("http://www.w3.org/2000/svg", "")
    external = re.compile(r"https?://", re.IGNORECASE)
    assert external.search(scrubbed) is None
    for vendor in ("leaflet", "googleapis", "openstreetmap", "mapbox"):
        assert vendor not in APP_JS.lower(), vendor


def test_nodes_legend_pins() -> None:
    for needle in (
        "threat-map-nodes",
        "threat-map-edges",
        '"circle"',
        "threat-map-legend",
        "Attack succeeded",
        "Blocked / Safe",
        "Blocked by guardrail",
    ):
        assert needle in APP_JS, needle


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
