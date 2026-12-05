"""Parity migration tests: 10 MISSING features moved into the console.

Each test fetches the SERVED console bundle (proving the browser gets
the new code) and asserts the migrated UI markers + backend wiring.
Backends already existed; these tests pin the frontend side only.
Numbering follows DASHBOARD_PARITY.md section 3.
"""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def _served(name):
    response = client.get(f"/dashboard/{name}")
    assert response.status_code == 200, name
    return response.text


def test_migration_1_provider_settings_modal_on_screen_24():
    """Item 1: screen 24 card + settings drawer (catalog/save/test)."""
    js = _served("console-views-gov.js")
    for marker in (
        "Provider Settings (LLM)",
        "ps-open",
        "Open Provider Settings",
        'openDrawer("Provider Settings"',
        "/settings/catalog",
        "/settings/provider",
        "/settings/provider/test",
        "Test Connection",
        "ps-save",
        "ps-test",
    ):
        assert marker in js, marker


def test_migration_2_runtime_sandbox_on_screen_13():
    """Item 2: Call Tool + kill toggle + Reset + Board Report."""
    js = _served("console-views-defense.js")
    for marker in (
        "Runtime Live Sandbox",
        "SIMULATED TWIN",
        "Call Tool",
        "rt-call",
        "Engage Kill-Switch",
        "rt-kill",
        "rt-reset",
        "Reset",
        "Board Report",
        "rt-board",
        "/api/runtime/tool-call",
        "/api/runtime/kill",
        "/api/runtime/reset",
        "/api/runtime/stats/",
        "/api/runtime/board-report/",
        "twin_consent",
        "REQUIRE_APPROVAL",
        "kill_switch_active",
    ):
        assert marker in js, marker


def test_migration_3_blast_radius_button_on_screen_07():
    """Item 3: blast-radius calculator posts real twin endpoint."""
    js = _served("console-views-twin.js")
    for marker in (
        "Blast Radius",
        "br-run",
        "Calculate Blast Radius",
        "/api/twin/assets",
        "/api/twin/blast-radius",
        "compromised_asset_id",
        "affected_assets",
        "No assets to assess",
    ):
        assert marker in js, marker


def test_migration_4_gateway_health_on_screen_13():
    """Item 4: per-provider gateway status from measured health."""
    js = _served("console-views-defense.js")
    for marker in (
        "Provider Gateway Health",
        "/api/provider-health",
    ):
        assert marker in js, marker


def test_migration_5_continuous_monitoring_on_screen_02():
    """Item 5: monitor table from stored audit; trend NOT migrated."""
    js = _served("console-views-command.js")
    for marker in (
        "Continuous Monitoring",
        "/api/threat-map",
        "No trend line",
        "weekly posture audit",
        "last-audit",
    ):
        assert marker in js, marker
    # Classic trend lived in browser localStorage: must not migrate.
    assert "localStorage.getItem" not in js
    assert "localStorage.setItem" not in js


def test_migration_6_framework_health_on_screen_08():
    """Item 6: per-framework health from registry + synced tags."""
    js = _served("console-views-twin.js")
    for marker in (
        "Framework Health",
        "/agents",
        "/api/export/framework-tags",
        "openai_agents",
        "not connected",
    ):
        assert marker in js, marker


def test_migration_7_registry_form_in_org_profile_s4():
    """Item 7: Connect App registry form + list in section 4."""
    js = _served("console-views-org.js")
    for marker in (
        "Connected App Registry",
        "rg-go",
        "Register app",
        'api.post("/agents"',
        "rg-endpoint",
        "rg-framework",
        "/api/export/framework-tags",
        "No connected apps yet",
    ):
        assert marker in js, marker


def test_migration_8_threat_lab_deep_link_fixed():
    """Item 8: console links the in-console Threat Lab (classic retired)."""
    js = _served("console-views-redteam.js")
    assert "#/threat-lab" in js
    assert "/dashboard/threat-lab" not in js
    assert "dashboard#/threat-lab" not in js
    # Old URL redirects to the console view (threat_lab_page registers it).
    response = client.get("/dashboard/threat-lab", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console#/threat-lab"


def test_migration_9_layer_viz_on_screen_13():
    """Item 9: 7-layer stack rendered from /dashboard/layers."""
    js = _served("console-views-defense.js")
    for marker in (
        "7-Layer Defense",
        "/dashboard/layers",
        "layer-stack",
        "layer-num",
    ):
        assert marker in js, marker
    css = _served("console.css")
    assert ".layer-stack" in css
    assert ".layer-num" in css


def test_migration_10_uptime_kpi_detail_on_screen_01():
    """Item 10: per-provider success % from measured scan evidence."""
    js = _served("console-views-command.js")
    for marker in (
        "Provider Uptime",
        "Provider Uptime Detail",
        "/api/provider-health",
        "Scan success",
        "No provider data yet",
    ):
        assert marker in js, marker
    assert "Math.random" not in js
