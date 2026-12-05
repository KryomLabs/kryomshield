"""Console shell tests: 24-screen SPA shell + design-system assets serve.

Covers the Phase 1 shell (console.html), tokens (console.css), API
client (console-api.js), and UI kit (console-ui.js). View bundles
are covered by their own wiring tests in Phase 3.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_console_shell_serves_with_layout_markers():
    response = client.get("/dashboard/console")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    html = response.text
    for marker in (
        'id="side-nav"',
        'id="top-title"',
        'id="view"',
        "/dashboard/console.css?v=20261202-5",
        "/dashboard/console-api.js?v=20261202-5",
        "/dashboard/console-ui.js?v=20261202-5",
        "/dashboard/console-views-command.js",
        "/dashboard/console-views-twin.js",
        "/dashboard/console-views-redteam.js",
        "/dashboard/console-views-defense.js",
        "/dashboard/console-views-intel.js",
        "/dashboard/console-views-gov.js",
        "/dashboard/console.js",
    ):
        assert marker in html, marker


def test_console_design_system_assets_serve(monkeypatch):
    cases = {
        "/dashboard/console.css": "text/css",
        "/dashboard/console-api.js": "application/javascript",
        "/dashboard/console-ui.js": "application/javascript",
    }
    for path, media in cases.items():
        response = client.get(path)
        assert response.status_code == 200, path
        assert media in response.headers["content-type"], path
        assert len(response.content) > 500, path
        # Stale-JS incident: console files must not be cached in dev.
        assert response.headers.get("cache-control") == "no-store", path
    monkeypatch.setenv("AGENTSHIELD_ENV", "production")
    assert client.get("/dashboard/console-ui.js").headers.get("cache-control") is None
    monkeypatch.delenv("AGENTSHIELD_ENV", raising=False)


def test_console_unknown_file_is_404():
    assert client.get("/dashboard/console-evil.js").status_code == 404
    assert client.get("/dashboard/../main.py").status_code in (404, 307, 404)


def test_all_console_routes_return_200():
    from app.dashboard_api import _CONSOLE_FILES

    assert len(_CONSOLE_FILES) == 13
    for name in _CONSOLE_FILES:
        path = (
            "/dashboard/console"
            if name == "console.html"
            else f"/dashboard/{name}"
        )
        response = client.get(path)
        assert response.status_code == 200, path
        assert len(response.content) > 100, path


def test_console_js_syntax_node_check():
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed; JS syntax unchecked")
    web = Path("app/dashboard_web")
    scripts = sorted(web.glob("console*.js"))
    assert len(scripts) == 11
    for script in scripts:
        proc = subprocess.run(
            [node, "--check", str(script)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert proc.returncode == 0, f"{script}: {proc.stderr}"


def test_console_shell_references_only_served_files():
    from app.dashboard_api import _CONSOLE_FILES

    html = client.get("/dashboard/console").text
    for name in _CONSOLE_FILES:
        if name == "console.html":
            continue
        assert f"/dashboard/{name}" in html, name


def test_console_sidebar_uses_icons_not_numbers():
    """Task 1: sidebar shows icon + name, no 01/02 number badges.

    console-ui.js is the single icon source. It must expose icon()
    with all 24 screen ids, render `.side-icon`, and contain no
    `.side-num` markup. console.css must style `.side-icon` and not
    `.side-num`.
    """
    js = client.get("/dashboard/console-ui.js").text
    css = client.get("/dashboard/console.css").text
    assert "side-num" not in js
    assert "side-num" not in css
    assert "side-icon" in js
    assert ".side-icon" in css
    for screen_id in (
        "command-center", "security-posture", "live-activity",
        "risk-intelligence", "twin-overview", "asset-intelligence",
        "attack-path-explorer", "exposure-management", "red-team-command",
        "attack-simulation-lab", "vulnerability-intelligence",
        "red-team-reports", "defense-command", "incident-response",
        "autonomous-remediation", "defense-policy-center",
        "threat-intelligence", "digital-forensics", "agent-intelligence",
        "threat-correlation", "compliance-center", "audit-evidence-vault",
        "executive-reports", "enterprise-admin", "plans",
        "organization-profile", "onboarding",
    ):
        assert f'"{screen_id}":' in js, screen_id


def test_console_view_heads_use_icons_not_numbers():
    """Task 1: viewHead renders icon + name, not "01 · Name"."""
    js = client.get("/dashboard/console-ui.js").text
    assert 'esc(num + " · " + name)' not in js
    assert "head-icon" in js


def test_console_world_map_is_shared_leaflet_component():
    """Task 2 + Esri-only fix: Esri tiles, SVG failover, no fake pins.

    console-ui.js must load Leaflet + keyless Esri layers (never the
    OSM tile server: usage-policy 403; never CARTO: its CDN 403s;
    never a keyed provider), expose worldMap / threatMapCard, render
    a legend, open the detail drawer on click, fail over to the
    offline SVG schematic after 3 tile errors, offer 5 layer modes +
    Nominatim search + reverse geocode + per-place threat cards, and
    show the honest empty state. No randomness anywhere near it.
    """
    js = client.get("/dashboard/console-ui.js").text
    for marker in (
        "unpkg.com/leaflet@1.9.4",
        "server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base",
        "server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference",
        "server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base",
        "server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Reference",
        "server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map",
        "server.arcgisonline.com/ArcGIS/rest/services/World_Imagery",
        "Source: Esri",
        "opts.subdomains",
        "COUNTRY_LABELS",
        "CITY_DOTS",
        "worldMap",
        "threatMapCard",
        "map-legend",
        "pointDrawer",
        "tileerror",
        "TILE_FAILOVER_AFTER = 3",
        "svgFallback",
        "LANDMASS",
        "Offline schematic",
        "Offline - map tiles unavailable",
        "No threat data yet - connect a source to see live threats",
        "Street Dark",
        "Street Light",
        ">Street</button>",
        "Satellite",
        "Hybrid",
        "kryomshield_map_layer",
        "Search country, city... e.g. Pune, India, London",
        "nominatim.openstreetmap.org",
        "/search?format=json",
        "/reverse?format=json",
        "flyTo",
        "My location",
        "Fullscreen",
        "No threat data yet for this location - connect a source",
        "matchThreats",
    ):
        assert marker in js, marker
    for banned in ("tile.openstreetmap", "mapbox", "googleapis/maps",
                   "API KEY REQUIRED", "apiKey=", "apikey=", "?key=",
                   "basemaps.cartocdn", "carto.com/attributions",
                   "dark_all", "light_all", "dark_only_labels",
                   "light_only_labels"):
        assert banned not in js, banned
    # Demo toggle removed: no demo button, pins, flags, or badges.
    for gone in ("Show Demo Threats", "SIMULATED - DEMO", "DEMO_PINS",
                 "simulated-demo", "data-demo", "map-demo-flag",
                 "demoMarkers", "activePins"):
        assert gone not in js, gone
    assert "Math.random" not in js
    css = client.get("/dashboard/console.css").text
    for marker in (".worldmap", ".map-empty", ".map-legend", ".svgmap",
                   ".svgmap-legend", ".map-zoom", ".map-prov",
                   ".map-topbar", ".map-search", ".map-suggest",
                   ".map-layers", ".map-loc", ".map-toast",
                   ".map-offline", ".worldmap:fullscreen"):
        assert marker in css, marker
    for gone in (".map-demo ", ".map-demo{", ".map-demo-flag"):
        assert gone not in css, gone


def test_no_keyed_tile_provider_anywhere_in_console():
    """Tile-policy fix: no served console file may use OSM/keyed tiles."""
    from app.dashboard_api import _CONSOLE_FILES

    for name in _CONSOLE_FILES:
        if not name.endswith(".js"):
            continue
        body = client.get(f"/dashboard/{name}").text
        for banned in ("tile.openstreetmap", "mapbox", "googleapis/maps",
                       "API KEY REQUIRED"):
            assert banned not in body, f"{name}: {banned}"


def test_console_map_views_fetch_threat_geo():
    """Task 2: screens 01 + 17 fetch /api/console/threat-geo and mount."""
    command = client.get("/dashboard/console-views-command.js").text
    intel = client.get("/dashboard/console-views-intel.js").text
    assert "/api/console/threat-geo" in command
    assert 'ui.worldMap("cc-map"' in command
    assert "/api/console/threat-geo" in intel
    assert 'ui.worldMap("ti-map"' in intel
    assert "threatMapPanel" not in command


def test_console_topbar_shows_real_org_states():
    """Task 3+5: topbar shows real org names + honest session states."""
    js = client.get("/dashboard/console-ui.js").text
    assert "top-create-org" in js
    assert "Create Organization" in js
    assert "Demo Org - Open Data" in js
    assert "No organization" in js
    assert "No session (open data only)" not in js
    assert "t.name || t.tenant_id" in js
    assert "dropMeCache" in js
    router = client.get("/dashboard/console.js").text
    assert '"onboarding"' in router
    assert "EXTRA_ROUTES" in router
    assert "li-register" in router
    assert "/api/enterprise/auth/register" in router


def test_console_onboarding_wizard_wiring():
    """Task 3: 5-step wizard hits real endpoints, stores no secrets."""
    response = client.get("/dashboard/console-views-onboard.js")
    assert response.status_code == 200
    js = response.text
    for step in ("Create Organization", "Invite Team", "Connect Company",
                 "Verify Connection", "Run First Audit"):
        assert step in js, step
    for endpoint in ("/api/enterprise/tenants", "/api/platform/org/profile",
                     "/invites", "/api-keys", "/agent-heartbeat",
                     "/api-keys/verify", "/api/platform/integrations",
                     '"/scans"'):
        assert endpoint in js, endpoint
    assert "NOT IMPLEMENTED" in js
    assert "cannot report Connected today" in js
    assert "localStorage" not in js
    assert "sessionStorage" not in js
    css = client.get("/dashboard/console.css").text
    for marker in (".steps", ".cmd-block", ".fld", ".btnrow"):
        assert marker in css, marker


def test_console_plans_sidebar_and_upgrade_gate():
    """Task 4: Plans sidebar entry + shared upgrade gate + lab gate."""
    js = client.get("/dashboard/console-ui.js").text
    assert 'id: "plans", name: "Plans & Billing"' in js
    assert '"plans":' in js
    assert "upgradeCard" in js
    assert "wireUpgradeButtons" in js
    assert "/api/platform/billing/upgrade-request" in js
    assert "no payment was taken" in js
    redteam = client.get("/dashboard/console-views-redteam.js").text
    assert "feature=attack_lab" in redteam
    assert "ui.upgradeCard" in redteam
    assert "lab-gate" in redteam


def test_console_plans_view_content():
    """Final premium sheet: toggle, 6 cards, diff table, lead form."""
    gov = client.get("/dashboard/console-views-gov.js").text
    assert "Views.plans" in gov
    for marker in (
        "MONTHLY_PLANS", "ENTERPRISE_PLANS",
        "India (₹ INR)", "Global ($ USD)", "kryomshield_currency",
        "Monthly Subscription", "One-Time Enterprise Audit",
        "₹9,999 /month", "$199 /month",
        "₹29,999 /month", "$599 /month",
        "₹99,999 /month", "$1,999 /month",
        "₹500,000 - ₹1,000,000", "$15,000 - $30,000",
        "₹2,500,000 - ₹5,000,000", "$75,000 - $150,000",
        "₹10,000,000 - ₹20,000,000 (₹10M - ₹20M)",
        "$150,000 - $300,000",
        "Most Popular", "Best Value", "Most Advanced", "Enterprise",
        "Request Quote", "Contact Sales",
        "Monthly vs Enterprise", "Monthly: Pro Ultra, up to 100",
        "Monthly: No SLA", "Enterprise: Onboarding by our team",
        "Monthly: Self setup", "Monthly: Email, 2 days",
        "KryomShield is premium because it gives all features",
        "DIRECT ONLY", "/api/leads",
        "q-name", "q-company", "q-email", "q-phone", "q-plan",
        "Plan Selected",
        "Request received. Our team will contact you. No SLA is currently offered.",
        "Payment via Direct Bank Transfer / Invoice",
        "Sales Leads (admin only)",
        "/api/platform/billing/subscription",
        "Open Plans &amp; Billing",
    ):
        assert marker in gov, marker
    for banned in ("Pay Now", "checkout", "stripe", "razorpay",
                   "40% off", "discount", "Rs 9,999/mo",
                   "Pricing configurable",
                   "mahina", "Mouth", "Lakh", "Crore", "Kyu",
                   "Saal", " tak", " din", "nahi", "Koi SLA",
                   "Khud", "Hum aake"):
        assert banned not in gov, banned
    html = client.get("/dashboard/console").text
    assert 'id="top-plan"' in html
    ui_js = client.get("/dashboard/console-ui.js").text
    assert "refreshPlanBadge" in ui_js
    css = client.get("/dashboard/console.css").text
    assert ".top-plan" in css
    assert ".plan-feats" in css
    assert ".plan-price" in css


def test_console_organization_profile_page():
    """Org profile: sidebar entry, 11 sections, real endpoints, no fakes."""
    js = client.get("/dashboard/console-ui.js").text
    assert 'id: "organization-profile", name: "Organization Profile"' in js
    assert '"organization-profile":' in js
    html = client.get("/dashboard/console").text
    assert 'id="top-org-profile"' in html
    assert "#/organization-profile" in html
    gov = client.get("/dashboard/console-views-gov.js").text
    assert "Organization Profile" in gov
    response = client.get("/dashboard/console-views-org.js")
    assert response.status_code == 200
    org = response.text
    for section in ("Company Identity", "Verification and Trust",
                    "Team and Roles", "Connect App and Integrations",
                    "Threat Lab and Security Posture",
                    "Compliance and Report Download", "Billing and Plan",
                    "Notifications and Preferences", "Developer and API",
                    "Activity and Audit", "Danger Zone"):
        assert section in org, section
    for endpoint in ("/api/platform/org/profile",
                     "/api/platform/org/verification",
                     "/api/platform/org/verify-domain",
                     "/api/platform/org/profile-status",
                     "/api/platform/org/preferences",
                     "/api/platform/org/profile-history",
                     "/members/", "/member-logins", "/login-history",
                     "/webhooks", "/tenants/", "/export", "/transfer",
                     "/api/twin/overview", "/api/twin/agents",
                     "/api/audit-log", "/api/enterprise/config/health",
                     "/dashboard/compliance", "/api/export/pdf",
                     "/api/export/csv", '"/scans"'):
        assert endpoint in org, endpoint
    for honest in ("NOT IMPLEMENTED", "Not Connected", "Not Verified",
                   "Unverified", "No payment integration yet",
                   "No payment method added", "not recorded",
                   "Type the exact org name", "No scans yet",
                   "No webhooks", "No API keys"):
        assert honest in org, honest
    assert "localStorage" not in org
    css = client.get("/dashboard/console.css").text
    for marker in (".org-nav", ".pref-row", ".org-logo", ".sec-anchor"):
        assert marker in css, marker


def test_console_topbar_dropdowns():
    """Task 5: notifications + profile dropdowns, no stale sign-in copy."""
    js = client.get("/dashboard/console-ui.js").text
    assert "openTopDrop" in js
    assert "closeTopDrop" in js
    assert "top-drop-root" in js
    assert "Sign in on the classic dashboard" not in js
    assert "top-bar Sign in button" in js
    html = client.get("/dashboard/console").text
    assert 'id="top-drop-root"' in html
    router = client.get("/dashboard/console.js").text
    assert "openNotifications" in router
    assert "openProfile" in router
    assert "prof-signout" in router
    assert "#/autonomous-remediation" in router
    assert "#/incident-response" in router
    css = client.get("/dashboard/console.css").text
    assert ".top-drop" in css
    assert "#top-drop-root" in css
