"""Retired-frontend redirect tests (2026-12-02 deletion).

The classic page (index.html/app.js/...) and the platform shell are
deleted; the console is the single frontend. Every retired URL must
302 to /dashboard/console (never 404), and no shipped frontend file
may still link at the deleted pages or their assets.
"""

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app, follow_redirects=False)
followed = TestClient(app)

WEB = Path("app/dashboard_web")

RETIRED_URLS = (
    "/dashboard",
    "/dashboard/style.css",
    "/dashboard/app.js",
    "/dashboard/enterprise.js",
    "/dashboard/twin.js",
    "/dashboard/defense.js",
    "/dashboard/platform",
    "/dashboard/platform.css",
    "/dashboard/platform.js",
    "/streamlit",
)

RETIRED_FILES = (
    "index.html",
    "style.css",
    "app.js",
    "enterprise.js",
    "twin.js",
    "defense.js",
    "platform.html",
    "platform.css",
    "platform.js",
)


def test_retired_urls_redirect_to_console():
    for url in RETIRED_URLS:
        response = client.get(url)
        assert response.status_code == 302, url
        assert response.headers["location"] == "/dashboard/console", url


def test_followed_dashboard_is_console_shell():
    response = followed.get("/dashboard")
    assert response.status_code == 200
    for marker in ('id="side-nav"', 'id="top-title"', 'id="view"',
                   "/dashboard/console-ui.js", "KryomShield Console"):
        assert marker in response.text, marker


def test_retired_files_deleted_from_disk():
    for name in RETIRED_FILES:
        assert not (WEB / name).exists(), name


def test_console_and_threat_lab_still_serve():
    assert followed.get("/dashboard/console").status_code == 200
    moved = client.get("/dashboard/threat-lab")
    assert moved.status_code == 302
    assert moved.headers["location"] == "/dashboard/console#/threat-lab"


def test_no_old_links_in_shipped_frontend():
    banned = (
        "/dashboard/platform",
        "dashboard#/threat-lab",
        "/dashboard/app.js",
        "/dashboard/style.css",
        "/dashboard/enterprise.js",
        "/dashboard/twin.js",
        "/dashboard/defense.js",
        "/dashboard/platform.js",
        "/dashboard/platform.css",
        'href="/dashboard"',
        "href='/dashboard'",
    )
    for path in sorted(WEB.glob("console*")):
        body = path.read_text(encoding="utf-8")
        for needle in banned:
            assert needle not in body, f"{path.name}: {needle}"
    page_source = Path("app/threat_lab_page.py").read_text(encoding="utf-8")
    for needle in banned:
        assert needle not in page_source, f"threat_lab_page.py: {needle}"
