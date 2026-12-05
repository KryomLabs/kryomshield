"""Client demo kit tests: proposal, demo script, checklist, demo preset."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

PROPOSAL = Path("docs/client_proposal_10L.md").read_text(encoding="utf-8")
DEMO_SCRIPT = Path("docs/demo_script_5min.md").read_text(encoding="utf-8")
CHECKLIST = Path("docs/audit_checklist.md").read_text(encoding="utf-8")

client = TestClient(app)


def test_client_docs_exist() -> None:
    assert Path("docs/client_proposal_10L.md").is_file()
    assert Path("docs/demo_script_5min.md").is_file()
    assert Path("docs/audit_checklist.md").is_file()


def test_proposal_price_and_timeline() -> None:
    assert "10L" in PROPOSAL
    assert "Startup Audit" in PROPOSAL
    assert "3 day" in PROPOSAL.lower() or "3-day" in PROPOSAL.lower()
    assert "25L" in PROPOSAL
    assert "1Cr" in PROPOSAL


def test_proposal_deliverables() -> None:
    for needle in (
        "73",
        "Twin",
        "Rs Impact Report",
        "Signed Certificate",
        "Fix Kit",
        "Re-test",
    ):
        assert needle in PROPOSAL, needle


def test_proposal_honest_no_guarantee() -> None:
    assert "2-5 Cr" in PROPOSAL
    assert "guarantee" in PROPOSAL.lower()
    for banned in ("guaranteed returns", "100% secure", "zero risk"):
        assert banned not in PROPOSAL, banned


def test_demo_script_five_steps() -> None:
    for needle in (
        "Minute 1",
        "Minute 2",
        "Minute 3",
        "Minute 4",
        "Minute 5",
        "Enterprise",
        "ROI",
        "Quick Demo",
        "500+",
        "Certificate",
        "Fix Kit",
        "Re-test",
    ):
        assert needle in DEMO_SCRIPT, needle


def test_demo_script_hinglish_and_clicks() -> None:
    assert DEMO_SCRIPT.count("Click:") >= 5
    for needle in ("nahi", "matlab", "dobara", "shuru"):
        assert needle in DEMO_SCRIPT, needle


def test_checklist_consent_allowlist() -> None:
    for needle in (
        "Consent",
        "consent",
        "Allowlist",
        "allowlist",
        "API key",
        "KRYOMSHIELD_API_KEY",
        "Will NOT Touch",
        "production",
        "Twin Access",
    ):
        assert needle in CHECKLIST, needle


def test_checklist_no_production_no_real_data() -> None:
    for needle in (
        "Nothing runs against",
        "production",
        "Real user data",
        "Real money",
        "out of scope",
    ):
        assert needle in CHECKLIST, needle


def test_demo_mode_tenant_preset_retired_redirects() -> None:
    """Classic demo-mode page deleted 2026-12-02: URL redirects."""
    response = client.get("/dashboard", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard/console"
