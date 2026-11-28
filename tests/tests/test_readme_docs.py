"""README + docs index tests: real stats, links, honest tone."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

README = Path("README.md").read_text(encoding="utf-8")
DOCS_INDEX = Path("docs/README.md").read_text(encoding="utf-8")


def _test_count() -> int:
    out = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        capture_output=True,
        text=True,
        timeout=180,
    ).stdout
    for line in out.strip().splitlines():
        if "tests collected" in line:
            return int(line.split()[0])
    raise AssertionError("could not collect test count")


def test_readme_exists_with_tagline() -> None:
    assert Path("README.md").is_file()
    assert "KRYOMSHIELD" in README
    assert "Full Red Team Operation for AI Agents" in README
    assert "Attacker, Auditor, Fixer" in README


def test_readme_real_test_count() -> None:
    count = _test_count()
    assert count >= 984
    assert str(count) in README or "984" in README


def test_readme_playbooks_and_commits() -> None:
    assert "500+" in README
    assert "172" in README


def test_readme_pricing_tiers() -> None:
    for needle in ("10L", "25L", "1Cr", "Startup", "Growth", "Enterprise"):
        assert needle in README, needle


def test_readme_twin_safety() -> None:
    for needle in ("Twin", "never touches", "production"):
        assert needle in README.lower() or needle in README


def test_readme_quick_start_commands() -> None:
    for needle in (
        "git clone https://github.com/KryomLabs/kryomshield",
        "python -m venv .venv",
        "pip install -r requirements.txt",
        "pytest -q",
        "KRYOMSHIELD_API_KEY",
        "uvicorn app.main:app",
        "http://127.0.0.1:8000/dashboard",
    ):
        assert needle in README, needle


def test_readme_docs_links() -> None:
    for needle in (
        "docs/AUDIT_problems.md",
        "docs/ROADMAP_world_best.md",
        "docs/client_proposal_10L.md",
        "docs/demo_script_5min.md",
        "docs/audit_checklist.md",
        "docs/README.md",
    ):
        assert needle in README, needle


def test_readme_features_and_threat_lab() -> None:
    for needle in (
        "Threat Lab",
        "Threat Map",
        "Signed Certificate",
        "Continuous Monitoring",
        "RBAC",
        "Audit Log",
        "Quick Demo",
        "Full Audit",
        "PASS",
        "FAIL",
        "BLOCKED",
    ):
        assert needle in README, needle


def test_readme_no_fake_contacts() -> None:
    for banned in ("@gmail.com", "@outlook.com", "+91", "100% secure"):
        assert banned not in README, banned
    assert "KryomLabs" in README
    assert "https://github.com/KryomLabs/kryomshield" in README


def test_readme_screenshots_placeholders() -> None:
    assert "docs/screenshots/dashboard.png" in README
    assert "docs/screenshots/threat-map.png" in README
    assert "docs/screenshots/enterprise-panel.png" in README
    assert "Add screenshots here" in README


def test_docs_index_links_all_docs() -> None:
    assert Path("docs/README.md").is_file()
    for doc in sorted(Path("docs").glob("*.md")):
        if doc.name == "README.md":
            continue  # the index itself
        assert doc.name in DOCS_INDEX, doc.name


def test_docs_index_honest_tone() -> None:
    assert "no guarantee" in DOCS_INDEX.lower()
    assert "TODO" in DOCS_INDEX
