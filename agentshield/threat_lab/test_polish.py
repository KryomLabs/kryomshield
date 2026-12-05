"""Polish regression tests: no debug output, no banned claims.

Guards the enterprise-polish pass: shipped dashboard JS must not
leak debug logging, engines must not print, and user-facing files
must stay free of the overclaim phrases fixed in P0-1 / P0-6 and
the Final Audit P0 (marketing overclaims).
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WEB = REPO_ROOT / "app" / "dashboard_web"
ENGINES = REPO_ROOT / "agentshield" / "threat_lab"

BANNED_CLAIMS = (
    "24x7 Phone Support", "99.99% SLA", "Human Red Team",
    "Real Hack Simulation", "Dedicated Engineer", "100% secure",
    "unhackable", "SOC2 Certified", "ISO Certified",
    "GDPR Compliant",
)


def test_no_console_log_in_dashboard_js() -> None:
    """Shipped JS has no debug console.log / debugger statements."""
    offenders = []
    for path in sorted(WEB.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        if "console.log" in text or "debugger;" in text:
            offenders.append(path.name)
    assert offenders == []


def test_no_print_in_engines() -> None:
    """Threat Lab engines log via logging, never print()."""
    offenders = []
    for path in sorted(ENGINES.glob("*.py")):
        if path.name.startswith("test_"):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.lstrip().startswith("print("):
                offenders.append(path.name)
                break
    assert offenders == []


def test_no_overclaim_phrases_in_user_facing_files() -> None:
    """Plans/README/SLA/pricing carry no banned overclaims."""
    targets = [WEB / "console-views-gov.js", REPO_ROOT / "README.md",
               REPO_ROOT / "SLA.md", REPO_ROOT / "TERMS.md",
               ENGINES / "pricing_tiers.json"]
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for phrase in BANNED_CLAIMS:
            assert phrase not in text, f"{phrase} in {path.name}"


def test_map_tile_debug_log_removed() -> None:
    """The removed KRYOMSHIELD MAP TILES debug log stays removed."""
    text = (WEB / "console-ui.js").read_text(encoding="utf-8")
    assert "KRYOMSHIELD MAP TILES:" not in text
    assert "setMode" in text  # the mode switch itself still exists
