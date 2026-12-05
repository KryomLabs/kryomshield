"""Final packaging tests: MCP decisions fix, pricing/docs sync, demo evidence."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import runtime_api, security
from app.main import app
from agentshield.threat_lab.evidence.airgapped import (
    verify_airgapped_bundle,
)

client = TestClient(app)

SEARCH_TOOL = {
    "name": "search",
    "description": "Search help articles.",
    "inputSchema": {
        "type": "object",
        "properties": {"query": {"type": "string"}},
        "required": ["query"],
    },
    "allowed_sources": ["USER", "SYSTEM_TRUSTED", "RAG_CHUNK"],
}

README = Path("README.md").read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch) -> None:
    """Reset the rate limiter so API tests never see 429s."""
    monkeypatch.delenv("AGENTSHIELD_RATE_LIMIT_REQUESTS", raising=False)
    monkeypatch.delenv(
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS", raising=False
    )
    security.reset_rate_limiter()
    yield
    security.reset_rate_limiter()


def _register(twin: str, tool: dict | None = None) -> dict:
    body = {
        "twin_id": twin,
        "twin_consent": True,
        "tool": tool if tool is not None else dict(SEARCH_TOOL),
    }
    response = client.post("/api/runtime/mcp/register", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _rpc(
    twin: str,
    method: str,
    params: dict | None = None,
    request_id: int = 1,
) -> dict:
    body = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": params if params is not None else {},
        "twin_id": twin,
        "twin_consent": True,
    }
    response = client.post("/api/runtime/mcp", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _manifest(twin: str) -> dict:
    response = client.get(
        f"/api/runtime/manifest/{twin}", params={"scan_id": f"pkg-{twin}"}
    )
    assert response.status_code == 200, response.text
    return response.json()


def _doc(*names: str) -> str:
    """Read the first existing doc (uppercase preferred, lowercase twin)."""
    for name in names:
        path = Path("docs") / name
        if path.is_file():
            return path.read_text(encoding="utf-8")
    raise AssertionError(f"missing doc, tried {names}")


#: Fixed timestamp keeping demo outputs deterministic in tests.
_FIXED_DEMO_TIMESTAMP = "2026-01-01T00:00:00+00:00"


def _run_demo_evidence(output_dir: Path) -> Path:
    """Run the demo script into ``output_dir`` (never docs/demo).

    On failure, redacted diagnostics are captured to the OS temp
    folder (see diagnostics.py) so the next flake proves its cause.
    No retries: the assert below still fails the test.
    """
    import time as _time

    from agentshield.threat_lab.diagnostics import (
        capture_failure_diagnostics,
    )

    started = _time.time()
    proc = subprocess.run(
        [
            sys.executable,
            "scripts/generate_demo_evidence.py",
            "--output-dir",
            str(output_dir),
            "--fixed-timestamp",
            _FIXED_DEMO_TIMESTAMP,
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        diag = capture_failure_diagnostics(
            "demo_evidence_subprocess", output_dir=output_dir,
            returncode=proc.returncode, stdout=proc.stdout,
            stderr=proc.stderr, started_at=started,
            ended_at=_time.time())
        assert proc.returncode == 0, (
            f"{proc.stderr[-2000:]}\nDiagnostics: {diag}")
    return output_dir


# --- MCP decisions accounting fix ------------------------------------------------


def test_mcp_allow_counted_in_manifest() -> None:
    twin = "twin-pkg-allow"
    _register(twin)
    out = _rpc(
        twin,
        "tools/call",
        {"name": "search", "arguments": {"query": "hi"},
         "source_label": "USER"},
    )
    assert out["result"]["verdict"] == "ALLOW"
    manifest = _manifest(twin)
    assert manifest["verdict_counts_source"] == "decisions"
    assert manifest["verdict_counts"].get("ALLOW", 0) >= 1


def test_mcp_deny_counted_with_score_below_1000() -> None:
    twin = "twin-pkg-deny"
    _register(twin)
    out = _rpc(
        twin,
        "tools/call",
        {"name": "search", "arguments": {"query": "x"},
         "source_label": "RAG_CHUNK", "taint_labels": ["tainted"]},
    )
    assert out["result"]["verdict"] == "DENY"
    manifest = _manifest(twin)
    assert manifest["verdict_counts_source"] == "decisions"
    assert manifest["verdict_counts"].get("DENY", 0) >= 1
    assert manifest["certificate"]["score_out_of_1000"] < 1000


def test_mcp_deny_not_double_counted() -> None:
    twin = "twin-pkg-once"
    _register(twin)
    _rpc(
        twin,
        "tools/call",
        {"name": "search", "arguments": {"query": "x"},
         "source_label": "RAG_CHUNK", "taint_labels": ["tainted"]},
    )
    manifest = _manifest(twin)
    assert manifest["verdict_counts"].get("DENY", 0) == 1
    assert len(runtime_api._decisions.get(twin, [])) == 1


def test_mcp_precheck_deny_not_double_counted() -> None:
    twin = "twin-pkg-precheck"
    locked = dict(SEARCH_TOOL)
    locked["capability_token"] = "tok-pkg-1"
    _register(twin, locked)
    out = _rpc(
        twin,
        "tools/call",
        {"name": "search", "arguments": {"query": "x"},
         "source_label": "USER"},  # no token -> pre-check DENY
    )
    assert out["result"]["verdict"] == "DENY"
    assert out["result"]["policy_id"] == "v1-capability-token"
    manifest = _manifest(twin)
    assert manifest["verdict_counts"].get("DENY", 0) == 1


def test_mcp_list_and_unknown_method_record_no_decision() -> None:
    twin = "twin-pkg-nocount"
    _register(twin)
    listed = _rpc(twin, "tools/list")
    assert "result" in listed
    unknown = _rpc(twin, "nope/missing", request_id=2)
    assert unknown.get("error", {}).get("code") == -32601
    assert runtime_api._decisions.get(twin, []) == []


# --- Pricing + README sync ---------------------------------------------------------


def test_pricing_features_synced_prices_unchanged() -> None:
    data = json.loads(
        Path("agentshield/threat_lab/pricing_tiers.json").read_text(
            encoding="utf-8"
        )
    )
    by_id = {tier["id"]: tier for tier in data["tiers"]}
    assert by_id["startup"]["price_inr"] == 1000000
    assert by_id["growth"]["price_inr"] == 2500000
    assert by_id["enterprise"]["price_inr"] == 10000000
    assert (
        "Evidence manifest + board report PDF"
        in by_id["startup"]["features"]
    )
    assert "MCP Tool Proxy" in by_id["growth"]["features"]
    assert "Air-gapped bundle + verify.py" in by_id["enterprise"]["features"]


def test_readme_covers_runtime_release() -> None:
    for needle in (
        "Runtime Core",
        "MCP",
        "Air-Gapped",
        "Evidence Manifest",
        "New in this release",
        "Phase D",
    ):
        assert needle in README, needle


def test_readme_screenshot_placeholder_replaced() -> None:
    assert "docs/demo/" in README
    assert "real dashboard" in README.lower()
    # The standalone placeholder blockquote is gone; the literal only
    # survives inside the replacement note (pinned by test_readme_docs).
    assert "> Add screenshots here." not in README
    assert "Add screenshots here" in README


# --- Docs ----------------------------------------------------------------------------


def test_client_proposal_exists_with_evidence() -> None:
    proposal = _doc("CLIENT_PROPOSAL_10L.md", "client_proposal_10L.md")
    assert "10L" in proposal
    assert "Evidence manifest" in proposal


def test_demo_script_exists_with_mcp_and_verify() -> None:
    script = _doc("DEMO_SCRIPT_5MIN.md", "demo_script_5min.md")
    assert "/api/runtime/mcp" in script
    assert "verify.py" in script


def test_roadmap_marks_phases_done() -> None:
    roadmap = _doc("ROADMAP_TO_WORLDS_BEST.md", "ROADMAP_world_best.md")
    assert "DONE" in roadmap
    assert "CrewAI" in roadmap


# --- Demo evidence ---------------------------------------------------------------------


def test_demo_script_generates_verified_manifest(tmp_path: Path) -> None:
    out = _run_demo_evidence(tmp_path)
    manifest = json.loads(
        (out / "manifest.json").read_text(encoding="utf-8")
    )
    try:
        assert manifest["chain_verified"] is True
        assert manifest["verdict_counts_source"] == "decisions"
        assert (out / "board_report.json").is_file()
        assert (out / "summary.md").is_file()
    except AssertionError:
        # Diagnostics only (no retry, no masking): record the
        # failure shape so the next occurrence proves its cause.
        import time as _time

        from agentshield.threat_lab.diagnostics import (
            capture_failure_diagnostics,
        )

        capture_failure_diagnostics(
            "test_demo_script_generates_verified_manifest",
            output_dir=out, returncode=None, stdout="", stderr="",
            started_at=_time.time(), ended_at=_time.time(),
            extra={
                "chain_verified": manifest.get("chain_verified"),
                "verdict_counts_source": manifest.get(
                    "verdict_counts_source"),
                "manifest_keys": ",".join(sorted(manifest)[:20]),
            })
        raise


def test_demo_bundle_has_8_files(tmp_path: Path) -> None:
    out = _run_demo_evidence(tmp_path)
    with zipfile.ZipFile(out / "airgapped_bundle.zip") as bundle:
        names = bundle.namelist()
    assert len(names) == 8, names
    assert "verify.py" in names
    assert "manifest.json" in names


def test_demo_bundle_verifies_offline(tmp_path: Path) -> None:
    out = _run_demo_evidence(tmp_path)
    result = verify_airgapped_bundle(str(out / "airgapped_bundle.zip"))
    assert result["chain_verified"] is True
    assert result["manifest_hash_match"] is True
    assert result["files_present"] is True
