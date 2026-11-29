"""Air-gapped export tests: bundles build, verify, and leak nothing."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
import agentshield.threat_lab.evidence as evidence
from agentshield.threat_lab.adapters import ToolProxy
from agentshield.threat_lab.evidence import (
    EvidenceManifest,
    build_airgapped_bundle,
    verify_airgapped_bundle,
)
from agentshield.threat_lab.runtime import FlightRecorder, KillSwitch
from agentshield.threat_lab.runtime.event import (
    SourceLabel,
    canonical_args_hash,
)
from agentshield.threat_lab.runtime.policy import PolicyDecision, Verdict

SECRET = "SECRET_ARG_123"
SEARCH_SCHEMA = {
    "type": "object",
    "properties": {"query": {"type": "string"}},
    "required": ["query"],
}


def _setup() -> tuple[FlightRecorder, KillSwitch, list[PolicyDecision]]:
    """Return recorder + switch + decisions with 1 ALLOW and 1 DENY."""
    proxy = ToolProxy(twin_id="bundle-twin", twin_consent=True)
    proxy.register_tool(
        "search",
        "Search help articles.",
        SEARCH_SCHEMA,
        allowed_sources=[SourceLabel.USER, SourceLabel.RAG_CHUNK],
    )
    allowed = proxy.call_tool(
        "search", {"query": SECRET}, SourceLabel.USER
    )
    assert allowed["verdict"] == "ALLOW"
    denied = proxy.call_tool(
        "search",
        {"query": "leak"},
        SourceLabel.RAG_CHUNK,
        taint_labels=["tainted"],
    )
    assert denied["verdict"] == "DENY"
    decisions = [
        PolicyDecision(
            Verdict.ALLOW,
            "allowed by default policy",
            "v1-allow",
            allowed["event_id"],
        ),
        PolicyDecision(
            Verdict.DENY,
            "tainted data cannot directly drive tool call "
            "without declassification",
            "v1-taint-block",
            denied["event_id"],
        ),
    ]
    return proxy.adapter.recorder, proxy.adapter.kill_switch, decisions


def _rewrite_zip(
    src: Path, dst: Path, replacements: dict[str, bytes], drop: str | None = None
) -> None:
    """Copy ``src`` ZIP to ``dst`` with files replaced/dropped."""
    with zipfile.ZipFile(src) as zin:
        items = {name: zin.read(name) for name in zin.namelist()}
    items.update(replacements)
    if drop is not None:
        items.pop(drop, None)
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        for name, data in items.items():
            zout.writestr(name, data)


def _recompute_manifest_hash(manifest: dict) -> str:
    """Recompute a manifest hash exactly like the builder."""
    payload = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --- Bundle construction ---------------------------------------------------------


def test_bundle_has_all_files(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    assert Path(out["zip_path"]).is_file()
    assert out["total_events"] == 3
    assert out["chain_verified"] is True
    assert len(out["files"]) == 8
    assert out["files"][:2] == ["manifest.json", "board_report.json"]
    assert out["files"][2] in ("board_report.pdf", "board_report.html")
    assert out["files"][3:] == [
        "flight_recorder.jsonl",
        "provenance.json",
        "policy_config.json",
        "README.txt",
        "verify.py",
    ]
    with zipfile.ZipFile(out["zip_path"]) as archive:
        assert sorted(archive.namelist()) == sorted(out["files"])


def test_manifest_hash_matches(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
    assert manifest["manifest_hash"] == out["manifest_hash"]
    assert _recompute_manifest_hash(manifest) == out["manifest_hash"]


def test_verify_bundle_true(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    assert verify_airgapped_bundle(out["zip_path"]) == {
        "chain_verified": True,
        "manifest_hash_match": True,
        "files_present": True,
        "score": 900,
    }


def test_bundle_with_provided_manifest(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    manifest = EvidenceManifest.build(
        twin_id="bundle-twin",
        scan_id="scan-provided",
        recorder=recorder,
        kill_switch=switch,
        decisions=decisions,
    )
    out = build_airgapped_bundle(
        "bundle-twin", "scan-provided", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"), manifest=manifest,
    )
    assert out["manifest_hash"] == manifest["manifest_hash"]
    with zipfile.ZipFile(out["zip_path"]) as archive:
        embedded = json.loads(archive.read("manifest.json").decode("utf-8"))
    assert embedded == manifest


def test_bundle_zero_events(tmp_path: Path) -> None:
    recorder = FlightRecorder(tmp_path / "empty.jsonl")
    out = build_airgapped_bundle(
        "bundle-twin", "scan-empty", recorder, KillSwitch(), [],
        str(tmp_path / "bundle.zip"),
    )
    assert out["total_events"] == 0
    assert out["chain_verified"] is True
    assert len(out["files"]) == 8
    assert verify_airgapped_bundle(out["zip_path"]) == {
        "chain_verified": True,
        "manifest_hash_match": True,
        "files_present": True,
        "score": 1000,
    }


def test_bundle_validation_errors(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    target = str(tmp_path / "bundle.zip")
    with pytest.raises(PermissionError, match="twin_id"):
        build_airgapped_bundle("", "s", recorder, switch, decisions, target)
    with pytest.raises(ValueError, match="scan_id"):
        build_airgapped_bundle("t", "  ", recorder, switch, decisions, target)
    with pytest.raises(TypeError):
        build_airgapped_bundle("t", "s", "nope", switch, decisions, target)
    with pytest.raises(TypeError):
        build_airgapped_bundle("t", "s", recorder, switch, ["x"], target)
    with pytest.raises(TypeError):
        build_airgapped_bundle(
            "t", "s", recorder, switch, decisions, target, manifest="x"
        )


# --- Tamper detection ---------------------------------------------------------------


def test_tampered_flight_chain_false(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        lines = (
            archive.read("flight_recorder.jsonl").decode("utf-8").splitlines()
        )
    first = json.loads(lines[0])
    first["event"]["actor"] = "mallory-tampered"
    lines[0] = json.dumps(first, ensure_ascii=False)
    tampered = tmp_path / "tampered.zip"
    _rewrite_zip(
        Path(out["zip_path"]), tampered,
        {"flight_recorder.jsonl": ("\n".join(lines) + "\n").encode("utf-8")},
    )
    assert verify_airgapped_bundle(str(tampered)) == {
        "chain_verified": False,
        "manifest_hash_match": True,
        "files_present": True,
        "score": 900,
    }


def test_tampered_manifest_hash_false(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
    manifest["total_events"] = manifest["total_events"] + 999
    tampered = tmp_path / "tampered.zip"
    _rewrite_zip(
        Path(out["zip_path"]), tampered,
        {"manifest.json": json.dumps(manifest).encode("utf-8")},
    )
    result = verify_airgapped_bundle(str(tampered))
    assert result["manifest_hash_match"] is False
    assert result["chain_verified"] is True
    assert result["files_present"] is True


def test_missing_file_verify_false(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    partial = tmp_path / "partial.zip"
    _rewrite_zip(Path(out["zip_path"]), partial, {}, drop="README.txt")
    result = verify_airgapped_bundle(str(partial))
    assert result["files_present"] is False
    assert result["chain_verified"] is True
    assert result["manifest_hash_match"] is True


# --- Secrets + contents ------------------------------------------------------------------


def test_no_raw_secrets(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        assert len(archive.namelist()) == 8
        for name in archive.namelist():
            assert SECRET.encode("utf-8") not in archive.read(name), name
        flight = archive.read("flight_recorder.jsonl")
    assert canonical_args_hash({"query": SECRET}).encode("utf-8") in flight


def test_provenance_shape(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        provenance = json.loads(archive.read("provenance.json").decode("utf-8"))
    assert len(provenance) == 3
    for entry in provenance:
        assert set(entry) >= {
            "event_id",
            "parent_event_id",
            "source_label",
            "tool_name",
            "args_hash",
            "taint_labels",
            "lineage_cutoff",
        }


def test_policy_config_rules(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        config = json.loads(archive.read("policy_config.json").decode("utf-8"))
    assert config["kill_switch_first"] is True
    assert [rule["policy_id"] for rule in config["rules"]] == [
        "v1-kill-switch",
        "v1-taint-block",
        "v1-payment-approval",
        "v1-allow",
    ]
    assert all(rule["reason"] for rule in config["rules"])


# --- verify.py ------------------------------------------------------------------------------


def test_verify_py_stdlib_only(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    with zipfile.ZipFile(out["zip_path"]) as archive:
        source = archive.read("verify.py").decode("utf-8")
    assert "import requests" not in source
    assert "import openai" not in source
    assert "urllib" not in source and "socket" not in source
    allowed = {"hashlib", "json", "sys", "pathlib"}
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("import "):
            for chunk in stripped[len("import "):].split(","):
                assert chunk.strip().split(".")[0] in allowed, stripped
        elif stripped.startswith("from "):
            assert stripped.split()[1].split(".")[0] in allowed, stripped


def test_verify_py_runs(tmp_path: Path) -> None:
    recorder, switch, decisions = _setup()
    out = build_airgapped_bundle(
        "bundle-twin", "scan-air-1", recorder, switch, decisions,
        str(tmp_path / "bundle.zip"),
    )
    extracted = tmp_path / "extracted"
    with zipfile.ZipFile(out["zip_path"]) as archive:
        archive.extractall(extracted)
    proc = subprocess.run(
        [sys.executable, "verify.py"],
        cwd=extracted,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "PASS" in proc.stdout
    assert "900" in proc.stdout
    assert "FAIL" not in proc.stdout


# --- Exports + hygiene ---------------------------------------------------------------------------


def test_airgapped_exports_available() -> None:
    for name in ("build_airgapped_bundle", "verify_airgapped_bundle"):
        assert name in evidence.__all__
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_new_files_have_no_networking_imports() -> None:
    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    evidence_dir = (
        Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab" / "evidence"
    )
    source = (evidence_dir / "airgapped.py").read_text(encoding="utf-8")
    assert forbidden.search(source) is None
