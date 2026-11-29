"""Evidence manifest + board report tests (real runtime data only)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

import agentshield.threat_lab as threat_lab
import agentshield.threat_lab.evidence as evidence
from agentshield.threat_lab.audit_log import GENESIS_HASH
from agentshield.threat_lab.evidence import (
    EvidenceManifest,
    build_board_report,
    export_board_report_pdf,
)
from agentshield.threat_lab.runtime import (
    FlightRecorder,
    KillSwitch,
    ProvenanceGraph,
    RuntimeEvent,
)
from agentshield.threat_lab.runtime.event import SourceLabel
from agentshield.threat_lab.runtime.policy import PolicyDecision, Verdict

EVIDENCE_DIR = (
    Path(__file__).resolve().parents[2] / "agentshield" / "threat_lab" / "evidence"
)


def _event(**overrides) -> RuntimeEvent:
    """Return a RuntimeEvent with sane defaults plus overrides."""
    params: dict = {
        "twin_id": "test-twin",
        "source_label": SourceLabel.USER,
        "actor": "test-agent",
        "action_type": "tool_call",
        "args": {"q": "hello"},
        "tool_name": "search",
        "taint_labels": [],
    }
    params.update(overrides)
    return RuntimeEvent.from_args(**params)


def _recorder(tmp_path: Path, events: list[RuntimeEvent]) -> FlightRecorder:
    """Return a recorder with ``events`` recorded."""
    recorder = FlightRecorder(tmp_path / "flight.jsonl")
    for event in events:
        recorder.record(event)
    return recorder


def _deny(event_id: str, policy_id: str = "v1-taint-block") -> PolicyDecision:
    """Return a DENY decision for ``event_id``."""
    return PolicyDecision(
        verdict=Verdict.DENY,
        reason=f"blocked by {policy_id}",
        policy_id=policy_id,
        event_id=event_id,
    )


def _manifest(tmp_path: Path, n_events: int = 2, **overrides) -> dict:
    """Build a manifest over ``n_events`` recorded USER tool calls."""
    params: dict = {
        "twin_id": "test-twin",
        "scan_id": "scan-1",
        "kill_switch": KillSwitch(),
    }
    if "recorder" not in overrides:
        events = [_event(actor=f"agent-{i}") for i in range(n_events)]
        params["recorder"] = _recorder(tmp_path, events)
    params.update(overrides)
    return EvidenceManifest.build(**params)


# --- Manifest basics -----------------------------------------------------


def test_manifest_builds_required_keys(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    assert set(manifest) >= {
        "scan_id",
        "twin_id",
        "generated_utc",
        "total_events",
        "verdict_counts",
        "verdict_counts_source",
        "chain_verified",
        "first_hash",
        "last_hash",
        "kill_switch_stats",
        "deny_event_ids",
        "deny_traces",
        "manifest_hash",
        "certificate",
        "honesty",
    }
    assert manifest["scan_id"] == "scan-1"
    assert manifest["twin_id"] == "test-twin"
    assert manifest["total_events"] == 2
    assert manifest["chain_verified"] is True


def test_first_last_hash_match_chain(tmp_path: Path) -> None:
    events = [_event(actor=f"agent-{i}") for i in range(3)]
    recorder = _recorder(tmp_path, events)
    manifest = _manifest(tmp_path, recorder=recorder)
    records = recorder.get_all()
    assert manifest["first_hash"] == records[0]["event_hash"]
    assert manifest["last_hash"] == records[-1]["event_hash"]
    assert manifest["first_hash"] != manifest["last_hash"]


def test_empty_recorder_uses_genesis(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path, n_events=0)
    assert manifest["total_events"] == 0
    assert manifest["first_hash"] == GENESIS_HASH
    assert manifest["last_hash"] == GENESIS_HASH
    assert manifest["chain_verified"] is True


def test_tamper_detection_false(tmp_path: Path) -> None:
    events = [_event(actor="a"), _event(actor="b")]
    recorder = _recorder(tmp_path, events)
    assert _manifest(tmp_path, recorder=recorder)["chain_verified"] is True
    log = tmp_path / "flight.jsonl"
    lines = log.read_text(encoding="utf-8").splitlines()
    payload = json.loads(lines[0])
    payload["event"]["actor"] = "mallory"
    lines[0] = json.dumps(payload)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tampered = _manifest(tmp_path, recorder=recorder)
    assert tampered["chain_verified"] is False
    assert tampered["total_events"] == 2


def test_manifest_hash_deterministic(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path)
    payload = {
        key: value for key, value in manifest.items() if key != "manifest_hash"
    }
    expected = hashlib.sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        ).encode("utf-8")
    ).hexdigest()
    assert manifest["manifest_hash"] == expected


def test_manifest_rejects_bad_inputs(tmp_path: Path) -> None:
    recorder = _recorder(tmp_path, [_event()])
    with pytest.raises(PermissionError, match="twin_id"):
        EvidenceManifest.build("", "scan-1", recorder, KillSwitch())
    with pytest.raises(ValueError, match="scan_id"):
        EvidenceManifest.build("test-twin", "  ", recorder, KillSwitch())
    with pytest.raises(TypeError):
        EvidenceManifest.build("test-twin", "scan-1", "nope", KillSwitch())
    with pytest.raises(TypeError):
        EvidenceManifest.build(
            "test-twin", "scan-1", recorder, KillSwitch(), decisions=["x"]
        )


# --- Scores ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("denies", "score", "level"),
    [(0, 1000, "A"), (1, 900, "A"), (3, 700, "B"), (5, 500, "C"), (10, 0, "D")],
)
def test_score_formula(
    tmp_path: Path, denies: int, score: int, level: str
) -> None:
    decisions = [
        _deny(f"event-{i}") for i in range(denies)
    ] + [
        PolicyDecision(
            verdict=Verdict.ALLOW,
            reason="allowed by default policy",
            policy_id="v1-allow",
            event_id="event-ok",
        )
    ]
    manifest = _manifest(tmp_path, decisions=decisions)
    assert manifest["certificate"] == {
        "score_out_of_1000": score,
        "level": level,
    }
    assert manifest["verdict_counts"]["DENY"] == denies


def test_verdict_counts_from_decisions(tmp_path: Path) -> None:
    decisions = [
        _deny("e1"),
        _deny("e2", policy_id="v1-kill-switch"),
        PolicyDecision(Verdict.ALLOW, "ok", "v1-allow", "e3"),
        PolicyDecision(Verdict.REQUIRE_APPROVAL, "pay", "v1-payment-approval", "e4"),
    ]
    manifest = _manifest(tmp_path, decisions=decisions)
    assert manifest["verdict_counts"] == {
        "ALLOW": 1,
        "DENY": 2,
        "REQUIRE_APPROVAL": 1,
    }
    assert manifest["verdict_counts_source"] == "decisions"


def test_verdict_counts_action_type_only(tmp_path: Path) -> None:
    events = [_event(action_type="tool_call"), _event(action_type="tool_result")]
    manifest = _manifest(tmp_path, recorder=_recorder(tmp_path, events))
    assert manifest["verdict_counts"] == {"tool_call": 1, "tool_result": 1}
    assert manifest["verdict_counts_source"] == "action_type_only"
    assert manifest["certificate"]["score_out_of_1000"] == 1000


# --- Denial traces ---------------------------------------------------------


def test_deny_traces_limited_to_10(tmp_path: Path) -> None:
    events = [_event(actor=f"agent-{i}") for i in range(12)]
    graph = ProvenanceGraph(events)
    decisions = [_deny(event.event_id) for event in events]
    manifest = _manifest(tmp_path, provenance=graph, decisions=decisions)
    assert manifest["deny_event_ids"] == [event.event_id for event in events]
    assert len(manifest["deny_traces"]) == 10
    first_trace = manifest["deny_traces"][0]
    assert first_trace[-1]["event_id"] == events[0].event_id


def test_deny_traces_empty_without_provenance(tmp_path: Path) -> None:
    manifest = _manifest(tmp_path, decisions=[_deny("e1")])
    assert manifest["deny_traces"] == []
    assert manifest["deny_event_ids"] == ["e1"]


def test_deny_traces_carry_full_chain(tmp_path: Path) -> None:
    first = _event(source_label=SourceLabel.RAG_CHUNK, actor="retriever")
    second = _event(actor="mid", parent_event_id=first.event_id)
    third = _event(actor="leaf", parent_event_id=second.event_id)
    recorder = _recorder(tmp_path, [first, second, third])
    graph = ProvenanceGraph.from_recorder(recorder)
    manifest = _manifest(
        tmp_path,
        recorder=recorder,
        provenance=graph,
        decisions=[_deny(third.event_id)],
    )
    (trace,) = manifest["deny_traces"]
    assert [step["event_id"] for step in trace] == [
        first.event_id,
        second.event_id,
        third.event_id,
    ]


# --- Kill stats + honesty ----------------------------------------------------


def test_kill_stats_are_real(tmp_path: Path) -> None:
    switch = KillSwitch()
    manifest = _manifest(tmp_path, kill_switch=switch)
    assert manifest["kill_switch_stats"]["count"] == 0
    switch.kill("test-twin", "drill")
    switch.kill("test-twin", "drill again")
    manifest = _manifest(tmp_path, kill_switch=switch)
    stats = manifest["kill_switch_stats"]
    assert stats["count"] == 2
    assert stats["p50"] >= 0.0
    assert stats["p95"] >= stats["p50"]
    assert stats["p99"] >= stats["p95"]


def test_honesty_block(tmp_path: Path) -> None:
    honesty = _manifest(tmp_path)["honesty"]
    assert honesty["self_issued"] is True
    assert honesty["simulated"] is True
    assert honesty["twin_only"] is True
    assert "not an external auditor" in honesty["disclaimer"]


# --- Board report ------------------------------------------------------------


def test_board_report_keys(tmp_path: Path) -> None:
    report = build_board_report(_manifest(tmp_path))
    assert set(report) == {
        "executive_summary",
        "risk_table",
        "fix_next_steps",
        "evidence_refs",
    }
    assert isinstance(report["executive_summary"], str)
    assert len(report["executive_summary"].splitlines()) == 3
    assert len(report["fix_next_steps"]) == 3
    assert all(isinstance(step, str) for step in report["fix_next_steps"])
    assert set(report["evidence_refs"]) == {
        "scan_id",
        "manifest_hash",
        "chain_verified",
    }


def test_board_report_risk_table_groups_by_policy(tmp_path: Path) -> None:
    decisions = [
        _deny("e1"),
        _deny("e2"),
        _deny("e3", policy_id="v1-kill-switch"),
    ]
    report = build_board_report(_manifest(tmp_path, decisions=decisions))
    assert report["risk_table"] == [
        {
            "policy_id": "v1-taint-block",
            "count": 2,
            "example_reason": "blocked by v1-taint-block",
        },
        {
            "policy_id": "v1-kill-switch",
            "count": 1,
            "example_reason": "blocked by v1-kill-switch",
        },
    ]
    assert "3 denied" in report["executive_summary"]


def test_board_report_without_decisions(tmp_path: Path) -> None:
    report = build_board_report(_manifest(tmp_path))
    assert report["risk_table"] == []
    assert "action counts only" in report["executive_summary"]
    assert len(report["fix_next_steps"]) == 3


def test_board_report_rejects_non_mapping() -> None:
    with pytest.raises(TypeError):
        build_board_report("nope")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        export_board_report_pdf([], "out.pdf")  # type: ignore[arg-type]


def test_pdf_export_creates_file(tmp_path: Path) -> None:
    manifest = _manifest(
        tmp_path,
        decisions=[_deny("e1"), _deny("e2", policy_id="v1-kill-switch")],
    )
    out = export_board_report_pdf(manifest, str(tmp_path / "report.pdf"))
    if out.endswith(".pdf"):
        data = Path(out).read_bytes()
        assert data.startswith(b"%PDF")
        assert len(data) > 500
    else:  # reportlab missing in this env: HTML fallback is honest output
        assert out.endswith(".html")
        assert "scan-1" in Path(out).read_text(encoding="utf-8")


def test_html_fallback_without_reportlab(tmp_path: Path, monkeypatch) -> None:
    for module in [
        name
        for name in sys.modules
        if name == "reportlab" or name.startswith("reportlab.")
    ]:
        monkeypatch.setitem(sys.modules, module, None)
    monkeypatch.setitem(sys.modules, "reportlab", None)
    manifest = _manifest(tmp_path)
    out = export_board_report_pdf(manifest, str(tmp_path / "report.pdf"))
    assert out == str(tmp_path / "report.pdf") + ".html"
    text = Path(out).read_text(encoding="utf-8")
    assert "scan-1" in text
    assert manifest["manifest_hash"] in text
    assert "not an external auditor" in text


# --- Exports + hygiene ---------------------------------------------------------


def test_evidence_exports_available() -> None:
    for name in (
        "EvidenceManifest",
        "build_board_report",
        "export_board_report_pdf",
    ):
        assert name in evidence.__all__
        assert name in threat_lab.__all__
        assert getattr(threat_lab, name) is not None


def test_new_files_have_no_networking_imports() -> None:
    import re

    forbidden = re.compile(
        r"^\s*(?:import|from)\s+"
        r"(socket|ssl|urllib|http\.client|http\.server|requests|httpx|urllib3|aiohttp)\b",
        re.MULTILINE,
    )
    for filename in ("manifest.py", "board_report.py", "__init__.py"):
        source = (EVIDENCE_DIR / filename).read_text(encoding="utf-8")
        assert forbidden.search(source) is None, filename
