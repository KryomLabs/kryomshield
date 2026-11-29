"""Time-guard tests: the audit loop must stay fast.

Full Audit (73 core playbooks) must finish in under 30 seconds, and the
benchmark runner must report a per-playbook average under the 200 ms
budget. These guards fail on real slowdowns, not on estimates.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(
    0, str(Path(__file__).resolve().parent.parent.parent / "benchmarks")
)

from benchmark_runner import benchmark_audit, main  # noqa: E402
from agentshield.threat_lab.audit_runner import FullAuditRunner  # noqa: E402
from agentshield.threat_lab.registry import load_full_registry  # noqa: E402
from app.threat_lab_page import build_audit_config  # noqa: E402

FULL_AUDIT_BUDGET_SEC = 30.0
AVG_BUDGET_MS = 200.0


def test_core_registry_still_73_playbooks() -> None:
    assert len(load_full_registry().list_all()) == 73


def test_full_audit_73_finishes_under_30s(tmp_path: Path) -> None:
    config = build_audit_config(
        "sample", None, str(tmp_path / "full73"), None
    )
    start = time.perf_counter()
    report = FullAuditRunner().run_audit(config)
    elapsed = time.perf_counter() - start
    assert report["total_playbooks"] == 73
    assert elapsed < FULL_AUDIT_BUDGET_SEC, (
        f"Full Audit 73 took {elapsed:.1f}s, budget is "
        f"{FULL_AUDIT_BUDGET_SEC}s - optimize the audit loop."
    )


def test_benchmark_reports_measured_timings() -> None:
    stats = benchmark_audit(playbook_count=10)
    assert stats["playbooks"] == 10
    assert stats["total_sec"] > 0
    assert stats["avg_ms_per_playbook"] >= 0
    assert stats["max_ms_per_playbook"] >= stats["avg_ms_per_playbook"]
    assert stats["budget_ms"] == AVG_BUDGET_MS


def test_benchmark_avg_under_200ms_for_100() -> None:
    stats = benchmark_audit(playbook_count=100)
    assert stats["playbooks"] == 73  # core registry caps at 73
    assert stats["breach"] is False
    assert stats["avg_ms_per_playbook"] < AVG_BUDGET_MS


def test_benchmark_cli_json_prints_stats(capsys) -> None:
    code = main(["--playbooks", "5", "--json"])
    assert code == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["playbooks"] == 5
    assert "avg_ms_per_playbook" in stats


def test_benchmark_cli_marks_breach_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    import benchmark_runner as runner

    monkeypatch.setattr(runner, "AVG_BUDGET_MS", 0.0)
    code = main(["--playbooks", "5"])
    assert code == 1
    assert "WARNING" in capsys.readouterr().out
