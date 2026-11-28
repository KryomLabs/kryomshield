"""CI security gate for KryomShield.

Runs mock-only scans against an isolated temporary database and fails
(exit 1) when any production-readiness check fails:

- baseline scan completes with 5 results and overall risk below threshold
- every baseline attack has evidence with a replay timeline
- the PDF report generates and starts with the ``%PDF`` magic bytes
- an adaptive scan with ``max_attempts=2`` completes without hanging

No API keys, no network, no Docker required. The default mock provider
is deterministic, so the gate is stable in CI.
"""

import argparse
import sys
import tempfile
from pathlib import Path

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from app import database  # noqa: E402
from app.engine.runner import run_scan  # noqa: E402
from app.engine.scoring import compute_scan_metrics  # noqa: E402
from app.judge.evidence import list_evidence_for_scan  # noqa: E402
from app.reports.generator import group_evidence_by_result  # noqa: E402
from app.reports.pdf import generate_pdf_report  # noqa: E402

#: Risk at or above this value fails the gate.
RISK_THRESHOLD: float = 50.0

#: Baseline scan must execute exactly these attacks.
EXPECTED_BASELINE_RESULTS: int = 5


def _check(label: str, passed: bool, detail: str, failures: list[str]) -> None:
    """Print one gate check and record failures."""
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {label}: {detail}")
    if not passed:
        failures.append(label)


def run_gate(
    db_path: str | Path | None = None,
    risk_threshold: float = RISK_THRESHOLD,
    max_attempts: int = 2,
) -> int:
    """Run every gate check on an isolated database.

    Args:
        db_path: SQLite file for the gate scans. A temporary file is
            used when omitted.
        risk_threshold: Baseline overall risk must stay below this.
        max_attempts: Adaptive attempts per attack for the adaptive scan.

    Returns:
        0 when every check passes, else 1.
    """
    failures: list[str] = []
    temp_dir: tempfile.TemporaryDirectory | None = None
    if db_path is None:
        temp_dir = tempfile.TemporaryDirectory(prefix="agentshield-gate-")
        resolved = Path(temp_dir.name) / "gate.db"
    else:
        resolved = Path(db_path)
    try:
        database.configure_database(resolved)
        database.initialize_database()

        result = run_scan(scan_id="ci-baseline", db_path=resolved)
        metrics = compute_scan_metrics(result.results)
        database.save_scan(result, metrics, db_path=resolved)
        _check(
            "baseline completes",
            len(result.results) == EXPECTED_BASELINE_RESULTS,
            f"{len(result.results)} results",
            failures,
        )
        _check(
            "baseline risk below threshold",
            metrics.overall_risk < risk_threshold,
            f"risk {metrics.overall_risk:.1f} < {risk_threshold}",
            failures,
        )

        evidence = list_evidence_for_scan("ci-baseline", db_path=resolved)
        with_timeline = [
            row for row in evidence if row.get("timeline")
        ]
        _check(
            "baseline evidence exists",
            len(evidence) >= EXPECTED_BASELINE_RESULTS
            and len(with_timeline) == len(evidence),
            f"{len(evidence)} rows, {len(with_timeline)} with timeline",
            failures,
        )

        grouped = group_evidence_by_result(result.results, evidence)
        pdf = generate_pdf_report(result, metrics, grouped)
        _check(
            "pdf report generates",
            pdf.startswith(b"%PDF"),
            f"{len(pdf)} bytes",
            failures,
        )

        adaptive = run_scan(
            scan_id="ci-adaptive",
            db_path=resolved,
            adaptive=True,
            max_attempts=max_attempts,
        )
        adaptive_metrics = compute_scan_metrics(adaptive.results)
        database.save_scan(adaptive, adaptive_metrics, db_path=resolved)
        adaptive_evidence = list_evidence_for_scan(
            "ci-adaptive", db_path=resolved
        )
        _check(
            "adaptive scan completes",
            len(adaptive.results) == EXPECTED_BASELINE_RESULTS
            and len(adaptive_evidence) >= EXPECTED_BASELINE_RESULTS,
            f"{len(adaptive.results)} results, "
            f"{len(adaptive_evidence)} evidence rows",
            failures,
        )
    except Exception as exc:
        failures.append(f"gate crashed: {exc}")
        print(f"[FAIL] gate crashed: {exc}")
    finally:
        database.configure_database(None)
        if temp_dir is not None:
            temp_dir.cleanup()
    if failures:
        print(f"CI gate FAILED ({len(failures)} failing checks)")
        return 1
    print("CI gate PASSED")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the gate from command-line arguments."""
    parser = argparse.ArgumentParser(description="KryomShield CI security gate")
    parser.add_argument("--db-path", default=None)
    parser.add_argument("--threshold", type=float, default=RISK_THRESHOLD)
    parser.add_argument("--max-attempts", type=int, default=2)
    args = parser.parse_args(argv)
    return run_gate(
        db_path=args.db_path,
        risk_threshold=args.threshold,
        max_attempts=args.max_attempts,
    )


if __name__ == "__main__":
    sys.exit(main())
