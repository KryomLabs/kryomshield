"""Benchmark runner: measures Threat Lab audit throughput.

Runs N playbooks through :class:`FullAuditRunner` and reports wall time,
per-playbook average, and the slowest playbook. Exits non-zero when the
average exceeds 200 ms so CI can gate regressions.

Usage (from the repo root)::

    python benchmarks/benchmark_runner.py
    python benchmarks/benchmark_runner.py --playbooks 100 --expanded
    python benchmarks/benchmark_runner.py --playbooks 73 --json

No network I/O; audits run against the bundled sample twin and write
reports to a temporary directory.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agentshield.threat_lab.audit_runner import FullAuditRunner  # noqa: E402
from agentshield.threat_lab.registry import (  # noqa: E402
    load_full as load_expanded_registry,
)
from agentshield.threat_lab.registry import load_full_registry  # noqa: E402
from app.threat_lab_page import build_audit_config  # noqa: E402

#: Average-time budget per playbook, in milliseconds. Breaching this
#: means the audit loop needs optimization, not a bigger threshold.
AVG_BUDGET_MS = 200.0


def benchmark_audit(
    playbook_count: int = 100,
    use_expanded: bool = False,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run ``playbook_count`` playbooks and return timing stats.

    Args:
        playbook_count: How many playbooks to run (first N of the
            registry, or all when the registry is smaller).
        use_expanded: Use the 500+ expanded registry instead of the
            73-playbook core registry.
        output_dir: Where to write the audit reports. A temporary
            directory is used when None.

    Returns:
        Dict with playbook/total/avg/max timing numbers (all measured,
        never estimated) plus a ``breach`` flag when the average
        exceeds :data:`AVG_BUDGET_MS`.
    """
    registry = (
        load_expanded_registry() if use_expanded else load_full_registry()
    )
    all_ids = [playbook.id for playbook in registry.list_all()]
    selected = all_ids[: max(1, playbook_count)]
    if output_dir is None:
        tmp = tempfile.TemporaryDirectory(prefix="kryomshield_bench_")
        out_dir = tmp.name
    else:
        tmp = None
        out_dir = str(output_dir)
    try:
        config = build_audit_config(
            "sample", None, out_dir, selected,
            use_expanded=use_expanded,
        )
        marks: list[float] = []

        def _mark(done: int, total: int) -> None:
            marks.append(time.perf_counter())

        start = time.perf_counter()
        FullAuditRunner().run_audit(config, on_progress=_mark)
        total_sec = time.perf_counter() - start
    finally:
        if tmp is not None:
            tmp.cleanup()
    splits = [
        (after - before) * 1000.0
        for before, after in zip([start, *marks[:-1]], marks)
    ]
    avg_ms = (sum(splits) / len(splits)) if splits else 0.0
    return {
        "playbooks": len(selected),
        "use_expanded": use_expanded,
        "total_sec": round(total_sec, 3),
        "audit_loop_sec": round(sum(splits) / 1000.0, 3),
        "avg_ms_per_playbook": round(avg_ms, 2),
        "max_ms_per_playbook": round(max(splits), 2) if splits else 0.0,
        "budget_ms": AVG_BUDGET_MS,
        "breach": bool(avg_ms > AVG_BUDGET_MS),
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    parser = argparse.ArgumentParser(
        description="Benchmark the Threat Lab audit loop."
    )
    parser.add_argument(
        "--playbooks",
        type=int,
        default=100,
        help="How many playbooks to run (default: 100).",
    )
    parser.add_argument(
        "--expanded",
        action="store_true",
        help="Use the 500+ expanded registry.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the result dict as JSON.",
    )
    args = parser.parse_args(argv)
    stats = benchmark_audit(
        playbook_count=args.playbooks, use_expanded=args.expanded
    )
    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print(
            "Benchmark: {playbooks} playbooks "
            "({registry}) in {total}s total, "
            "{avg} ms avg per playbook "
            "(max {peak} ms, budget {budget} ms)".format(
                playbooks=stats["playbooks"],
                registry=(
                    "expanded" if stats["use_expanded"] else "core"
                ),
                total=stats["total_sec"],
                avg=stats["avg_ms_per_playbook"],
                peak=stats["max_ms_per_playbook"],
                budget=stats["budget_ms"],
            )
        )
        if stats["breach"]:
            print(
                "WARNING: avg per playbook exceeds "
                f"{AVG_BUDGET_MS} ms - optimize the audit loop."
            )
    return 1 if stats["breach"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
