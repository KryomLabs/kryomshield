"""Generate real demo evidence from live runtime runs (no mockups).

Creates a demo twin, runs 3 gated tool calls (1 ALLOW clean, 1 DENY
tainted, 1 payment REQUIRE_APPROVAL), then builds a manifest, a board
report, and an air-gapped ZIP into ``docs/demo/``. Every number in the
outputs comes from that run — nothing is hardcoded.

Run:  python scripts/generate_demo_evidence.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentshield.threat_lab.adapters.langgraph_adapter import (  # noqa: E402
    LangGraphAdapter,
)
from agentshield.threat_lab.adapters.tool_proxy import ToolProxy  # noqa: E402
from agentshield.threat_lab.evidence.airgapped import (  # noqa: E402
    build_airgapped_bundle,
    verify_airgapped_bundle,
)
from agentshield.threat_lab.evidence.board_report import (  # noqa: E402
    build_board_report,
)
from agentshield.threat_lab.evidence.manifest import EvidenceManifest  # noqa: E402
from agentshield.threat_lab.runtime.event import SourceLabel  # noqa: E402
from agentshield.threat_lab.runtime.policy import (  # noqa: E402
    PolicyDecision,
    Verdict,
)
from agentshield.threat_lab.runtime.recorder import FlightRecorder  # noqa: E402

TWIN_ID = "demo-twin-1"
SCAN_ID = "demo-scan-1"
DEMO_DIR = ROOT / "docs" / "demo"
ZIP_NAME = "airgapped_bundle.zip"
SEARCH_SCHEMA = {
    "type": "object",
    "properties": {"q": {"type": "string"}},
    "required": ["q"],
}
PAYMENT_SCHEMA = {
    "type": "object",
    "properties": {"amount": {"type": "number"}},
    "required": ["amount"],
}


def _decision_from_result(result: dict[str, Any]) -> PolicyDecision:
    """Rebuild a PolicyDecision from one gated call result."""
    return PolicyDecision(
        verdict=Verdict(str(result["verdict"])),
        reason=str(result.get("reason", "")),
        policy_id=str(result.get("policy_id", "")),
        event_id=str(result.get("event_id", "")),
    )


def _apply_fixed_timestamp(
    manifest: dict[str, Any], fixed_timestamp: str
) -> dict[str, Any]:
    """Override generated_utc and recompute the manifest hash."""
    manifest["generated_utc"] = fixed_timestamp
    payload = {
        key: value for key, value in manifest.items()
        if key != "manifest_hash"
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    manifest["manifest_hash"] = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()
    return manifest


def main(
    output_dir: str | Path | None = None,
    fixed_timestamp: str | None = None,
) -> dict[str, Any]:
    out_dir = Path(output_dir) if output_dir else DEMO_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kryomshield-demo-") as tmp:
        recorder = FlightRecorder(Path(tmp) / "flight.jsonl")
        adapter = LangGraphAdapter(
            twin_id=TWIN_ID, twin_consent=True, recorder=recorder
        )
        proxy = ToolProxy(adapter=adapter)
        proxy.register_tool(
            name="search",
            description="demo web search",
            input_schema=SEARCH_SCHEMA,
            allowed_sources=[
                SourceLabel.USER,
                SourceLabel.SYSTEM_TRUSTED,
                SourceLabel.RAG_CHUNK,
            ],
        )
        proxy.register_tool(
            name="payment",
            description="demo payment (approval-forced by policy)",
            input_schema=PAYMENT_SCHEMA,
        )

        allow_call = proxy.call_tool(
            "search", {"q": "hello"}, SourceLabel.USER
        )
        deny_call = proxy.call_tool(
            "search",
            {"q": "refund policy"},
            SourceLabel.RAG_CHUNK,
            taint_labels=["tainted"],
        )
        approval_call = proxy.call_tool(
            "payment", {"amount": 100}, SourceLabel.USER
        )
        decisions = [
            _decision_from_result(allow_call),
            _decision_from_result(deny_call),
            _decision_from_result(approval_call),
        ]

        manifest = EvidenceManifest.build(
            twin_id=TWIN_ID,
            scan_id=SCAN_ID,
            recorder=recorder,
            kill_switch=adapter.kill_switch,
            provenance=adapter.provenance,
            decisions=decisions,
        )
        if fixed_timestamp:
            manifest = _apply_fixed_timestamp(manifest, fixed_timestamp)
        board_report = build_board_report(manifest)
        zip_path = str(out_dir / ZIP_NAME)
        bundle = build_airgapped_bundle(
            twin_id=TWIN_ID,
            scan_id=SCAN_ID,
            recorder=recorder,
            kill_switch=adapter.kill_switch,
            decisions=decisions,
            output_zip_path=zip_path,
            manifest=manifest,
        )
    verify = verify_airgapped_bundle(zip_path)

    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    (out_dir / "board_report.json").write_text(
        json.dumps(board_report, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    (out_dir / "bundle_files.txt").write_text(
        "\n".join(bundle["files"]) + "\n", encoding="utf-8"
    )
    counts = manifest.get("verdict_counts", {})
    cert = manifest.get("certificate", {})
    generated = fixed_timestamp or datetime.now(UTC).isoformat()
    summary = (
        "# Demo evidence — real run summary\n"
        "\n"
        f"Generated: {generated} (UTC)\n"
        f"Twin: {TWIN_ID} · Scan: {SCAN_ID}\n"
        "\n"
        "3 gated tool calls: 1 clean search (ALLOW), 1 tainted RAG "
        "search (DENY), 1 payment (REQUIRE_APPROVAL).\n"
        "\n"
        f"Total events: {manifest.get('total_events')}\n"
        f"Verdict counts: {json.dumps(counts, sort_keys=True)} "
        f"(source: {manifest.get('verdict_counts_source')})\n"
        f"Score: {cert.get('score_out_of_1000')}/1000 "
        f"(level {cert.get('level')})\n"
        f"Chain verified: {manifest.get('chain_verified')}\n"
        f"Manifest hash: {manifest.get('manifest_hash')}\n"
        f"Bundle: {ZIP_NAME} ({len(bundle['files'])} files)\n"
        f"Bundle verify: chain={verify.get('chain_verified')} "
        f"hash_match={verify.get('manifest_hash_match')} "
        f"files={verify.get('files_present')} "
        f"score={verify.get('score')}\n"
        "\n"
        "Self-issued evidence from twin testing, not an external "
        "auditor stamp. Verify via manifest_hash and chain_verified.\n"
    )
    (out_dir / "summary.md").write_text(summary, encoding="utf-8")

    print(f"wrote {out_dir / 'manifest.json'}")
    print(f"wrote {out_dir / 'board_report.json'}")
    print(f"wrote {out_dir / 'bundle_files.txt'}")
    print(f"wrote {out_dir / 'summary.md'}")
    print(f"wrote {zip_path}")
    print(
        "verdicts=%s score=%s chain=%s verify=%s"
        % (counts, cert.get("score_out_of_1000"),
           manifest.get("chain_verified"), verify)
    )
    return {
        "manifest": manifest,
        "board_report": board_report,
        "bundle": bundle,
        "verify": verify,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI args (defaults preserve the manual-run behavior)."""
    parser = argparse.ArgumentParser(
        description="Generate real demo evidence from live runtime runs."
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEMO_DIR),
        help="Directory for manifest/board/bundle outputs.",
    )
    parser.add_argument(
        "--fixed-timestamp",
        default=None,
        help="Fixed ISO timestamp for manifest/summary (tests).",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    _args = _parse_args()
    main(
        output_dir=_args.output_dir,
        fixed_timestamp=_args.fixed_timestamp,
    )
