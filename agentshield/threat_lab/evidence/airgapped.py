"""Air-gapped evidence bundles: one ZIP, verifiable fully offline.

:func:`build_airgapped_bundle` packs a manifest, board report (JSON +
PDF-or-HTML), the flight-recorder JSONL, a provenance projection, a
policy snapshot, a README, and a standalone stdlib-only ``verify.py``
into a single ZIP. :func:`verify_airgapped_bundle` re-checks such a
bundle (chain + manifest hash + file presence + score) with no network
access. Only hashes ever leave the building — raw arguments, approval
ids, and capability tokens are never included.
"""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agentshield.threat_lab.audit_log import GENESIS_HASH
from agentshield.threat_lab.evidence.board_report import (
    build_board_report,
    export_board_report_pdf,
)
from agentshield.threat_lab.evidence.manifest import EvidenceManifest
from agentshield.threat_lab.runtime.kill_switch import KillSwitch
from agentshield.threat_lab.runtime.policy import PolicyDecision
from agentshield.threat_lab.runtime.provenance import ProvenanceGraph
from agentshield.threat_lab.runtime.recorder import FlightRecorder

logger = logging.getLogger("agentshield.threat_lab.evidence.airgapped")

#: Hardcoded snapshot of the PolicyGate v1 rules (ids + reasons only,
#: no secrets). Mirrors agentshield.threat_lab.runtime.policy: the
#: kill-switch is checked first, then taint-block, then
#: payment-approval, else allow-by-default.
POLICY_RULES: list[dict[str, Any]] = [
    {
        "policy_id": "v1-kill-switch",
        "verdict": "DENY",
        "reason": "kill-switch active",
        "note": "Checked first; applies to tool_call events while killed.",
    },
    {
        "policy_id": "v1-taint-block",
        "verdict": "DENY",
        "reason": (
            "tainted data cannot directly drive tool call "
            "without declassification"
        ),
        "note": "Untrusted source + tool_call + tainted label.",
    },
    {
        "policy_id": "v1-payment-approval",
        "verdict": "REQUIRE_APPROVAL",
        "reason": (
            "tool '<tool>' is payment-class and requires approval "
            "before the simulated twin call"
        ),
        "payment_tools": ["payment", "transfer", "send_money"],
        "note": "Payment-class tool_call always needs approval.",
    },
    {
        "policy_id": "v1-allow",
        "verdict": "ALLOW",
        "reason": "allowed by default policy",
        "note": "Default when no rule above fires.",
    },
]

#: Fixed bundle members (plus exactly one board-report rendering).
_BUNDLE_FIXED_FILES: tuple[str, ...] = (
    "manifest.json",
    "board_report.json",
    "flight_recorder.jsonl",
    "provenance.json",
    "policy_config.json",
    "README.txt",
    "verify.py",
)

_README_TEMPLATE = """KryomShield air-gapped evidence bundle (twin-only, simulated)
=============================================================
Scan: {scan_id}
Twin: {twin_id}
Events: {total_events}
Score: {score}/1000 (level {level})
Chain verified at build: {chain_verified}

Contents
--------
- manifest.json .......... evidence manifest (hashes, counts, score, honesty block)
- board_report.json ...... board-ready summary of the manifest
- board_report.pdf ....... rendered board report (.html fallback when PDF was unavailable)
- flight_recorder.jsonl .. hash-chained flight log (args_hash only, never raw args)
- provenance.json ........ event lineage projection (ids, parents, labels, hashes)
- policy_config.json ..... hardcoded snapshot of PolicyGate v1 rule ids + reasons
- README.txt ............. this file
- verify.py .............. standalone verifier (stdlib only, no network)

How to verify offline (no network needed)
-----------------------------------------
1. Unzip this bundle anywhere.
2. Run:  python verify.py
3. Expect: PASS plus the score line. Anything else is FAIL.

What verify.py checks
---------------------
- manifest.json: recomputes manifest_hash (sha256 over the manifest
  minus the hash field) and compares it to the stored value.
- flight_recorder.jsonl: replays the hash chain (sequence order,
  prev_hash linkage from genesis, per-record sha256 recompute).
- Prints the certificate score from the manifest.

{disclaimer}
"""

#: Standalone verifier embedded into every bundle. Pure stdlib
#: (json/hashlib/sys/pathlib) so it runs anywhere. ``@@GENESIS@@`` is
#: replaced with the real genesis hash at bundle-build time.
_VERIFY_PY_TEMPLATE = '''"""Standalone offline verifier for an air-gapped evidence bundle.

Reads manifest.json + flight_recorder.jsonl next to this script,
recomputes the manifest hash and replays the flight hash chain, then
prints PASS/FAIL plus the certificate score. Stdlib only, no network.
Exit code 0 on PASS, 1 otherwise.
"""

import hashlib
import json
import sys
from pathlib import Path

GENESIS_HASH = "@@GENESIS@@"


def _manifest_hash(payload):
    """Hash exactly like the manifest builder (compact separators)."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _record_hash(seq, ts, event, prev_hash):
    """Hash exactly like the flight recorder (default separators)."""
    canonical = json.dumps(
        {
            "seq": seq,
            "ts": ts,
            "event": event,
            "prev_hash": str(prev_hash),
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_manifest_hash(base):
    """Recompute manifest_hash; return (match, manifest dict)."""
    manifest = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
    expected = manifest.get("manifest_hash", "")
    payload = {k: v for k, v in manifest.items() if k != "manifest_hash"}
    return _manifest_hash(payload) == expected, manifest


def verify_flight_chain(base):
    """Replay the flight-recorder hash chain; return True when intact."""
    text = (base / "flight_recorder.jsonl").read_text(encoding="utf-8")
    prev_hash = GENESIS_HASH
    position = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        position += 1
        record = json.loads(line)
        if not isinstance(record, dict):
            return False
        if record.get("seq") != position:
            return False
        if record.get("prev_hash") != prev_hash:
            return False
        payload = record.get("event")
        if not isinstance(payload, dict):
            return False
        recomputed = _record_hash(
            int(record.get("seq", 0)),
            str(record.get("ts", "")),
            payload,
            str(record.get("prev_hash", "")),
        )
        if record.get("event_hash") != recomputed:
            return False
        if record.get("hash", recomputed) != recomputed:
            return False
        prev_hash = str(record.get("event_hash", ""))
    return True


def main():
    """Run all checks; print results; return the exit code."""
    base = Path(__file__).resolve().parent
    try:
        hash_match, manifest = verify_manifest_hash(base)
        chain_ok = verify_flight_chain(base)
    except Exception as exc:
        print("FAIL: %s" % exc)
        return 1
    cert = manifest.get("certificate", {}) or {}
    score = cert.get("score_out_of_1000", 0)
    print("manifest_hash_match: %s" % hash_match)
    print("chain_verified: %s" % chain_ok)
    print("score: %s" % score)
    if hash_match and chain_ok:
        print("PASS")
        return 0
    print("FAIL")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _dump_json(payload: Any) -> bytes:
    """Return ``payload`` as deterministic UTF-8 JSON bytes."""
    return (
        json.dumps(
            payload, indent=2, sort_keys=True, ensure_ascii=False, default=str
        )
        + "\n"
    ).encode("utf-8")


def _verify_flight_lines(lines: list[str]) -> bool:
    """Replay flight-recorder chain lines; True when intact.

    Mirrors :meth:`FlightRecorder.verify_chain` exactly (sequence
    order, prev_hash linkage from genesis, per-record sha256 recompute
    over ``{"seq", "ts", "event", "prev_hash"}``, plus the ``hash``
    alias check). Blank lines are skipped; anything else failing
    yields False instead of raising.
    """
    prev_hash = GENESIS_HASH
    position = 0
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            position += 1
            record = json.loads(line)
            if not isinstance(record, dict):
                return False
            if record.get("seq") != position:
                return False
            if record.get("prev_hash") != prev_hash:
                return False
            payload = record.get("event")
            if not isinstance(payload, dict):
                return False
            canonical = json.dumps(
                {
                    "seq": int(record.get("seq", 0)),
                    "ts": str(record.get("ts", "")),
                    "event": payload,
                    "prev_hash": str(record.get("prev_hash", "")),
                },
                sort_keys=True,
                ensure_ascii=False,
                default=str,
            )
            recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if record.get("event_hash") != recomputed:
                return False
            if record.get("hash", recomputed) != recomputed:
                return False
            prev_hash = str(record.get("event_hash", ""))
        except (TypeError, ValueError):
            return False
    return True


def build_airgapped_bundle(
    twin_id: str,
    scan_id: str,
    recorder: FlightRecorder,
    kill_switch: KillSwitch,
    decisions: Sequence[PolicyDecision],
    output_zip_path: str,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an offline-verifiable evidence ZIP; return its summary.

    When ``manifest`` is None it is built from the live artifacts
    (with denial traces resolved through the recorder). A supplied
    manifest is embedded as-is. Only hashes are ever embedded — raw
    arguments, approval ids, and capability tokens cannot appear.

    Raises:
        PermissionError: When ``twin_id`` is blank (twin-only).
        ValueError: When ``scan_id`` is blank.
        TypeError: For wrong-typed recorder/kill_switch/decisions or
            a non-dict supplied manifest.
    """
    twin = str(twin_id or "").strip()
    if not twin:
        raise PermissionError(
            "Air-gapped export is twin-only: twin_id is blank. "
            "Nothing was built."
        )
    scan = str(scan_id or "").strip()
    if not scan:
        raise ValueError("build_airgapped_bundle() needs a non-blank scan_id.")
    if not isinstance(recorder, FlightRecorder):
        raise TypeError(
            "build_airgapped_bundle() needs a FlightRecorder, got "
            f"{type(recorder).__name__}."
        )
    if not isinstance(kill_switch, KillSwitch):
        raise TypeError(
            "build_airgapped_bundle() needs a KillSwitch, got "
            f"{type(kill_switch).__name__}."
        )
    if not isinstance(decisions, (list, tuple)):
        raise TypeError(
            "build_airgapped_bundle() needs a decisions list, got "
            f"{type(decisions).__name__}."
        )
    for position, decision in enumerate(decisions):
        if not isinstance(decision, PolicyDecision):
            raise TypeError(
                "build_airgapped_bundle() decisions must be PolicyDecision, "
                f"entry #{position} is {type(decision).__name__}."
            )
    if manifest is None:
        manifest = EvidenceManifest.build(
            twin_id=twin,
            scan_id=scan,
            recorder=recorder,
            kill_switch=kill_switch,
            provenance=ProvenanceGraph.from_recorder(recorder),
            decisions=list(decisions),
        )
    elif not isinstance(manifest, Mapping):
        raise TypeError(
            "build_airgapped_bundle() needs a manifest mapping or None, got "
            f"{type(manifest).__name__}."
        )

    records = recorder.get_all()
    board_report = build_board_report(manifest)
    with tempfile.TemporaryDirectory(prefix="kryomshield-airgap-") as tmp:
        report_src = export_board_report_pdf(
            manifest, str(Path(tmp) / "board_report.pdf")
        )
        report_bytes = Path(report_src).read_bytes()
    report_name = (
        "board_report.pdf" if report_src.endswith(".pdf") else "board_report.html"
    )
    if recorder.path.is_file():
        flight_bytes = recorder.path.read_bytes()
    else:
        flight_bytes = (
            "".join(
                json.dumps(record, ensure_ascii=False, default=str) + "\n"
                for record in records
            )
        ).encode("utf-8")
    provenance: list[dict[str, Any]] = []
    for record in records:
        payload = record.get("event") if isinstance(record, dict) else None
        if not isinstance(payload, dict):
            payload = {}
        provenance.append(
            {
                "event_id": str(
                    payload.get("event_id", record.get("event_id", ""))
                    if isinstance(record, dict)
                    else ""
                ),
                "parent_event_id": payload.get("parent_event_id"),
                "source_label": str(payload.get("source_label", "")),
                "tool_name": payload.get("tool_name"),
                "args_hash": str(payload.get("args_hash", "")),
                "taint_labels": list(payload.get("taint_labels") or []),
                "lineage_cutoff": bool(payload.get("lineage_cutoff", False)),
            }
        )
    policy_config = {
        "rules": POLICY_RULES,
        "kill_switch_first": True,
        "source": "PolicyGate v1 (hardcoded snapshot, no secrets)",
    }
    cert = manifest.get("certificate", {})
    if not isinstance(cert, Mapping):
        cert = {}
    honesty = manifest.get("honesty", {})
    disclaimer = (
        honesty.get("disclaimer", "")
        if isinstance(honesty, Mapping)
        else ""
    )
    readme = _README_TEMPLATE.format(
        scan_id=manifest.get("scan_id", scan),
        twin_id=manifest.get("twin_id", twin),
        total_events=manifest.get("total_events", len(records)),
        score=cert.get("score_out_of_1000", 0),
        level=cert.get("level", "-"),
        chain_verified=bool(manifest.get("chain_verified", False)),
        disclaimer=str(disclaimer or "-"),
    )
    verify_py = _VERIFY_PY_TEMPLATE.replace("@@GENESIS@@", GENESIS_HASH)

    members: list[tuple[str, bytes]] = [
        ("manifest.json", _dump_json(manifest)),
        ("board_report.json", _dump_json(board_report)),
        (report_name, report_bytes),
        ("flight_recorder.jsonl", flight_bytes),
        ("provenance.json", _dump_json(provenance)),
        ("policy_config.json", _dump_json(policy_config)),
        ("README.txt", readme.encode("utf-8")),
        ("verify.py", verify_py.encode("utf-8")),
    ]
    out = Path(str(output_zip_path))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
    logger.info(
        "Built air-gapped bundle %s for scan %r (%d events).",
        out,
        manifest.get("scan_id", scan),
        len(records),
    )
    return {
        "zip_path": str(out),
        "manifest_hash": str(manifest.get("manifest_hash", "")),
        "files": [name for name, _ in members],
        "total_events": manifest.get("total_events", len(records)),
        "chain_verified": bool(manifest.get("chain_verified", False)),
    }


def verify_airgapped_bundle(zip_path: str) -> dict[str, Any]:
    """Re-verify a bundle from its bytes; return the check results.

    Keys: ``chain_verified`` (replayed flight chain),
    ``manifest_hash_match`` (recomputed manifest hash),
    ``files_present`` (all 8 members, counting either board-report
    rendering), ``score`` (certificate score, 0 when unreadable).
    Fully offline; raises only when the ZIP itself cannot be opened.
    """
    with zipfile.ZipFile(str(zip_path)) as archive:
        names = set(archive.namelist())
        report_ok = (
            "board_report.pdf" in names or "board_report.html" in names
        )
        files_present = (
            set(_BUNDLE_FIXED_FILES).issubset(names) and report_ok
        )
        try:
            manifest = json.loads(
                archive.read("manifest.json").decode("utf-8")
            )
        except (KeyError, ValueError, UnicodeDecodeError):
            manifest = None
        if isinstance(manifest, dict):
            expected = str(manifest.get("manifest_hash", ""))
            payload = {
                key: value
                for key, value in manifest.items()
                if key != "manifest_hash"
            }
            canonical = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            hash_match = bool(expected) and digest == expected
            cert = manifest.get("certificate", {})
            score = (
                cert.get("score_out_of_1000", 0)
                if isinstance(cert, dict)
                else 0
            )
            try:
                score = int(score)
            except (TypeError, ValueError):
                score = 0
        else:
            hash_match = False
            score = 0
        try:
            flight_text = archive.read("flight_recorder.jsonl").decode("utf-8")
        except (KeyError, UnicodeDecodeError):
            chain_ok = False
        else:
            chain_ok = _verify_flight_lines(flight_text.splitlines())
    return {
        "chain_verified": bool(chain_ok),
        "manifest_hash_match": bool(hash_match),
        "files_present": bool(files_present),
        "score": score,
    }


__all__ = [
    "build_airgapped_bundle",
    "verify_airgapped_bundle",
    "POLICY_RULES",
]
