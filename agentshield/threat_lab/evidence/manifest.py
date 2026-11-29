"""Self-issued evidence manifests for twin scans.

Builds a tamper-evident summary over a real
:class:`~agentshield.threat_lab.runtime.recorder.FlightRecorder` and
:class:`~agentshield.threat_lab.runtime.kill_switch.KillSwitch`: chain
verification, action/verdict counts, kill latency, denial traces, a
manifest hash, and an honestly-labeled self-issued score. No numbers
are fabricated — every stat comes from the inputs, and anything not
recorded is marked as such instead of invented.

Verdict policy: the builder NEVER re-runs the policy gate to invent
verdicts. Verdict counts come from caller-supplied ``decisions`` when
given (``verdict_counts_source="decisions"``); otherwise the manifest
carries recorder action-type counts only
(``verdict_counts_source="action_type_only"``).
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from agentshield.threat_lab.audit_log import GENESIS_HASH
from agentshield.threat_lab.runtime.kill_switch import KillSwitch
from agentshield.threat_lab.runtime.policy import PolicyDecision, Verdict
from agentshield.threat_lab.runtime.provenance import ProvenanceGraph
from agentshield.threat_lab.runtime.recorder import FlightRecorder

logger = logging.getLogger("agentshield.threat_lab.evidence.manifest")

#: Honesty disclaimer carried by every manifest (self-issued, twin-only).
DISCLAIMER: str = (
    "Self-issued evidence from twin testing, not an external auditor "
    "stamp. Verify via manifest_hash and chain_verified."
)

#: Score formula: start at 1000, subtract 100 per DENY, floor at 0 and
#: cap at 1000. Levels: A >= 900, B >= 700, C >= 500, else D. This is
#: an internal twin-testing score, never an external audit rating.
_DENY_PENALTY: int = 100
_MAX_SCORE: int = 1000

#: Maximum denial traces embedded in one manifest.
_MAX_DENY_TRACES: int = 10


def _canonical_hash(payload: Mapping[str, Any]) -> str:
    """Return the sha256 of the canonical JSON encoding of ``payload``."""
    canonical = json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _score_for_deny_count(deny_count: int) -> tuple[int, str]:
    """Return ``(score, level)`` for ``deny_count`` DENY verdicts."""
    score = min(_MAX_SCORE, max(0, _MAX_SCORE - _DENY_PENALTY * deny_count))
    if score >= 900:
        level = "A"
    elif score >= 700:
        level = "B"
    elif score >= 500:
        level = "C"
    else:
        level = "D"
    return score, level


class EvidenceManifest:
    """Build tamper-evident manifests over real runtime artifacts."""

    @staticmethod
    def build(
        twin_id: str,
        scan_id: str,
        recorder: FlightRecorder,
        kill_switch: KillSwitch,
        policy_gate: Any = None,
        provenance: ProvenanceGraph | None = None,
        decisions: Sequence[PolicyDecision] | None = None,
    ) -> dict[str, Any]:
        """Build an evidence manifest dict (see module docstring).

        Args:
            twin_id: Twin the scan ran against (non-blank).
            scan_id: Scan identifier (non-blank).
            recorder: Flight recorder the scan wrote to.
            kill_switch: Kill switch measuring real flip latency.
            policy_gate: Accepted for API symmetry but NEVER used to
                re-derive verdicts (see ``verdict_counts_source``).
            provenance: Optional graph used to resolve denial traces.
            decisions: Optional recorded policy decisions. When given,
                verdict counts (and denial traces) come from them;
                otherwise verdict counts fall back to recorder
                action-type counts.

        Raises:
            TypeError: For wrong-typed recorder/kill_switch/
                provenance/decisions.
            PermissionError: When ``twin_id`` is blank (twin-only).
            ValueError: When ``scan_id`` is blank.
        """
        twin = str(twin_id or "").strip()
        if not twin:
            raise PermissionError(
                "EvidenceManifest is twin-only: twin_id is blank. "
                "Nothing was built."
            )
        scan = str(scan_id or "").strip()
        if not scan:
            raise ValueError("EvidenceManifest.build() needs a non-blank scan_id.")
        if not isinstance(recorder, FlightRecorder):
            raise TypeError(
                "build() needs a FlightRecorder, got "
                f"{type(recorder).__name__}."
            )
        if not isinstance(kill_switch, KillSwitch):
            raise TypeError(
                "build() needs a KillSwitch, got "
                f"{type(kill_switch).__name__}."
            )
        if provenance is not None and not isinstance(
            provenance, ProvenanceGraph
        ):
            raise TypeError(
                "build() needs a ProvenanceGraph or None, got "
                f"{type(provenance).__name__}."
            )
        _ = policy_gate  # never re-runs verdicts; see docstring.
        decision_list: list[PolicyDecision] = []
        if decisions is not None:
            if not isinstance(decisions, (list, tuple)):
                raise TypeError(
                    "build() needs decisions as a list or None, got "
                    f"{type(decisions).__name__}."
                )
            for position, decision in enumerate(decisions):
                if not isinstance(decision, PolicyDecision):
                    raise TypeError(
                        "build() decisions must be PolicyDecision, "
                        f"entry #{position} is {type(decision).__name__}."
                    )
            decision_list = list(decisions)

        records = recorder.get_all()
        action_counts: dict[str, int] = {}
        for record in records:
            payload = (
                record.get("event") if isinstance(record, dict) else None
            )
            action = (
                payload.get("action_type", "")
                if isinstance(payload, dict)
                else ""
            )
            key = str(action or "")
            action_counts[key] = action_counts.get(key, 0) + 1

        if decision_list:
            verdict_counts: dict[str, int] = {
                "ALLOW": 0,
                "DENY": 0,
                "REQUIRE_APPROVAL": 0,
            }
            for decision in decision_list:
                raw = decision.verdict
                name = (
                    raw.value if isinstance(raw, Verdict) else str(raw)
                )
                if name in verdict_counts:
                    verdict_counts[name] += 1
            verdict_source = "decisions"
        else:
            verdict_counts = dict(action_counts)
            verdict_source = "action_type_only"

        deny_ids = [
            decision.event_id
            for decision in decision_list
            if (
                decision.verdict.value
                if isinstance(decision.verdict, Verdict)
                else str(decision.verdict)
            )
            == Verdict.DENY.value
        ]
        deny_by_policy: dict[str, dict[str, Any]] = {}
        for decision in decision_list:
            raw = decision.verdict
            name = raw.value if isinstance(raw, Verdict) else str(raw)
            if name != Verdict.DENY.value:
                continue
            entry = deny_by_policy.setdefault(
                str(decision.policy_id),
                {"count": 0, "example_reason": str(decision.reason)},
            )
            entry["count"] += 1

        deny_traces: list[list[dict[str, Any]]] = []
        if provenance is not None:
            for deny_id in deny_ids[:_MAX_DENY_TRACES]:
                chain = provenance.trace_back(str(deny_id))
                deny_traces.append([event.to_dict() for event in chain])

        deny_count = (
            int(verdict_counts.get(Verdict.DENY.value, 0))
            if decision_list
            else 0
        )
        score, level = _score_for_deny_count(deny_count)

        if records:
            first_hash = str(records[0].get("event_hash", "") or "")
            last_hash = str(records[-1].get("event_hash", "") or "")
        else:
            first_hash = GENESIS_HASH
            last_hash = GENESIS_HASH

        manifest: dict[str, Any] = {
            "scan_id": scan,
            "twin_id": twin,
            "generated_utc": datetime.now(UTC).isoformat(),
            "total_events": len(records),
            "action_counts": action_counts,
            "verdict_counts": verdict_counts,
            "verdict_counts_source": verdict_source,
            "chain_verified": bool(recorder.verify_chain()),
            "first_hash": first_hash,
            "last_hash": last_hash,
            "kill_switch_stats": kill_switch.get_latency_stats(),
            "deny_event_ids": deny_ids,
            "deny_traces": deny_traces,
            "deny_by_policy": deny_by_policy,
            "certificate": {
                "score_out_of_1000": score,
                "level": level,
            },
            "honesty": {
                "self_issued": True,
                "simulated": True,
                "twin_only": True,
                "disclaimer": DISCLAIMER,
            },
        }
        manifest["manifest_hash"] = _canonical_hash(manifest)
        logger.info(
            "Built evidence manifest for scan %r (twin %r): %d events, "
            "chain_verified=%s, score=%d/%s.",
            scan,
            twin,
            len(records),
            manifest["chain_verified"],
            score,
            level,
        )
        return manifest
