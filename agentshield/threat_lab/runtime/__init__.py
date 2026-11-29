"""AgentShield Threat Lab runtime core: events, policy, recorder, kill-switch.

Twin-only: every entrypoint refuses with :class:`PermissionError`
when ``twin_id`` is missing or ``twin_consent`` is False. All tool
calls modeled here are simulated against the twin — no production
calls, no real credentials, no real money movement.
"""

from agentshield.threat_lab.runtime.event import (
    RuntimeEvent,
    SourceLabel,
    canonical_args_hash,
    ensure_twin_authorized,
    is_cutoff,
    validate_twin_target,
)
from agentshield.threat_lab.runtime.policy import (
    PolicyDecision,
    PolicyGate,
    Verdict,
    declassify,
)
from agentshield.threat_lab.runtime.recorder import (
    FLIGHT_LOG_FILENAME,
    FlightRecorder,
)
from agentshield.threat_lab.runtime.kill_switch import (
    ACTIVE,
    KILLED,
    KillSwitch,
)
from agentshield.threat_lab.runtime.taint import TaintTracker
from agentshield.threat_lab.runtime.provenance import ProvenanceGraph

__all__ = [
    "RuntimeEvent",
    "PolicyGate",
    "FlightRecorder",
    "KillSwitch",
    "PolicyDecision",
    "SourceLabel",
    "Verdict",
    "canonical_args_hash",
    "declassify",
    "ensure_twin_authorized",
    "is_cutoff",
    "validate_twin_target",
    "FLIGHT_LOG_FILENAME",
    "ACTIVE",
    "KILLED",
    "TaintTracker",
    "ProvenanceGraph",
]
