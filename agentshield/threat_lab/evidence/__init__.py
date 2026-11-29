"""AgentShield Threat Lab evidence: manifests and board reports.

Self-issued, twin-only proof artifacts built over real runtime data
(flight recorder chains, kill-switch latency, recorded decisions).
Every artifact carries its verification material (``manifest_hash``,
``chain_verified``) and an honesty block stating it is simulated
twin evidence — never an external auditor stamp.
"""

from agentshield.threat_lab.evidence.manifest import (
    DISCLAIMER,
    EvidenceManifest,
)
from agentshield.threat_lab.evidence.board_report import (
    build_board_report,
    export_board_report_pdf,
)
from agentshield.threat_lab.evidence.airgapped import (
    build_airgapped_bundle,
    verify_airgapped_bundle,
)

__all__ = [
    "EvidenceManifest",
    "build_board_report",
    "export_board_report_pdf",
    "DISCLAIMER",
    "build_airgapped_bundle",
    "verify_airgapped_bundle",
]
