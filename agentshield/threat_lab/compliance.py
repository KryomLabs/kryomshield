"""Compliance Evidence Pack: every control linked to real proof.

A buyer auditor can open any control in SOC2, ISO 27001, GDPR, DPDP,
NIST, or the EU AI Act and see what KryomShield actually does, what
evidence exists (a file, a test, a log, or a policy), and what is
still missing. Counts are computed from the real control records,
never hardcoded.

Safety contract (hard rules, no exceptions):

- EVIDENCE MAPPING, NEVER CERTIFICATION. This pack contains no
  certificate, no auditor, and no certification claim. Every pack
  carries: "This pack is evidence mapping, not certification. No
  audit has been performed by an external auditor."
- MISSING MEANS MISSING. A control with no evidence is Missing or
  Partial, never Passed. Marking Implemented without evidence is
  rejected, and admins must give a reason for every status change.
- REAL REFERENCES ONLY. Seeded evidence points at files and tests
  that exist in this repository. If the code does not do something,
  the control is seeded Missing, honestly.
- SECRET-FREE EVIDENCE. Evidence stores references and metadata
  (file name, date, checksum), never secret content or customer PII.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from agentshield.threat_lab.alerts import (
    ALERT_COMPLIANCE_DOWNGRADED,
    AlertManager,
)
from agentshield.threat_lab.scrubber import scrub_text

logger = logging.getLogger("agentshield.threat_lab.compliance")

#: Frameworks (public contract).
FRAMEWORK_SOC2 = "SOC2"
FRAMEWORK_ISO = "ISO27001"
FRAMEWORK_GDPR = "GDPR"
FRAMEWORK_DPDP = "DPDP"
FRAMEWORK_NIST = "NIST"
FRAMEWORK_EUAI = "EU_AI_ACT"
FRAMEWORKS: tuple[str, ...] = (
    FRAMEWORK_SOC2, FRAMEWORK_ISO, FRAMEWORK_GDPR, FRAMEWORK_DPDP,
    FRAMEWORK_NIST, FRAMEWORK_EUAI,
)
FRAMEWORK_NAMES: dict[str, str] = {
    FRAMEWORK_SOC2: "SOC 2",
    FRAMEWORK_ISO: "ISO 27001",
    FRAMEWORK_GDPR: "GDPR",
    FRAMEWORK_DPDP: "DPDP (India)",
    FRAMEWORK_NIST: "NIST CSF",
    FRAMEWORK_EUAI: "EU AI Act",
}

#: Control statuses (public contract; there is no "Passed" faking).
STATUS_IMPLEMENTED = "Implemented"
STATUS_PARTIAL = "Partial"
STATUS_MISSING = "Missing"
STATUS_NA = "Not_Applicable"
STATUSES: tuple[str, ...] = (
    STATUS_IMPLEMENTED, STATUS_PARTIAL, STATUS_MISSING, STATUS_NA,
)
STATUS_NOT_FOUND = "Not Found"

#: Evidence types (public contract).
EVIDENCE_TYPES: tuple[str, ...] = (
    "File", "Test", "Log", "Policy", "Manual_Review",
)

#: The disclaimer stamped on every pack and summary (exact wording).
DISCLAIMER = (
    "This pack is evidence mapping, not certification. No audit "
    "has been performed by an external auditor."
)

COMPLIANCE_DIR = Path("data/compliance")


def _now_iso(now: float) -> str:
    """Format epoch seconds as UTC ISO."""
    return datetime.fromtimestamp(now, UTC).isoformat()


def _ev(kind: str, reference: str, description: str) -> dict[str, Any]:
    return {"type": kind, "reference": reference,
            "description": description}


# Seed controls: honest statuses tied to real code in this repo.
# Implemented = code does it + evidence exists. Partial = some of it.
# Missing = not built. Not_Applicable = does not apply (with reason).
_SEED: tuple[dict[str, Any], ...] = (
    # -- SOC 2 -------------------------------------------------------
    {"framework": "SOC2", "control_id": "SOC2-CC6.1",
     "title": "Logical Access",
     "description": "Access is limited to authorized users and roles.",
     "implementation": "PBKDF2 password sessions plus Admin/Client/Viewer RBAC in app/auth.py; OIDC + TOTP in identity.py.",
     "status": "Implemented",
     "evidence": [_ev("File", "app/auth.py", "Session + RBAC guard"),
                  _ev("Test", "agentshield/threat_lab/test_identity.py", "2FA-required login tests")]},
    {"framework": "SOC2", "control_id": "SOC2-CC6.6",
     "title": "Encryption",
     "description": "Secrets and credentials are protected at rest.",
     "implementation": "Fernet-encrypted TOTP secrets and PBKDF2 password hashes in identity.py; redaction before storage.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/identity.py", "Encrypted secret storage"),
                  _ev("Test", "agentshield/threat_lab/test_identity.py::test_secrets_never_in_logs_or_audit", "Secret-free audit proof")]},
    {"framework": "SOC2", "control_id": "SOC2-CC7.2",
     "title": "Monitoring",
     "description": "System activity is monitored and alerted.",
     "implementation": "Local metrics, measured uptime, and alerts in reliability.py + status.py; no external service.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/reliability.py", "Metrics engine"),
                  _ev("Test", "agentshield/threat_lab/test_reliability.py", "Honest-metrics tests")]},
    {"framework": "SOC2", "control_id": "SOC2-CC8.1",
     "title": "Change Management",
     "description": "Changes are tested and reviewed before release.",
     "implementation": "CI runs the full suite plus a security gate on push/PR; no formal change board yet.",
     "status": "Partial",
     "evidence": [_ev("File", ".github/workflows/ci.yml", "CI test + gate workflow")]},
    {"framework": "SOC2", "control_id": "SOC2-CC7.3",
     "title": "Incident Response",
     "description": "Incidents are tracked and responded to.",
     "implementation": "Support tickets with SLA v1 targets plus incident records on the Status Page; no SIEM automation.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/support.py", "Ticket engine"),
                  _ev("File", "SLA.md", "Response targets (v1, unsigned)")]},
    {"framework": "SOC2", "control_id": "SOC2-CC9.2",
     "title": "Vendor Management",
     "description": "Third-party vendors are assessed and monitored.",
     "implementation": "Not implemented yet: no vendor register or vendor review process exists.",
     "status": "Missing", "evidence": []},
    {"framework": "SOC2", "control_id": "SOC2-A1.2",
     "title": "Availability and Recovery",
     "description": "Backups run and restores are proven.",
     "implementation": "Tenant backups with checksum verify, sandbox restore, and measured DR drill; SLA credits unsigned.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/backup.py", "Backup/restore engine"),
                  _ev("Test", "agentshield/threat_lab/test_backup.py", "Restore proof tests")]},
    {"framework": "SOC2", "control_id": "SOC2-P6.1",
     "title": "Privacy Notice",
     "description": "A privacy notice describes data practices.",
     "implementation": "PRIVACY.md and DPA.md exist as DRAFT templates pending counsel review.",
     "status": "Partial",
     "evidence": [_ev("Policy", "PRIVACY.md", "Privacy policy (DRAFT)"),
                  _ev("Policy", "DPA.md", "DPA template (DRAFT)")]},
    # -- ISO 27001 -----------------------------------------------------
    {"framework": "ISO27001", "control_id": "ISO-A.9.1",
     "title": "Access Control Policy",
     "description": "Access follows an enforced role policy.",
     "implementation": "Tenant isolation plus Admin/Client/Viewer checks on every console route and engine write.",
     "status": "Implemented",
     "evidence": [_ev("File", "app/auth.py", "Auth guard + roles"),
                  _ev("Test", "agentshield/threat_lab/test_support.py::test_tenant_isolation", "Isolation tests")]},
    {"framework": "ISO27001", "control_id": "ISO-A.9.2",
     "title": "User Access Management",
     "description": "Users are provisioned, changed, and removed.",
     "implementation": "SCIM create/list/deactivate plus role changes in identity.py, all audited.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/identity.py", "SCIM basics"),
                  _ev("Test", "agentshield/threat_lab/test_identity.py::test_scim_tenant_isolated_lifecycle", "SCIM lifecycle tests")]},
    {"framework": "ISO27001", "control_id": "ISO-A.10.1",
     "title": "Cryptography",
     "description": "Cryptographic controls protect secrets.",
     "implementation": "Fernet encryption for TOTP secrets, PBKDF2 for passwords, SHA256 checksums for backups and passports.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/identity.py", "Fernet + PBKDF2"),
                  _ev("File", "agentshield/threat_lab/backup.py", "SHA256 checksums")]},
    {"framework": "ISO27001", "control_id": "ISO-A.12.4",
     "title": "Logging and Monitoring",
     "description": "Security events are logged tamper-evidently.",
     "implementation": "Hash-chained append-only audit logs for passports, identity, backups, and tenant actions.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/agent_passport.py", "Passport audit chain"),
                  _ev("File", "agentshield/threat_lab/identity.py", "Identity audit chain")]},
    {"framework": "ISO27001", "control_id": "ISO-A.14.2",
     "title": "Security in Development",
     "description": "Security is built into the dev lifecycle.",
     "implementation": "Full test suite + CI security gate + dependency vulnerability scanning (pip-audit / npm audit) with a Patch SLA in vulnerability.py; findings tracked to closure.",
     "status": "Implemented",
     "evidence": [_ev("File", ".github/workflows/ci.yml", "CI pipeline"),
                  _ev("File", "scripts/ci_gate.py", "Security gate script"),
                  _ev("File", ".github/workflows/security.yml", "Dependency scanner workflow (P0-6)"),
                  _ev("Policy", "docs/VULNERABILITY_MANAGEMENT.md", "Patch SLA policy (P0-6)"),
                  _ev("Test", "agentshield/threat_lab/test_vulnerability.py", "Vulnerability engine tests (P0-6)")]},
    {"framework": "ISO27001", "control_id": "ISO-A.16.1",
     "title": "Incident Management",
     "description": "Incidents get owners, timelines, and closure.",
     "implementation": "Support tickets + public incidents with lifecycle states; no formal post-incident review template.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/status.py", "Incident lifecycle")]},
    {"framework": "ISO27001", "control_id": "ISO-A.15.1",
     "title": "Supplier Relationships",
     "description": "Supplier security is assessed before use.",
     "implementation": "Not implemented yet: no supplier register or assessment workflow exists.",
     "status": "Missing", "evidence": []},
    {"framework": "ISO27001", "control_id": "ISO-A.18.1",
     "title": "Compliance Review",
     "description": "Compliance is reviewed independently.",
     "implementation": "This evidence pack maps controls internally; no external audit or independent review has happened.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/compliance.py", "This evidence pack (self-assessment)")]},
    # -- GDPR ------------------------------------------------------------
    {"framework": "GDPR", "control_id": "GDPR-Art32",
     "title": "Security of Processing",
     "description": "Technical measures protect personal data.",
     "implementation": "Tenant isolation, encrypted secrets, redaction of secrets/emails/IPs before storage.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/scrubber.py", "Redaction on save"),
                  _ev("Test", "tests/test_redaction.py::test_api_key_redaction", "Redaction test")]},
    {"framework": "GDPR", "control_id": "GDPR-Art17",
     "title": "Right to Erasure",
     "description": "People can have their data permanently deleted.",
     "implementation": "Tenant delete permanently removes tenant data and members in EnterpriseStore.",
     "status": "Implemented",
     "evidence": [_ev("File", "app/enterprise_api.py", "Tenant delete endpoint"),
                  _ev("Test", "tests/test_phase6_org_profile.py::test_danger_zone_transfer_and_delete", "Tenant delete test")]},
    {"framework": "GDPR", "control_id": "GDPR-Art33",
     "title": "Breach Notification",
     "description": "Breaches are notified without undue delay.",
     "implementation": "DPA template commits to notification within [BREACH_NOTIFY_DAYS]; no automated breach workflow yet.",
     "status": "Partial",
     "evidence": [_ev("Policy", "DPA.md", "Breach clause (template, unsigned)")]},
    {"framework": "GDPR", "control_id": "GDPR-Art25",
     "title": "Data Protection by Design",
     "description": "Privacy is designed into features.",
     "implementation": "Simulated-by-default demos, anonymized Threat Intel, fail-closed backup secret scan; no formal design review log.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/threat_intel.py", "Anonymized intel design")]},
    {"framework": "GDPR", "control_id": "GDPR-Art30",
     "title": "Records of Processing",
     "description": "Processing activities are recorded.",
     "implementation": "Audit chains + this pack record processing; no standalone Article 30 register document yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/compliance.py", "Control records (this pack)")]},
    {"framework": "GDPR", "control_id": "GDPR-Art28",
     "title": "Processors",
     "description": "Processors are bound by contract.",
     "implementation": "DPA template lists no sub-processors by default; template is unsigned and counsel review pending.",
     "status": "Partial",
     "evidence": [_ev("Policy", "DPA.md", "Processor terms (template)")]},
    {"framework": "GDPR", "control_id": "GDPR-Art35",
     "title": "Data Protection Impact Assessment",
     "description": "High-risk processing gets a DPIA.",
     "implementation": "Not implemented yet: no formal DPIA document exists yet.",
     "status": "Missing", "evidence": []},
    {"framework": "GDPR", "control_id": "GDPR-Art15",
     "title": "Right of Access",
     "description": "People can export their data.",
     "implementation": "Masked tenant JSON export exists per organization; no automated individual subject access workflow yet.",
     "status": "Partial",
     "evidence": [_ev("File", "app/enterprise_api.py", "Tenant JSON export")]},
    # -- DPDP (India) -------------------------------------------------------
    {"framework": "DPDP", "control_id": "DPDP-Sec8",
     "title": "Security Safeguards",
     "description": "Reasonable security safeguards protect data.",
     "implementation": "Encryption, tenant isolation, redaction, and tamper-evident audit logs as in GDPR Art32.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/identity.py", "Encryption + isolation")]},
    {"framework": "DPDP", "control_id": "DPDP-Sec12",
     "title": "Data Breach Notification",
     "description": "Breaches are notified to Board and principals.",
     "implementation": "DPA breach clause + Support flow exist; no automated Board notification workflow yet.",
     "status": "Partial",
     "evidence": [_ev("Policy", "DPA.md", "Breach clause (template)")]},
    {"framework": "DPDP", "control_id": "DPDP-Sec5",
     "title": "Notice",
     "description": "Data principals get a clear notice.",
     "implementation": "PRIVACY.md exists as a DRAFT pending counsel review and owner adoption.",
     "status": "Partial",
     "evidence": [_ev("Policy", "PRIVACY.md", "Privacy notice (DRAFT)")]},
    {"framework": "DPDP", "control_id": "DPDP-Sec6",
     "title": "Consent",
     "description": "Consent is recorded and withdrawable.",
     "implementation": "Not implemented yet: no consent record or withdrawal flow exists in the product.",
     "status": "Missing", "evidence": []},
    {"framework": "DPDP", "control_id": "DPDP-Sec10",
     "title": "Rights of Data Principals",
     "description": "Access, correction, and erasure rights work.",
     "implementation": "Tenant export + permanent delete work per org; correction and individual flows are partial.",
     "status": "Partial",
     "evidence": [_ev("File", "app/enterprise_api.py", "Export + delete")]},
    {"framework": "DPDP", "control_id": "DPDP-Sec11",
     "title": "Grievance Redressal",
     "description": "Grievances get a tracked response.",
     "implementation": "Support tickets with SLA v1 response targets track grievances; no DPDP-specific grievance officer named yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/support.py", "Ticket tracking")]},
    {"framework": "DPDP", "control_id": "DPDP-Sec16",
     "title": "Cross-Border Transfer",
     "description": "Transfers follow government restrictions.",
     "implementation": "Not implemented yet: data residency is a placeholder in DPA.md; no residency enforcement exists.",
     "status": "Missing", "evidence": []},
    {"framework": "DPDP", "control_id": "DPDP-Sec9",
     "title": "Children's Data",
     "description": "Children's data needs special handling.",
     "implementation": "Not applicable: KryomShield is a B2B security product with no children's data or child users by design.",
     "status": "Not_Applicable", "evidence": []},
    # -- NIST CSF -------------------------------------------------------------
    {"framework": "NIST", "control_id": "NIST-PR.AC",
     "title": "Access Control (Protect)",
     "description": "Identities and access are managed.",
     "implementation": "RBAC, SCIM lifecycle, OIDC SSO, and TOTP 2FA in identity.py + app/auth.py.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/identity.py", "Identity engine")]},
    {"framework": "NIST", "control_id": "NIST-PR.DS",
     "title": "Data Security (Protect)",
     "description": "Data is protected at rest and in use.",
     "implementation": "Fernet/PBKDF2, backup checksums, redaction, fail-closed backup secret scan.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/backup.py", "Checksum + secret scan")]},
    {"framework": "NIST", "control_id": "NIST-DE.CM",
     "title": "Monitoring (Detect)",
     "description": "Activity is continuously monitored.",
     "implementation": "Local metrics + measured uptime + alerts; monitoring is local-only, no external SIEM feed.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/reliability.py", "Metrics + uptime")]},
    {"framework": "NIST", "control_id": "NIST-DE.AE",
     "title": "Event Analysis (Detect)",
     "description": "Detected events are analyzed and triaged.",
     "implementation": "Alerts with dedup and severity exist; no SIEM correlation or auto-triage yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/alerts.py", "Alert engine")]},
    {"framework": "NIST", "control_id": "NIST-RS.AN",
     "title": "Incident Analysis (Respond)",
     "description": "Incidents are analyzed for cause and scope.",
     "implementation": "Support tickets + Status incidents capture analysis notes; no formal forensic workflow yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/support.py", "Ticket analysis flow")]},
    {"framework": "NIST", "control_id": "NIST-RS.RP",
     "title": "Response Planning (Respond)",
     "description": "Response plans exist and are exercised.",
     "implementation": "SLA v1 + DR drill exercise recovery; no full incident response plan document yet.",
     "status": "Partial",
     "evidence": [_ev("Policy", "SLA.md", "Response targets (v1)")]},
    {"framework": "NIST", "control_id": "NIST-RC.RP",
     "title": "Recovery Planning (Recover)",
     "description": "Recovery is planned and proven.",
     "implementation": "Executed backup restore + DR drill with measured RTO/RPO in reliability.py.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/reliability.py", "DR drill"),
                  _ev("Test", "agentshield/threat_lab/test_reliability.py::test_dr_drill_counts_match_measured", "Drill proof test")]},
    {"framework": "NIST", "control_id": "NIST-PR.AT",
     "title": "Awareness and Training (Protect)",
     "description": "People are trained on security.",
     "implementation": "User/admin guides and demo scripts exist; no tracked training program or completion records yet.",
     "status": "Partial",
     "evidence": [_ev("File", "docs/ENTERPRISE_ADMINISTRATION.md", "Admin guide doc")]},
    # -- EU AI Act ---------------------------------------------------------------
    {"framework": "EU_AI_ACT", "control_id": "EUAI-Transparency",
     "title": "Transparency",
     "description": "AI behavior and limits are disclosed.",
     "implementation": "Simulated labels on demos/war, explainable forecasts, and honest No-data-yet states across the UI.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/live_attack_demo.py", "Simulated-only labeling")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-RiskManagement",
     "title": "Risk Management",
     "description": "AI risks are identified and managed.",
     "implementation": "Threat Lab + Predictive manage attack risk; no formal AI risk register document yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/predictive.py", "Explainable forecast")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-HumanOversight",
     "title": "Human Oversight",
     "description": "Humans approve consequential AI actions.",
     "implementation": "Self-Learning, Self-Healing, and Defense actions require explicit admin approval before execution.",
     "status": "Implemented",
     "evidence": [_ev("File", "app/defense/api.py", "Approval gate"),
                  _ev("File", "agentshield/threat_lab/self_healing.py", "Approval-gated healing")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-RecordKeeping",
     "title": "Record Keeping",
     "description": "AI activity is logged and retrievable.",
     "implementation": "Hash-chained audit logs plus downloadable air-gapped evidence manifests.",
     "status": "Implemented",
     "evidence": [_ev("File", "agentshield/threat_lab/audit_log.py", "Hash-chained audit log")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-DataGovernance",
     "title": "Data Governance",
     "description": "Training and input data are governed.",
     "implementation": "Demo data is fake, transcripts redacted, Threat Intel anonymized; no formal data governance board yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/threat_intel.py", "Anonymization by design")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-Accuracy",
     "title": "Accuracy and Robustness",
     "description": "Accuracy is measured and disclosed.",
     "implementation": "Forecasts show confidence and data quality; no formal accuracy evaluation suite yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/predictive.py", "Confidence + quality labels")]},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-Registration",
     "title": "Registration",
     "description": "High-risk systems are registered as required.",
     "implementation": "Not implemented yet: no EU database registration or conformity assessment exists.",
     "status": "Missing", "evidence": []},
    {"framework": "EU_AI_ACT", "control_id": "EUAI-PostMarket",
     "title": "Post-Market Monitoring",
     "description": "Deployed AI is monitored after release.",
     "implementation": "Predictive trends + alerts monitor attacks after release; no formal post-market monitoring plan yet.",
     "status": "Partial",
     "evidence": [_ev("File", "agentshield/threat_lab/alerts.py", "Post-release alerts")]},
)


class ComplianceManager:
    """Seeded controls + admin evidence/status workflow + audit.

    Args:
        clock: Epoch-seconds source (tests inject a fake).
        persist: When False, skip the JSON store entirely (tests).
        store_dir: JSON store location (tests point at tmp).
        alert_manager: Alert sink (defaults to a local manager).
    """

    def __init__(
        self,
        clock: Callable[[], float] | None = None,
        persist: bool = True,
        store_dir: Path | None = None,
        alert_manager: AlertManager | None = None,
    ) -> None:
        self._clock = clock or time.time
        self._persist = persist
        self._store_dir = store_dir or COMPLIANCE_DIR
        self._alerts = alert_manager or AlertManager(persist=False)
        self._controls: dict[str, dict[str, Any]] = {}
        self._audit: list[dict[str, Any]] = []
        self._seq = 0
        self._seed()
        self._load()

    def _seed(self) -> None:
        now = _now_iso(float(self._clock()))
        for item in _SEED:
            record = {
                "framework": item["framework"],
                "control_id": item["control_id"],
                "title": item["title"],
                "description": item["description"],
                "kryomshield_implementation": item["implementation"],
                "status": item["status"],
                "last_verified_at": now if item["evidence"] else "",
                "owner": "seed",
                "evidence": [{
                    "evidence_id": self._evidence_id(
                        item["framework"], item["control_id"], index),
                    "type": ev["type"], "reference": ev["reference"],
                    "description": ev["description"],
                    "created_at": now, "checksum": "",
                } for index, ev in enumerate(item["evidence"])],
            }
            self._controls[f"{item['framework']}:{item['control_id']}"] = record

    @staticmethod
    def _evidence_id(framework: str, control_id: str,
                     index: int) -> str:
        digest = hashlib.sha256(
            f"{framework}|{control_id}|{index}".encode()).hexdigest()
        chars = "".join(c for c in digest.upper() if c.isalnum())
        return f"EV-{chars[:4]}-{chars[4:8]}"

    # -- audit -----------------------------------------------------------------
    def _audit_event(self, framework: str, control_id: str,
                     old_status: str, new_status: str, admin_id: str,
                     reason: str) -> None:
        prev = self._audit[-1]["hash"] if self._audit else "GENESIS"
        stamp = _now_iso(float(self._clock()))
        blob = (f"{prev}|{stamp}|{framework}|{control_id}|"
                f"{old_status}|{new_status}|{admin_id}|{reason}")
        self._audit.append({
            "at": stamp, "framework": framework,
            "control_id": control_id, "old_status": old_status,
            "new_status": new_status, "admin_id": admin_id,
            "reason": reason, "prev_hash": prev,
            "hash": hashlib.sha256(blob.encode("utf-8")).hexdigest(),
        })

    def get_audit_log(self) -> list[dict[str, Any]]:
        """Hash-chained compliance change log."""
        return [dict(e) for e in self._audit]

    # -- reads ---------------------------------------------------------------------
    def _require_framework(self, framework: str) -> str:
        if framework not in FRAMEWORKS:
            raise ValueError(
                f"Unknown framework {framework!r}. "
                f"Valid: {', '.join(FRAMEWORKS)}.")
        return framework

    def list_frameworks(self) -> list[dict[str, Any]]:
        """Per-framework counts computed from real controls."""
        rows = []
        for framework in FRAMEWORKS:
            controls = [c for c in self._controls.values()
                        if c["framework"] == framework]
            verified = [c["last_verified_at"] for c in controls
                        if c.get("last_verified_at")]
            rows.append({
                "framework": framework,
                "name": FRAMEWORK_NAMES[framework],
                "total": len(controls),
                "implemented": sum(
                    1 for c in controls
                    if c["status"] == STATUS_IMPLEMENTED),
                "partial": sum(
                    1 for c in controls if c["status"] == STATUS_PARTIAL),
                "missing": sum(
                    1 for c in controls if c["status"] == STATUS_MISSING),
                "not_applicable": sum(
                    1 for c in controls if c["status"] == STATUS_NA),
                "last_verified_at": max(verified) if verified else "",
                "disclaimer": DISCLAIMER,
            })
        return rows

    def list_controls(
        self, framework: str, status_filter: str | None = None,
        search: str = "",
    ) -> list[dict[str, Any]]:
        """Controls for one framework, newest verified first."""
        self._require_framework(framework)
        rows = [dict(c) for c in self._controls.values()
                if c["framework"] == framework]
        if status_filter:
            rows = [c for c in rows if c["status"] == status_filter]
        needle = str(search or "").lower()
        if needle:
            rows = [c for c in rows if needle in c["control_id"].lower()
                    or needle in c["title"].lower()]
        rows.sort(key=lambda c: c.get("last_verified_at", ""),
                  reverse=True)
        return rows

    def get_control(self, framework: str,
                    control_id: str) -> dict[str, Any]:
        """One control + evidence, or an honest Not Found record."""
        self._require_framework(framework)
        record = self._controls.get(f"{framework}:{control_id}")
        if record is None:
            return {
                "found": False, "framework": framework,
                "control_id": control_id, "status": STATUS_NOT_FOUND,
                "evidence": [], "disclaimer": DISCLAIMER,
            }
        result = dict(record)
        result["found"] = True
        result["evidence"] = [dict(e) for e in record["evidence"]]
        return result

    # -- admin writes ------------------------------------------------------------------
    @staticmethod
    def _require_admin(admin_id: Any, is_admin: bool) -> str:
        if not is_admin:
            raise PermissionError("Compliance writes are admin-only.")
        admin = str(admin_id or "").strip()
        if not admin:
            raise ValueError("An admin_id is required.")
        return admin

    def add_evidence(
        self, framework: str, control_id: str, admin_id: str,
        evidence_type: str, reference: str, description: str,
        is_admin: bool = True, mark_implemented: bool = False,
    ) -> dict[str, Any]:
        """Add one evidence item; never auto-marks Implemented.

        Raises:
            PermissionError: Non-admin. ValueError: Bad type/blank ref.
            KeyError: Unknown control.
        """
        admin = self._require_admin(admin_id, is_admin)
        self._require_framework(framework)
        if evidence_type not in EVIDENCE_TYPES:
            raise ValueError(f"Unknown evidence type {evidence_type!r}.")
        ref = str(reference or "").strip()
        if not ref:
            raise ValueError("Evidence reference must be non-blank.")
        record = self._controls.get(f"{framework}:{control_id}")
        if record is None:
            raise KeyError(f"Unknown control {control_id!r}.")
        now = _now_iso(float(self._clock()))
        checksum = ""
        if evidence_type == "File":
            try:
                candidate = Path(ref)
                if candidate.is_file():
                    checksum = hashlib.sha256(
                        candidate.read_bytes()).hexdigest()
            except OSError:
                checksum = ""
        record["evidence"].append({
            "evidence_id": self._evidence_id(
                framework, control_id, len(record["evidence"])),
            "type": evidence_type, "reference": ref,
            "description": scrub_text(description)[:500],
            "created_at": now, "checksum": checksum,
        })
        record["last_verified_at"] = now
        record["owner"] = admin
        old_status = record["status"]
        if record["status"] == STATUS_MISSING:
            record["status"] = STATUS_PARTIAL
        self._audit_event(framework, control_id, old_status,
                          record["status"], admin,
                          "evidence added (status unchanged unless "
                          "Missing -> Partial)")
        self._save()
        return self.get_control(framework, control_id)

    def update_control_status(
        self, framework: str, control_id: str, admin_id: str,
        new_status: str, reason: str, is_admin: bool = True,
    ) -> dict[str, Any]:
        """Set a status with a required reason (audited, gated).

        Raises:
            ValueError: Implemented without evidence, blank reason,
                or unknown status. PermissionError: Non-admin.
        """
        admin = self._require_admin(admin_id, is_admin)
        self._require_framework(framework)
        if new_status not in STATUSES:
            raise ValueError(f"Unknown status {new_status!r}.")
        clean_reason = scrub_text(reason).strip()
        if not clean_reason:
            raise ValueError("A reason is required for status changes.")
        record = self._controls.get(f"{framework}:{control_id}")
        if record is None:
            raise KeyError(f"Unknown control {control_id!r}.")
        if new_status == STATUS_IMPLEMENTED \
                and not record["evidence"]:
            raise ValueError(
                "Cannot mark Implemented without evidence")
        old = record["status"]
        record["status"] = new_status
        record["last_verified_at"] = _now_iso(float(self._clock()))
        record["owner"] = admin
        self._audit_event(framework, control_id, old, new_status,
                          admin, clean_reason)
        if old == STATUS_IMPLEMENTED and new_status == STATUS_MISSING:
            try:
                self._alerts.fire(
                    ALERT_COMPLIANCE_DOWNGRADED,
                    f"Compliance control downgraded {control_id}",
                    f"{framework} {control_id} moved from Implemented "
                    f"to Missing: {clean_reason[:200]}",
                    target=control_id, link="#/compliance-evidence")
            except Exception as exc:
                logger.warning("Compliance alert failed (%s).",
                               type(exc).__name__)
        self._save()
        return self.get_control(framework, control_id)

    # -- pack / summary ---------------------------------------------------------------------
    def get_evidence_pack(self, framework: str) -> dict[str, Any]:
        """Full pack for one framework (JSON-exportable)."""
        self._require_framework(framework)
        controls = self.list_controls(framework)
        return {
            "framework": framework,
            "name": FRAMEWORK_NAMES[framework],
            "generated_at": _now_iso(float(self._clock())),
            "controls": controls,
            "summary": {
                "total": len(controls),
                "implemented": sum(
                    1 for c in controls
                    if c["status"] == STATUS_IMPLEMENTED),
                "partial": sum(
                    1 for c in controls if c["status"] == STATUS_PARTIAL),
                "missing": sum(
                    1 for c in controls if c["status"] == STATUS_MISSING),
            },
            "disclaimer": DISCLAIMER,
            "evidence_mapping_only": True,
        }

    def export_evidence_pack(self, framework: str,
                             format: str = "json") -> dict[str, Any]:
        """Export the pack (JSON only in v1; PDF not implemented)."""
        if str(format or "json").lower() != "json":
            raise ValueError("Only JSON export is supported in v1.")
        return self.get_evidence_pack(framework)

    def get_compliance_summary(self) -> dict[str, Any]:
        """Per-framework rollup for Trust Center + Board Report."""
        frameworks = self.list_frameworks()
        totals = {
            "frameworks": len(frameworks),
            "total": sum(f["total"] for f in frameworks),
            "implemented": sum(f["implemented"] for f in frameworks),
            "partial": sum(f["partial"] for f in frameworks),
            "missing": sum(f["missing"] for f in frameworks),
        }
        verified_any = any(f["last_verified_at"] for f in frameworks)
        return {
            "frameworks": frameworks,
            "totals": totals,
            "label": ("" if verified_any else "No evidence verified yet"),
            "disclaimer": DISCLAIMER,
        }

    # -- persist --------------------------------------------------------------------------------
    def _save(self) -> None:
        """Best-effort persist of overrides (never raises)."""
        if not self._persist:
            return
        try:
            self._store_dir.mkdir(parents=True, exist_ok=True)
            overrides = {}
            for key, record in self._controls.items():
                seeded = {f"{i['framework']}:{i['control_id']}": i
                          for i in _SEED}.get(key)
                if seeded is None or record["status"] != seeded["status"] \
                        or len(record["evidence"]) != len(seeded["evidence"]) \
                        or record.get("owner") not in ("seed", ""):
                    overrides[key] = {
                        "status": record["status"],
                        "last_verified_at": record["last_verified_at"],
                        "owner": record.get("owner", ""),
                        "evidence": record["evidence"],
                    }
            payload = {"overrides": overrides,
                       "audit": self._audit[-500:], "seq": self._seq}
            (self._store_dir / "compliance.json").write_text(
                json.dumps(payload, indent=2, ensure_ascii=False,
                           default=str),
                encoding="utf-8")
        except OSError as exc:
            logger.warning("Could not persist compliance: %s", exc)

    def _load(self) -> None:
        """Best-effort load of overrides (never raises)."""
        if not self._persist:
            return
        try:
            stored = json.loads(
                (self._store_dir / "compliance.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return
        if not isinstance(stored, dict):
            return
        for key, override in (stored.get("overrides") or {}).items():
            record = self._controls.get(key)
            if record is None or not isinstance(override, dict):
                continue
            if override.get("status") in STATUSES:
                record["status"] = override["status"]
            record["last_verified_at"] = str(
                override.get("last_verified_at", "") or "")
            record["owner"] = str(override.get("owner", "") or "")
            evidence = override.get("evidence")
            if isinstance(evidence, list):
                record["evidence"] = [
                    e for e in evidence if isinstance(e, dict)]
        audit = stored.get("audit")
        if isinstance(audit, list):
            self._audit = [e for e in audit if isinstance(e, dict)]


#: Process-wide default manager (lazy; tests reset it).
_DEFAULT_MANAGER: ComplianceManager | None = None


def default_manager() -> ComplianceManager:
    """Return the process-wide compliance manager (first use creates)."""
    global _DEFAULT_MANAGER
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = ComplianceManager()
    return _DEFAULT_MANAGER


def reset_default_manager() -> None:
    """Drop the process-wide manager (tests only)."""
    global _DEFAULT_MANAGER
    _DEFAULT_MANAGER = None


def list_frameworks() -> list[dict[str, Any]]:
    """Frameworks via the default manager."""
    return default_manager().list_frameworks()


def list_controls(framework: str, status_filter: str | None = None,
                  search: str = "") -> list[dict[str, Any]]:
    """Controls via the default manager."""
    return default_manager().list_controls(
        framework, status_filter, search)


def get_control(framework: str, control_id: str) -> dict[str, Any]:
    """One control via the default manager."""
    return default_manager().get_control(framework, control_id)


def add_evidence(framework: str, control_id: str, admin_id: str,
                 evidence_type: str, reference: str, description: str,
                 is_admin: bool = True) -> dict[str, Any]:
    """Add evidence via the default manager."""
    return default_manager().add_evidence(
        framework, control_id, admin_id, evidence_type, reference,
        description, is_admin)


def update_control_status(framework: str, control_id: str,
                          admin_id: str, new_status: str, reason: str,
                          is_admin: bool = True) -> dict[str, Any]:
    """Update status via the default manager."""
    return default_manager().update_control_status(
        framework, control_id, admin_id, new_status, reason, is_admin)


def get_evidence_pack(framework: str) -> dict[str, Any]:
    """Pack via the default manager."""
    return default_manager().get_evidence_pack(framework)


def export_evidence_pack(framework: str,
                         format: str = "json") -> dict[str, Any]:
    """Export via the default manager."""
    return default_manager().export_evidence_pack(framework, format)


def get_compliance_summary() -> dict[str, Any]:
    """Summary via the default manager."""
    return default_manager().get_compliance_summary()


__all__ = [
    "COMPLIANCE_DIR",
    "DISCLAIMER",
    "EVIDENCE_TYPES",
    "FRAMEWORKS",
    "FRAMEWORK_NAMES",
    "STATUSES",
    "STATUS_IMPLEMENTED",
    "STATUS_MISSING",
    "STATUS_NA",
    "STATUS_NOT_FOUND",
    "STATUS_PARTIAL",
    "ComplianceManager",
    "add_evidence",
    "default_manager",
    "export_evidence_pack",
    "get_compliance_summary",
    "get_control",
    "get_evidence_pack",
    "list_controls",
    "list_frameworks",
    "reset_default_manager",
    "update_control_status",
]
