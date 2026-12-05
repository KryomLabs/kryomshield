# Dashboard Screen Map (24 screens)

Command Center: 01 Command Center, 02 Security Posture, 03 Live
Activity, 04 Risk Intelligence. Digital Twin: 05 Twin Overview,
06 Asset Intelligence, 07 Attack Path Explorer, 08 Exposure
Management. Red Team: 09 Red Team Command (Threat Lab link),
10 Attack Simulation Lab, 11 Vulnerability Intelligence,
12 Red Team Reports (export links). Defense: 13 Defense Command,
14 Incident Response, 15 Autonomous Remediation, 16 Policy Center.
Threat Intelligence: 17 Global Threat Intel (external UNAVAILABLE),
18 Digital Forensics, 19 Agent Intelligence, 20 Correlation Center.
Governance: 21 Compliance (mapping only), 22 Audit & Evidence Vault,
23 Executive Reports, 24 Enterprise Administration (+ billing).
Status per screen is machine-readable at `GET /api/platform/screens`.
Visual treatment (Premium redesign): every screen renders inside the
shared premium shell (branded sidebar, command bar, breadcrumbs,
status bar) with dense metric tables/lists, risk-labeled rows and
honest LIVE/FIXTURE/SIMULATED/UNAVAILABLE chips inherited from API
payloads. Screens 17 and 21 keep their unavailable/mapping-only
visual state; no screen received mock data during the redesign.
