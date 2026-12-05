# SIEM/SOAR Integrations

Documented fixture adapters (all `live: false`, `not_configured`
until an authorized verified connection exists): Microsoft Sentinel,
Splunk, Palo Alto Cortex XSOAR, generic webhook, Jira, ServiceNow,
plus generic SIEM/SOAR, endpoint and cloud-security kinds. Declared
capabilities cover event export, incident creation, and status sync
with evidence references; tenant-scoped config with credential
references only. The genuinely executable integration in Phase 6 is
the `local_twin` connector (reads Phase 5 findings as events). No
fixture adapter is presented as a live integration anywhere in API
or dashboard output.
