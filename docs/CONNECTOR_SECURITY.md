# Connector Security

Registration is tenant-owned; configs store `credential_ref` only
(vault/key reference — raw secrets are rejected by validation).
Scopes default to read-only; the one executable connector
(`local_twin`) rejects non-read scopes. Every connector reports
status (`connected` / `not_configured` / `unsupported`), health,
capabilities, and unsupported features. Disconnect = disable the
config; revocation = remove the credential reference (the secret
itself lives in the external vault, never here). Collection and
registration are audit-logged. External connectors (cloud, IdP,
SIEM/SOAR, frameworks) ship as fixture adapters until an authorized,
verified live connection exists — they are never labeled live.
