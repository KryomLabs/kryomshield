DRAFT - Requires review by qualified legal counsel before use.

# KryomShield Privacy Policy

This policy describes what KryomShield collects, how it is used,
and your choices. Data Controller: Govind Sampatrao Kadam (operating as KryomLabs brand). Contact: [PRIVACY_EMAIL]. It describes the product
as it works today; it does not promise features the code does not
have.

## 1. What We Collect

- Account data: name, work email, company, role (Admin / Client /
  Viewer), and hashed credentials (PBKDF2). We never store plaintext
  passwords.
- Tenant data: organizations, members, invites, plan selections,
  invoices, and payment proofs you upload for the manual
  Invoice + Mark Paid flow.
- Audit and security data: scan and audit results, evidence,
  hash-chained audit logs, alerts, and agent passports. KryomAI and
  Voice removed: no chat or voice transcripts are collected.
- Demo data: Live Attack Demo, Red vs Blue War, and Threat Lab runs
  use simulated, fake data on a demo target.
- Technical data: health and usage counters needed to run the
  service. No third-party analytics trackers are loaded by the
  dashboard.

## 2. What We Do NOT Collect

- We do not intentionally collect raw customer secrets or API keys
  in transcripts or reports; redaction replaces secret, email, URL,
  and IP patterns with [REDACTED] before storage.
- KryomAI and Voice removed: we do not collect chat or voice
  transcripts.
- We do not collect biometric data.
- Live Attack Demo and War never touch production systems; they run
  only on the simulated demo target with fake data.

## 3. How We Use Data

To provide security testing, reports, alerts, invoices, and support;
to improve detection using admin-approved learning only (Self-
Learning never auto-applies); and to meet legal obligations. We do
not sell personal data.

## 4. How We Store Data

Data is stored in your deployment: local SQLite databases and data
files for self-hosted installs, with tenant isolation so one
company cannot read another company's twins, scans, or boards.
Threat Intel Network shares only anonymized attack patterns (attack
type, safe indicators, defense) - never company names, customer
data, IPs, emails, or secrets.

## 5. Retention

- Audit logs: retained as tamper-evident hash-chained records per
  deployment settings; operators control backup retention.
- KryomAI and Voice removed: no chat or voice history is retained.
- Invoices and payment proofs: kept for accounting and dispute
  handling for [RETENTION_YEARS] years, then deleted or archived
  per the signed customer agreement.

## 6. Sharing

We share data only with: the people in your tenant you authorize;
service providers strictly needed to run the service (listed in
DPA.md, none by default); and authorities when the law requires it.
We never sell data and never share it for advertising.

## 7. Data Subject Rights

Subject to applicable law, you may request access, correction,
export, restriction, or deletion of your personal data. KryomAI and
Voice removed, so there is no chat or voice history to export or
delete. For tenant-level requests, contact
[PRIVACY_EMAIL]; we respond within the period required by law.

## 8. Changes

We will post changes here with a new effective date and, for
material changes, notify account admins in the product or by email
before they take effect.

## 9. Contact

Privacy: [PRIVACY_EMAIL]. Security: [SECURITY_EMAIL]. Entity:
Govind Sampatrao Kadam (operating as KryomLabs brand),
[OWNER_ADDRESS]. This DRAFT has no effect
until reviewed and adopted after qualified legal counsel review.
