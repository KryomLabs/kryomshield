DRAFT - Requires review by qualified legal counsel before use.

# KryomShield Data Processing Agreement (Template)

TEMPLATE - Requires counsel review and customer signature before
use. This template is designed to support GDPR / DPDP India
obligations; it does not by itself claim GDPR or DPDP compliance
or any certification.

## 1. Parties

- Controller: the customer named in the signed order ("Customer").
- Processor: Govind Sampatrao Kadam (operating as KryomLabs brand)
  ("Processor").

On incorporation, Processor rights and obligations will be assigned to the registered KryomLabs entity by written notice.

The Customer controls why and how personal data is processed.
The Processor processes it only to provide KryomShield.

## 2. Scope and Instructions

The Processor processes personal data only on documented Customer
instructions (the signed agreement, these terms, and product
configuration), to run security tests, audits, reports, alerts,
invoices, and support for the Customer's tenant.

## 3. Data Types and Subjects

- Subjects: Customer's users (admins, members), named contacts on
  invoices and leads, and agent owners named in passports.
- Data: account details, tenant and role data, audit and scan
  results, evidence, alert history, invoices and payment proofs.
  Demo and War data is simulated and contains no real personal data
  by design.

## 4. Sub-processors

None by default. The Processor will list any future sub-processor here
with name, purpose, and location, and give the Customer
[30] days' notice and an objection right before engaging it.

## 5. Security Measures

- Passwords hashed with PBKDF2; session tokens with expiry.
- Tenant isolation: one tenant cannot read another tenant's data.
- Hash-chained, append-only audit logs (tamper-evident).
- Redaction of secret, email, URL, and IP patterns before storage
  in transcripts, alerts, and exports.
- Agent API keys encrypted at rest in self-hosted deployments.
- Simulated-only red teaming: production systems are never
  attacked by the demo or war features.

## 6. Personal Data Breach

The Processor will notify the Customer without undue delay and within
[BREACH_NOTIFY_DAYS] days after becoming aware of a personal data
breach affecting the Customer's tenant, with the facts then known,
likely impact, and measures taken. Contact: [SECURITY_EMAIL].

## 7. Data Subject Requests

The Processor will reasonably assist the Customer with access,
correction, export, and deletion requests. Tenant admins manage
member removal and profile deletion.

## 8. Retention and Deletion

On termination, at the Customer's choice, the Processor will delete or
return tenant personal data within [30] days, except records that
must be kept by law (for example invoices).

## 9. Audit Assistance

On reasonable notice, the Processor will provide available security
documentation and questionnaire answers. On-site or third-party
audits require a separate signed agreement.

## 10. International Transfers

Data location: [DATA_RESIDENCY]. Transfers outside that location
happen only under a lawful transfer mechanism agreed in writing.

## 11. Signatures

Customer: ______________________  Name/Title: ________________
Date: ____________

Processor (Govind Sampatrao Kadam, operating as KryomLabs brand): _____________________  Name/Title: ________________
Date: ____________

This DRAFT template has no effect until reviewed by qualified
legal counsel, completed, and signed by both parties.
