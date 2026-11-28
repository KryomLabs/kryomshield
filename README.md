# KryomShield Research

**Evidence-Based Security Testing for AI Agents**

KryomShield Research is an open-source project focused on
evaluating the security and reliability of tool-using AI agents.

## Initial Goals

- Test direct and indirect prompt injection
- Detect unauthorized tool usage
- Evaluate synthetic sensitive-data leakage
- Enforce tool authorization policies
- Capture execution traces and security evidence
- Generate reproducible security reports

## Technology Stack

- Python 3.13
- FastAPI
- Streamlit
- Pydantic
- SQLite
- pytest

## Development Principles

- Local-first development
- No paid API dependency in the initial version
- Synthetic test data only
- Reproducible evaluation
- Transparent metrics and limitations

## Status

Early development — Day 1 of a 30-day build plan.

## Security (Phase 10)

Local API hardening with API-key auth (`X-API-Key` /
`AGENTSHIELD_API_KEY`, `/health` open), request limits (`413`/`429`),
safe errors, security headers, redaction, and an append-only SQLite
audit log. See [docs/SECURITY.md](docs/SECURITY.md) for PowerShell
setup, dev-vs-production config, and limitations. Not a
production-ready claim.

## Disclaimer

This project is intended for authorized security testing
and controlled research environments only.
