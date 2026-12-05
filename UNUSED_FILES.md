# UNUSED FILES AUDIT — KryomShield

Method: targeted import/reference search per file via repo search (shell `ls`/`grep`
unavailable in this session — sandbox setup failure, see AUDIT_REPORT.md).
A file is DELETE only with 0 references AND not an entry point/test/fixture.
Rule: never delete `.env`, README, LICENSE, CI config without proof of non-use.

Result: **0 files confirmed unused. 0 files deleted.**

## Verdicts

| File | Why unused (proof) | Action |
|---|---|---|
| `app/dashboard.py` | USED. Deprecated Streamlit entry, but tested: `tests/test_connect_app.py:488` asserts deprecation banner; `tests/test_production.py:455` reads it; served via `/streamlit` redirect `app/main.py:418`. | KEEP (deprecated, do not extend) |
| `app/dashboard_data.py` | USED. Imported by `app/dashboard.py:26`, `tests/test_dashboard.py:5`, `tests/test_production.py:15`; KPI parity test `tests/test_dashboard_bugfix.py:372`. | KEEP |
| `app/branding.py` | USED. Imported by `app/main.py:41`, `app/dashboard.py:25`, `app/reports/generator.py:32`, `app/reports/pdf.py:38`; covered `tests/test_kryomshield.py:64`. | KEEP |
| `app/tiers.py` | USED. Imported by `app/audit_log_api.py:16`, `app/export_api.py:36`, `app/threat_lab_page.py:36`, `app/platform_api.py:13` (via `tiers.tier_config()` at :108). | KEEP |
| `app/framework_store.py` | USED. Imported by `app/export_api.py:35`; written by dashboard `syncFrameworkTagToBackend` (`app/dashboard_web/app.js:166`). | KEEP |
| `app/organization.py` | USED. Imported by `app/platform_api.py:16`, `app/twin/api.py:125`; covered `tests/test_organization.py:12`. | KEEP |
| `app/threat_lab_page.py` + `app/threat_lab_wiring.py` | USED. `register_routes(app)` called `app/main.py:414`; wiring feeds `/api/live-feed` (`app/dashboard_api.py:197`) and `/api/threat-map`; 15+ test files import them. | KEEP |
| `agentshield/threat_lab/*` (all 40+ modules incl. `continuous_monitor.py`, `playbook_generator.py`, `re_attack.py`, `real_connector.py`, `enterprise_report.py`, `enterprise_trust.py`) | USED. Re-exported `agentshield/threat_lab/__init__.py:30-96`; `re_attack` wired `audit_runner.py:43,500`; `real_connector` covered `tests/tests/test_p0_fixes.py:269,288`. | KEEP |
| `agentshield/threat_lab/examples/*.json` | USED. Sample configs loaded by twin builder/tests (`adversary_twin.py:44` sample path; audit tests). | KEEP (fixtures) |
| `agentshield/threat_lab/*.json` playbooks/pricing | USED. Loaded by `registry.py`, `tiers.py:81`, `enterprise_report.py:39`. | KEEP |
| `scripts/generate_demo_evidence.py` | USED. Executed by tests via subprocess `tests/tests/test_packaging_fix.py:101-115`. | KEEP |
| `scripts/migrate_agent_keys.py` | USED. Documented ops path `docs/SECURE_KEY_MANAGEMENT.md:27-28`, `docs/PHASE_4_P0_SECURITY_CLOSURE_REPORT.md:10`. One-shot migration, not dead. | KEEP |
| `scripts/ci_gate.py` | USED. CI gate `.github/workflows/ci.yml:31`; covered `tests/test_production.py:304-350`. | KEEP |
| `docs/demo/*`, `docs/screenshots/*` | USED. Referenced `README.md:21-25`; `docs/screenshots/dashboard.png` verified present (249 kB, renders real dashboard). | KEEP |
| `docs/*.md` (80+ files) | USED. Index completeness enforced `tests/tests/test_readme_docs.py:110-115`; packaging/client-kit tests pin content. | KEEP |
| `.env`, `.env.example`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `requirements.txt` | USED. `.env` gitignored (`.gitignore:5`); compose/Dockerfile/CI asserted `tests/test_production.py:71-141`. | KEEP (never delete per hard rules) |
| `app/dashboard_web/*` (index.html, app.js, platform.*, twin.js, defense.js, enterprise.js, style.css, platform.css) | USED. Served by explicit routes `app/dashboard_api.py:119-167`; JS↔API pins in `tests/tests/test_dashboard_resizable.py`, `test_phase5_twin.py:184`, `test_phase6_defense.py:155`. | KEEP |
| `app/policies/packs/*.yaml` | USED. Loaded `app/policies/loader.py:123` via `yaml.safe_load`; 4 packs asserted `tests/test_policies_yaml.py:89`. | KEEP |

## NEEDS REVIEW (could not fully verify without shell)

| File | Reason |
|---|---|
| `app/engine/*` vs `agentshield/threat_lab/*` overlap | Different domains (scan risk 0–100 vs audit score 0–1000), not duplicates — but naming invites confusion. No action. |
| `app/twin/*` vs `agentshield/threat_lab/twin.py` + `adversary_twin.py` | Different domains (inventory graph vs attack twin). No action. |
| `tests/tests/` nested layout (35 files) vs `tests/*.py` (35 files) | Both collected by pytest; layout is odd but functional. No action. |

## Deleted

None. No file met the DELETE bar (0 references + not an entry point), and this
session has no working shell to perform deletions safely.
