# Docker Build Recovery Report — Python 3.13 Dependency Compatibility

**Final status: DOCKER BUILD RECOVERY — PARTIALLY COMPLETE**
(fix applied; build/tests not executable in this environment)

## Root cause

`requirements.txt` declared `streamlit` **unpinned** (former line 4).
With no upper bound, pip's resolver backtracked Streamlit to the
ancient **0.26.1** release. That release pins `tornado<6` (resolving
to tornado 5.1.1) and `entrypoints 0.2.3`. Tornado 5.x predates
Python 3.13 by years and fails wheel/requirement discovery with
`ImportError: Tornado requires an up-to-date SSL module.` The base
image (`python:3.13-slim`) and the application code are not the
problem; the unbounded legacy dependency is.

Contributing factor: several other production requirements were also
unpinned (`uvicorn`, `pydantic`, `httpx`, `pandas`, …), giving the
resolver freedom to select obsolete releases again in the future.

## Is Streamlit production-required? No.

Evidence from full-repository inspection:

- The only Streamlit import in application code is
  `app/dashboard.py:23` — the standalone, deprecated legacy script.
- `app/main.py` (the production FastAPI app, and the Docker `CMD`)
  never imports `app.dashboard` or Streamlit. Its `/streamlit`
  route (`GET /streamlit`) only redirects to the web dashboard.
- `app/dashboard_data.py` — imported by the production
  `/dashboard/layers` check — states by design that it imports no
  Streamlit code (its helpers need only pandas/plotly, which remain
  in production requirements).
- Tests reference Streamlit only as source-text markers and the
  redirect; no test imports the `streamlit` package.
- Docs already declare the Streamlit dashboard deprecated
  (`docs/kryomshield.md`, `docs/connect.md`).

Therefore decision **A** applies: remove Streamlit from production
requirements; keep it available as an optional legacy extra. No
dashboard or application functionality is removed.

## Dependency changes (minimum safe set)

`requirements.txt`:
- **Removed `streamlit`** → moved to new `requirements-streamlit.txt`
  as `streamlit>=1.44,<2` (maintained line, Python 3.13-compatible,
  tornado>=6) for local legacy use only.
- **Removed `httpx2`** — an unused duplicate of `httpx` with no
  import anywhere in `app/`, `agentshield/`, or `tests/`; unknown
  provenance packages are a supply-chain risk.
- **Pinned every remaining direct dependency** to a
  Python-3.13-compatible range (see file header), including
  `pandas>=2.2,<4` and `plotly>=5.24,<7`, which the production
  layers endpoint still needs via `app/dashboard_data.py`.
- Kept `pytest` (CI installs `requirements.txt` then runs pytest)
  and the provider SDK packages, pinned. Note: app providers call
  vendor APIs via `httpx` ("no SDK dependency" by design); the SDK
  packages are retained pinned for test/tooling compatibility.

`Dockerfile`:
- Install now uses `--prefer-binary` so pip prefers wheels and does
  not fall into source-build failure paths. Base image unchanged
  (`python:3.13-slim`); no Python downgrade was needed or made.

## Python 3.13 compatibility assessment

| Dependency | 3.13 status |
|---|---|
| fastapi 0.135.2 / starlette 1.0.0 (already pinned) | Compatible |
| uvicorn, pydantic 2.x, httpx, pyyaml | Compatible (pinned ranges) |
| pandas >=2.2, plotly >=5.24 | Compatible (3.13 wheels) |
| redis, reportlab, pypdf, python-multipart | Compatible |
| streamlit 0.26.1 / tornado 5.1.1 (removed) | **Incompatible — root cause** |
| streamlit >=1.44 (optional extra only) | Compatible |

## Tests executed and results

**None executed.** This environment has no working shell
(`sandbox enforcement unavailable: windows_elevated setup required`).
Two execution routes were attempted and both are blocked: the
sandboxed shell fails before any command starts, and unsandboxed
(escalated) execution was denied because approval prompts are
disabled in this session. The following verification therefore
could not run and is **not** claimed:

1. `python -c "import app.main"`
2. `pytest -q tests/test_phase4_boot.py tests/test_phase4_enterprise.py`
3. `pytest -q` (full suite)
4. `docker build -t kryomshield .`
5. `docker compose up` + `/health`, `/ready`, `/api/tiers` checks
6. Container/Redis log inspection

## Docker build result

**Not run** (no shell/Docker access in this environment). The fix is
statically sound — the failing dependency chain is no longer in the
production requirements — but per mission rules, success is not
claimed without a real successful build.

## Container health result

Not run. Dockerfile HEALTHCHECK and Compose healthcheck target
`/health` as before; verification pending the first real build.

## Remaining risks

- First real build may surface other resolver or wheel issues in
  the newly pinned ranges; run the six steps above and fix forward
  without re-adding unbounded dependencies.
- `google-generativeai` is a deprecated upstream package kept pinned
  for compatibility; plan its removal/migration separately.
- Legacy Streamlit dashboard now needs the optional requirements
  file locally; its deprecation banner already directs users to the
  web dashboard.
- Full-suite baseline remains unrecorded (pre-existing Phase 4
  blocker, unchanged by this fix).
