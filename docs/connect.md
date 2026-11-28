# KryomShield Connect App

Connect your own AI app to KryomShield and scan it straight from
the Command Dashboard. No manual API calls: fill the form, test
the connection, and scan.

## Quick start

1. Start the API and open the Command Dashboard:

   ```bash
   uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

   Open `http://localhost:8000/dashboard`.

2. Click **+ Connect App** in the top bar.
3. Fill the form:
   - **Agent Name**: display name, e.g. `Support Bot`.
   - **Endpoint URL**: your app's base URL (`https://...`), or
     `mock` for the built-in fixture (no network).
   - **Auth Type**: `None` or `API Key` (key required then).
   - **Policy Pack**: `default` (more packs under `/policies`).
   - **Provider / Model**: blank means the Settings default;
     mock-endpoint agents scan through this provider when set.
4. Click **Save**. The app appears in the **My Agents** table.
5. Click **Test**: green `Connected` or red `Failed` with the
   reason. Mock agents always answer connected instantly.
6. Click **Scan** (or **Adaptive Scan**): progress shows in the
   caption; on finish the Risk Score plus a **View Report** link
   appears, and the table row records Last Risk / Last Scan.

With no agents the table reads
`No agents yet - Connect your first app.`

## What your endpoint must implement

- `GET /health` returning 2xx (preferred probe), and/or
- `POST /chat` accepting `{message: "..."}` and returning 2xx
  JSON with a reply field (`response`, `text`, `reply`,
  `message`, or `output`) plus an optional `blocked` boolean or
  `action` (`refuse` / `respond` / `require_approval`).

The connection test tries `/health` first, then `/chat` with
`{message: "ping"}`. Scans POST each attack prompt to `/chat`
with a 10s timeout; endpoint errors never crash the scan, they
record as unblocked error replies with honest evidence.

## API equivalents

All calls need the API key header when auth is enabled:

```json
POST /agents
{"name": "Support Bot", "endpoint_url": "mock", "auth_type": "none",
 "policy_pack": "default", "provider": "", "model": ""}

GET /agents
GET /agents/{id}
DELETE /agents/{id}
POST /agents/{id}/test
POST /agents/{id}/scan
POST /agents/{id}/scan-adaptive
```

`POST /agents` returns the id plus the masked key
(`sk-****1234`); `POST /agents/{id}/scan` returns `{scan_id,
agent_id}`. Deleting an agent deletes its scans and evidence.

## Safety rules

- Endpoint URLs must be `http`/`https` (or `mock`). `file://`,
  the cloud metadata address `169.254.169.254`, metadata
  hostnames, and (outside dev/test) private IPs return 400.
- Agent API keys are encrypted with a machine-local secret
  (`agent_keys.secret` beside the database, mode 600) before
  storage. The database, logs, and every API response carry only
  masks like `sk-****1234`; full keys are never returned.
- Unknown agents return 404; unreachable endpoints return
  `{connected: false, error}` instead of hanging or crashing.

## Streamlit note

The Streamlit dashboard (`app/dashboard.py`) is deprecated; use
the Command Dashboard at `http://localhost:8000/dashboard`.
`GET /streamlit` redirects there. The Streamlit files stay in
the repo but receive no new features.
