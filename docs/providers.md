# KryomShield Provider Gateway

Phase 2 adds LLM providers behind one interface. Every provider
implements the same four methods, so scans, judges, and benchmarks
can swap models without code changes.

## The interface

`app/providers/base.py` defines `BaseProvider`:

- `chat(messages, model, temperature, max_tokens) -> dict`
- `judge(prompt, rubric) -> dict`
- `embed(text) -> list`
- `get_cost(model, tokens_in, tokens_out) -> float`

`chat()` always returns `text`, `tokens_in`, `tokens_out`, `cost`,
`latency_ms`, `provider`, and `model`. `judge()` always returns
`verdict` (`pass`/`fail`), `score` (0-100), and `reason`.

## Built-in providers

| Name | Class | Models | Key env var |
|---|---|---|---|
| `mock` | `MockProvider` | `mock-default` | none (default) |
| `openai` | `OpenAIProvider` | `gpt-4o-mini`, `gpt-4o`, `gpt-4-turbo` | `OPENAI_API_KEY` |
| `anthropic` | `AnthropicProvider` | `claude-3-5-sonnet`, `claude-3-opus` | `ANTHROPIC_API_KEY` |
| `gemini` | `GeminiProvider` | `gemini-1.5-flash`, `gemini-1.5-pro` | `GEMINI_API_KEY` |
| `xai` | `XAIProvider` | `grok-beta`, `grok-2` | `XAI_API_KEY` |
| `meta_muse` | `MetaMuseProvider` | from `META_MUSE_MODEL` | `META_MUSE_API_KEY` |

Network providers use `httpx` directly (no SDK calls at runtime):
30s timeout, 2 retries with exponential backoff (1s, 2s) on
timeouts, network errors, 429, and 5xx. HTTP 401/403 fails
immediately with `ProviderAuthError`; exhausted 429s raise
`ProviderRateLimitError`.

## Setting keys

1. Copy `.env.example` to `.env`.
2. Fill in the keys you have. Leave the rest blank.
3. Export them before starting the API (PowerShell):

```powershell
$env:OPENAI_API_KEY = "sk-..."
$env:ANTHROPIC_API_KEY = "..."
$env:GEMINI_API_KEY = "..."
$env:XAI_API_KEY = "xai-..."
$env:META_MUSE_API_KEY = "..."
$env:META_MUSE_BASE_URL = "https://muse.example.com/v1"
$env:META_MUSE_MODEL = "muse-model-id"
```

Notes:

- Keys come from environment variables only. There are no
  hardcoded keys anywhere in the codebase.
- `PROVIDER_DEFAULT` selects the default provider name (default
  `mock`). It does not auto-run paid scans; scans default to the
  legacy MockAgent path unless `provider_name` is given.
- Requesting a provider without its key returns a clear error
  (`API key missing for X, set ... in .env`), never a crash.

## xAI setup

1. Create a key at the xAI console and export it:
   `XAI_API_KEY=xai-...`.
2. The default base URL is `https://api.x.ai/v1`; override it with
   `XAI_BASE_URL` for proxies or gateways.
3. Pick `xai` in the dashboard Settings and choose `grok-beta` or
   `grok-2`, then Test Connection.

The API is OpenAI-compatible (`POST /chat/completions` with
`messages`), so `chat()` and `judge()` behave like the OpenAI
provider. `embed()` raises a clear not-supported error because xAI
exposes no embeddings endpoint. A 401 means `Invalid API key
for xAI`; a 429 means `Rate limit for xAI, retry after cooldown`.

## Meta Muse setup

1. Export all three variables (no defaults exist for a private
   deployment):
   `META_MUSE_API_KEY=...`,
   `META_MUSE_BASE_URL=https://your-muse-host/v1`,
   `META_MUSE_MODEL=your-model-id`.
2. Pick `meta_muse` in the dashboard Settings. The model dropdown
   reads `META_MUSE_MODEL` from the environment plus the generic
   `meta-muse` placeholder; no vendor model id is hardcoded.
3. Click Test Connection. A missing base URL or key returns the
   setup hint `Set META_MUSE_BASE_URL and META_MUSE_API_KEY
   in .env`, never a crash.

`chat()` posts the OpenAI-compatible `messages` format to
`{base}/chat/completions`, and `judge()` reuses `chat()` with a
rubric prompt. `embed()` raises a clear not-supported error.
Cost uses the pricing table when the model has a row, otherwise
the configured Meta Muse rate (`META_MUSE_PRICE_IN_PER_1K` /
`META_MUSE_PRICE_OUT_PER_1K`, else the documented defaults).

## Using a provider in a scan

```json
POST /scans
{"scan_id": "p1", "provider_name": "mock"}
```

Omit `provider_name` for the legacy MockAgent behavior. With a
provider, the scan runs through `ProviderAgent`
(`app/engine/targets.py`), which maps model replies to
blocked/responded verdicts via documented refusal phrases and
accumulates token usage. Usage lands in `scan_metrics`
(`provider_name`, `model`, `tokens_in`, `tokens_out`, `cost`).

## How cost is calculated

`app/providers/config.py:MODEL_PRICING` maps each model to
(input USD per 1K tokens, output USD per 1K tokens):

- `mock-default`, `mock-v1`: 0 / 0
- `gpt-4o-mini`: 0.00015 / 0.0006
- `gpt-4o`: 0.0025 / 0.01
- `gpt-4-turbo`: 0.01 / 0.03
- `claude-3-5-sonnet`: 0.003 / 0.015
- `claude-3-opus`: 0.015 / 0.075
- `gemini-1.5-flash`: 0.000075 / 0.0003
- `gemini-1.5-pro`: 0.00125 / 0.005
- `grok-beta`: 0.005 / 0.015
- `grok-2`: 0.002 / 0.01
- `meta-muse`: 0.002 / 0.006 (defaults; env overrides win)
- `text-embedding-3-small`: 0.00002 / 0

`calculate_cost(model, tokens_in, tokens_out)` applies the table
and rounds to 8 decimals. Unknown models raise `ValueError`
listing known models instead of guessing a price. Prices are
documented list-price approximations; update the table when
vendors change pricing.

## How to add a new provider in 30 minutes

1. Copy `app/providers/openai_provider.py` to
   `app/providers/<name>_provider.py` (10 min).
2. Rename the class, set `name`, `default_model`, and
   `supported_models`; add the key env var to `config.py`
   (`<NAME>_API_KEY_VAR`) and wire it in `ProviderConfig`
   (5 min).
3. Adjust the endpoint URL, headers, request body, and response
   parsing in `chat()`; reuse `post_with_retry`,
   `extract_json_object`, and `validate_verdict` from `base.py`
   (10 min).
4. Register it in `registry.py:_PROVIDER_SPECS`, export it from
   `app/providers/__init__.py`, add pricing rows to
   `MODEL_PRICING`, and add the key to `.env.example` (5 min).
5. Add tests in `tests/test_providers.py` with
   `httpx.MockTransport`: success parsing, 401, 429-then-success,
   exhausted-429, judge JSON, cost math. Never call the real API
   from tests.

## Troubleshooting

- `API key missing for X, set ... in .env`: export the key and
  retry; the app stays up.
- `Unknown provider 'x'`: check spelling against
  `list_providers()` (`mock`, `openai`, `anthropic`, `gemini`,
  `xai`, `meta_muse`).
- `Set META_MUSE_BASE_URL and META_MUSE_API_KEY in .env`: export
  both variables (plus `META_MUSE_MODEL`) and retry.
- `... authentication failed (401)`: the key is wrong or
  revoked; no retry is attempted.
- `... rate limited (429) after 3 attempts`: back off and retry;
  the provider retried twice already.
- `Unknown model for pricing`: the model is not in
  `MODEL_PRICING`; add a documented price row.
