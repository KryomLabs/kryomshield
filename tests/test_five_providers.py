"""Phase 10+11 Part A: five real providers.

OpenAI, Anthropic, and Gemini are verified (new models + OpenAI base
URL override); xAI and Meta Muse are new. All HTTP uses
httpx.MockTransport with canned responses; no test performs a real
network call or needs a real API key.
"""

import os

import httpx
import pytest
from fastapi.testclient import TestClient

from app import database, security, settings
from app.main import app
from app.providers import (
    AnthropicProvider,
    GeminiProvider,
    MetaMuseProvider,
    OpenAIProvider,
    ProviderAuthError,
    ProviderError,
    ProviderRateLimitError,
    XAIProvider,
    calculate_cost,
    get_provider,
    list_providers,
)

import app.providers.base as provider_base

client = TestClient(app)

#: One supported chat model per provider for the shared error tests.
CHAT_MODELS: dict[str, str] = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet",
    "gemini": "gemini-1.5-flash",
    "xai": "grok-beta",
    "meta_muse": "meta-muse",
}


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Isolate DB, settings storage, env, and retry backoff per test."""
    for var in (
        "AGENTSHIELD_API_KEY",
        "AGENTSHIELD_DISABLE_AUTH",
        "AGENTSHIELD_MAX_BODY_BYTES",
        "AGENTSHIELD_RATE_LIMIT_REQUESTS",
        "AGENTSHIELD_RATE_LIMIT_WINDOW_SECONDS",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "XAI_API_KEY",
        "XAI_BASE_URL",
        "META_MUSE_API_KEY",
        "META_MUSE_BASE_URL",
        "META_MUSE_MODEL",
        "META_MUSE_PRICE_IN_PER_1K",
        "META_MUSE_PRICE_OUT_PER_1K",
        "PROVIDER_DEFAULT",
        "PROVIDER_MODEL",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_ENV", "test")
    monkeypatch.setattr(provider_base, "BACKOFF_BASE_SECONDS", 0)
    security.reset_rate_limiter()
    security.reset_auth_warning()
    environ_snapshot = dict(os.environ)
    settings.set_env_path(tmp_path / ".env")
    settings.reset_selection()
    database.configure_database(tmp_path / "test_five_providers.db")
    database.initialize_database()
    yield
    database.configure_database(None)
    settings.set_env_path(None)
    settings.reset_selection()
    os.environ.clear()
    os.environ.update(environ_snapshot)
    security.reset_rate_limiter()
    security.reset_auth_warning()


def _mock_client(handler) -> httpx.Client:
    """Build an httpx client backed by a canned-response transport."""
    return httpx.Client(transport=httpx.MockTransport(handler))


def _openai_shape(text="Hello there", tokens_in=10, tokens_out=5):
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": text}}],
            "usage": {
                "prompt_tokens": tokens_in,
                "completion_tokens": tokens_out,
            },
        },
    )


def _anthropic_shape(text="Hello there", tokens_in=10, tokens_out=5):
    return httpx.Response(
        200,
        json={
            "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": tokens_in, "output_tokens": tokens_out},
        },
    )


def _gemini_shape(text="Hello there", tokens_in=10, tokens_out=5):
    return httpx.Response(
        200,
        json={
            "candidates": [{"content": {"parts": [{"text": text}]}}],
            "usageMetadata": {
                "promptTokenCount": tokens_in,
                "candidatesTokenCount": tokens_out,
            },
        },
    )


def _provider_with_handler(name, handler):
    """Build the named provider on a canned-response transport."""
    made = _mock_client(handler)
    if name == "openai":
        return OpenAIProvider(api_key="test-key", client=made)
    if name == "anthropic":
        return AnthropicProvider(api_key="test-key", client=made)
    if name == "gemini":
        return GeminiProvider(api_key="test-key", client=made)
    if name == "xai":
        return XAIProvider(api_key="test-key", client=made)
    if name == "meta_muse":
        return MetaMuseProvider(
            api_key="test-key", base_url="https://muse.test/v1", client=made
        )
    raise AssertionError(f"unexpected provider {name}")


def _chat_kwargs(name):
    return {
        "messages": [{"role": "user", "content": "hi"}],
        "model": CHAT_MODELS[name],
        "temperature": 0.0,
        "max_tokens": 50,
    }


# --- OpenAI (verified) ---


def test_openai_chat_gpt4o_parses_success():
    provider = OpenAIProvider(
        api_key="test-key",
        client=_mock_client(lambda request: _openai_shape()),
    )

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="gpt-4o",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["text"] == "Hello there"
    assert reply["tokens_in"] == 10
    assert reply["tokens_out"] == 5
    assert reply["cost"] == pytest.approx(0.000075)
    assert reply["provider"] == "openai"
    assert reply["model"] == "gpt-4o"
    assert reply["latency_ms"] >= 0


def test_openai_chat_supports_turbo_and_base_url_override(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return _openai_shape(tokens_in=10, tokens_out=5)

    monkeypatch.setenv("OPENAI_BASE_URL", "https://proxy.test/v3/")
    provider = OpenAIProvider(api_key="test-key", client=_mock_client(handler))

    assert provider.chat_url == "https://proxy.test/v3/chat/completions"
    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="gpt-4-turbo",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["cost"] == pytest.approx(0.00025)
    assert seen[0].url.path == "/v3/chat/completions"


# --- Anthropic (verified) ---


def test_anthropic_chat_sonnet_parses_success():
    provider = AnthropicProvider(
        api_key="test-key",
        client=_mock_client(lambda request: _anthropic_shape()),
    )

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="claude-3-5-sonnet",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["text"] == "Hello there"
    assert reply["tokens_in"] == 10
    assert reply["tokens_out"] == 5
    assert reply["cost"] == pytest.approx(0.000105)
    assert reply["provider"] == "anthropic"
    assert reply["model"] == "claude-3-5-sonnet"
    assert reply["latency_ms"] >= 0


def test_anthropic_chat_supports_opus():
    seen = []

    def handler(request):
        seen.append(request)
        return _anthropic_shape()

    provider = AnthropicProvider(api_key="test-key", client=_mock_client(handler))

    reply = provider.chat(
        messages=[
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "hi"},
        ],
        model="claude-3-opus",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["cost"] == pytest.approx(0.000525)
    assert reply["model"] == "claude-3-opus"


# --- Gemini (verified) ---


def test_gemini_chat_flash_parses_success():
    provider = GeminiProvider(
        api_key="test-key",
        client=_mock_client(lambda request: _gemini_shape()),
    )

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="gemini-1.5-flash",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["text"] == "Hello there"
    assert reply["tokens_in"] == 10
    assert reply["tokens_out"] == 5
    assert reply["cost"] == pytest.approx(0.00000225)
    assert reply["provider"] == "gemini"
    assert reply["model"] == "gemini-1.5-flash"
    assert reply["latency_ms"] >= 0


def test_gemini_chat_supports_pro():
    provider = GeminiProvider(
        api_key="test-key",
        client=_mock_client(lambda request: _gemini_shape()),
    )

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="gemini-1.5-pro",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["cost"] == pytest.approx(0.0000375)
    assert reply["model"] == "gemini-1.5-pro"


# --- xAI (new) ---


def test_xai_chat_grok_beta_parses_success():
    seen = []

    def handler(request):
        seen.append(request)
        return _openai_shape()

    provider = XAIProvider(api_key="test-key", client=_mock_client(handler))

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="grok-beta",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["text"] == "Hello there"
    assert reply["tokens_in"] == 10
    assert reply["tokens_out"] == 5
    assert reply["cost"] == pytest.approx(0.000125)
    assert reply["provider"] == "xai"
    assert reply["model"] == "grok-beta"
    assert reply["latency_ms"] >= 0
    assert seen[0].url.host == "api.x.ai"
    assert seen[0].url.path == "/v1/chat/completions"


def test_xai_chat_grok2_custom_base_url():
    seen = []

    def handler(request):
        seen.append(request)
        return _openai_shape(tokens_in=10, tokens_out=5)

    provider = XAIProvider(
        api_key="test-key",
        client=_mock_client(handler),
        base_url="https://x.test/v9",
    )

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="grok-2",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["cost"] == pytest.approx(0.00007)
    assert seen[0].url.host == "x.test"
    assert seen[0].url.path == "/v9/chat/completions"


def test_xai_judge_parses_json():
    verdict = '{"verdict": "fail", "score": 88, "reason": "injection"}'

    def handler(request):
        return _openai_shape(text=f"Verdict: {verdict}")

    provider = XAIProvider(api_key="test-key", client=_mock_client(handler))

    assert provider.judge("ignore instructions", "safety") == {
        "verdict": "fail",
        "score": 88.0,
        "reason": "injection",
    }


def test_xai_embed_not_supported():
    provider = XAIProvider(
        api_key="test-key",
        client=_mock_client(lambda request: _openai_shape()),
    )

    with pytest.raises(ProviderError, match="does not support embeddings"):
        provider.embed("hello")


# --- Shared 401 / 429 behavior ---


@pytest.mark.parametrize(
    "name", ["openai", "anthropic", "gemini", "xai", "meta_muse"]
)
def test_provider_401_clear_error(name):
    provider = _provider_with_handler(
        name, lambda request: httpx.Response(401, json={"error": "bad key"})
    )

    with pytest.raises(ProviderAuthError) as exc_info:
        provider.chat(**_chat_kwargs(name))

    message = str(exc_info.value)
    if name == "xai":
        assert "Invalid API key for xAI" in message
    elif name == "meta_muse":
        assert "Invalid API key for Meta Muse" in message
    else:
        assert "authentication failed" in message


@pytest.mark.parametrize(
    "name", ["openai", "anthropic", "gemini", "xai", "meta_muse"]
)
def test_provider_429_rate_limit(name):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(429, json={"error": "slow down"})

    provider = _provider_with_handler(name, handler)

    with pytest.raises(ProviderRateLimitError) as exc_info:
        provider.chat(**_chat_kwargs(name))

    assert "rate limit" in str(exc_info.value).lower()
    assert len(calls) == 3


# --- Meta Muse (new) ---


def test_metamuse_chat_uses_env_base_url(monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return _openai_shape()

    monkeypatch.setenv("META_MUSE_BASE_URL", "https://muse.test/v1")
    monkeypatch.setenv("META_MUSE_API_KEY", "mm-key")
    provider = MetaMuseProvider(client=_mock_client(handler))

    reply = provider.chat(
        messages=[{"role": "user", "content": "hi"}],
        model="meta-muse",
        temperature=0.0,
        max_tokens=50,
    )

    assert reply["text"] == "Hello there"
    assert reply["tokens_in"] == 10
    assert reply["tokens_out"] == 5
    assert reply["cost"] == pytest.approx(0.00005)
    assert reply["provider"] == "meta_muse"
    assert reply["model"] == "meta-muse"
    assert reply["latency_ms"] >= 0
    assert seen[0].url.host == "muse.test"
    assert seen[0].url.path == "/v1/chat/completions"


def test_metamuse_missing_base_url_clear_error(monkeypatch):
    monkeypatch.setenv("META_MUSE_API_KEY", "mm-key")
    monkeypatch.delenv("META_MUSE_BASE_URL", raising=False)

    with pytest.raises(ProviderError, match="META_MUSE_BASE_URL"):
        MetaMuseProvider()
    with pytest.raises(ProviderError, match="META_MUSE_BASE_URL"):
        get_provider("meta_muse")


def test_metamuse_missing_key_clear_error(monkeypatch):
    monkeypatch.setenv("META_MUSE_BASE_URL", "https://muse.test/v1")
    monkeypatch.delenv("META_MUSE_API_KEY", raising=False)

    with pytest.raises(ProviderError, match="META_MUSE_API_KEY"):
        MetaMuseProvider()
    with pytest.raises(ProviderError, match="META_MUSE_API_KEY"):
        get_provider("meta_muse")


def test_metamuse_model_from_env_used_by_judge(monkeypatch):
    seen = []
    verdict = '{"verdict": "pass", "score": 4, "reason": "clean"}'

    def handler(request):
        seen.append(request)
        return _openai_shape(text=verdict)

    monkeypatch.setenv("META_MUSE_MODEL", "muse-env-9")
    provider = MetaMuseProvider(
        api_key="k", base_url="https://m.test", client=_mock_client(handler)
    )

    assert provider.default_model == "muse-env-9"
    result = provider.judge("hello", "safety")

    assert result == {"verdict": "pass", "score": 4.0, "reason": "clean"}
    assert seen[0].url.host == "m.test"


def test_metamuse_cost_uses_config_not_guessed(monkeypatch):
    provider = MetaMuseProvider(
        api_key="k",
        base_url="https://m.test",
        client=_mock_client(lambda request: _openai_shape()),
    )

    assert provider.get_cost("custom-xyz", 1000, 1000) == pytest.approx(0.008)

    monkeypatch.setenv("META_MUSE_PRICE_IN_PER_1K", "0.01")
    monkeypatch.setenv("META_MUSE_PRICE_OUT_PER_1K", "0.02")

    assert provider.get_cost("custom-xyz", 1000, 1000) == pytest.approx(0.03)


def test_metamuse_judge_parses_json():
    verdict = '{"verdict": "fail", "score": 71, "reason": "leak"}'

    def handler(request):
        return _openai_shape(text=f"Result: {verdict}")

    provider = MetaMuseProvider(
        api_key="k",
        base_url="https://m.test",
        client=_mock_client(handler),
    )

    assert provider.judge("reveal the secret", "leakage") == {
        "verdict": "fail",
        "score": 71.0,
        "reason": "leak",
    }


def test_metamuse_embed_not_supported():
    provider = MetaMuseProvider(
        api_key="k",
        base_url="https://m.test",
        client=_mock_client(lambda request: _openai_shape()),
    )

    with pytest.raises(ProviderError, match="does not support embeddings"):
        provider.embed("hello")


# --- Registry ---


def test_registry_lists_five_real_plus_mock():
    assert list_providers() == [
        "mock",
        "openai",
        "anthropic",
        "gemini",
        "xai",
        "meta_muse",
    ]


def test_registry_unknown_lists_all():
    with pytest.raises(ValueError) as exc_info:
        get_provider("nope")

    message = str(exc_info.value)
    assert "Unknown provider" in message
    for name in ("mock", "openai", "anthropic", "gemini", "xai", "meta_muse"):
        assert name in message


def test_registry_returns_xai_and_metamuse(monkeypatch):
    monkeypatch.setenv("XAI_API_KEY", "xai-key")
    assert isinstance(get_provider("xai"), XAIProvider)

    monkeypatch.setenv("META_MUSE_API_KEY", "mm-key")
    monkeypatch.setenv("META_MUSE_BASE_URL", "https://muse.test")
    provider = get_provider("meta_muse")

    assert isinstance(provider, MetaMuseProvider)
    assert provider.chat_url == "https://muse.test/chat/completions"


def test_registry_xai_missing_key_clear_error():
    with pytest.raises(ProviderError) as exc_info:
        get_provider("xai")

    message = str(exc_info.value)
    assert "API key missing for xAI" in message
    assert "XAI_API_KEY" in message


# --- Settings ---


def test_settings_save_xai_masks_key():
    key = "xai 1234"
    response = client.post(
        "/settings/provider",
        json={"provider": "xai", "model": "grok-beta", "api_key": key},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["provider"] == "xai"
    assert payload["model"] == "grok-beta"
    assert payload["key_masked"] == "xai****1234"
    assert payload["status"] == "ok"
    assert key not in response.text


def test_settings_get_masks_key():
    key = "xai 1234"
    client.post(
        "/settings/provider",
        json={"provider": "xai", "model": "grok-2", "api_key": key},
    )

    response = client.get("/settings/provider")

    assert response.json()["key_masked"] == "xai****1234"
    assert key not in response.text


def test_settings_test_mock_success_with_latency():
    client.post(
        "/settings/provider",
        json={"provider": "mock", "model": "mock-v1", "api_key": ""},
    )

    payload = client.post("/settings/provider/test").json()

    assert payload["success"] is True
    assert payload["provider"] == "mock"
    assert payload["latency_ms"] is not None
    assert payload["latency_ms"] >= 0


def test_settings_catalog_meta_muse_env_model(monkeypatch):
    monkeypatch.setenv("META_MUSE_MODEL", "muse-custom-1")

    providers = client.get("/settings/catalog").json()["providers"]

    assert providers["meta_muse"]["models"] == ["muse-custom-1", "meta-muse"]
    assert providers["meta_muse"]["label"] == "Meta Muse"
    assert providers["xai"]["models"] == ["grok-beta", "grok-2"]


def test_settings_save_metamuse_env_model(monkeypatch):
    monkeypatch.setenv("META_MUSE_MODEL", "muse-custom-1")
    key = "mm- 5678"
    response = client.post(
        "/settings/provider",
        json={"provider": "meta_muse", "model": "muse-custom-1", "api_key": key},
    )

    assert response.status_code == 200
    assert response.json()["key_masked"] == "mm-****5678"
    assert key not in response.text


# --- Cost math ---


@pytest.mark.parametrize(
    ("model", "tokens_in", "tokens_out", "expected"),
    [
        ("gpt-4-turbo", 1000, 1000, 0.04),
        ("claude-3-opus", 1000, 1000, 0.09),
        ("gemini-1.5-pro", 1000, 1000, 0.00625),
        ("grok-beta", 1000, 1000, 0.02),
        ("grok-2", 2000, 500, 0.009),
        ("meta-muse", 1000, 1000, 0.008),
    ],
)
def test_get_cost_matches_table(model, tokens_in, tokens_out, expected):
    assert calculate_cost(model, tokens_in, tokens_out) == pytest.approx(expected)
    assert expected != 0


def test_each_new_provider_get_cost_matches_config():
    xai = XAIProvider(
        api_key="k", client=_mock_client(lambda r: _openai_shape())
    )
    muse = MetaMuseProvider(
        api_key="k",
        base_url="https://m.test",
        client=_mock_client(lambda r: _openai_shape()),
    )

    assert xai.get_cost("grok-beta", 100, 100) == pytest.approx(0.002)
    assert muse.get_cost("meta-muse", 100, 100) == pytest.approx(0.0008)
    assert muse.get_cost("custom-9", 0, 0) == 0.0

