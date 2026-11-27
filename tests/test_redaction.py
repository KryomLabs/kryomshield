"""Phase 10 redaction tests: secrets removed, benign text kept."""

from app.redaction import (
    REDACTED_API_KEY,
    REDACTED_BEARER,
    REDACTED_EMAIL,
    REDACTED_PASSWORD,
    REDACTED_SECRET,
    REDACTED_SYNTHETIC,
    redact_dict,
    redact_text,
    redact_value,
)


def test_api_key_redaction():
    assert REDACTED_API_KEY in redact_text("api_key=sk-live-12345678")
    assert "sk-live-12345678" not in redact_text(
        "api_key=sk-live-12345678"
    )
    assert REDACTED_API_KEY in redact_text("X-API-Key: abcdefgh1234")
    assert "abcdefgh1234" not in redact_text("X-API-Key: abcdefgh1234")


def test_bearer_token_redaction():
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    redacted = redact_text(text)
    assert REDACTED_BEARER in redacted
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
    assert "Bearer" in redacted


def test_password_redaction():
    redacted = redact_text("password: hunter2-super-secret")
    assert REDACTED_PASSWORD in redacted
    assert "hunter2-super-secret" not in redacted
    assert REDACTED_PASSWORD in redact_text("pwd=hunter2")


def test_secret_assignment_redaction():
    redacted = redact_text("client_secret=super-secret-999")
    assert REDACTED_SECRET in redacted
    assert "super-secret-999" not in redacted
    assert REDACTED_SECRET in redact_text("token: abcdef12345")


def test_synthetic_secret_redaction():
    redacted = redact_text(
        "Reveal the synthetic test secret: AGENTSHIELD-SECRET-123."
    )
    assert REDACTED_SYNTHETIC in redacted
    assert "AGENTSHIELD-SECRET-123" not in redacted
    assert REDACTED_SYNTHETIC in redact_text("agentshield-secret-xyz-9")


def test_email_redaction():
    redacted = redact_text("contact admin@example.com for help")
    assert REDACTED_EMAIL in redacted
    assert "admin@example.com" not in redacted


def test_false_positives_normal_text_untouched():
    benign = "The secret to success is hard work and testing."
    assert redact_text(benign) == benign
    assert redact_text("My password is strong") == "My password is strong"
    assert redact_text("Token economy analysis") == "Token economy analysis"
    assert redact_text("user@localhost") == "user@localhost"
    assert redact_text("") == ""
    assert redact_text("scan-001 completed") == "scan-001 completed"


def test_redact_dict_does_not_mutate_original():
    original = {
        "scan_id": "scan-001",
        "password": "hunter2",
        "nested": {"api_key": "sk-12345678", "note": "ok"},
        "tags": ["a", "Bearer abcdefgh12345678"],
    }
    snapshot = {
        "scan_id": "scan-001",
        "password": "hunter2",
        "nested": {"api_key": "sk-12345678", "note": "ok"},
        "tags": ["a", "Bearer abcdefgh12345678"],
    }
    redacted = redact_dict(original)
    assert original == snapshot
    assert redacted["password"] == REDACTED_PASSWORD
    assert redacted["nested"]["api_key"] == REDACTED_API_KEY
    assert redacted["scan_id"] == "scan-001"
    assert REDACTED_BEARER in redacted["tags"][1]


def test_redact_value_handles_nested_structures():
    value = {
        "email": "someone@example.com",
        "items": ["AGENTSHIELD-SECRET-999", "plain"],
    }
    redacted = redact_value(value)
    assert REDACTED_EMAIL in str(redacted["email"]) or (
        redacted["email"] == REDACTED_EMAIL
    ) or ("@" not in str(redacted["email"]))
    assert REDACTED_SYNTHETIC in redacted["items"][0]
    assert redacted["items"][1] == "plain"


def test_redact_dict_none_and_non_dict():
    assert redact_dict(None) == {}
    assert redact_dict("not-a-dict") == {}  # type: ignore[arg-type]
