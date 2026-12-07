
"""Security regression tests for local SOC privacy protection."""

import json

import pytest

import privacy_protection as privacy
from privacy_protection import (
    PrivacyProtectionError,
    protect_text,
)


@pytest.mark.parametrize(
    "text,sensitive_value,entity_type",
    [
        (
            "Contact analyst@example.com",
            "analyst@example.com",
            "EMAIL_ADDRESS",
        ),
        (
            "Contact +1 202-555-0147",
            "+1 202-555-0147",
            "PHONE_NUMBER",
        ),
        (
            "password=DEMO_PASSWORD_7291",
            "DEMO_PASSWORD_7291",
            "SOC_CREDENTIAL",
        ),
        (
            'client_secret="DEMO_SECRET_8291"',
            "DEMO_SECRET_8291",
            "SOC_CREDENTIAL",
        ),
        (
            "api_key=DEMO_API_KEY_8291",
            "DEMO_API_KEY_8291",
            "SOC_CREDENTIAL",
        ),
        (
            "Token eyJhbGciOiJIUzI1NiJ9."
            "eyJzdWIiOiJkZW1vIn0.ZGVtb3NpZw",
            "eyJhbGciOiJIUzI1NiJ9."
            "eyJzdWIiOiJkZW1vIn0.ZGVtb3NpZw",
            "SOC_JWT",
        ),
        (
            "Authorization: Bearer DEMO_TOKEN_8291",
            "DEMO_TOKEN_8291",
            "SOC_BEARER_TOKEN",
        ),
        (
            "authorization: bearer DEMO_TOKEN_8291",
            "DEMO_TOKEN_8291",
            "SOC_BEARER_TOKEN",
        ),
        (
            "Credit card: 4111 1111 1111 1111",
            "4111 1111 1111 1111",
            "CREDIT_CARD",
        ),
        (
            "SSN: 123-45-6789",
            "123-45-6789",
            "US_SSN",
        ),
    ],
)
def test_sensitive_value_redaction(
    text,
    sensitive_value,
    entity_type,
):
    result = protect_text(text)

    assert sensitive_value not in result.text
    assert "[REDACTED]" in result.text
    assert result.redaction_count >= 1
    assert entity_type in dict(result.entity_counts)


def test_multiple_sensitive_values():
    original = (
        "Email analyst@example.com; "
        "phone +1 202-555-0147; "
        "password=DEMO_PASSWORD_7291"
    )

    result = protect_text(original)

    assert "analyst@example.com" not in result.text
    assert "+1 202-555-0147" not in result.text
    assert "DEMO_PASSWORD_7291" not in result.text
    assert result.redaction_count == 3


def test_overlapping_bearer_and_jwt():
    token = (
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiJkZW1vIn0.ZGVtb3NpZw"
    )

    result = protect_text(
        f"Authorization: Bearer {token}"
    )

    assert token not in result.text

    for segment in token.split("."):
        assert segment not in result.text

    assert result.redaction_count >= 1


@pytest.mark.parametrize(
    "text",
    [
        "EV-001",
        "198.51.100.24",
        "user-042",
        "Device-77",
        "T1110",
        "2026-11-29T18:42:52Z",
        "Defender Event ID 5007",
        "PowerShell Event ID 4104",
        "12 failed logins from 198.51.100.24",
        "WdConfigHash changed from 0x7744E86D",
    ],
)
def test_soc_context_preserved(text):
    result = protect_text(text)

    assert result.text == text
    assert result.redaction_count == 0


def test_untrusted_text_policy_masks_ip_and_reserved_email():
    canaries = ("198.51.100.71", "192.0.2.19/24", "desk+case@lab.example.TEST", "local@example.invalid")
    original = f"EV-001 connected via {canaries[0]}:443 to {canaries[1]}, contact {canaries[2]} or {canaries[3]}."
    result = protect_text(original, policy_version=privacy.UNTRUSTED_TEXT_POLICY_VERSION)
    assert all(value not in result.text for value in canaries)
    assert "EV-001" in result.text
    assert dict(result.entity_counts) == {"EMAIL_ADDRESS": 2, "IP_ADDRESS": 2}
    assert result.audit_metadata()["policy_version"] == "soc-privacy-v2"
    assert protect_text(result.text, policy_version=privacy.UNTRUSTED_TEXT_POLICY_VERSION).text == result.text


@pytest.mark.parametrize("text", ["fake email person@lab.testversion", "Invalid 198.515.100.71", "EV-003 T1110"])
def test_untrusted_text_policy_preserves_unmatched_context(text):
    assert protect_text(text, policy_version=privacy.UNTRUSTED_TEXT_POLICY_VERSION).text == text


def test_original_input_preserved():
    original = "Contact analyst@example.com"
    result = protect_text(original)

    assert original == "Contact analyst@example.com"
    assert result.text != original


def test_deterministic_redaction():
    text = "Contact analyst@example.com"

    first = protect_text(text)
    second = protect_text(text)

    assert first == second


def test_empty_input():
    result = protect_text("")

    assert result.text == ""
    assert result.redaction_count == 0


@pytest.mark.parametrize("value", [None, 123, [], {}])
def test_invalid_input_rejected(value):
    with pytest.raises(PrivacyProtectionError):
        protect_text(value)


def test_audit_metadata_excludes_sensitive_values():
    result = protect_text(
        "Email analyst@example.com; "
        "password=DEMO_SECRET_7291"
    )

    metadata = result.audit_metadata()
    serialized = json.dumps(metadata)

    assert "analyst@example.com" not in serialized
    assert "DEMO_SECRET_7291" not in serialized

    assert metadata["policy_version"] == privacy.POLICY_VERSION
    assert metadata["redaction_count"] == 2

    assert set(metadata) == {
        "policy_version",
        "redaction_count",
        "entity_counts",
    }


def test_engine_failure_is_fail_closed(monkeypatch):
    def unavailable_engine():
        raise RuntimeError("INTERNAL_SECRET_7291")

    monkeypatch.setattr(
        privacy,
        "_create_engines",
        unavailable_engine,
    )

    with pytest.raises(PrivacyProtectionError) as error:
        protect_text("password=DEMO_SECRET_7291")

    assert str(error.value) == "Local privacy protection failed"
    assert "INTERNAL_SECRET_7291" not in str(error.value)
    assert "DEMO_SECRET_7291" not in str(error.value)
