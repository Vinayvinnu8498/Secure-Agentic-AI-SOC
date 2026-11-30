
"""Verify local privacy protection using synthetic test data."""

import json

from privacy_protection import protect_text


def main():
    samples = {
        "email": (
            "Contact analyst@example.com",
            "analyst@example.com",
        ),
        "phone": (
            "Contact +1 202-555-0147",
            "+1 202-555-0147",
        ),
        "credential": (
            "password=DEMO_PASSWORD_7291",
            "DEMO_PASSWORD_7291",
        ),
        "jwt": (
            "Token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.ZGVtb3NpZw",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.ZGVtb3NpZw",
        ),
        "bearer": (
            "Authorization: Bearer DEMO_ACCESS_TOKEN_7291",
            "DEMO_ACCESS_TOKEN_7291",
        ),
    }

    for label, (original, sensitive_value) in samples.items():
        result = protect_text(original)

        assert sensitive_value not in result.text, (
            f"{label}: sensitive value was not removed"
        )
        assert result.redaction_count > 0
        assert "[REDACTED]" in result.text

        print(f"\nCASE: {label}")
        print("Sanitized:", result.text)
        print("Metadata:", json.dumps(result.audit_metadata()))
        print("Result: PASS")

    # Verify that essential SOC investigation context is preserved.
    evidence = (
        "EV-001: 12 failed logins from 198.51.100.24 "
        "for user-042 on Device-77. MITRE T1110."
    )

    result = protect_text(evidence)

    assert result.text == evidence
    assert result.redaction_count == 0

    print("\nCASE: SOC evidence preservation")
    print("Sanitized:", result.text)
    print("Result: PASS")

    print("\nALL 6 PRIVACY SMOKE CHECKS PASSED")


if __name__ == "__main__":
    main()
