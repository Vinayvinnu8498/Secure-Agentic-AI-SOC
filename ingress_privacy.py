"""Minimize untrusted API alert descriptions before durable graph ingestion.

The original description is scanned before redaction, then discarded from the
checkpoint input. Only bounded detector metadata survives a blocked scan.
This is not a storage-encryption or canonical evidence redaction mechanism.
"""
from prompt_injection_gate import inspect_prompt_injection


def validation_error_summary(errors):
    """Preserve error types and schema locations without echoing request data."""
    return [
        {
            "type": error["type"],
            "loc": list(error["loc"][:1 if error["type"] == "extra_forbidden" else 2]),
            "msg": "Invalid request value",
        }
        for error in errors[:16]
    ]


def prepare_alert_for_checkpoint(alert: dict, protect) -> tuple[dict, dict]:
    original = alert["description"]
    check = inspect_prompt_injection({"events": [
        {"event_id": alert["alert_id"], "details": original},
    ]})
    cleaned = protect(original)
    if not isinstance(cleaned, str) or not cleaned.strip():
        raise ValueError("Invalid protected alert description")
    # Do not retain the attack instructions even if they contained no PII.
    if check["blocked"]:
        cleaned = "Alert description withheld after security screening."
    return {**alert, "description": cleaned}, check
