"""Minimize untrusted API alert descriptions before durable graph ingestion.

The original description is scanned before redaction, then discarded from the
checkpoint input. Only bounded detector metadata survives a blocked scan.
This is not a storage-encryption or canonical evidence redaction mechanism.
"""
from prompt_injection_gate import inspect_prompt_injection
from pydantic_core import ErrorType
from typing import get_args


_ERROR_TYPES = frozenset(get_args(ErrorType))
_LOCATION_VOCABULARY = {
    "body": frozenset({"alert_id", "source", "severity", "description", "decision", "corrected_report",
                       "original_sha256", "case_id", "action_name", "target_id", "question", "capability", "start",
                       "end", "limit", "incident_family", "reasoning_policy", "report_sha256"}),
    "path": frozenset({"thread_id", "proposal_id", "alert_id"}),
    "query": frozenset({"request_tool_lookup", "evidence_mode", "mcp_preflight", "agentic_mode", "include_followup_advice",
                        "include_temporal_advice", "include_verification_readiness"}),
    "header": frozenset(),
    "cookie": frozenset(),
}


def validation_error_summary(errors):
    """Preserve error types and schema locations without echoing request data."""
    summaries = []
    for error in errors[:16]:
        error_type = error.get("type")
        location = error.get("loc", ())
        origin, field = (tuple(location) + (None, None))[:2]
        safe_location = []
        if type(origin) is str and origin in _LOCATION_VOCABULARY:
            safe_location.append(origin)
            if (error_type != "extra_forbidden" and type(field) is str and field in _LOCATION_VOCABULARY[origin]):
                safe_location.append(field)
        summaries.append({
            "type": error_type if type(error_type) is str and error_type in _ERROR_TYPES else "request_invalid",
            "loc": safe_location, "msg": "Invalid request value",
        })
    return summaries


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
