import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock


# --------------------------------------------------
# Audit Log Storage
# --------------------------------------------------

AUDIT_LOG_PATH = (
    Path(__file__).resolve().parent
    / "logs"
    / "audit.jsonl"
)

AUDIT_LOCK = Lock()


# --------------------------------------------------
# Allowed Security Audit Events
# --------------------------------------------------

ALLOWED_EVENTS = {
    # SOC investigation events
    "investigation_started",
    "investigation_quarantined",

    # Human review events
    "human_review_requested",
    "human_review_approved",
    "human_review_rejected",
    "review_access_denied",

    # Step 204C - Human AI report correction events
    "human_report_correction_submitted",
    "human_report_correction_rejected",

    # Secure agent tool events
    "tool_access_allowed",
    "tool_access_denied",
    "tool_execution_failed",

    # Milestone 210B: bounded evidence planning (metadata only)
    "investigation_plan_selected",
    "investigation_plan_completed",
    "investigation_plan_denied",
    "investigation_plan_retry",

    # P2: Authenticated MCP category retrieval
    "investigation_mcp_category_retrieved",
    "investigation_mcp_category_denied",

    # Independently authorized simulated remediation (never real endpoints).
    "lab_remediation_proposed",
    "lab_remediation_approved",
    "lab_remediation_rejected",
    "lab_remediation_executed",
    "lab_remediation_rolled_back",
}


ALLOWED_OUTCOMES = {
    "success",
    "denied",
    "pending",
    "failed",
}


# --------------------------------------------------
# Security Audit Event Writer
# --------------------------------------------------

def write_audit_event(
    event_type: str,
    outcome: str,
    alert_id: str | None = None,
    thread_id: str | None = None,
    actor_id: str | None = None,
    tool_name: str | None = None,
) -> dict:

    # Validate event type.
    if event_type not in ALLOWED_EVENTS:
        raise ValueError(
            "Unsupported audit event type"
        )

    # Validate event outcome.
    if outcome not in ALLOWED_OUTCOMES:
        raise ValueError(
            "Unsupported audit event outcome"
        )

    # Build structured audit record.
    event = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "event_type": event_type,
        "outcome": outcome,
        "alert_id": alert_id,
        "thread_id": thread_id,
        "actor_id": actor_id,
        "tool_name": tool_name,
    }

    # Security: never include JWT tokens,
    # passwords, raw prompts, or AI responses.
    #
    # Only record approved metadata fields.
    #
    # Human report corrections must preserve
    # original and corrected reports separately
    # in the authenticated investigation state.
    #
    # Do not store report content in audit logs.

    # Ensure audit directory exists.
    AUDIT_LOG_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Write one JSON event per line.
    with AUDIT_LOCK:
        with AUDIT_LOG_PATH.open(
            "a",
            encoding="utf-8"
        ) as log_file:
            log_file.write(
                json.dumps(event) + "\n"
            )

    return event