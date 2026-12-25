import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
import re

from audit_integrity import AuditIntegrityError, AuditIntegritySettings, append_integrity_event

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
    "privacy_protection_applied",
    "adaptive_synthesis_completed",
    "adaptive_synthesis_fallback",
    "adaptive_synthesis_rejected",
    "adaptive_report_review_requested",
    "adaptive_report_review_approved",
    "adaptive_report_review_rejected",
    "adaptive_report_review_denied",
    "adaptive_report_export_created",
    "adaptive_report_export_restored",
    "adaptive_report_export_revoked",
    # Read access to adaptive investigation results (owner reads and denials).
    "adaptive_report_viewed",
    "adaptive_correlation_viewed",
    "adaptive_read_denied",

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

ALLOWED_EVENTS = ALLOWED_EVENTS | {'command_line_review_viewed', 'command_line_review_completed', 'command_line_review_failed'}
ALLOWED_EVENTS = ALLOWED_EVENTS | {'command_line_agent_started', 'command_line_agent_completed', 'command_line_agent_quarantined', 'command_line_agent_failed', 'command_line_agent_decided'}
ALLOWED_EVENTS = ALLOWED_EVENTS | {'microsoft_evidence_authorized', 'microsoft_evidence_requested', 'microsoft_evidence_failed', 'microsoft_evidence_completed', 'microsoft_evidence_denied'}


ALLOWED_OUTCOMES = {
    "success",
    "denied",
    "pending",
    "failed",
}

ALLOWED_OUTCOMES = ALLOWED_OUTCOMES | {'requested', 'failed', 'completed', 'denied', 'authorized'}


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
    *,
    privacy_metadata: dict | None = None,
    microsoft_metadata: dict | None = None,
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

    adaptive_outcomes = {
        "adaptive_synthesis_completed": "success",
        "adaptive_synthesis_fallback": "success",
        "adaptive_synthesis_rejected": "denied",
        "adaptive_report_review_requested": "pending",
        "adaptive_report_review_approved": "success",
        "adaptive_report_review_rejected": "success",
        "adaptive_report_review_denied": "denied",
        "adaptive_report_export_created": "success",
        "adaptive_report_export_restored": "success",
        "adaptive_report_export_revoked": "success",
        "adaptive_report_viewed": "success",
        "adaptive_correlation_viewed": "success",
        "adaptive_read_denied": "denied",
    }
    if event_type in adaptive_outcomes:
        if (outcome != adaptive_outcomes[event_type] or tool_name is not None
                or alert_id is not None or privacy_metadata is not None or microsoft_metadata is not None
                or not all(type(x) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", x)
                           for x in (thread_id, actor_id))):
            raise ValueError("Invalid adaptive synthesis audit event")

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

    if event_type == "privacy_protection_applied":
        event.update(_validate_privacy_metadata(privacy_metadata, outcome))
        # Correlation fields must come from authenticated application context.
        for identifier in (alert_id, thread_id, actor_id):
            if identifier is not None and (
                type(identifier) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", identifier)
            ):
                raise ValueError("Invalid privacy audit identifier")
        if tool_name is not None:
            raise ValueError("Unexpected privacy audit tool name")
    elif privacy_metadata is not None:
        raise ValueError("Unexpected privacy audit metadata")
    else:
        # Denial events may receive untrusted path parameters or tool names.
        # Omit malformed identifiers rather than storing their contents or
        # interrupting an authorization-denial path with an audit exception.
        for field in ("alert_id", "thread_id", "actor_id"):
            value = event[field]
            if value is not None and (
                type(value) is not str
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
            ):
                event[field] = None
        if tool_name is not None and (
            type(tool_name) is not str or tool_name not in _AUDIT_TOOL_NAMES
        ):
            event["tool_name"] = "[invalid_tool_name]"


    microsoft_events = {
        "microsoft_evidence_requested",
        "microsoft_evidence_authorized",
        "microsoft_evidence_completed",
        "microsoft_evidence_denied",
        "microsoft_evidence_failed",
    }

    if event_type in microsoft_events:
        from uuid import UUID

        if event_type != "microsoft_evidence_" + outcome:
            raise ValueError("Microsoft audit outcome mismatch")

        if tool_name != "lookup_microsoft_evidence":
            raise ValueError("Invalid Microsoft audit tool")

        expected_fields = {"request_id", "capability"}

        if outcome == "completed":
            expected_fields.add("record_count")

        if outcome == "failed":
            expected_fields.add("failure_class")

        if (
            type(microsoft_metadata) is not dict
            or set(microsoft_metadata) != expected_fields
        ):
            raise ValueError("Invalid Microsoft audit metadata")

        request_id = microsoft_metadata["request_id"]

        if type(request_id) is not str:
            raise ValueError("Invalid audit request identifier")

        identifier = UUID(request_id)

        if identifier.version != 4 or str(identifier) != request_id:
            raise ValueError("Invalid audit request identifier")

        if microsoft_metadata["capability"] not in {
            "entra_signins",
            "sentinel_signins",
            "sentinel_role_changes",
            "defender_alerts",
            "entra_role_changes",
            "defender_email_events",
            "defender_process_events",
            "defender_file_events",
            "defender_network_events",
            "unsupported",
        }:
            raise ValueError("Invalid audit capability")

        if outcome == "failed":
            from microsoft_evidence_gateway import FAILURE_CLASSES

            if microsoft_metadata["failure_class"] not in FAILURE_CLASSES:
                raise ValueError("Invalid Microsoft failure class")

        if outcome == "completed":
            count = microsoft_metadata["record_count"]

            if type(count) is not int or not 0 <= count <= 100:
                raise ValueError("Invalid audit record count")

        event.update(microsoft_metadata)

    elif microsoft_metadata is not None:
        raise ValueError("Unexpected Microsoft audit metadata")

    integrity = AuditIntegritySettings.from_environment()
    if integrity is not None:
        if integrity.path == AUDIT_LOG_PATH.resolve():
            raise AuditIntegrityError("Audit integrity requires a separate storage path")
        append_integrity_event(integrity, event)
        return event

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


# Fixed operation labels only; the denied command label is retained for
# the existing lab denial scenario, never an authorized execution tool.
_AUDIT_TOOL_NAMES = frozenset({
    "lookup_simulated_alert", "execute_system_command", "disable_lab_account",
    "authentication", "device", "file", "[invalid_tool_name]",
})

_AUDIT_TOOL_NAMES = _AUDIT_TOOL_NAMES | {'lookup_microsoft_evidence'}
# P9/P10 command-line review and agent. Missing until 2026-12-25: 6b events were logged as [invalid_tool_name].
_AUDIT_TOOL_NAMES = _AUDIT_TOOL_NAMES | {'command_line_review', 'sigma_baseline', 'command_line_adviser', 'command_line_agent'}

_PRIVACY_WORKFLOWS = frozenset({
    "standard_alert", "soc_copilot", "agentic_planner",
    "structured_evidence", "standalone_baseline", "alert_ingress", "adaptive_synthesis", "analyst_brief", "query_assistant",
})
_PRIVACY_ENTITIES = frozenset({
    "EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD",
    "SOC_JWT", "SOC_BEARER_TOKEN", "SOC_CREDENTIAL",
    "SOC_PRIVATE_KEY", "SOC_CLOUD_CREDENTIAL", "SOC_ENCODED_SECRET",
    "SENSITIVE_FIELD",
})
_UNTRUSTED_TEXT_WORKFLOWS = frozenset({"alert_ingress", "soc_copilot"})


def _validate_privacy_metadata(metadata, outcome):
    """Accept only bounded, count-only metadata from the privacy boundary."""
    if type(metadata) is not dict or set(metadata) != {
        "workflow", "policy_version", "redaction_count", "entity_counts"
    }:
        raise ValueError("Invalid privacy audit metadata")
    workflow = metadata["workflow"]
    version = metadata["policy_version"]
    total = metadata["redaction_count"]
    counts = metadata["entity_counts"]
    if (
        type(workflow) is not str or workflow not in _PRIVACY_WORKFLOWS
        or (version != "soc-privacy-v1" and (
            version != "soc-privacy-v2" or workflow not in _UNTRUSTED_TEXT_WORKFLOWS
        ))
        or outcome not in {"success", "denied", "failed"}
        or type(total) is not int or not 0 <= total <= 100000
        or type(counts) is not dict
    ):
        raise ValueError("Invalid privacy audit metadata")
    entities = _PRIVACY_ENTITIES | {"IP_ADDRESS"} if version == "soc-privacy-v2" else _PRIVACY_ENTITIES
    if any(
        type(key) is not str or key not in entities
        or type(count) is not int or not 1 <= count <= 100000
        for key, count in counts.items()
    ) or sum(counts.values()) != total:
        raise ValueError("Invalid privacy audit counts")
    return {
        "workflow": workflow,
        "policy_version": version,
        "redaction_count": total,
        "entity_counts": dict(counts),
    }
