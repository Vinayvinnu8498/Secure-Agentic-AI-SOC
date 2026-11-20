
import re

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
)

from audit_log import write_audit_event
from review_service import ReviewerContext


# --------------------------------------------------
# Tool Allowlist and Authorized Roles
# --------------------------------------------------

ALLOWED_TOOLS = frozenset({
    "lookup_simulated_alert"
})

ALLOWED_TOOL_ROLES = frozenset({
    "security_analyst",
    "incident_manager"
})


# --------------------------------------------------
# Strict Tool Input Validation
# --------------------------------------------------

class AlertLookupArgs(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True
    )

    alert_id: str = Field(
        pattern=r"^SOC-\d{3,6}$",
        max_length=10
    )


# --------------------------------------------------
# Synthetic SOC Alert Data
# --------------------------------------------------

SIMULATED_ALERTS = {
    "SOC-001": {
        "alert_id": "SOC-001",
        "source": "identity-sim",
        "severity": "high",
        "summary": (
            "Multiple failed login attempts "
            "for a simulated user account."
        )
    }
}


# --------------------------------------------------
# Secure Agent Tool Gateway With Audit Logging
# --------------------------------------------------

def execute_agent_tool(
    tool_name: str,
    arguments: dict,
    actor: ReviewerContext,
    *,
    thread_id: str | None = None
) -> dict:

    # Extract actor identity for audit records.
    actor_id = (
        actor.user_id
        if isinstance(actor, ReviewerContext)
        and isinstance(actor.user_id, str)
        else None
    )

    # Restrict what tool metadata can be logged.
    safe_tool_name = (
        tool_name
        if isinstance(tool_name, str)
        and re.fullmatch(
            r"[a-z][a-z0-9_]{0,79}",
            tool_name
        )
        else "[invalid_tool_name]"
    )

    requested_alert_id = (
        arguments.get("alert_id")
        if isinstance(arguments, dict)
        else None
    )

    safe_alert_id = (
        requested_alert_id
        if isinstance(requested_alert_id, str)
        and re.fullmatch(
            r"SOC-\d{3,6}",
            requested_alert_id
        )
        else None
    )

    # --------------------------------------------------
    # Audit Helper
    # --------------------------------------------------

    def record_event(
        event_type: str,
        outcome: str
    ) -> None:

        write_audit_event(
            event_type=event_type,
            outcome=outcome,
            alert_id=safe_alert_id,
            thread_id=thread_id,
            actor_id=actor_id,
            tool_name=safe_tool_name
        )

    # --------------------------------------------------
    # 1. Validate Actor and Role
    # --------------------------------------------------

    if (
        not isinstance(actor, ReviewerContext)
        or not isinstance(actor.user_id, str)
        or not actor.user_id.strip()
        or actor.role not in ALLOWED_TOOL_ROLES
    ):
        record_event(
            "tool_access_denied",
            "denied"
        )

        raise PermissionError(
            "Actor is not authorized to execute tools"
        )

    # --------------------------------------------------
    # 2. Enforce Tool Allowlist
    # --------------------------------------------------

    if (
        not isinstance(tool_name, str)
        or tool_name not in ALLOWED_TOOLS
    ):
        record_event(
            "tool_access_denied",
            "denied"
        )

        raise PermissionError(
            "Tool is not allowlisted"
        )

    # --------------------------------------------------
    # 3. Validate Tool Arguments
    # --------------------------------------------------

    try:
        validated = AlertLookupArgs.model_validate(
            arguments
        )

    except ValidationError:
        record_event(
            "tool_access_denied",
            "denied"
        )
        raise

    # --------------------------------------------------
    # 4. Read Synthetic SOC Data
    # --------------------------------------------------

    alert = SIMULATED_ALERTS.get(
        validated.alert_id
    )

    if alert is None:
        record_event(
            "tool_execution_failed",
            "failed"
        )

        raise LookupError(
            "Simulated alert not found"
        )

    # --------------------------------------------------
    # 5. Record Successful Tool Access
    # --------------------------------------------------

    # Deny completion if the audit write fails.
    record_event(
        "tool_access_allowed",
        "success"
    )

    return {
        "tool": "lookup_simulated_alert",
        "status": "success",
        "data": dict(alert),
        "action_executed": False
    }

# --------------------------------------------------
# Authorized Synthetic Evidence Retrieval
# --------------------------------------------------

def get_authorized_evidence_case(
    alert_id: str,
    actor: ReviewerContext,
    *,
    thread_id: str | None = None,
) -> dict:
    """
    Authorize a synthetic alert lookup, then
    retrieve its explicitly mapped evidence case.

    No user-supplied path or AI-selected file
    is accepted.

    The evidence is filtered but remains
    untrusted until inspected by the graph.
    """

    import json
    from pathlib import Path

    from safe_evidence import prepare_safe_evidence

    # This mapping is controlled by application
    # code, not by alert descriptions or Ollama.
    APPROVED_CASE_MAPPING = {
        "SOC-001": (
            "CASE-001",
            "synthetic_case_001.json",
        ),
    }

    # Reuse the existing authenticated gateway.
    # It validates actor, role, tool name,
    # alert ID, and writes audit events.
    lookup = execute_agent_tool(
        tool_name="lookup_simulated_alert",
        arguments={"alert_id": alert_id},
        actor=actor,
        thread_id=thread_id,
    )

    if (
        lookup.get("status") != "success"
        or lookup.get("tool")
        != "lookup_simulated_alert"
        or lookup.get("data", {}).get("alert_id")
        != alert_id
    ):
        raise ValueError(
            "Invalid authorized lookup result"
        )

    mapping = APPROVED_CASE_MAPPING.get(
        alert_id
    )

    if mapping is None:
        raise LookupError(
            "No approved evidence case is mapped"
        )

    expected_case_id, filename = mapping

    # Fixed application-controlled directory.
    # Never accept file paths from the alert.
    case_path = (
        Path(__file__).resolve().parent
        / "Data"
        / filename
    )

    case = json.loads(
        case_path.read_text(encoding="utf-8")
    )

    if not isinstance(case, dict):
        raise ValueError(
            "Invalid synthetic case structure"
        )

    if case.get("case_id") != expected_case_id:
        raise ValueError(
            "Evidence case identity mismatch"
        )

    # Remove unexpected fields before the
    # evidence enters the investigation graph.
    safe_case = prepare_safe_evidence(
        case
    )

    events = safe_case["events"]

    if not events:
        raise ValueError(
            "Evidence case has no events"
        )

    event_ids = []

    for event in events:
        event_id = event.get("event_id")
        details = event.get("details")

        if (
            not isinstance(event_id, str)
            or not event_id.strip()
            or not isinstance(details, str)
            or not details.strip()
        ):
            raise ValueError(
                "Invalid evidence event"
            )

        event_ids.append(event_id)

    if len(event_ids) != len(set(event_ids)):
        raise ValueError(
            "Duplicate evidence event IDs"
        )

    # Return both the authorized lookup and
    # the filtered evidence case.
    #
    # The graph must inspect the evidence for
    # prompt injection before calling Ollama.
    return {
        "tool_lookup": lookup,
        "evidence_case": safe_case,
    }
