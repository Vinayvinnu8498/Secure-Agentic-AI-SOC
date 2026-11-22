
import json
import re
from pathlib import Path

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
)

from audit_log import write_audit_event
from review_service import ReviewerContext
from safe_evidence import (
    EvidenceBatch,
    EvidenceRecord,
    prepare_safe_evidence,
)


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
        strict=True,
    )

    alert_id: str = Field(
        pattern=r"^SOC-\d{3,6}$",
        max_length=10,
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
        ),
    }
}


# --------------------------------------------------
# Approved Synthetic Evidence Mapping
# --------------------------------------------------

# Controlled by application code.
# Never accept arbitrary evidence file paths
# supplied by users, alerts, or the LLM.

APPROVED_CASE_MAPPING = {
    "SOC-001": (
        "CASE-001",
        "synthetic_case_001.json",
    ),
}


# --------------------------------------------------
# Secure Agent Tool Gateway With Audit Logging
# --------------------------------------------------

def execute_agent_tool(
    tool_name: str,
    arguments: dict,
    actor: ReviewerContext,
    *,
    thread_id: str | None = None,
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
            tool_name,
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
            requested_alert_id,
        )
        else None
    )

    # --------------------------------------------------
    # Audit Helper
    # --------------------------------------------------

    def record_event(
        event_type: str,
        outcome: str,
    ) -> None:

        write_audit_event(
            event_type=event_type,
            outcome=outcome,
            alert_id=safe_alert_id,
            thread_id=thread_id,
            actor_id=actor_id,
            tool_name=safe_tool_name,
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
            "denied",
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
            "denied",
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
            "denied",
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
            "failed",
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
        "success",
    )

    return {
        "tool": "lookup_simulated_alert",
        "status": "success",
        "data": dict(alert),
        "action_executed": False,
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
    Retrieve an application-approved synthetic
    evidence case through the authorized gateway.

    The retrieved events are filtered and then
    validated using the unified evidence contract.

    Replay mode is assigned by the gateway.
    Evidence content remains untrusted and must
    pass the graph's security checks before
    being supplied to the LLM.
    """

    # --------------------------------------------------
    # 1. Authorize Tool Execution
    # --------------------------------------------------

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

    # --------------------------------------------------
    # 2. Resolve Approved Evidence Case
    # --------------------------------------------------

    mapping = APPROVED_CASE_MAPPING.get(
        alert_id
    )

    if mapping is None:
        raise LookupError(
            "No approved evidence case is mapped"
        )

    expected_case_id, filename = mapping

    case_path = (
        Path(__file__).resolve().parent
        / "Data"
        / filename
    )

    # --------------------------------------------------
    # 3. Load and Validate Case Identity
    # --------------------------------------------------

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

    # --------------------------------------------------
    # 4. Filter Unexpected Fields
    # --------------------------------------------------

    safe_case = prepare_safe_evidence(
        case
    )

    events = safe_case["events"]

    if not events:
        raise ValueError(
            "Evidence case has no events"
        )

    # --------------------------------------------------
    # 5. Validate Event Identity and Content
    # --------------------------------------------------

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

    # --------------------------------------------------
    # 6. Build Validated Evidence Records
    # --------------------------------------------------

    records = [
        EvidenceRecord(
            source_system=event["source"],
            mode="replay",
            source_event_id=event["event_id"],
            event_time=event["time"],
            case_id=expected_case_id,
            details=event["details"],
        )
        for event in events
    ]

    evidence_batch = EvidenceBatch(
        case_id=expected_case_id,
        mode="replay",
        records=records,
    )

    # --------------------------------------------------
    # 7. Return Backward-Compatible Result
    # --------------------------------------------------

    # Preserve the existing graph contract.
    #
    # The graph must still perform its
    # prompt-injection and evidence-integrity
    # checks before accepting model output.

    return {
        "tool_lookup": lookup,
        "evidence_case": safe_case,
        "validated_evidence": evidence_batch.model_dump(
            mode="json"
        ),
    }
