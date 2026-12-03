
import hashlib
import json
import re
from typing import Literal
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
    "lookup_simulated_alert",
    "lookup_approved_lab_case",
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


class ApprovedLabLookupArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    alert_id: Literal["SOC-LAB-001"]


# Controlled lab replay identity. An LLM or HTTP caller cannot register
# additional sources or provide paths to evidence files.
APPROVED_LAB_ALERTS = {
    "SOC-LAB-001": {
        "alert_id": "SOC-LAB-001",
        "source": "windows-eventlog-replay",
        "severity": "medium",
        "summary": "Historical Defender configuration change near PowerShell script-block logging; cause unverified.",
    },
}

# Snapshot pinned to the analyst-supplied observed.json uploaded for SOC-LAB-001.
# This protects against accidental/malicious on-disk changes after approval.
# It does NOT independently attest that the Windows host generated the file.
LAB_SNAPSHOT_SHA256 = "a8d30bddbc96f5ec1f1fb60c02dc791b1a8a3306304e19b0af59360b72c64b3e"
LAB_COLLECTION_DIR = Path(__file__).resolve().parent / "lab_collections"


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
            r"(?:SOC-\d{3,6}|SOC-LAB-001)",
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
        validated = (
            ApprovedLabLookupArgs.model_validate(arguments)
            if tool_name == "lookup_approved_lab_case"
            else AlertLookupArgs.model_validate(arguments)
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

    alert = (
        APPROVED_LAB_ALERTS if tool_name == "lookup_approved_lab_case"
        else SIMULATED_ALERTS
    ).get(validated.alert_id)

    if alert is None:
        record_event(
            "tool_execution_failed",
            "failed",
        )

        raise LookupError(
            "Approved alert not found"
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
        "tool": tool_name,
        "status": "success",
        "data": dict(alert),
        "action_executed": False,
    }


# --------------------------------------------------
# Authorized Synthetic Evidence Retrieval
# --------------------------------------------------

def _verify_qualified_projection(snapshot: bytes, batch: EvidenceBatch):
    """Require pinned v3 acquisition before releasing the legacy v2 view.

    This is a transitional acquisition gate, not a v3 transport contract.
    Legacy report citations and historical ingestion timestamps stay intact.
    """
    from datetime import datetime, timezone
    from evidence_adapters import derive_replay

    qualified = derive_replay(batch.case_id, snapshot, ingested_at=datetime.now(timezone.utc))
    if batch.mode != qualified.mode or len(batch.records) != len(qualified.records):
        raise ValueError("Qualified replay projection mismatch")

    for legacy, record in zip(batch.records, qualified.records):
        if batch.case_id == "CASE-001":
            citation = record.source_event_id
        elif record.provenance.source_namespace == "lab.windows.defender":
            citation = "DEF-5007-" + record.source_event_id
        elif record.provenance.source_namespace == "lab.windows.powershell":
            citation = "PS-4104-" + record.source_event_id
        else:
            raise ValueError("Unsupported replay projection")
        if (legacy.source_event_id != citation
                or legacy.source_system != record.source_system
                or legacy.event_type != record.event_type
                or legacy.event_time != record.event_time
                or legacy.details != record.details
                or legacy.case_id != record.case_id
                or legacy.mode != record.mode):
            raise ValueError("Qualified replay projection mismatch")
    return qualified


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

    # Historical observed-event metadata takes a separate, explicit,
    # allowlisted and signed-off path. No arbitrary caller-provided paths.
    if alert_id == "SOC-LAB-001":
        return get_authorized_lab_evidence_case(
            alert_id, actor, thread_id=thread_id
        )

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

    raw = case_path.read_bytes()
    case = json.loads(raw.decode("utf-8"))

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

    # Fixed synthetic fixture classification policy. This is not a
    # general event classifier or proof that telemetry is genuine.
    approved_classifications = {
        "EV-001": ("identity-sim", "failed_logins"),
        "EV-002": ("identity-sim", "failed_logins"),
        "EV-003": ("identity-sim", "successful_login"),
        "EV-004": ("identity-sim", "new_device"),
        "EV-005": ("sentinel-sim", "file_access"),
    }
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

        expected_classification = approved_classifications.get(event_id)
        if expected_classification is None or (
            event.get("source"), event.get("type")
        ) != expected_classification:
            raise ValueError("Unexpected synthetic evidence classification")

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
            event_type=event["type"],
            event_time=event["time"],
            case_id=expected_case_id,
            details=event["details"],
        )
        for event in events
    ]

    evidence_batch = EvidenceBatch(
        contract_version="2.0",
        case_id=expected_case_id,
        mode="replay",
        records=records,
    )

    # --------------------------------------------------
    # 7. Return Backward-Compatible Result
    # --------------------------------------------------

    qualified = _verify_qualified_projection(raw, evidence_batch)

    # Preserve the existing graph contract.
    #
    # The graph must still perform its
    # prompt-injection and evidence-integrity
    # checks before accepting model output.

    return {
        "tool_lookup": lookup,
        "evidence_case": safe_case,
        "qualified_evidence": qualified.model_dump(mode="json"),
        "validated_evidence": evidence_batch.model_dump(
            mode="json"
        ),
    }


# --------------------------------------------------
# Approved Historical Windows Log Replay (SOC-LAB-001)
# --------------------------------------------------

def get_authorized_lab_evidence_case(
    alert_id: str,
    actor: ReviewerContext,
    *,
    thread_id: str | None = None,
) -> dict:
    """Read the pinned historical snapshot through the existing security contract.

    This case is NOT a live Windows connector, nor a synthetic simulation.
    The analyst supplied the source file; the hash pins its approved bytes.
    All downstream graph integrity, prompt-injection, and human-review gates
    remain mandatory.
    """
    # RBAC + tool allowlist + authorization audit; failure stays closed.
    lookup = execute_agent_tool(
        "lookup_approved_lab_case", {"alert_id": alert_id}, actor,
        thread_id=thread_id,
    )
    if (lookup.get("status") != "success" or
            lookup.get("tool") != "lookup_approved_lab_case" or
            lookup.get("data", {}).get("alert_id") != alert_id):
        raise ValueError("Invalid approved lab lookup")

    # Both paths are fixed application configuration, never request inputs.
    observed_path = LAB_COLLECTION_DIR / "SOC-LAB-001-observed.json"
    prepared_path = LAB_COLLECTION_DIR / "SOC-LAB-001-prepared.json"
    raw = observed_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != LAB_SNAPSHOT_SHA256:
        raise ValueError("Approved source snapshot hash mismatch")

    from SOC_LAB_001_prepare_evidence import build_prepared

    expected = build_prepared(raw)  # strict shape, chronology and source checks
    actual = json.loads(prepared_path.read_text(encoding="utf-8-sig"))
    if actual != expected:
        raise ValueError("Prepared replay differs from approved source snapshot")

    batch = EvidenceBatch.model_validate(expected["validated_evidence"])
    if (batch.mode != "replay" or batch.case_id != "SOC-LAB-001" or
            len(batch.records) != len(expected["evidence_case"]["events"])):
        raise ValueError("Invalid approved replay evidence contract")

    qualified = _verify_qualified_projection(raw, batch)

    return {
        "tool_lookup": lookup,
        "evidence_case": prepare_safe_evidence(expected["evidence_case"]),
        "qualified_evidence": qualified.model_dump(mode="json"),
        "validated_evidence": batch.model_dump(mode="json"),
    }


# --------------------------------------------------
# Milestone 210A: Bounded Evidence Category Selection
# --------------------------------------------------

# These are views over existing, approved replay evidence.
# They are NOT new MCP tools or external enrichment sources.
EVIDENCE_CATEGORY_EVENT_TYPES = {
    "authentication": frozenset({"failed_logins", "successful_login"}),
    "device": frozenset({"new_device"}),
    "file": frozenset({"file_access"}),
}


def get_authorized_evidence_category(
    alert_id: str,
    actor: ReviewerContext,
    *,
    category: str,
    thread_id: str | None = None,
) -> dict:
    """Return an authorized, internally consistent subset of replay evidence.

    Category names are application-controlled. This does not let a model
    choose an arbitrary tool, path, query, or evidence source. The result
    retains the existing three-field graph contract; the graph must still
    run its evidence security and prompt-injection checks before Ollama.
    """
    import copy
    from datetime import datetime
    from safe_evidence import EvidenceBatch

    # An unsupported category cannot trigger an unrestricted lookup.
    if type(category) is not str or category not in EVIDENCE_CATEGORY_EVENT_TYPES:
        raise ValueError("Unsupported evidence category")

    # Reuse the trusted gateway: RBAC, allowlisted tool, approved case
    # mapping, strict event validation, and correlated audit entry.
    result = get_authorized_evidence_case(
        alert_id, actor, thread_id=thread_id
    )
    case = result.get("evidence_case")
    raw_batch = result.get("validated_evidence")
    if not isinstance(case, dict) or not isinstance(raw_batch, dict):
        raise ValueError("Missing validated evidence")

    events = case.get("events")
    records = raw_batch.get("records")
    required = {
        "source_system", "source_event_id", "event_type", "event_time",
        "ingested_at", "case_id", "mode", "details",
    }
    if (
        not isinstance(events, list)
        or not events
        or not isinstance(records, list)
        or len(events) != len(records)
        or any(not isinstance(r, dict) or not required <= r.keys() for r in records)
        or any(not isinstance(r["event_time"], str) or not isinstance(r["ingested_at"], str)
               for r in records)
    ):
        raise ValueError("Invalid source evidence batch")

    batch = EvidenceBatch.model_validate(raw_batch)
    if batch.mode != "replay" or batch.case_id != case.get("case_id"):
        raise ValueError("Evidence case or replay mode mismatch")

    # Reconcile ALL records first, even records outside the requested
    # category; a malicious mismatch must not disappear when filtering.
    by_id = {r.source_event_id: r for r in batch.records}
    if len(by_id) != len(batch.records):
        raise ValueError("Duplicate source evidence IDs")
    if set(by_id) != {e.get("event_id") for e in events if isinstance(e, dict)}:
        raise ValueError("Source evidence identity mismatch")

    def parse_utc(value: str) -> datetime:
        if not isinstance(value, str):
            raise ValueError("Invalid source event timestamp")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.utcoffset() is None:
            raise ValueError("Source timestamp must include timezone")
        return parsed

    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Malformed source event")
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or event_id not in by_id:
            raise ValueError("Invalid source evidence ID")
        event_type = event.get("type")
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("Invalid source event type")
        record = by_id[event_id]
        if (
            event.get("source") != record.source_system
            or event_type != record.event_type
            or event.get("details") != record.details
            or parse_utc(event.get("time")) != record.event_time
            or record.case_id != batch.case_id
            or record.mode != "replay"
        ):
            raise ValueError("Source event differs from validated record")

    types = EVIDENCE_CATEGORY_EVENT_TYPES[category]
    selected_events = [
        e for e in events if by_id[e["event_id"]].event_type in types
    ]
    if not selected_events:
        # Lack of MFA, IP reputation, or another record is an unknown,
        # not a synthetic substitute or proof of a negative outcome.
        raise LookupError("No verified evidence for requested category")

    selected_ids = {e["event_id"] for e in selected_events}
    selected_records = [
        record for record in records
        if record["source_event_id"] in selected_ids
    ]
    # Fail closed instead of dropping any missing or duplicated record.
    if len(selected_records) != len(selected_events):
        raise ValueError("Selected evidence record mismatch")

    filtered_case = copy.deepcopy(case)
    filtered_case["events"] = copy.deepcopy(selected_events)
    filtered_batch = copy.deepcopy(raw_batch)
    filtered_batch["records"] = copy.deepcopy(selected_records)

    qualified_view = {}
    if "qualified_evidence" in result:
        from evidence_projection import select_projection
        qualified_view["qualified_evidence"] = select_projection(
            raw_batch, result["qualified_evidence"], filtered_batch)
    return {
        **qualified_view,
        "tool_lookup": copy.deepcopy(result["tool_lookup"]),
        "evidence_case": filtered_case,
        "validated_evidence": filtered_batch,
    }
