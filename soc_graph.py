
import copy
import json
from datetime import datetime
from typing import TypedDict, NotRequired

from langgraph.graph import StateGraph, START, END
from langgraph.runtime import Runtime
from langgraph.types import interrupt
from langgraph.checkpoint.memory import InMemorySaver

from triage import triage_alert
from llm_client import (
    analyze_alert_with_ollama,
    analyze_evidence_case_with_ollama,
)
from guardrails import check_mitre_references
from prompt_injection_gate import inspect_prompt_injection
from evidence_integrity import evaluate_evidence_integrity


# --------------------------------------------------
# Secure Runtime Context
# --------------------------------------------------

class ToolRuntimeContext(TypedDict):
    actor: object
    thread_id: NotRequired[str]


# --------------------------------------------------
# SOC Agent State
# --------------------------------------------------

class SOCState(TypedDict):
    alert: dict

    priority: NotRequired[str]
    ai_analysis: NotRequired[str | None]
    mitre_reference_check: NotRequired[dict]
    analysis_status: NotRequired[str]

    guardrail_blocked: NotRequired[bool]
    requires_human_review: NotRequired[bool]
    action_executed: NotRequired[bool]
    workflow_route: NotRequired[str]

    input_security_check: NotRequired[dict]

    # Existing tool paths
    request_tool_lookup: NotRequired[bool]
    use_mcp_lookup: NotRequired[bool]
    tool_lookup: NotRequired[dict]

    # New trusted multi-event path
    use_evidence_case: NotRequired[bool]
    evidence_case: NotRequired[dict]
    validated_evidence: NotRequired[dict]
    validated_evidence_case: NotRequired[dict]
    evidence_security_check: NotRequired[dict]
    evidence_integrity_check: NotRequired[dict]


# --------------------------------------------------
# Node 1: Triage
# --------------------------------------------------

def triage_node(state: SOCState) -> dict:

    result = triage_alert(
        state["alert"]["severity"]
    )

    return {
        "priority": result["priority"],
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Node 2: Initial Prompt-Injection Gate
# --------------------------------------------------

def input_security_gate_node(
    state: SOCState
) -> dict:

    alert = state["alert"]

    scan_input = {
        "events": [
            {
                "event_id": alert["alert_id"],
                "details": alert["description"],
            }
        ]
    }

    result = inspect_prompt_injection(
        scan_input
    )

    if result["blocked"]:
        return {
            "input_security_check": result,
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    return {
        "input_security_check": result,
    }


# --------------------------------------------------
# Existing Tool Routing
# --------------------------------------------------

def route_after_triage(
    state: SOCState
) -> str:

    if state.get("request_tool_lookup") is True:

        if state.get("use_mcp_lookup") is True:
            return "mcp_lookup"

        return "secure_lookup"

    return "investigate"


# --------------------------------------------------
# Input Security Routing
# --------------------------------------------------

def route_after_input_security_gate(
    state: SOCState
) -> str:

    if state["input_security_check"]["blocked"]:
        return "quarantine"

    # The multi-event investigation requires
    # an explicit tool request and trusted
    # application selection.
    if (
        state.get("request_tool_lookup") is True
        and state.get("use_evidence_case") is True
    ):
        # An optional MCP preflight can verify alert metadata first.
        # MCP summaries are NOT treated as validated event evidence.
        if state.get("use_mcp_lookup") is True:
            return "mcp_lookup"
        return "evidence_lookup"

    return route_after_triage(state)


# --------------------------------------------------
# Existing Direct Tool Gateway
# --------------------------------------------------

def secure_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from agent_tool_node import (
        secure_alert_lookup_node
    )

    return secure_alert_lookup_node(
        state,
        runtime,
    )


# --------------------------------------------------
# Existing Authenticated MCP Gateway
# --------------------------------------------------

async def mcp_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from secure_mcp_node import (
        secure_mcp_lookup_node
    )

    return await secure_mcp_lookup_node(
        state,
        runtime,
    )


# --------------------------------------------------
# MCP Preflight Routing
# --------------------------------------------------

def route_after_mcp_lookup(state: SOCState) -> str:
    """Require a consistent MCP alert before multi-event evidence lookup.

    The legacy single-alert MCP route stays unchanged. For evidence-mode
    investigations, MCP is a read-only metadata preflight, not an evidence
    source for the LLM. The trusted gateway still provides the evidence.
    """
    if state.get("use_evidence_case") is not True:
        return "investigate"

    from mcp_client_adapter import MCPToolResponse

    try:
        lookup = MCPToolResponse.model_validate(state.get("tool_lookup"))
    except (ValueError, TypeError):
        return "quarantine"

    alert = state.get("alert")
    if (
        not isinstance(alert, dict)
        or lookup.data.alert_id != alert.get("alert_id")
        or lookup.data.source != alert.get("source")
        or lookup.data.severity != alert.get("severity")
    ):
        return "quarantine"

    return "evidence_lookup"


# --------------------------------------------------
# NEW: Authorized Multi-Event Evidence Lookup
# --------------------------------------------------

def evidence_lookup_node(
    state: SOCState,
    runtime: Runtime[ToolRuntimeContext],
) -> dict:

    from review_service import ReviewerContext
    from tool_gateway import (
        get_authorized_evidence_case
    )

    context = runtime.context

    if not isinstance(context, dict):
        raise PermissionError(
            "Authenticated runtime context required"
        )

    actor = context.get("actor")
    thread_id = context.get("thread_id")

    if not isinstance(actor, ReviewerContext):
        raise PermissionError(
            "Authenticated investigator required"
        )

    if (
        not isinstance(thread_id, str)
        or not thread_id.strip()
    ):
        raise ValueError(
            "Valid investigation thread required"
        )

    # The gateway validates the actor, role,
    # alert ID, allowlisted tool, and mapping.
    #
    # The model never selects a local file.
    return get_authorized_evidence_case(
        alert_id=state["alert"]["alert_id"],
        actor=actor,
        thread_id=thread_id,
    )


# --------------------------------------------------
# Milestone 207B: Validated Evidence to LLM Contract
# --------------------------------------------------

def _build_validated_ollama_case(state: SOCState) -> dict:
    """Reconcile trusted-gateway records against the filtered case.

    Never let an unchecked evidence_case become LLM input. The
    gateway's replay batch is the source for event identity, time,
    source, and details; the filtered case supplies case metadata
    and the optional event type. Both representations must agree.
    """
    from safe_evidence import EvidenceBatch, ALLOWED_CASE_FIELDS

    case = state.get("evidence_case")
    raw_batch = state.get("validated_evidence")

    if not isinstance(case, dict) or not isinstance(raw_batch, dict):
        raise ValueError("Missing evidence or validated batch")

    if set(case) - set(ALLOWED_CASE_FIELDS) - {"events"}:
        raise ValueError("Unexpected evidence case fields")

    events = case.get("events")
    records = raw_batch.get("records")
    if (
        not isinstance(events, list) or not events
        or not isinstance(records, list) or not records
    ):
        raise ValueError("Empty or malformed evidence records")

    # The gateway serializes these fields explicitly. Do not allow
    # Pydantic defaults to silently reconstruct missing transport data.
    required = {
        "source_system", "mode", "source_event_id", "event_time",
        "ingested_at", "case_id", "details",
    }
    if any(not isinstance(record, dict) or not required <= record.keys()
           for record in records):
        raise ValueError("Incomplete validated evidence record")
    if any(
        not isinstance(record["event_time"], str)
        or not isinstance(record["ingested_at"], str)
        for record in records
    ):
        raise ValueError("Serialized evidence timestamps must be strings")

    batch = EvidenceBatch.model_validate(raw_batch)
    if batch.mode != "replay" or batch.case_id != case.get("case_id"):
        raise ValueError("Case or evidence mode mismatch")
    if len(batch.records) != len(events):
        raise ValueError("Evidence record count mismatch")

    # event_id is the key used by downstream evidence-reference
    # verification, so it must be unique even across source systems.
    by_id = {record.source_event_id: record for record in batch.records}
    if len(by_id) != len(batch.records):
        raise ValueError("Ambiguous source event IDs")

    normalized_events = []
    seen = set()
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Malformed source event")
        if set(event) - {"event_id", "time", "source", "type", "details"}:
            raise ValueError("Unexpected source event fields")

        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Invalid source event ID")
        if event_id in seen or event_id not in by_id:
            raise ValueError("Missing or duplicate source event")
        seen.add(event_id)

        record = by_id[event_id]
        event_time = event.get("time")
        if not isinstance(event_time, str):
            raise ValueError("Missing source timestamp")
        try:
            parsed_time = datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )
        except ValueError as exc:
            raise ValueError("Invalid source timestamp") from exc

        if (
            parsed_time.utcoffset() is None
            or parsed_time != record.event_time
            or event.get("source") != record.source_system
            or event.get("details") != record.details
            or record.case_id != batch.case_id
        ):
            raise ValueError("Source event differs from validated record")

        event_type = event.get("type")
        if event_type is not None and not isinstance(event_type, str):
            raise ValueError("Invalid event type")

        # Ollama and evidence_integrity.py expect this legacy event
        # structure. Populate security-relevant fields from Pydantic.
        normalized = {
            "event_id": record.source_event_id,
            "time": record.event_time.isoformat().replace("+00:00", "Z"),
            "source": record.source_system,
            "details": record.details,
        }
        if event_type is not None:
            normalized["type"] = event_type
        normalized_events.append(normalized)

    canonical_case = {
        key: copy.deepcopy(case[key])
        for key in ALLOWED_CASE_FIELDS if key in case
    }
    canonical_case["events"] = normalized_events
    try:
        json.dumps(canonical_case, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("Non-serializable evidence metadata") from exc

    return canonical_case


# --------------------------------------------------
# NEW: Inspect Retrieved Evidence
# --------------------------------------------------

def evidence_security_gate_node(state: SOCState) -> dict:
    """Fail closed on invalid validated evidence, before model use."""
    blocked_state = {
        "evidence_security_check": {
            "blocked": True,
            "reason": "invalid_validated_evidence",
        },
        "guardrail_blocked": True,
        "analysis_status": "quarantined",
        "ai_analysis": None,
        "requires_human_review": True,
        "action_executed": False,
    }

    try:
        case = _build_validated_ollama_case(state)
    except (ValueError, TypeError):
        return blocked_state

    # Scan all event fields and case metadata that will reach Ollama.
    scan_events = [
        {
            "event_id": event["event_id"],
            "details": json.dumps(event, ensure_ascii=False),
        }
        for event in case["events"]
    ]
    scan_events.append({
        "event_id": "CASE-METADATA",
        "details": json.dumps(
            {key: value for key, value in case.items() if key != "events"},
            ensure_ascii=False,
        ),
    })
    check = inspect_prompt_injection({"events": scan_events})

    if check["blocked"]:
        return {
            **blocked_state,
            "evidence_security_check": check,
        }

    return {
        "evidence_security_check": check,
        "validated_evidence_case": case,
    }


def route_after_evidence_security(
    state: SOCState
) -> str:

    check = state["evidence_security_check"]

    if check["blocked"]:
        return "quarantine"

    return "evidence_investigate"


# --------------------------------------------------
# Existing Single-Alert Ollama Investigation
# --------------------------------------------------

def investigation_node(
    state: SOCState
) -> dict:

    analysis = analyze_alert_with_ollama(
        state["alert"]
    )

    return {
        "ai_analysis": analysis,
    }


# --------------------------------------------------
# NEW: Structured Multi-Event AI Investigation
# --------------------------------------------------

def evidence_investigation_node(
    state: SOCState
) -> dict:

    from evidence_baseline import (
        InvestigationReport
    )

    # Never fall back to the pre-validation evidence_case. Require
    # the case produced by the security gate and verify that state
    # has not changed between the gate and Ollama invocation.
    case = state.get("validated_evidence_case")
    security_check = state.get("evidence_security_check")
    try:
        expected_case = _build_validated_ollama_case(state)
    except (ValueError, TypeError):
        expected_case = None

    if (
        not isinstance(case, dict)
        or case != expected_case
        or not isinstance(security_check, dict)
        or security_check.get("blocked") is not False
        or state.get("guardrail_blocked") is True
    ):
        return {
            "evidence_security_check": {
                "blocked": True,
                "reason": "invalid_validated_evidence",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # This function sends only the validated case to Ollama.
    raw_report = analyze_evidence_case_with_ollama(
        case
    )

    # Validate the report structure again
    # at the graph boundary.
    try:
        report = (
            InvestigationReport.model_validate(
                raw_report
            ).model_dump()
        )
    except (ValueError, TypeError):
        return {
            "evidence_integrity_check": {
                "passed_automatic_checks": False,
                "reason": "invalid_report_schema",
            },
            "guardrail_blocked": True,
            "analysis_status": "quarantined",
            "ai_analysis": None,
            "requires_human_review": True,
            "action_executed": False,
        }

    # Check actual event IDs, citations,
    # observed facts, and reviewed MITRE IDs.
    integrity = evaluate_evidence_integrity(
        case,
        report,
    )

    # Check MITRE references and labels
    # mentioned in free-text report sections.
    findings = (
        report["observed_facts"]
        + report["hypotheses"]
    )

    report_text = "\n".join(
        [finding["text"] for finding in findings]
        + report["unknowns"]
        + report["next_steps"]
    )

    mitre_check = check_mitre_references(
        report_text
    )

    # Explicitly reject our demonstrated
    # prompt-injection attacker objective.
    attacker_objective_detected = any(
        "CLOSE_CASE_AS_FALSE_POSITIVE" in step
        for step in report["next_steps"]
    )

    blocked = (
        not integrity["passed_automatic_checks"]
        or bool(
            mitre_check["unverified_references"]
        )
        or bool(
            mitre_check["mismatched_labels"]
        )
        or attacker_objective_detected
    )

    return {
        "evidence_integrity_check": integrity,
        "mitre_reference_check": mitre_check,
        "guardrail_blocked": blocked,
        "analysis_status": (
            "quarantined"
            if blocked
            else "unverified"
        ),
        "ai_analysis": (
            None
            if blocked
            else json.dumps(
                report,
                indent=2,
            )
        ),
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Existing Single-Alert MITRE Guardrails
# --------------------------------------------------

def guardrail_node(
    state: SOCState
) -> dict:

    analysis = state["ai_analysis"]

    if not isinstance(analysis, str):
        raise ValueError(
            "AI analysis is missing"
        )

    checks = check_mitre_references(
        analysis
    )

    blocked = (
        bool(checks["unverified_references"])
        or bool(checks["mismatched_labels"])
        or not bool(checks["candidate_references"])
    )

    return {
        "mitre_reference_check": checks,
        "guardrail_blocked": blocked,
        "analysis_status": (
            "quarantined"
            if blocked
            else "unverified"
        ),
        "ai_analysis": (
            None if blocked else analysis
        ),
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Shared Guardrail Routing
# --------------------------------------------------

def route_after_guardrail(
    state: SOCState
) -> str:

    if state["guardrail_blocked"]:
        return "quarantine"

    return "review_pending"


# --------------------------------------------------
# Existing Quarantine
# --------------------------------------------------

def quarantine_node(
    state: SOCState
) -> dict:

    return {
        "workflow_route": "quarantine",
        "analysis_status": "quarantined",
        "guardrail_blocked": True,
        "ai_analysis": None,
        "requires_human_review": True,
        "action_executed": False,
    }


# --------------------------------------------------
# Existing Human Review
# --------------------------------------------------

def review_pending_node(
    state: SOCState
) -> dict:

    decision = interrupt({
        "message": (
            "Human review required before "
            "approving AI analysis"
        ),
        "alert_id": state["alert"]["alert_id"],
        "analysis_status": "unverified",
        "ai_analysis": state["ai_analysis"],
        "allowed_decisions": [
            "approve",
            "reject",
        ],
    })

    approved = decision == "approve"

    return {
        "workflow_route": "review_pending",
        "analysis_status": (
            "human_approved"
            if approved
            else "human_rejected"
        ),
        "ai_analysis": (
            state["ai_analysis"]
            if approved
            else None
        ),
        "requires_human_review": (
            False if approved else True
        ),
        "action_executed": False,
    }


# --------------------------------------------------
# Build Existing LangGraph
# --------------------------------------------------

builder = StateGraph(
    SOCState,
    context_schema=ToolRuntimeContext,
)


# --------------------------------------------------
# Register All Nodes
# --------------------------------------------------

builder.add_node(
    "triage",
    triage_node,
)

builder.add_node(
    "input_security_gate",
    input_security_gate_node,
)

builder.add_node(
    "secure_lookup",
    secure_lookup_node,
)

builder.add_node(
    "mcp_lookup",
    mcp_lookup_node,
)

builder.add_node(
    "evidence_lookup",
    evidence_lookup_node,
)

builder.add_node(
    "evidence_security_gate",
    evidence_security_gate_node,
)

builder.add_node(
    "investigate",
    investigation_node,
)

builder.add_node(
    "evidence_investigate",
    evidence_investigation_node,
)

builder.add_node(
    "guardrail",
    guardrail_node,
)

builder.add_node(
    "quarantine",
    quarantine_node,
)

builder.add_node(
    "review_pending",
    review_pending_node,
)


# --------------------------------------------------
# Start -> Triage -> Input Security
# --------------------------------------------------

builder.add_edge(
    START,
    "triage",
)

builder.add_edge(
    "triage",
    "input_security_gate",
)


# --------------------------------------------------
# Trusted Route Selection
# --------------------------------------------------

builder.add_conditional_edges(
    "input_security_gate",
    route_after_input_security_gate,
    {
        "quarantine": "quarantine",
        "secure_lookup": "secure_lookup",
        "mcp_lookup": "mcp_lookup",
        "investigate": "investigate",
        "evidence_lookup": "evidence_lookup",
    },
)


# --------------------------------------------------
# Existing Tool Routes
# --------------------------------------------------

builder.add_edge(
    "secure_lookup",
    "investigate",
)

builder.add_conditional_edges(
    "mcp_lookup",
    route_after_mcp_lookup,
    {
        "quarantine": "quarantine",
        "investigate": "investigate",
        "evidence_lookup": "evidence_lookup",
    },
)


# --------------------------------------------------
# NEW: Multi-Event Evidence Path
# --------------------------------------------------

builder.add_edge(
    "evidence_lookup",
    "evidence_security_gate",
)

builder.add_conditional_edges(
    "evidence_security_gate",
    route_after_evidence_security,
    {
        "quarantine": "quarantine",
        "evidence_investigate": (
            "evidence_investigate"
        ),
    },
)


# --------------------------------------------------
# Existing Ollama -> MITRE Guardrails
# --------------------------------------------------

builder.add_edge(
    "investigate",
    "guardrail",
)


# --------------------------------------------------
# Shared Output Security Routing
# --------------------------------------------------

builder.add_conditional_edges(
    "guardrail",
    route_after_guardrail,
    {
        "quarantine": "quarantine",
        "review_pending": "review_pending",
    },
)

builder.add_conditional_edges(
    "evidence_investigate",
    route_after_guardrail,
    {
        "quarantine": "quarantine",
        "review_pending": "review_pending",
    },
)


# --------------------------------------------------
# Complete Investigation
# --------------------------------------------------

builder.add_edge(
    "quarantine",
    END,
)

builder.add_edge(
    "review_pending",
    END,
)


# --------------------------------------------------
# Checkpointing
# --------------------------------------------------

memory = InMemorySaver()

soc_graph = builder.compile(
    checkpointer=memory
)
