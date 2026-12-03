import json
from datetime import datetime
from typing import Literal

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import (
    streamable_http_client,
)
from pydantic import BaseModel, ConfigDict, Field

from safe_evidence import EvidenceBatch
from tool_gateway import EVIDENCE_CATEGORY_EVENT_TYPES


# --------------------------------------------------
# Approved MCP Endpoint and Tools
# --------------------------------------------------

# The model cannot control the endpoint or tool names.
MCP_URL = "http://127.0.0.1:8766/mcp"

APPROVED_TOOL = "lookup_simulated_alert"
APPROVED_CATEGORY_TOOL = "lookup_evidence_category"


# --------------------------------------------------
# Existing Alert Lookup Contracts
# --------------------------------------------------

class MCPAlertRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    alert_id: str = Field(
        pattern=r"^SOC-\d{3,6}$",
        max_length=10,
    )


class SyntheticAlertData(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    alert_id: str

    source: Literal[
        "identity-sim",
        "sentinel-sim",
        "endpoint-sim",
    ]

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical",
    ]

    summary: str


class MCPToolResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    tool: Literal["lookup_simulated_alert"]
    status: Literal["success"]
    data: SyntheticAlertData
    action_executed: Literal[False]


# --------------------------------------------------
# P2: Evidence Category Contracts
# --------------------------------------------------

class MCPEvidenceCategoryRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    alert_id: Literal["SOC-001"]

    category: Literal[
        "authentication",
        "device",
        "file",
    ]


class MCPEvidenceEvent(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    event_id: str = Field(
        pattern=r"^EV-[0-9]+$",
        max_length=15,
    )

    time: str
    source: str
    type: str

    details: str = Field(
        min_length=1,
    )


class MCPEvidenceCase(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    case_id: Literal["CASE-001"]

    account: str
    scenario: str
    known_gaps: list[str]

    events: list[MCPEvidenceEvent] = Field(
        min_length=1,
        max_length=10,
    )


class MCPEvidenceCategoryData(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    tool_lookup: MCPToolResponse
    evidence_case: MCPEvidenceCase
    validated_evidence: dict
    qualified_evidence: dict | None = None


class MCPEvidenceCategoryResponse(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    tool: Literal["lookup_evidence_category"]
    status: Literal["success"]

    alert_id: Literal["SOC-001"]

    category: Literal[
        "authentication",
        "device",
        "file",
    ]

    data: MCPEvidenceCategoryData

    action_executed: Literal[False]


# --------------------------------------------------
# Existing Authenticated MCP Alert Lookup
# --------------------------------------------------

async def lookup_alert_via_mcp(
    alert_id: str,
    *,
    mcp_token: str,
    transport=None,
) -> dict:

    request = MCPAlertRequest.model_validate(
        {"alert_id": alert_id}
    )

    # Credentials must originate from trusted code.
    if (
        not isinstance(mcp_token, str)
        or not mcp_token.strip()
    ):
        raise PermissionError(
            "Trusted MCP credential required"
        )

    client_options = {
        "base_url": "http://127.0.0.1:8766",
        "headers": {
            "Authorization": f"Bearer {mcp_token}"
        },
        "timeout": 30.0,
    }

    if transport is not None:
        client_options["transport"] = transport

    async with httpx2.AsyncClient(
        **client_options
    ) as http_client:

        async with Client(
            streamable_http_client(
                MCP_URL,
                http_client=http_client,
            )
        ) as client:

            result = await client.call_tool(
                APPROVED_TOOL,
                {"alert_id": request.alert_id},
            )

    if result.is_error:
        raise PermissionError(
            "MCP tool request was rejected"
        )

    if not result.content:
        raise ValueError(
            "MCP returned an empty tool response"
        )

    response_text = getattr(
        result.content[0],
        "text",
        None,
    )

    if not isinstance(response_text, str):
        raise ValueError(
            "Invalid MCP response format"
        )

    decoded = json.loads(response_text)

    response = MCPToolResponse.model_validate(
        decoded
    )

    if response.data.alert_id != request.alert_id:
        raise ValueError(
            "MCP response alert ID mismatch"
        )

    return response.model_dump()


# --------------------------------------------------
# P2: Evidence Category Response Validation
# --------------------------------------------------

def validate_category_response(
    decoded: dict,
    request: MCPEvidenceCategoryRequest,
) -> dict:
    """Validate the MCP response before graph consumption."""

    if not isinstance(decoded, dict):
        raise ValueError(
            "Invalid MCP evidence response"
        )

    # Require an explicit Boolean False.
    if decoded.get("action_executed") is not False:
        raise ValueError(
            "Unexpected MCP action execution status"
        )

    response = MCPEvidenceCategoryResponse.model_validate(
        decoded
    )

    # Bind the response to the original request.
    if (
        response.alert_id != request.alert_id
        or response.category != request.category
    ):
        raise ValueError(
            "MCP evidence request identity mismatch"
        )

    data = response.data
    lookup = data.tool_lookup
    case = data.evidence_case

    if lookup.data.alert_id != request.alert_id:
        raise ValueError(
            "Underlying alert lookup identity mismatch"
        )

    if (
        decoded["data"]["tool_lookup"]
        .get("action_executed") is not False
    ):
        raise ValueError(
            "Unexpected underlying action status"
        )

    # Reuse the existing unified evidence contract.
    raw_batch = data.validated_evidence

    if raw_batch.get("contract_version") != "2.0":
        raise ValueError("Unsupported MCP evidence contract version")

    required = {
        "source_system", "source_event_id", "event_type", "event_time",
        "ingested_at", "case_id", "mode", "details",
    }
    records = raw_batch.get("records")
    if not isinstance(records, list) or any(
        not isinstance(record, dict)
        or not required <= record.keys()
        or not isinstance(record["event_time"], str)
        or not isinstance(record["ingested_at"], str)
        for record in records
    ):
        raise ValueError("Incomplete MCP evidence records")

    batch = EvidenceBatch.model_validate(
        raw_batch
    )

    if (
        batch.case_id != case.case_id
        or batch.mode != "replay"
    ):
        raise ValueError(
            "MCP evidence case or mode mismatch"
        )

    allowed_types = EVIDENCE_CATEGORY_EVENT_TYPES[
        request.category
    ]

    # Reject unrelated categories and duplicate IDs.
    event_ids = [
        event.event_id
        for event in case.events
    ]

    if len(event_ids) != len(set(event_ids)):
        raise ValueError(
            "Duplicate MCP evidence event IDs"
        )

    records_by_id = {
        record.source_event_id: record
        for record in batch.records
    }

    if (
        len(records_by_id) != len(batch.records)
        or len(batch.records) != len(case.events)
        or set(records_by_id) != set(event_ids)
    ):
        raise ValueError(
            "MCP evidence record identity mismatch"
        )

    # Reconcile every returned event against its
    # corresponding validated evidence record.
    for event in case.events:

        record = records_by_id[
            event.event_id
        ]

        if event.type != record.event_type:
            raise ValueError("MCP event classification mismatch")

        if record.event_type not in allowed_types:
            raise ValueError(
                "Evidence outside requested category"
            )

        event_time = datetime.fromisoformat(
            event.time.replace("Z", "+00:00")
        )

        if event_time.utcoffset() is None:
            raise ValueError(
                "Evidence timestamp requires timezone"
            )

        if (
            event.source != record.source_system
            or event.details != record.details
            or event_time != record.event_time
            or record.case_id != case.case_id
            or record.mode != "replay"
        ):
            raise ValueError(
                "MCP event differs from validated record"
            )

    qualified_view = {}
    if "qualified_evidence" in decoded["data"]:
        from evidence_projection import validate_projection
        qualified_view["qualified_evidence"] = validate_projection(
            batch, data.qualified_evidence).model_dump(mode="json")

    # Preserve the existing LangGraph evidence contract.
    # Prompt-injection and final integrity gates remain
    # mandatory before evidence reaches the model.
    return {
        **qualified_view,
        "tool_lookup": lookup.model_dump(),
        "evidence_case": case.model_dump(),
        "validated_evidence": batch.model_dump(
            mode="json"
        ),
    }


# --------------------------------------------------
# P2: Authenticated MCP Category Retrieval
# --------------------------------------------------

async def lookup_evidence_category_via_mcp(
    alert_id: str,
    *,
    category: str,
    mcp_token: str,
    transport=None,
) -> dict:

    request = MCPEvidenceCategoryRequest.model_validate(
        {
            "alert_id": alert_id,
            "category": category,
        }
    )

    # Identity and credentials are never model inputs.
    if (
        not isinstance(mcp_token, str)
        or not mcp_token.strip()
    ):
        raise PermissionError(
            "Trusted MCP credential required"
        )

    client_options = {
        "base_url": "http://127.0.0.1:8766",
        "headers": {
            "Authorization": f"Bearer {mcp_token}"
        },
        "timeout": 30.0,
    }

    # Support real in-memory HTTP integration tests.
    if transport is not None:
        client_options["transport"] = transport

    async with httpx2.AsyncClient(
        **client_options
    ) as http_client:

        async with Client(
            streamable_http_client(
                MCP_URL,
                http_client=http_client,
            )
        ) as client:

            result = await client.call_tool(
                APPROVED_CATEGORY_TOOL,
                request.model_dump(),
            )

    # A failed MCP request must never fall back
    # to unrestricted or direct evidence retrieval.
    if result.is_error:
        raise PermissionError(
            "MCP evidence request was rejected"
        )

    if not result.content or len(result.content) != 1:
        raise ValueError(
            "Invalid MCP evidence response content"
        )

    response_text = getattr(
        result.content[0],
        "text",
        None,
    )

    if not isinstance(response_text, str):
        raise ValueError(
            "Invalid MCP evidence response format"
        )

    decoded = json.loads(response_text)

    validated = validate_category_response(decoded, request)
    if "qualified_evidence" not in validated:
        raise ValueError("Qualified MCP evidence required")
    return validated