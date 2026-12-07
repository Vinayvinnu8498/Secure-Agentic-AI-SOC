
import json
from datetime import datetime
from typing import TypedDict, Literal
from uuid import UUID

import httpx2

from langgraph.runtime import Runtime
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

from review_service import ReviewerContext
from secure_mcp_node import require_mcp_actor
from mcp_credentials import issue_internal_mcp_token
from microsoft_connector_config import MicrosoftConnectorConfig, WORKSPACE_CAPABILITIES
from process_instance_identity import NATIVE_PROCESS_LINK_CAPABILITIES, microsoft_adapter_id
from safe_evidence import QualifiedEvidenceBatch


MicrosoftCapability = Literal[
    "entra_signins",
    "sentinel_signins",
    "sentinel_role_changes",
    "defender_alerts",
    "entra_role_changes",
    "defender_email_events",
    "defender_process_events",
    "defender_file_events",
    "defender_network_events",
]


class MicrosoftAcquisitionContext(TypedDict):
    actor: ReviewerContext
    thread_id: str
    capability: MicrosoftCapability
    start: datetime
    end: datetime
    limit: int


SOURCE_CONTRACTS = {
    "entra_signins": (
        "entra", "Microsoft Entra ID", "identity_signin"
    ),
    "sentinel_signins": (
        "sentinel", "Microsoft Sentinel", "identity_signin"
    ),
    "sentinel_role_changes": (
        "sentinel_audit", "Microsoft Sentinel", "directory_role_membership"
    ),
    "defender_alerts": (
        "defender", "Microsoft Defender XDR", "security_alert"
    ),
    "defender_network_events": (
        "defender_network", "Microsoft Defender XDR", "endpoint_network_connection"
    ),
    "defender_file_events": (
        "defender_file", "Microsoft Defender XDR", "endpoint_file_activity"
    ),
    "defender_process_events": (
        "defender_process", "Microsoft Defender XDR", "endpoint_process_creation"
    ),
    "defender_email_events": (
        "defender_email", "Microsoft Defender XDR", "email_processing"
    ),
    "entra_role_changes": (
        "entra_audit", "Microsoft Entra ID", "directory_role_membership"
    ),
}


def validate_microsoft_response(
    payload, *, context, config
):
    expected_fields = {
        "capability",
        "qualified_evidence",
        "record_count",
        "truncated",
        "action_executed",
    }

    if (
        not isinstance(payload, dict)
        or set(payload) != expected_fields
        or payload["action_executed"] is not False
        or payload["capability"] != context["capability"]
        or type(payload["truncated"]) is not bool
        or type(payload["record_count"]) is not int
        or not 0 <= payload["record_count"] <= context["limit"]
    ):
        raise ValueError("Invalid Microsoft response contract")

    raw_batch = payload["qualified_evidence"]

    if raw_batch is None:
        if payload["record_count"] != 0:
            raise ValueError("Missing qualified evidence")

        return payload

    batch = QualifiedEvidenceBatch.model_validate(raw_batch)

    if (
        batch.mode != "live"
        or batch.case_id != context["thread_id"]
        or len(batch.records) != payload["record_count"]
    ):
        raise ValueError("Microsoft evidence identity mismatch")

    capability = context["capability"]
    native = config.native_process_links and capability in NATIVE_PROCESS_LINK_CAPABILITIES
    namespace, source, event_type = SOURCE_CONTRACTS[capability]

    tenant = UUID(config.tenant_id).hex
    namespace = f"ms.{namespace}.{tenant}"

    if capability in WORKSPACE_CAPABILITIES:
        namespace += "." + UUID(config.workspace_id).hex

    from microsoft_entities import require_private_live_source_id, validate_entity_details

    for record in batch.records:

        validate_entity_details(
            record.details,
            capability,
            native_process_links=native,
        )

        if capability == "defender_network_events":
            from network_evidence import validate_network_record
            validate_network_record(record)

        if capability == "defender_file_events":
            from file_evidence import validate_file_record
            validate_file_record(record)

        if capability == "defender_process_events":
            from process_evidence import validate_process_record
            validate_process_record(record)

        if capability == "defender_email_events":
            from email_evidence import validate_email_record
            validate_email_record(record)
        if capability in {"entra_role_changes", "sentinel_role_changes"}:
            from privilege_evidence import validate_role_record
            validate_role_record(record)

        provenance = record.provenance

        if (
            record.source_system != source
            or record.event_type != event_type
            or provenance.source_namespace != namespace
            or provenance.adapter_id != microsoft_adapter_id(capability, native_process_links=native)
            or provenance.acquisition_kind != "live_query"
            or not context["start"] <= record.event_time < context["end"]
        ):
            raise ValueError("Evidence source or query scope mismatch")

        require_private_live_source_id(record.source_event_id, capability)

    from llm_client import _protect_alert_data
    from prompt_injection_gate import inspect_prompt_injection

    normalized = batch.model_dump(mode="json")

    if _protect_alert_data(normalized) != normalized:
        raise PermissionError("Sensitive evidence rejected")

    check = inspect_prompt_injection({
        "events": [
            {
                "event_id": record.evidence_id,
                "details": json.dumps(
                    record.model_dump(mode="json"),
                    ensure_ascii=False,
                    allow_nan=False,
                ),
            }
            for record in batch.records
        ]
    })

    if check["blocked"]:
        raise PermissionError("Unsafe Microsoft evidence rejected")

    return {
        **payload,
        "qualified_evidence": normalized,
    }


async def retrieve_microsoft_via_mcp(
    context, *, config, mcp_token, transport=None
):
    options = {
        "base_url": "http://127.0.0.1:8766",
        "headers": {
            "Authorization": f"Bearer {mcp_token}"
        },
        "timeout": 30.0,
    }

    if transport is not None:
        options["transport"] = transport

    arguments = {
        "thread_id": context["thread_id"],
        "capability": context["capability"],
        "start": context["start"].isoformat(),
        "end": context["end"].isoformat(),
        "limit": context["limit"],
    }

    async with httpx2.AsyncClient(**options) as http_client:
        async with Client(
            streamable_http_client(
                "http://127.0.0.1:8766/mcp",
                http_client=http_client,
            )
        ) as client:

            result = await client.call_tool(
                "lookup_microsoft_evidence",
                arguments,
            )

    if result.is_error or len(result.content) != 1:
        raise PermissionError("Microsoft MCP retrieval rejected")

    response_text = getattr(result.content[0], "text", None)

    if (
        not isinstance(response_text, str)
        or len(response_text) > 2000000
    ):
        raise ValueError("Invalid Microsoft MCP response")

    payload = json.loads(response_text)

    return validate_microsoft_response(
        payload,
        context=context,
        config=config,
    )


async def secure_microsoft_acquisition_node(
    state: dict,
    runtime: Runtime[MicrosoftAcquisitionContext],
) -> dict:

    try:
        actor = require_mcp_actor(runtime)
        context = runtime.context

        identifier = UUID(context["thread_id"])

        if (
            identifier.version != 4
            or str(identifier) != context["thread_id"]
        ):
            raise PermissionError("Invalid investigation identity")

        config = MicrosoftConnectorConfig.from_environment()

        if (
            config is None
            or context["capability"] not in config.capabilities
        ):
            raise PermissionError("Microsoft capability unavailable")

        start = context["start"]
        end = context["end"]
        limit = context["limit"]

        if (
            start.utcoffset() is None
            or end.utcoffset() is None
            or start >= end
            or (end - start).total_seconds() > 86400
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("Invalid authorized query window")

        token = issue_internal_mcp_token(actor)

        result = await retrieve_microsoft_via_mcp(
            context,
            config=config,
            mcp_token=token,
        )

        return {
            "qualified_evidence": result["qualified_evidence"],
            "acquisition_status": (
                "partial" if result["truncated"]
                else "empty" if result["record_count"] == 0
                else "retrieved"
            ),
            "acquisition_record_count": result["record_count"],
            "acquisition_truncated": result["truncated"],
            "action_executed": False,
        }

    except Exception:
        # Never release rejected evidence or provider error content.
        # No direct retrieval fallback is permitted.
        return {
            "qualified_evidence": None,
            "acquisition_status": "rejected",
            "acquisition_record_count": 0,
            "acquisition_truncated": False,
            "action_executed": False,
        }
