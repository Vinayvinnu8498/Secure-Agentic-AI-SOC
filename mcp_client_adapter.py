
import json
from typing import Literal

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import (
    streamable_http_client,
)
from pydantic import BaseModel, ConfigDict, Field


# Fixed local MCP endpoint.
# AI-generated content must never control this URL.
MCP_URL = "http://127.0.0.1:8766/mcp"

APPROVED_TOOL = "lookup_simulated_alert"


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


async def lookup_alert_via_mcp(
    alert_id: str,
    *,
    mcp_token: str,
    transport=None,
) -> dict:

    # Validate input before sending it to MCP.
    request = MCPAlertRequest.model_validate(
        {"alert_id": alert_id}
    )

    # The credential must come from a trusted
    # application component, never the LLM.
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

    # Allows in-memory HTTP transport during tests.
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

            # Tool name is fixed by application code.
            result = await client.call_tool(
                APPROVED_TOOL,
                {"alert_id": request.alert_id},
            )

    # Never silently accept MCP tool errors.
    if result.is_error:
        raise PermissionError(
            "MCP tool request was rejected"
        )

    # Require an actual textual JSON tool result.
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

    # Validate the result before returning it
    # to the agent workflow.
    decoded = json.loads(response_text)

    response = MCPToolResponse.model_validate(
        decoded
    )

    if response.data.alert_id != request.alert_id:
        raise ValueError(
            "MCP response alert ID mismatch"
        )

    return response.model_dump()
