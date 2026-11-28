import asyncio

from mcp.client import Client

from mcp_server import mcp


# Verify that only approved MCP tools are registered.
def test_mcp_tool_discovery():

    async def run_test():
        async with Client(mcp) as client:
            result = await client.list_tools()

            tools = {
                tool.name: tool
                for tool in result.tools
            }

            # Reject missing or unexpected tools.
            assert len(result.tools) == 2

            assert set(tools) == {
                "lookup_simulated_alert",
                "lookup_evidence_category",
            }

            # Validate each tool's exposed input schema.
            expected_inputs = {
                "lookup_simulated_alert": {
                    "alert_id",
                },
                "lookup_evidence_category": {
                    "alert_id",
                    "category",
                },
            }

            for tool_name, allowed_inputs in expected_inputs.items():
                properties = tools[
                    tool_name
                ].input_schema["properties"]

                assert set(properties) == allowed_inputs

                # Identity and permissions must never
                # come from model-generated arguments.
                assert "role" not in properties
                assert "actor" not in properties
                assert "user_id" not in properties
                assert "mcp_token" not in properties

    asyncio.run(run_test())


# Unauthenticated alert lookup must be rejected.
def test_mcp_unauthenticated_execution_blocked():

    async def run_test():
        async with Client(mcp) as client:

            result = await client.call_tool(
                "lookup_simulated_alert",
                {
                    "alert_id": "SOC-001",
                },
            )

            assert result.is_error is True
            assert result.structured_content is None

            output = str(result.content)

            assert (
                "Multiple failed login attempts"
                not in output
            )

    asyncio.run(run_test())


# Unauthenticated category retrieval must be rejected.
def test_mcp_unauthenticated_category_blocked():

    async def run_test():
        async with Client(mcp) as client:

            result = await client.call_tool(
                "lookup_evidence_category",
                {
                    "alert_id": "SOC-001",
                    "category": "authentication",
                },
            )

            assert result.is_error is True
            assert result.structured_content is None

            output = str(result.content)

            assert "EV-001" not in output
            assert "EV-002" not in output
            assert "EV-003" not in output
            assert "12 failed logins" not in output

    asyncio.run(run_test())