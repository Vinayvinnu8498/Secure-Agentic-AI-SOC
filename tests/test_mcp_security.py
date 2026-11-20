
import asyncio

from mcp.client import Client

from mcp_server import mcp


# TEST 1: Verify approved MCP tool discovery.
def test_mcp_tool_discovery():

    async def run_test():
        async with Client(mcp) as client:
            result = await client.list_tools()

            tool_names = [
                tool.name
                for tool in result.tools
            ]

            # Only our approved interface is registered.
            assert tool_names == [
                "lookup_simulated_alert"
            ]

            tool = result.tools[0]

            # Only alert_id is accepted as a tool input.
            assert set(
                tool.input_schema["properties"]
            ) == {"alert_id"}

            # Identity and roles must not be
            # supplied as model-generated arguments.
            assert "role" not in (
                tool.input_schema["properties"]
            )
            assert "actor" not in (
                tool.input_schema["properties"]
            )

    asyncio.run(run_test())


# TEST 2: Unauthenticated execution is rejected.
def test_mcp_unauthenticated_execution_blocked():

    async def run_test():
        async with Client(mcp) as client:

            result = await client.call_tool(
                "lookup_simulated_alert",
                {
                    "alert_id": "SOC-001"
                }
            )

            # MCP represents tool execution failures
            # as error results.
            assert result.is_error is True

            # No successful structured alert data.
            assert result.structured_content is None

            # Synthetic alert information must
            # not be returned on denial.
            output = str(result.content)

            assert (
                "Multiple failed login attempts"
                not in output
            )

    asyncio.run(run_test())
