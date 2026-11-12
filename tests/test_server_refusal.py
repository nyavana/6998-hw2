import asyncio
from pathlib import Path
import sys

from mcp import Client, StdioServerParameters

from hw2_host import EvidenceSession, discover_model_tools


def test_selection_and_access_refusal_over_stdio():
    # Register a synthetic tool in a separate process to exercise the SDK's wire format.
    program = """
import errno
from hw2_server import AccessRefused, AnalysisServer

scans = 0
def discover():
    global scans
    scans += 1
    return [
        {"alert_id": "alert-000001", "path": "testcode/BenchmarkTest00011.py", "test_id": "B108", "line": 2},
        {"alert_id": "alert-000002", "path": "testcode/BenchmarkTest00012.py", "test_id": "B108", "line": 4},
        {"alert_id": "alert-000003", "path": "testcode/BenchmarkTest00011.py", "test_id": "B108", "line": 9},
    ]

server = AnalysisServer(discover=discover)

@server.tool()
def propose_edit(path: str, old: str, new: str) -> str:
    raise AssertionError("the discovery test only lists this tool")

@server.tool()
def scan_count() -> int:
    return scans

@server.tool()
def checked_value(value: int) -> int:
    if value in (30, 31):
        raise PermissionError(errno.EACCES if value == 30 else errno.EPERM, "synthetic OS denial")
    if value < 0:
        raise AccessRefused("negative value")
    return 4 // value

@server.tool()
def selected() -> str:
    return server.active_path or ""

@server.tool()
def selected_lines() -> list[int]:
    return [row["line"] for row in server.selected_findings]

server.run()
"""
    transport = StdioServerParameters(
        command=sys.executable,
        args=["-c", program],
        cwd=Path(__file__).resolve().parents[1],
    )

    async def check():
        async with Client(transport) as client:
            assert "set_alert" in {tool.name for tool in (await client.list_tools()).tools}
            classification = {tool["name"] for tool in await discover_model_tools(client)}
            remediation = {tool["name"] for tool in await discover_model_tools(client, remediation=True)}
            assert "propose_edit" not in classification
            assert remediation == classification | {"propose_edit"}
            assert "set_alert" not in remediation
            assert (await client.call_tool("set_alert", {})).is_error
            assert (await client.call_tool("scan_count", {})).structured_content == {"result": 0}
            for alert_id, expected_path in [
                ("alert-000001", "testcode/BenchmarkTest00011.py"),
                ("alert-000002", "testcode/BenchmarkTest00012.py"),
                ("BenchmarkTest00011", "testcode/BenchmarkTest00011.py"),
                ("BenchmarkTest00012", "testcode/BenchmarkTest00012.py"),
            ]:
                selection = await client.call_tool("set_alert", {"alert_id": alert_id})
                assert not selection.is_error
                assert selection.structured_content == {"result": expected_path}
                assert (await client.call_tool("selected", {})).structured_content == selection.structured_content
            for selector, lines in [("alert-000003", [9]), ("alert-000001", [2]), ("BenchmarkTest00011", [2, 9])]:
                assert not (await client.call_tool("set_alert", {"alert_id": selector})).is_error
                assert (await client.call_tool("selected_lines", {})).structured_content == {"result": lines}
            rejected = await client.call_tool("set_alert", {"alert_id": "unlisted"})
            assert rejected.is_error
            assert rejected.content[0].text == "refused: unknown alert identifier"
            assert (await client.call_tool("selected", {})).structured_content == {"result": ""}
            await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            assert (await client.call_tool("set_alert", {})).is_error
            assert (await client.call_tool("selected", {})).structured_content == {"result": ""}
            assert (await client.call_tool("selected_lines", {})).structured_content == {"result": []}
            refused = await client.call_tool("checked_value", {"value": -1})
            assert refused.is_error
            assert refused.content[0].text == "refused: negative value"
            session = EvidenceSession(client)
            await session.set_alert("alert-000001")
            offered = await discover_model_tools(client)
            for value in (30, 31):
                result = await session.dispatch("checked_value", {"value": value}, offered)
                assert result == {"ok": False, "error": "refused: kernel: permission denied", "refused_by": "kernel"}
            valid = await client.call_tool("checked_value", {"value": 2})
            assert not valid.is_error
            assert valid.structured_content == {"result": 2}
            invalid = await client.call_tool("checked_value", {"value": "abc"})
            assert invalid.is_error
            assert not invalid.content[0].text.startswith("refused:")
            crashed = await client.call_tool("checked_value", {"value": 0})
            assert crashed.is_error
            assert crashed.content[0].text == "Error executing tool checked_value"
            assert (await client.call_tool("scan_count", {})).structured_content == {"result": 1}

    asyncio.run(check())
