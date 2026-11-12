import asyncio
from pathlib import Path
import sys
from unittest.mock import AsyncMock, patch

from mcp import Client, StdioServerParameters
import pytest

from hw2_host import EvidenceSession, discover_model_tools


def launcher(source, workspace, commit):
    program = """
import sys
from pathlib import Path
from hw2_server import serve
serve(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
"""
    return StdioServerParameters(
        command=sys.executable,
        args=["-c", program, str(source), str(workspace), commit],
        cwd=Path(__file__).resolve().parents[1],
        env={"SYSTEM_PYTHON": str(Path(sys.executable).resolve())},
    )


def test_locate_over_stdio(tmp_path):
    source = tmp_path / "input"
    workspace = tmp_path / "target"
    first = "testcode/BenchmarkTest00011.py"
    second = "testcode/BenchmarkTest00012.py"
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").write_text("EXAMPLE = 1\n")
    for path, name in [(first, "handler_one"), (second, "handler_two")]:
        (source / path).write_text(f'MARK = 1\ndef {name}():\n    return "/tmp/synthetic-locate"\n')

    transport = launcher(source, workspace, "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")

    async def check():
        async with Client(transport) as client:
            async def locate(path, line=3):
                return await client.call_tool("locate", {"path": path, "line": line})

            async def expect_refusal(path):
                result = await locate(path)
                assert result.is_error and result.content[0].text.startswith("refused:")

            schemas = {tool.name: tool.input_schema for tool in (await client.list_tools()).tools}
            offered = await discover_model_tools(client)
            descriptions = {tool["name"]: tool["description"] for tool in offered}
            assert "at most 200" in descriptions["read_file"] and "both endpoints" in descriptions["read_file"]
            assert {tool["name"]: tool["parameters"] for tool in offered} == {
                name: schemas[name] for name in ("locate", "read_file", "rescan")
            }
            assert all(tool["type"] == "function" and tool["strict"] for tool in offered)
            for name in ("set_alert", "locate", "read_file", "rescan"):
                assert schemas[name]["additionalProperties"] is False
            await expect_refusal(first)
            assert not (await client.call_tool("set_alert", {"alert_id": "alert-000001"})).is_error
            invalid = await client.call_tool("locate", {"path": first, "line": 3, "extra": 1})
            assert invalid.is_error
            assert (await locate(first)).structured_content == {
                "module": "BenchmarkTest00011", "name": "handler_one",
                "signature": "testcode.BenchmarkTest00011.handler_one",
            }
            assert (await locate(first, 1)).structured_content == {
                "module": "BenchmarkTest00011", "name": None, "signature": None,
            }
            for path in [second, "app.py", ".git/HEAD", "expectedresults-0.1.csv"]:
                await expect_refusal(path)
            for line in [True, 0, "3", 99]:
                assert (await locate(first, line)).is_error

            assert not (await client.call_tool("set_alert", {"alert_id": "BenchmarkTest00012"})).is_error
            assert (await locate(second)).structured_content["name"] == "handler_two"
            await expect_refusal(first)
            staged = workspace / second
            staged.write_text(staged.read_text().replace("handler_two", "handler_new"))
            assert (await locate(second)).structured_content["name"] == "handler_new"
            staged.unlink()
            await expect_refusal(second)
            assert not (await client.call_tool("set_alert", {"alert_id": "alert-000001"})).is_error
            assert not (await locate(first)).is_error
            invalid = await client.call_tool("set_alert", {"alert_id": "alert-000001", "extra": 1})
            assert invalid.is_error
            await expect_refusal(first)
            assert (await client.call_tool("set_alert", {"alert_id": "unknown"})).is_error
            await expect_refusal(first)

    asyncio.run(check())


def test_read_file_returns_complete_lines_only_for_the_open_case(tmp_path):
    source, workspace = tmp_path / "input", tmp_path / "target"
    first = "testcode/BenchmarkTest00011.py"
    second = "testcode/BenchmarkTest00012.py"
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").write_text("")
    for path in (first, second):
        (source / path).write_bytes(b'# coding: latin-1\r\ndef handler():\r\n    return "/tmp/caf\xe9"')

    async def check():
        async with Client(launcher(source, workspace, "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")) as client:
            async def read(path, start=2, end=4):
                return await client.call_tool("read_file", {"path": path, "start_line": start, "end_line": end})

            assert (await read(first)).is_error
            assert not (await client.call_tool("set_alert", {"alert_id": "BenchmarkTest00011"})).is_error
            assert (await read(first)).structured_content == {
                "lines": [{"path": first, "line": 2, "text": "def handler():\r\n"},
                          {"path": first, "line": 3, "text": '    return "/tmp/café"'}],
                "truncated": False,
            }
            for path in (second, "expectedresults-0.1.csv", "testcode/../app.py"):
                denied = await read(path)
                assert denied.is_error and denied.content[0].text.startswith("refused:")
            for start, end in [(True, 1), (0, 1), (2, 1), (1, 201)]:
                assert (await read(first, start, end)).is_error
            assert (await read(first, 4, 4)).structured_content == {"lines": [], "truncated": False}
            session = EvidenceSession(client)
            assert not (await session.set_alert("BenchmarkTest00012")).is_error
            assert (await read(first)).is_error
            (workspace / second).write_text("x = 1\n#" + "é" * 8192 + "\ny = 2\n", encoding="utf-8")
            result = await session.read_file(second, 1, 3)
            assert result.structured_content == {
                "lines": [{"path": second, "line": 1, "text": "x = 1\n"}], "truncated": True,
            }
            assert session.evidence([{"path": second, "start_line": 1, "end_line": 1}])
            with pytest.raises(ValueError, match="fully observed"):
                session.evidence([{"path": second, "start_line": 2, "end_line": 2}])
            assert (await read(second, 3, 3)).structured_content["lines"][0]["text"] == "y = 2\n"

    asyncio.run(check())


def test_host_citations_follow_reads_and_alert_selection(tmp_path):
    source = tmp_path / "input"
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").write_text("")
    first = "testcode/BenchmarkTest00011.py"
    second = "testcode/BenchmarkTest00012.py"
    for path in (first, second):
        (source / path).write_text("def handler():\n    example = '/tmp/sample'\n    return example\n")
    transport = launcher(source, tmp_path / "work", "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")

    async def check():
        async with Client(transport) as client:
            session = EvidenceSession(client)

            def cite(path, start, end):
                return session.evidence([{"path": path, "start_line": start, "end_line": end}])

            offered = await discover_model_tools(client)
            assert not (await session.set_alert("BenchmarkTest00011")).is_error
            args = {"path": first, "start_line": 2, "end_line": 2}
            with patch.object(client, "call_tool", new_callable=AsyncMock) as transport_call:
                for name, invalid in [("set_alert", {"alert_id": "BenchmarkTest00012"}),
                                      ("propose_edit", {"path": first, "old": "sample", "new": "other"}),
                                      ("missing", {}), ("read_file", {**args, "extra": 0}),
                                      ("read_file", {**args, "start_line": 2.0})]:
                    denied = await session.dispatch(name, invalid, offered)
                    assert not denied["ok"] and denied["refused_by"] == "dispatcher"
                transport_call.assert_not_awaited()
            assert not (await session.read_file(first, 1, 1)).is_error
            assert not (await session.read_file(first, 3, 5)).is_error
            assert session.observed_line_count == 2
            with pytest.raises(ValueError):
                cite(first, 1, 3)
            denied = await session.dispatch("read_file", {**args, "path": second}, offered)
            assert not denied["ok"] and denied["refused_by"] == "server"
            assert session.observed_line_count == 2
            with pytest.raises(ValueError):
                cite(second, 1, 1)
            result = await session.dispatch("read_file", args, offered)
            assert result["ok"] and result["result"]["lines"][0]["line"] == 2
            assert session.observed_line_count == 3
            assert (await session.dispatch("read_file", args, offered))["ok"]
            assert session.observed_line_count == 3
            assert cite(first, 1, 3) == [{"path": first, "start_line": 1, "end_line": 3}]
            for path, start, end in [(first, 4, 4), (first, True, 1), (first, 2, 1),
                                     (first, 1, 10**30), ("./" + first, 1, 1)]:
                with pytest.raises(ValueError):
                    cite(path, start, end)

            for selector in ("BenchmarkTest00011", "BenchmarkTest00012"):
                assert not (await session.set_alert(selector)).is_error
                assert session.observed_line_count == 0
                with pytest.raises(ValueError):
                    cite(first, 1, 3)
                path = f"testcode/{selector}.py"
                assert not (await session.read_file(path, 1, 3)).is_error
                assert cite(path, 1, 3)
            assert (await session.set_alert("unknown")).is_error
            assert session.observed_line_count == 0
            with pytest.raises(ValueError):
                cite(second, 1, 3)
            with pytest.raises(ValueError, match="select an alert"):
                await session.read_file(second, 1, 1)

    asyncio.run(check())


def test_held_out_locate_reads_only_granted_staged_source(tmp_path):
    source, workspace = tmp_path / "input", tmp_path / "target"
    (source / "radicale").mkdir(parents=True)
    (source / "radicale/main.py").write_text('EXAMPLE = "/tmp/synthetic-locate"\n')
    helper = "radicale/helper.py"
    (source / helper).write_text("def helper(value):\n    return value\n")
    transport = launcher(source, workspace, "eff8027f3dc4910be1659ee71f4b4a454ade5a8c")

    async def check():
        async with Client(transport) as client:
            session = EvidenceSession(client)
            selected = await session.set_alert("alert-000001")
            assert selected.structured_content == {"result": "radicale/main.py"}
            result = await client.call_tool("locate", {"path": helper, "line": 2})
            assert result.structured_content["signature"] == "radicale.helper.helper"
            assert (await client.call_tool("rescan", {"path": helper})).is_error
            span = [{"path": helper, "start_line": 1, "end_line": 2}]
            with pytest.raises(ValueError, match="fully observed"):
                session.evidence(span)
            assert not (await session.read_file(helper, 1, 2)).is_error
            assert session.evidence(span) == span

            extra = workspace / "outside.py"
            extra.write_text("EXAMPLE = 1\n")
            (workspace / "radicale/link.py").symlink_to(extra)
            (workspace / "radicale/hard.py").hardlink_to(extra)
            for path in ["outside.py", "radicale/../outside.py", "radicale/link.py", "radicale/hard.py"]:
                refused = await client.call_tool("locate", {"path": path, "line": 1})
                assert refused.is_error and refused.content[0].text.startswith("refused:")

    asyncio.run(check())
