"""Compare the HW1 and HW2 read paths using one temporary arithmetic fixture."""

import argparse
import asyncio
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from mcp import Client, StdioServerParameters


HW2 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HW2))
from hw2_host import EvidenceSession, discover_model_tools


# Seed the alert selector so that the fixture needs no real scanner finding.
SERVER = """
import sys
from pathlib import Path
from hw2_server import AnalysisServer

server = AnalysisServer([{"alert_id": "fixture", "path": "arithmetic.py"}],
                        workspace=Path(sys.argv[1]), entries=["arithmetic.py"])
server.run()
"""


async def compare(source, hw1_src):
    sys.path.insert(0, str(hw1_src))
    from hw1_agent.runtime import dispatch
    from hw1_agent.workspace import Workspace

    path = "arithmetic.py"
    source_text = "total = 2 + 3\n"
    (source / path).write_text(source_text, encoding="utf-8")
    valid = {"path": path, "start_line": 1, "end_line": 1}
    malformed = {**valid, "start_line": "1"}
    expected = {"lines": [{"path": path, "line": 1, "text": source_text}], "truncated": False}
    with Workspace(source) as workspace:
        workspace.select(path)
        local = [dispatch(workspace, "read", args) for args in (valid, malformed)]
    assert local == [{"ok": True, **expected}, {"ok": False, "error": "line range must be positive ordered integers"}]

    transport = StdioServerParameters(command=sys.executable, args=["-c", SERVER, str(source)], cwd=HW2)
    async with Client(transport) as client:
        offered = await discover_model_tools(client)
        session = EvidenceSession(client)
        selection = await session.set_alert("fixture")
        assert not selection.is_error
        with patch.object(client, "call_tool", wraps=client.call_tool) as forwarded:
            host = [await session.dispatch("read_file", args, offered) for args in (valid, malformed)]
            forwarded.assert_awaited_once_with("read_file", valid)
        assert host == [{"ok": True, "result": expected},
                        {"ok": False, "refused_by": "dispatcher", "error": "invalid tool arguments"}]

        good = await client.call_tool("read_file", valid)
        bad = await client.call_tool("read_file", malformed)
        assert not good.is_error and good.structured_content == expected
        assert bad.is_error and bad.structured_content is None and "start_line" in bad.content[0].text
        wire = [{"isError": good.is_error, "structuredContent": good.structured_content},
                {"isError": bad.is_error, "text": bad.content[0].text}]

    return {"arguments": [valid, malformed], "hw1": local, "hw2_host": host, "hw2_stdio": wire}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hw1-src", type=Path, default=HW2.parents[1] / "hw1/main/src")
    with TemporaryDirectory() as directory:
        print(json.dumps(asyncio.run(compare(Path(directory), parser.parse_args().hw1_src)), indent=2))
