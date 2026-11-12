import asyncio
from pathlib import Path
import shutil
import sys
import tomllib

from mcp import Client, StdioServerParameters
import pytest

from hw2_host import discover_model_tools, read_scan_manifest


OWASP_COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "original"
    (root / "testcode").mkdir(parents=True)
    (root / "helpers").mkdir()
    (root / "app.py").write_text("VERSION = 1\n")
    (root / "excluded.txt").write_text("outside the approved entries\n")
    for case in ["BenchmarkTest00011", "BenchmarkTest00012"]:
        (root / "testcode" / f"{case}.py").write_text(
            'raise AssertionError("target source was executed")\n'
            'EXAMPLE_PATH = "/tmp/launcher-example"\n'
        )
    return root


def launcher(source, workspace, scans):
    program = """
from pathlib import Path
import sys
import hw2_server

source, workspace, scans = map(Path, sys.argv[1:4])
scan = hw2_server.scan_workspace
def counted_scan(*args, **kwargs):
    with scans.open("a") as record:
        record.write("scan\\n")
    return scan(*args, **kwargs)

hw2_server.scan_workspace = counted_scan
hw2_server.serve(source, workspace, sys.argv[4])
"""
    return StdioServerParameters(
        command=sys.executable,
        args=["-c", program, str(source), str(workspace), str(scans), OWASP_COMMIT],
        cwd=Path(__file__).resolve().parents[1],
    )


@pytest.mark.parametrize("with_finding", [True, False])
def test_host_reads_original_scan_manifest(tmp_path, source, with_finding):
    scan = tomllib.loads((Path(__file__).resolve().parents[1] / "configs/mcp.toml").read_text())["scan"]
    path = "testcode/BenchmarkTest00011.py"
    (source / "testcode/BenchmarkTest00012.py").write_text("VALUE = 1\n")
    if not with_finding:
        (source / path).write_text("VALUE = 2\n")
    scans = tmp_path / "scans"

    async def check():
        async with Client(launcher(source, tmp_path / "work", scans)) as client:
            offered = await discover_model_tools(client)
            assert {tool["name"] for tool in offered} == {"locate", "read_file", "rescan"}
            assert not scans.exists()
            result = await read_scan_manifest(client, scan)
            assert result["commit"] == OWASP_COMMIT
            rows = result["findings"]
            if with_finding:
                row, = rows
                assert (row["alert_id"], row["path"], row["line"], row["test_id"]) == (
                    "alert-000001", path, 2, "B108"
                )
                selected = await client.call_tool("set_alert", {"alert_id": row["alert_id"]})
                assert selected.structured_content == {"result": path}
            else:
                assert rows == []
            with pytest.raises(ValueError, match="scan block"):
                await read_scan_manifest(client, {**scan, "paths": ["other"]})
            assert scans.read_text().splitlines() == ["scan"]

    asyncio.run(check())


def test_packaged_scan_is_lazy_and_preserves_prepared_case(tmp_path, source):
    workspace = tmp_path / "work" / "target"
    scans = tmp_path / "scans"
    transport = launcher(source, workspace, scans)

    async def check():
        async with Client(transport) as client:
            assert "set_alert" in {tool.name for tool in (await client.list_tools()).tools}
            assert not scans.exists()
            for alert_id, case in [("alert-000001", "BenchmarkTest00011"),
                                   ("BenchmarkTest00012", "BenchmarkTest00012")]:
                selected = await client.call_tool("set_alert", {"alert_id": alert_id})
                assert selected.structured_content == {"result": f"testcode/{case}.py"}
            assert scans.read_text().splitlines() == ["scan"]
            assert {p.name for p in workspace.iterdir()} == {"app.py", "helpers", "testcode"}

        case_file = Path("testcode/BenchmarkTest00011.py")
        prepared = "# Prepared fixture\nEXAMPLE_PATH = 'relative'\n"
        (workspace / case_file).write_text(prepared)
        async with Client(transport) as client:
            # Only case 00012 still has a finding in the prepared workspace.
            selected = await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            assert selected.structured_content == {"result": "testcode/BenchmarkTest00012.py"}
            assert (await client.call_tool("set_alert", {"alert_id": "BenchmarkTest00011"})).is_error
            assert scans.read_text().splitlines() == ["scan", "scan"]
        assert (workspace / case_file).read_text() == prepared
        assert "/tmp/launcher-example" in (source / case_file).read_text()

    asyncio.run(check())


def test_linked_workspace_parent_leaves_destination_empty(tmp_path, source):
    external = tmp_path / "external"
    external.mkdir()
    parent = tmp_path / "work"
    parent.symlink_to(external, target_is_directory=True)
    scans = tmp_path / "scans"
    async def check():
        async with Client(launcher(source, parent / "target", scans)) as client:
            assert (await client.call_tool("set_alert", {"alert_id": "alert-000001"})).is_error

    asyncio.run(check())
    assert not scans.exists()
    assert list(external.iterdir()) == []


def test_rescan_uses_current_selected_file_without_reindexing(tmp_path, source):
    workspace = tmp_path / "target"
    case = "testcode/BenchmarkTest00011.py"
    other = "testcode/BenchmarkTest00012.py"
    original = (source / case).read_bytes()

    async def check():
        async with Client(launcher(source, workspace, tmp_path / "scans")) as client:
            async def rescan(path):
                return await client.call_tool("rescan", {"path": path})

            assert (await rescan(case)).is_error
            await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            for forbidden in (other, ".git/HEAD", "../app.py"):
                reply = await rescan(forbidden)
                assert reply.is_error and reply.content[0].text.startswith("refused:")
            # Actual edits here are restricted to this test's synthetic temporary file.
            (workspace / case).write_bytes(b"# fixture\n" + original)
            assert (await rescan(case)).structured_content == {
                "result": [{"path": case, "line": 3, "test_id": "B108"}]}
            candidate = original.replace(b"/tmp/launcher-example", b"example.txt")
            (workspace / case).write_bytes(candidate + b'OTHER = "/tmp/second-example"\n')
            assert (await rescan(case)).structured_content == {
                "result": [{"path": case, "line": 3, "test_id": "B108"}]}
            (workspace / case).write_bytes(candidate)
            assert (await rescan(case)).structured_content == {"result": []}
            selected = await client.call_tool("set_alert", {"alert_id": "alert-000002"})
            assert selected.structured_content == {"result": other}

    asyncio.run(check())
    assert (source / case).read_bytes() == original


@pytest.mark.parametrize("condition", ["partial", "linked", "withheld"])
def test_unsuitable_prepared_workspace_stops_before_scan(tmp_path, source, condition):
    workspace = tmp_path / "work" / "target"
    workspace.mkdir(parents=True)
    shutil.copytree(source / "testcode", workspace / "testcode")
    if condition != "partial":
        (workspace / "helpers").mkdir()
    if condition == "linked":
        (workspace / "app.py").symlink_to(source / "app.py")
    if condition == "withheld":
        shutil.copyfile(source / "app.py", workspace / "app.py")
        (workspace / ".git").mkdir()
    scans = tmp_path / "scans"

    async def check():
        async with Client(launcher(source, workspace, scans)) as client:
            assert "set_alert" in {tool.name for tool in (await client.list_tools()).tools}
            assert (await client.call_tool("set_alert", {"alert_id": "alert-000001"})).is_error
            assert not scans.exists()

    asyncio.run(check())
