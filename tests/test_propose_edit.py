import asyncio
import subprocess

from mcp import Client
import pytest

from hw2_host import discover_model_tools
from hw2_patch import verify_candidate
from hw2_server import stage_approved_files
from test_locate import launcher


def test_direct_edit_checks_the_candidate_bytes_against_an_independent_pin(tmp_path):
    finding = {"path": "display.py", "line": 2, "test_id": "B108"}
    pinned = b'amount = 1\nlabel = "/tmp/demo"\n'
    staged = pinned + b'# local fixture note\n'
    edited = b'amount = 2\nlabel = "demo"\n# local fixture note\n'
    proposal = verify_candidate(tmp_path, "display.py", finding, staged=staged, edited=edited, pinned=pinned)
    assert proposal["touches_flagged_line"] and proposal["clean_rescan"]
    assert proposal["applies"] is False  # The extra context line is absent from the pin.
    assert proposal["remaining"] == []

    # A candidate that retains the flagged pattern must fail the rescan.
    edited = pinned.replace(b"/tmp/demo", b"/tmp/other")
    proposal = verify_candidate(tmp_path, "display.py", finding, staged=pinned, edited=edited, pinned=pinned)
    assert proposal["applies"] and proposal["touches_flagged_line"]
    assert proposal["clean_rescan"] is False
    assert proposal["remaining"] == [{"path": "display.py", "line": 2, "test_id": "B108"}]


def test_proposal_diff_replays_scanned_candidate_without_modifying_inputs(tmp_path):
    source = tmp_path / "input"
    stage = tmp_path / "stage"
    path = "testcode/BenchmarkTest00011.py"
    other = "testcode/BenchmarkTest00012.py"
    original = b'# coding: latin-1\r\nLABEL = "caf\xe9"\r\nLOCATION = "/tmp/caf\xe9"'
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").write_text("")
    for name in (path, other):
        (source / name).write_bytes(original)
    replay = tmp_path / "replay"
    (replay / path).parent.mkdir(parents=True)
    stage_approved_files(source, stage, ["testcode", "helpers", "app.py"])

    async def check():
        transport = launcher(source, stage, "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")
        async with Client(transport) as client:
            async def propose(target, new):
                return await client.call_tool("propose_edit", {"path": target, "old": "/tmp/café", "new": new})

            assert "propose_edit" not in {t["name"] for t in await discover_model_tools(client)}
            descriptions = {t["name"]: t["description"] for t in await discover_model_tools(client, remediation=True)}
            for condition in ("pinned file", "original flagged line", "flagged Bandit rule"):
                assert condition in descriptions["propose_edit"]
            assert (await propose(path, "example.txt")).is_error
            selected = await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            assert selected.structured_content == {"result": path}
            for destination in (other, str(source / path)):
                denied = await propose(destination, "example.txt")
                assert denied.is_error and denied.content[0].text.startswith("refused:")
            assert (source / path).read_bytes() == original

            for replacement, remaining in [
                ("example.txt", []),
                ("/tmp/other", [{"path": path, "line": 3, "test_id": "B108"}]),
            ]:
                reply = await propose(path, replacement)
                assert not reply.is_error, reply.content
                proposal = reply.structured_content
                assert proposal["applies"] is True
                assert proposal["remaining"] == remaining
                (replay / path).write_bytes(original)
                subprocess.run(
                    ["patch", "--binary", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=replay,
                    input=proposal["diff"].encode(proposal["diff_encoding"]), check=True,
                )
                assert (replay / path).read_bytes() == original.replace(b"/tmp/caf\xe9", replacement.encode("ascii"))
                for root in (source, stage):
                    for name in (path, other):
                        assert (root / name).read_bytes() == original

    # The guest allows traversal to granted source subtrees without listing /target.
    source.chmod(0o111)
    try:
        asyncio.run(check())
    finally:
        source.chmod(0o700)


def test_proposal_checks_track_the_selected_finding(tmp_path):
    source, stage = tmp_path / "input", tmp_path / "stage"
    path = "testcode/BenchmarkTest00011.py"
    selected = 'LOCATION = "/tmp/selected"'
    (source / path).parent.mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").touch()
    (source / path).write_text(f'MARK = 1\n{selected}\nOTHER = "/tmp/other"\n')

    async def check():
        async with Client(launcher(source, stage, "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")) as client:
            selection = await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            assert selection.structured_content == {"result": path}
            for old, new, touches, clean, lines in [
                ("MARK = 1", "MARK = 2", False, False, [2, 3]),
                ("MARK = 1", "MARK = 1\nEXTRA = 2", False, False, [3, 4]),
                ("/tmp/selected", "local.txt", True, True, [3]),
                (selected, 'LOCATION = (\n    "/tmp/still-selected"\n)', True, False, [3, 5]),
            ]:
                reply = await client.call_tool("propose_edit", {"path": path, "old": old, "new": new})
                assert not reply.is_error, reply.content
                result = reply.structured_content
                assert result["touches_flagged_line"] is touches, new
                assert result["clean_rescan"] is clean, new
                assert result["remaining"] == [{"path": path, "line": n, "test_id": "B108"} for n in lines]

    asyncio.run(check())


@pytest.mark.parametrize("pinned", [
    b'LOCATION = "old.txt"\n',
    b'LOCATION = "example.txt"\n',  # Reverse application would succeed.
    None,  # File exists only in the prepared stage.
])
def test_clean_candidate_can_fail_pinned_applicability(tmp_path, pinned):
    source, stage = tmp_path / "input", tmp_path / "stage"
    path = "testcode/BenchmarkTest00011.py"
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").touch()
    if pinned is not None:
        (source / path).write_bytes(pinned)
    stage_approved_files(source, stage, ["testcode", "helpers", "app.py"])
    staged = b'LOCATION = "/tmp/synthetic"\n'
    (stage / path).write_bytes(staged)

    async def check():
        async with Client(launcher(source, stage, "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")) as client:
            selection = await client.call_tool("set_alert", {"alert_id": "alert-000001"})
            assert selection.structured_content == {"result": path}
            proposal = await client.call_tool("propose_edit", {"path": path, "old": "/tmp/synthetic", "new": "example.txt"})
            assert not proposal.is_error, proposal.content
            assert proposal.structured_content["applies"] is False
            assert proposal.structured_content["remaining"] == []

    asyncio.run(check())
    assert (stage / path).read_bytes() == staged
    if pinned is None:
        assert not (source / path).exists()
    else:
        assert (source / path).read_bytes() == pinned
