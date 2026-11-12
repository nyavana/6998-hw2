import asyncio

import pytest

from hw2_patch import verify_exact_edit
from hw2_scan import scan_file
from hw2_server import AccessRefused, AnalysisServer, stage_approved_files


SELECTED = "sample/module.py"
OTHER = "sample/other.py"
SOURCE = b'# coding: latin-1\r\nLABEL = "caf\xe9"\r\nLOCATION = "/tmp/synthetic"'


@pytest.fixture
def candidate(tmp_path):
    source = tmp_path / "source"
    (source / "sample").mkdir(parents=True)
    (source / SELECTED).write_bytes(SOURCE)
    (source / OTHER).write_bytes(b'LABEL = "other"\n')
    workspace = stage_approved_files(source, tmp_path / "staged", ["sample"])
    server = AnalysisServer([{"alert_id": "alert-000001", "path": SELECTED}],
                            workspace=workspace, entries=["sample"])
    return server, source


@pytest.mark.parametrize("replacement,expected,rules", [
    (None, SOURCE, [(SELECTED, 3, "B108")]),
    (("café", "thé"), SOURCE.replace(b"caf\xe9", b"th\xe9"), [(SELECTED, 3, "B108")]),
    (("/tmp/synthetic", "synthetic"), SOURCE.replace(b"/tmp/synthetic", b"synthetic"), []),
])
def test_scan_private_candidate(candidate, replacement, expected, rules):
    server, source = candidate

    async def check():
        async with server._selection_lock:
            await server.set_alert("alert-000001")
            with server._candidate_workspace(SELECTED, replacement=replacement) as root:
                assert (root / SELECTED).read_bytes() == expected
                assert not (root / OTHER).exists()
                findings = scan_file(root, SELECTED)
                assert [(row["path"], row["line"], row["test_id"]) for row in findings] == rules
                assert (server.workspace / SELECTED).read_bytes() == SOURCE
                assert (source / SELECTED).read_bytes() == SOURCE
            assert not root.exists()
            assert (server.workspace / SELECTED).read_bytes() == SOURCE
            assert (source / SELECTED).read_bytes() == SOURCE

    asyncio.run(check())


def test_candidate_requires_selected_path(candidate):
    server, _ = candidate

    async def check():
        async with server._selection_lock:
            with pytest.raises(AccessRefused), server._candidate_workspace(SELECTED):
                pytest.fail("candidate opened before alert selection")
            await server.set_alert("alert-000001")
            with pytest.raises(AccessRefused), server._candidate_workspace(OTHER):
                pytest.fail("candidate opened for a different approved file")

    asyncio.run(check())


@pytest.mark.parametrize("old", ["missing", "abc", "aa"])
def test_candidate_requires_one_exact_match(candidate, old):
    server, source = candidate
    staged = server.workspace / SELECTED
    contents = b'# abc abc aaa\n'
    staged.write_bytes(contents)

    async def check():
        async with server._selection_lock:
            await server.set_alert("alert-000001")
            with pytest.raises((AccessRefused, ValueError)), server._candidate_workspace(
                SELECTED, replacement=(old, "value")
            ):
                pytest.fail("candidate opened without a unique match")
            assert staged.read_bytes() == contents
            assert (source / SELECTED).read_bytes() == SOURCE

    asyncio.run(check())


@pytest.mark.parametrize("pristine,applies", [
    (b'LOCATION = "/tmp/inert-marker"\n', True),
    (b'LOCATION = "pristine.txt"\n', False),
])
def test_same_candidate_checked_against_independent_pin(tmp_path, pristine, applies):
    path = "testcode/example.py"
    finding = {"path": path, "line": 1, "test_id": "B108"}
    staged = b'LOCATION = "/tmp/inert-marker"\n'
    result = verify_exact_edit(tmp_path, path, finding, staged, pristine, "/tmp/inert-marker", "local.txt")

    assert '-LOCATION = "/tmp/inert-marker"\n+LOCATION = "local.txt"\n' in result["diff"]
    assert result["applies"] is applies
    assert result["touches_flagged_line"] and result["clean_rescan"]
    assert result["remaining"] == []
    assert not list(tmp_path.iterdir())
