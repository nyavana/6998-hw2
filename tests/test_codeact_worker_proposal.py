"""Exercise the default case's proposal path using a fixed edit on the synthetic note."""

from contextlib import asynccontextmanager
import json
import subprocess
from unittest.mock import Mock

import pytest

import hw2_case
import hw2_cli
from hw2_artifacts import check_saved_run
from hw2_staging import TARGETS, OWASP_COMMIT, stage_approved_files
from test_codeact_cli import CASE, CONFIG, NOTE_SOURCE, SPAN, classification, tool_call
from test_codeact_discovery import benchmark


OLD = b'    with open("/tmp/synthetic-demo-note.txt", "w", encoding="utf-8") as note:\n'
NEW = (b'    from tempfile import NamedTemporaryFile\n'
       b'    with NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as note:\n')
FIXED_EDIT = f"proposal_file.write_bytes(proposal_file.read_bytes().replace({OLD!r}, {NEW!r}))"


@pytest.mark.parametrize("replace_with_link", [False, True], ids=["no-change", "replaced-file"])
def test_default_case_retries_and_replays_private_proposal(benchmark, monkeypatch, tmp_path, replace_with_link):
    packaged, stage, _ = benchmark
    pin = packaged / CASE
    pinned = NOTE_SOURCE.read_bytes() + b"\n" * 5
    pin.write_bytes(pinned)
    stage_approved_files(packaged, stage, TARGETS[OWASP_COMMIT][1])
    # Keep the staged-only marker outside the diff context for the flagged line.
    staged = pinned + b"# staged note\n"
    (stage / CASE).write_bytes(staged)
    proposals = []

    @asynccontextmanager
    async def open_worker(bindings):
        assert bindings["path"] == CASE

        async def run(code, *, proposal_file=None):
            assert proposal_file.is_relative_to(bindings["case_dir"])
            assert proposal_file.read_bytes() == staged
            proposals.append(proposal_file)
            if code == "pass":
                if replace_with_link:
                    # Simulate a worker replacing the proposal with a link to an existing file.
                    proposal_file.unlink()
                    proposal_file.symlink_to(pin)
            else:
                assert code == FIXED_EDIT
                proposal_file.write_bytes(staged.replace(OLD, NEW))
            return {"ok": True, "result": {"stdout": "", "stderr": "",
                                           "stdout_truncated": False, "stderr_truncated": False}}

        yield run

    monkeypatch.setattr(hw2_case, "open_action_worker", open_worker)
    replies = iter([
        tool_call("read_lines", "source-note", start_line=1, end_line=3),
        classification(1, "The demo writes to a predictable temporary path."),
        tool_call("propose_edit", "first-note", code="pass"),
        tool_call("propose_edit", "edit-note", code=FIXED_EDIT),
    ])

    def reply(payload):
        if proposals:
            first, = proposals
            assert not first.exists() and not first.is_symlink()
            feedback = payload["input"][-1]
            assert feedback["call_id"] == "first-note" and not json.loads(feedback["output"])["ok"]
        return next(replies)

    provider = Mock(side_effect=reply)
    output = tmp_path / "output"
    code = hw2_cli.main(["--input", str(stage), "--output", str(output), "--config", str(CONFIG)], provider=provider)
    report, events = check_saved_run(output)
    assert code == 0 and report["terminal_status"] == "completed" and provider.call_count == 4
    assert report["budget"]["used_tokens"] == 80
    assert len(proposals) == 2 and all(not path.exists() for path in proposals)
    row, = report["alerts"]
    assert (row["path"], row["line"], row["test_id"], row["label"], row["evidence"]) == (CASE, 2, "B108", 1, [SPAN])
    results = [event for event in events if event["kind"] == "tool_result"]
    assert [(event["call_id"], event["ok"]) for event in results] == [
        ("source-note", True), ("first-note", False), ("edit-note", True),
    ]
    assert "".join(line["text"] for line in results[0]["result"]["lines"]) == "".join(
        staged.decode().splitlines(keepends=True)[:3])
    route, = [event for event in events if event.get("decision") == "remediate"]
    assert results[0]["step"] < route["step"] < results[1]["step"] < results[2]["step"]
    outcome = row["remediation"]
    assert outcome["status"] == "accepted"
    assert outcome["checks"] == {"applies": True, "touches_flagged_line": True, "clean_rescan": True}
    replay = tmp_path / "replay"
    target = replay / CASE
    target.parent.mkdir(parents=True)
    target.write_bytes(pinned)
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=replay,
                   input=outcome["diff"].encode(outcome["diff_encoding"]), check=True, timeout=10)
    assert target.read_bytes() == pinned.replace(OLD, NEW)
    assert pin.read_bytes() == pinned and (stage / CASE).read_bytes() == staged
