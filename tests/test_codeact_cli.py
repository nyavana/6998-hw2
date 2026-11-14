import asyncio
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from unittest.mock import Mock
from zipfile import ZipFile

import pytest

from hw2_artifacts import check_saved_run, run_summary
from hw2_cli import main
from hw2_example import ExampleWorkspace
from hw2_runtime import run_codeact
from hw2_scan import scan_file


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "examples/codeact-display.zip"
NOTE_ARCHIVE = ROOT / "examples/codeact-note.zip"
NOTE_SOURCE = ROOT / "results/synthetic-mcp-proposal/fixture.py.txt"
READ_TOOLS = {"inspect_excerpt", "inspect_dependencies"}
CONFIG = ROOT / "configs/codeact.toml"
CASE = "testcode/BenchmarkTest00011.py"
SPAN = {"path": CASE, "start_line": 1, "end_line": 3}
COMMIT = "9a403cd33983ecac5a26411bdb3a1a1683455d0d"
NOTE_COMMIT = "7357fc6a8b003242c06e05caaea2837fd86084d7"


@pytest.fixture
def run_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr("hw2_cli.Client", lambda *a, **kw: pytest.fail("CodeAct started an MCP client"))
    output = tmp_path / "output"

    def run(provider, config=CONFIG, archive=ARCHIVE):
        args = ["--input", str(archive), "--output", str(output), "--config", str(config)]
        return main(args, provider=provider), output

    return run


def response(item):
    return {"status": "completed", "output": [item], "usage": {"input_tokens": 17, "output_tokens": 3}}


def tool_call(name, call_id, **args):
    return response({"type": "function_call", "name": name, "call_id": call_id, "arguments": json.dumps(args)})


def classification(label, rationale, *, path=CASE):
    answer = {"label": label, "rationale": rationale, "evidence": [{**SPAN, "path": path}]}
    return response({"type": "message", "role": "assistant",
                     "content": [{"type": "output_text", "text": json.dumps(answer)}]})


def test_codeact_classifies_from_observed_example(run_cli):
    rationale = "The string is returned as display text."
    provider = Mock(side_effect=[
        tool_call("inspect_excerpt", "excerpt-17"),
        tool_call("inspect_dependencies", "deps-39"),
        classification(0, rationale),
    ])
    code, output = run_cli(provider)
    report, events = check_saved_run(output)
    assert (output / "config.toml").read_bytes() == CONFIG.read_bytes()
    assert report["target"]["commit"] == COMMIT
    assert provider.call_count == 3
    first, second, third = [call.args[0] for call in provider.call_args_list]
    for request in (first, second, third):
        assert {tool["name"] for tool in request["tools"]} == READ_TOOLS
    excerpt = second["input"][-1]
    assert (excerpt["type"], excerpt["call_id"]) == ("function_call_output", "excerpt-17")
    observed = json.loads(excerpt["output"])
    assert observed["ok"] and "display_path" in observed["result"]["signature"]
    with ZipFile(ARCHIVE) as fixture:
        source_lines = fixture.read(CASE).decode().splitlines(keepends=True)
    assert observed["result"]["lines"] == [
        {"path": CASE, "line": number, "text": line} for number, line in enumerate(source_lines, 1)
    ]
    dependencies = third["input"][-1]
    assert (dependencies["type"], dependencies["call_id"]) == ("function_call_output", "deps-39")
    assert json.loads(dependencies["output"]) == {"ok": True, "result": {"variables": ["label"]}}

    row, = report["alerts"]
    assert (row["path"], row["line"], row["test_id"]) == (CASE, 2, "B108")
    assert (row["status"], row["label"], row["rationale"], row["evidence"]) == (
        "classified", 0, rationale, [SPAN])
    assert not any(e["kind"] == "discovery" for e in events)
    assert [(e["kind"], e["tool"], e["via"], e["call_id"]) for e in events if "via" in e] == [
        (kind, tool, "codeact", call_id) for tool, call_id in (
            ("inspect_excerpt", "excerpt-17"), ("inspect_dependencies", "deps-39"))
        for kind in ("tool_request", "tool_result")
    ]
    assert report["budget"]["used_tokens"] == 60
    assert row["remediation"]["status"] == "skipped"
    assert code == 0 and report["terminal_status"] == "completed"


def test_excerpt_credits_only_complete_physical_lines(tmp_path, monkeypatch):
    source = b"# coding: latin-1\r\n# caf\xe9\x0cstill this line\r" + b"#" * 16384 + b"\nlast = 0"
    workspace = ExampleWorkspace(tmp_path, {"path": CASE, "line": 2}, source)
    # This check isolates source feedback from the independent CLDK location query.
    monkeypatch.setattr(workspace, "_locate", lambda: None)
    workspace._signature = None
    reply = asyncio.run(workspace.dispatch("inspect_excerpt", {}, workspace.tools))
    assert reply["ok"] and reply["result"]["truncated"]
    assert reply["result"]["lines"] == [
        {"path": CASE, "line": 1, "text": "# coding: latin-1\r\n"},
        {"path": CASE, "line": 2, "text": "# café\x0cstill this line\r"},
    ]
    span = {"path": CASE, "start_line": 1, "end_line": 2}
    assert workspace.observed_line_count == 2 and workspace.evidence([span]) == [span]
    with pytest.raises(ValueError, match="fully observed"):
        workspace.evidence([{**span, "end_line": 3}])


@pytest.mark.parametrize("disposition", ["accepted", "rejected"])
def test_note_proposal_and_independent_replay(run_cli, tmp_path, disposition):
    original = NOTE_SOURCE.read_bytes()
    archive = tmp_path / NOTE_ARCHIVE.name
    archive_bytes = NOTE_ARCHIVE.read_bytes()
    archive.write_bytes(archive_bytes)
    with ZipFile(archive) as fixture:
        assert fixture.read(CASE) == original
        assert fixture.comment.decode("ascii") == NOTE_COMMIT
    old = original.decode().splitlines(keepends=True)[1]
    if disposition == "accepted":
        new = ('    from tempfile import NamedTemporaryFile\n'
               '    with NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as note:\n')
    else:
        new = old.replace("synthetic-demo-note", "another-demo-note")
    proposal = {"old": old, "new": new}
    rationale = "The note is written to a predictable temporary path."
    provider = Mock(side_effect=[
        tool_call("propose_edit", "early", **proposal),
        tool_call("inspect_excerpt", "read"),
        classification(1, rationale),
        tool_call("propose_edit", "patch", **proposal),
    ])
    code, output = run_cli(provider, archive=archive)
    report, events = check_saved_run(output)
    assert code == 0 and report["terminal_status"] == "completed"
    assert report["target"]["commit"] == NOTE_COMMIT
    row, = report["alerts"]
    assert (row["test_id"], row["line"], row["label"], row["rationale"], row["evidence"]) == (
        "B108", 2, 1, rationale, [SPAN])
    requests = [call.args[0] for call in provider.call_args_list]
    assert len(requests) == 4
    for request in requests[:3]:
        assert {tool["name"] for tool in request["tools"]} == READ_TOOLS
    tools = {tool["name"]: tool for tool in requests[3]["tools"]}
    assert set(tools) == READ_TOOLS | {"propose_edit"}
    schema = tools["propose_edit"]["parameters"]
    assert set(schema["properties"]) == set(schema["required"]) == {"old", "new"}
    assert schema["additionalProperties"] is False

    tool_events = [event for event in events if event["kind"] in {"tool_request", "tool_result"}]
    assert [(event["kind"], event["via"], event["call_id"], event["tool"]) for event in tool_events] == [
        (kind, "codeact", call_id, name)
        for call_id, name in [("early", "propose_edit"), ("read", "inspect_excerpt"), ("patch", "propose_edit")]
        for kind in ("tool_request", "tool_result")
    ]
    assert not tool_events[1]["ok"] and tool_events[1]["refused_by"] == "dispatcher"
    assert run_summary(report, events)["refusals"] == [{
        "step": tool_events[1]["step"], "alert_id": row["alert_id"],
        "tool": "propose_edit", "refused_by": "dispatcher",
    }]
    assert tool_events[-2]["args"] == proposal and tool_events[-1]["ok"]
    route, = [event for event in events if event.get("decision") == "remediate"]
    assert tool_events[3]["step"] < route["step"] < tool_events[4]["step"]
    outcome = row["remediation"]
    clean = disposition == "accepted"
    assert outcome["status"] == disposition
    assert outcome["checks"] == {"applies": True, "touches_flagged_line": True, "clean_rescan": clean}

    replay = tmp_path / "replay"
    target = replay / CASE
    target.parent.mkdir(parents=True)
    target.write_bytes(original)
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=replay,
                   input=outcome["diff"].encode(outcome["diff_encoding"]), check=True)
    assert target.read_bytes() == original.replace(old.encode(), new.encode())
    assert [(hit["test_id"], hit["line"]) for hit in scan_file(replay, CASE)] == ([] if clean else [("B108", 2)])
    assert archive.read_bytes() == archive_bytes


def test_note_budget_cutoff_after_classification(run_cli):
    rationale = "The note is written to a predictable temporary path."
    answer = classification(1, rationale)
    answer["usage"] = {"input_tokens": 999977, "output_tokens": 3}
    provider = Mock(side_effect=[tool_call("inspect_excerpt", "read"), answer])
    code, output = run_cli(provider, archive=NOTE_ARCHIVE)
    report, events = check_saved_run(output)
    assert code == 0 and provider.call_count == 2 and report["terminal_status"] == "budget_exhausted"
    row, = report["alerts"]
    assert (row["status"], row["label"], row["rationale"], row["evidence"]) == ("classified", 1, rationale, [SPAN])
    assert row["remediation"]["status"] == "skipped" and "budget" in row["remediation"]["reason"]
    assert row["remediation"]["diff"] == ""
    assert not any(event.get("tool") == "propose_edit" for event in events)
    assert report["budget"] == {"max_tokens": 1000000, "used_tokens": 1000000, "exhausted": True}


def test_note_proposal_error_reaches_next_turn_and_allows_retry(run_cli):
    provider = Mock(side_effect=[
        tool_call("inspect_excerpt", "read"),
        classification(1, "The demo writes to a predictable temporary path."),
        tool_call("propose_edit", "miss", old="absent text", new="example"),
        tool_call("propose_edit", "retry", old="/tmp/synthetic-demo-note.txt", new="demo-note.txt"),
    ])
    code, output = run_cli(provider, archive=NOTE_ARCHIVE)
    report, events = check_saved_run(output)
    final_request = provider.call_args_list[3].args[0]
    feedback = final_request["input"][-1]
    assert feedback["type"] == "function_call_output" and feedback["call_id"] == "miss"
    observed = json.loads(feedback["output"])
    assert observed == {"ok": False, "error": "old text must match exactly once"}
    attempts = [e for e in events if e["kind"] == "tool_result" and e["tool"] == "propose_edit"]
    assert [(e["call_id"], e["ok"]) for e in attempts] == [("miss", False), ("retry", True)]
    assert attempts[0]["error"] == observed["error"]
    row, = report["alerts"]
    assert code == 0 and row["remediation"]["status"] == "accepted"
    assert report["budget"]["used_tokens"] == 80


@pytest.mark.parametrize("proposal", [
    {}, None,
    {"applies": 1, "touches_flagged_line": True, "clean_rescan": True, "diff": "sample", "diff_encoding": "utf-8"},
    {"applies": True, "touches_flagged_line": True, "clean_rescan": True, "diff": "  ", "diff_encoding": "utf-8"},
    {"applies": True, "touches_flagged_line": True, "clean_rescan": True, "diff": "sample", "diff_encoding": "hex"},
    {"applies": True, "touches_flagged_line": True, "clean_rescan": True, "diff": "sample", "diff_encoding": "utf-8"},
    {"applies": True, "touches_flagged_line": True, "clean_rescan": True,
     "diff": "--- a/demo.py\n+++ b/demo.py\n@@ -1 +1 @@\n-old\n+λ\n", "diff_encoding": "latin-1"},
], ids=["missing-fields", "null", "non-boolean-check", "empty-diff", "invalid-encoding", "plain-text", "unencodable"])
def test_malformed_verifier_success_records_failed_proposal(run_cli, monkeypatch, proposal):
    dispatch = ExampleWorkspace.dispatch

    async def malformed_proposal(self, name, args, offered):
        if name == "propose_edit":
            return {"ok": True, "result": proposal}
        return await dispatch(self, name, args, offered)

    monkeypatch.setattr(ExampleWorkspace, "dispatch", malformed_proposal)
    provider = Mock(side_effect=[
        tool_call("inspect_excerpt", "read"), classification(1, "Uses a predictable temporary path."),
        tool_call("propose_edit", "patch", old="before", new="after"),
    ])
    code, output = run_cli(provider, archive=NOTE_ARCHIVE)
    report, events = check_saved_run(output)
    assert code == 1 and report["terminal_status"] == "error"
    row, = report["alerts"]
    assert row["label"] == 1 and row["remediation"]["status"] == "skipped"
    request, result = [event for event in events if event.get("call_id") == "patch"]
    assert request["kind"] == "tool_request" and result["kind"] == "tool_result"
    assert result["ok"] is False and "invalid tool feedback" in result["error"]


def test_codeact_zero_budget_records_finding_without_provider(run_cli, tmp_path):
    config = tmp_path / "zero.toml"
    config.write_text(CONFIG.read_text().replace("max_tokens = 1000000", "max_tokens = 0"))
    provider = Mock(side_effect=AssertionError("zero budget reached provider"))
    code, output = run_cli(provider, config=config)
    provider.assert_not_called()
    report, events = check_saved_run(output)
    assert code == 0 and events[-1]["status"] == "budget_exhausted"
    assert report["budget"] == {"max_tokens": 0, "used_tokens": 0, "exhausted": True}
    row, = report["alerts"]
    assert (row["test_id"], row["line"], row["status"], row["label"]) == ("B108", 2, "budget_exhausted", None)
    assert not any(e["kind"] in {"discovery", "tool_request", "model_call"} for e in events)


def test_codeact_preflight_rejects_different_archive_bytes(run_cli, tmp_path):
    other = tmp_path / ARCHIVE.name
    other.write_bytes(ARCHIVE.read_bytes() + b"changed")
    provider = Mock(side_effect=AssertionError("preflight reached provider"))
    code, output = run_cli(provider, archive=other)
    assert code == 2 and not output.exists()
    provider.assert_not_called()


@pytest.mark.parametrize("identity_error", ["within reply", "prior turn", "missing"])
def test_ambiguous_tool_feedback_stops_before_dispatch(run_cli, monkeypatch, identity_error):
    executed = []
    dispatch = ExampleWorkspace.dispatch

    async def record_dispatch(self, name, args, offered):
        executed.append(name)
        return await dispatch(self, name, args, offered)

    monkeypatch.setattr(ExampleWorkspace, "dispatch", record_dispatch)
    replies = []
    if identity_error == "prior turn":
        replies.append(tool_call("inspect_excerpt", "reused"))
    first = tool_call("inspect_excerpt", "reused" if identity_error == "within reply" else "fresh")
    second = tool_call("inspect_dependencies", "reused")["output"][0]
    if identity_error == "missing":
        del second["call_id"]
    first["output"].append(second)
    replies.append(first)
    provider = Mock(side_effect=replies)
    code, output = run_cli(provider)
    report, events = check_saved_run(output)
    assert code == 1 and report["terminal_status"] == "error"
    assert provider.call_count == len(replies)
    assert executed == (["inspect_excerpt"] if identity_error == "prior turn" else [])
    results = [e for e in events if e["kind"] == "tool_result"]
    assert all(not e["ok"] and e["refused_by"] == "dispatcher" for e in results[-2:])
    assert len(results) == len(executed) + 2
    assert report["alerts"][0]["label"] is None


@pytest.mark.parametrize("feedback", [
    "raw stdout", {"stdout": "missing ok"}, {"ok": False}, {"ok": True, "result": object()},
    {"ok": True, "step": 99}, {"ok": True, "stdout": "\ud800"},
], ids=["raw-text", "missing-ok", "missing-error", "non-json", "reserved-field", "invalid-unicode"])
def test_invalid_workspace_feedback_preserves_trace_pairs(run_cli, monkeypatch, feedback):
    executed = []

    async def dispatch(self, name, args, offered):
        executed.append(name)
        return feedback

    monkeypatch.setattr(ExampleWorkspace, "dispatch", dispatch)
    reply = tool_call("inspect_excerpt", "first")
    reply["output"].extend(tool_call("inspect_dependencies", "second")["output"])
    provider = Mock(return_value=reply)
    code, output = run_cli(provider)
    report, events = check_saved_run(output)
    assert code == 1 and report["terminal_status"] == "error"
    assert report["alerts"][0]["status"] == "error" and report["budget"]["used_tokens"] == 20
    assert executed == ["inspect_excerpt"] and provider.call_count == 1
    results = [event for event in events if event["kind"] == "tool_result"]
    assert [(event["call_id"], event["ok"]) for event in results] == [("first", False), ("second", False)]
    assert "invalid tool feedback" in results[0]["error"]
    assert "cancelled" in results[1]["error"]


def test_codeact_series_resets_evidence_and_carries_model_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    root = tmp_path / "target"
    (root / "testcode").mkdir(parents=True)
    second = "testcode/BenchmarkTest00012.py"
    with ZipFile(ARCHIVE) as fixture:
        for path in (CASE, second):
            (root / path).write_bytes(fixture.read(CASE))
    config_text = CONFIG.read_text()
    config = tomllib.loads(config_text)

    def open_case(bindings, finding, conversation):
        assert len(conversation) == 1 and json.loads(conversation[0]["content"]) == finding
        return ExampleWorkspace(bindings["case_dir"], finding, (root / finding["path"]).read_text())

    correct_second = classification(0, "The value is display text.", path=second)
    read = tool_call("inspect_excerpt", "read")
    first_answer = classification(0, "The value is display text.")
    # Reusing the call ID in a fresh case is fine. Reusing its source citation must fail.
    provider = Mock(side_effect=[read, first_answer, read, first_answer, correct_second])
    output = tmp_path / "run"
    target = {"input": str(root), "commit": "a" * 40, "exercise": "fixed_actions"}
    code, _ = asyncio.run(run_codeact(root, output, config, config_text, target, provider,
                                      open_case=open_case))
    report, events = check_saved_run(output)
    findings = report["alerts"]
    assert code == 0 and [row["label"] for row in report["alerts"]] == [0, 0]
    assert [row["evidence"][0]["path"] for row in report["alerts"]] == [CASE, second]
    assert [(e["alert_id"], e["model_step"]) for e in events if e["kind"] == "model_call"] == [
        (findings[0]["alert_id"], 1), (findings[0]["alert_id"], 2),
        (findings[1]["alert_id"], 3), (findings[1]["alert_id"], 4), (findings[1]["alert_id"], 5)]
    retry, = [e for e in events if e.get("decision") == "validation -> model"]
    assert retry["alert_id"] == findings[1]["alert_id"]
    assert report["budget"]["used_tokens"] == 100 and not list(tmp_path.glob("hw2-cldk-*"))


@pytest.mark.parametrize("input_kind", ["zip", "staged-directory"])
def test_bounded_cldk_classification_and_exact_edit(run_cli, tmp_path, monkeypatch, input_kind):
    from hw2_staging import OWASP_COMMIT

    config = ROOT / "configs/bounded-cldk.toml"
    source = NOTE_ARCHIVE
    with ZipFile(source) as fixture:
        baseline = fixture.read(CASE)
    staged = baseline
    if input_kind == "staged-directory":
        source = tmp_path / "workspace"
        pinned = tmp_path / "pin"
        staged = b"# staged fixture only\n" + baseline
        for folder, content in ((pinned, baseline), (source, staged)):
            (folder / CASE).parent.mkdir(parents=True)
            (folder / CASE).write_bytes(content)
            (folder / "helpers").mkdir()
            (folder / "app.py").touch()
        revision = tmp_path / "revision"
        revision.write_text(OWASP_COMMIT)
        monkeypatch.setattr("hw2_cli.CODEACT_WORKSPACE", source)
        monkeypatch.setattr("hw2_cli.PACKAGED_TARGET", pinned)
        monkeypatch.setattr("hw2_cli.TARGET_COMMIT_FILE", revision)

    old = baseline.decode().splitlines(keepends=True)[1]
    new = old.replace("/tmp/synthetic-demo-note", "example-note")
    assert new != old
    provider = Mock(side_effect=[
        tool_call("python", "unknown", code="pass"),
        tool_call("read_lines", "other-file", start_line=1, end_line=3, path="app.py"),
        tool_call("read_lines", "read", start_line=1, end_line=3),
        tool_call("inspect_dependencies", "deps"),
        classification(1, "The note is written to a predictable path."),
        tool_call("propose_edit", "edit", old=old, new=new),
    ])
    code, output = run_cli(provider, config=config, archive=source)
    report, events = check_saved_run(output)
    assert code == 0 and report["terminal_status"] == "completed"
    assert (output / "config.toml").read_bytes() == config.read_bytes()
    assert report["target"]["exercise"] == "bounded_cldk"
    names = READ_TOOLS | {"read_lines"}
    requests = [call.args[0] for call in provider.call_args_list]
    assert all({tool["name"] for tool in request["tools"]} == names for request in requests[:-1])
    assert {tool["name"] for tool in requests[-1]["tools"]} == names | {"propose_edit"}
    results = {event["call_id"]: event for event in events if event["kind"] == "tool_result"}
    for call_id in ("unknown", "other-file"):
        assert results[call_id]["refused_by"] == "dispatcher" and not results[call_id]["ok"]
    assert results["deps"]["ok"]
    returned = results["read"]["result"]["lines"]
    assert returned == [{"path": CASE, "line": i, "text": line}
                        for i, line in enumerate(staged.decode().splitlines(keepends=True)[:3], 1)]
    row, = report["alerts"]
    assert row["label"] == 1 and row["evidence"] == [SPAN]
    applies = input_kind == "zip"
    assert row["remediation"]["checks"] == {
        "applies": applies, "touches_flagged_line": True, "clean_rescan": True}
    assert row["remediation"]["status"] == ("accepted" if applies else "rejected")
    if input_kind == "staged-directory":
        assert (pinned / CASE).read_bytes() == baseline
        assert (source / CASE).read_bytes() == staged
