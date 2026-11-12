import asyncio
from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
from unittest.mock import Mock

import pytest

from hw2_artifacts import check_artifacts, check_saved_run
from hw2_cli import main
from hw2_scan import scan_file
from test_locate import launcher


ROOT = Path(__file__).resolve().parents[1]
CASE = "testcode/BenchmarkTest00011.py"
LINE = 'EXAMPLE = "/tmp/synthetic-cli"\n'
SPAN = {"path": CASE, "start_line": 1, "end_line": 1}
COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"


@pytest.fixture
def launch_file(tmp_path, monkeypatch):
    source = tmp_path / "original"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").write_text("")
    (source / CASE).write_text(LINE)
    params = launcher(source, workspace, COMMIT)
    launch_file = tmp_path / "launch.json"
    launch_file.write_text(json.dumps({"mcpServers": {"analysis": {
        "command": params.command, "args": params.args, "cwd": str(params.cwd),
        "env": {**params.env, "HW2_WORKSPACE": str(workspace)},
    }}}))
    monkeypatch.setenv("HW2_WORKSPACE", str(workspace))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    return launch_file


@pytest.fixture
def run_cli(tmp_path, launch_file):
    source = tmp_path / "original"
    workspace = tmp_path / "workspace"
    config = tmp_path / "run.toml"
    output = tmp_path / "output"

    def run(provider, max_tokens):
        text = (ROOT / "configs/mcp.toml").read_text()
        text = text.replace('"mcp.json"', json.dumps(str(launch_file)))
        config.write_text(re.sub(r"(?m)^max_tokens = \d+$", f"max_tokens = {max_tokens}", text))
        args = ["--input", str(workspace), "--output", str(output), "--config", str(config)]
        exit_code = main(args, provider=provider)
        report, events = check_artifacts(output)
        assert (source / CASE).read_text() == (workspace / CASE).read_text() == LINE
        assert exit_code == 0, [e["error"] for e in events if "error" in e]
        return report, events

    return run


@pytest.mark.parametrize("failure", ["server startup", "scan manifest"])
def test_mcp_discovery_failure_saves_artifacts(tmp_path, monkeypatch, launch_file, failure):
    pin = tmp_path / "target-commit"
    pin.write_text(COMMIT)
    monkeypatch.setattr("hw2_cli.TARGET_COMMIT_FILE", pin)
    if failure == "server startup":
        spec = json.loads(launch_file.read_text())
        spec["mcpServers"]["analysis"]["args"] = ["-c", "pass"]
        launch_file.write_text(json.dumps(spec))
    else:
        (tmp_path / "original" / CASE).write_text("def broken(:\n")

    source = tmp_path / "workspace"
    output = tmp_path / "run"
    config = tmp_path / "discovery.toml"
    config.write_bytes((ROOT / "configs/mcp.toml").read_bytes().replace(
        b'"mcp.json"', json.dumps(str(launch_file)).encode()))
    provider = Mock()
    code = main(["--input", str(source), "--output", str(output), "--config", str(config)], provider=provider)
    assert code == 1
    report, events = check_saved_run(output)
    assert report["target"]["commit"] == COMMIT
    assert not report["discovery_complete"] and report["alerts"] == []
    assert report["accounting_complete"] and report["budget"]["used_tokens"] == 0
    assert report["terminal_status"] == "error"
    assert any(failure in event.get("error", "") for event in events)
    assert (output / "config.toml").read_bytes() == config.read_bytes()
    provider.assert_not_called()


@pytest.mark.parametrize("stage", ["manifest", "selection", "provider"])
def test_cancelled_mcp_run_finalizes_artifacts(tmp_path, monkeypatch, launch_file, stage):
    pin = tmp_path / "target-commit"
    pin.write_text(COMMIT)
    monkeypatch.setattr("hw2_cli.TARGET_COMMIT_FILE", pin)

    async def cancel(*args):
        asyncio.current_task().cancel()
        await asyncio.sleep(0)

    if stage == "manifest":
        monkeypatch.setattr("hw2_cli.read_scan_manifest", cancel)
    elif stage == "selection":
        monkeypatch.setattr("hw2_runtime.EvidenceSession.set_alert", cancel)
    provider = Mock(side_effect=asyncio.CancelledError)
    config = tmp_path / "run.toml"
    config.write_text((ROOT / "configs/mcp.toml").read_text().replace('"mcp.json"', json.dumps(str(launch_file))))
    output = tmp_path / "run"
    code = main(["--input", str(tmp_path / "workspace"), "--output", str(output), "--config", str(config)],
                provider=provider)
    assert code == 1
    report, events = check_saved_run(output)
    assert report["terminal_status"] == "error" and report["budget"]["used_tokens"] == 0
    assert report["discovery_complete"] == (stage != "manifest")
    assert report["accounting_complete"] == (stage != "provider")
    assert provider.call_count == int(stage == "provider")
    if stage == "selection":
        result, = [event for event in events if event["kind"] == "tool_result"]
        assert result["tool"] == "set_alert" and not result["ok"]


@pytest.mark.parametrize("label,replacement,disposition", [
    pytest.param(0, None, "skipped", id="skipped"),
    pytest.param(1, "example.txt", "accepted", id="accepted"),
    pytest.param(1, "/tmp/other", "rejected", id="rejected"),
])
def test_cli_classifies_from_numbered_mcp_read(tmp_path, run_cli, label, replacement, disposition):
    requests = []
    rationale = "The fixture supplies a path string on the cited line."
    proposal = {"path": CASE, "old": "/tmp/synthetic-cli", "new": replacement}

    def provider(payload):
        requests.append(deepcopy(payload))
        if len(requests) == 1:
            item = {"type": "function_call", "name": "read_file", "call_id": "read-1",
                    "arguments": json.dumps(SPAN)}
        elif len(requests) == 2:
            answer = {"label": label, "rationale": rationale, "evidence": [SPAN]}
            item = {"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": json.dumps(answer)}]}
        elif len(requests) == 3 and label == 1:
            item = {"type": "function_call", "name": "propose_edit", "call_id": "edit-1",
                    "arguments": json.dumps(proposal)}
        else:
            pytest.fail("unexpected model turn")
        return {"status": "completed", "output": [item],
                "usage": {"input_tokens": 17, "output_tokens": 3}}

    report, events = run_cli(provider, 1000000)
    assert len(requests) == (3 if label else 2)
    discovery = next(e for e in events if e["kind"] == "discovery")
    for request in requests[:2]:
        offered = {t["name"] for t in request["tools"]}
        assert offered == {"locate", "read_file", "rescan"}
        assert offered == set(discovery["tools"])
    result, = [i for i in requests[1]["input"] if i.get("type") == "function_call_output"]
    assert result["call_id"] == "read-1"
    assert json.loads(result["output"])["result"]["lines"] == [{"path": CASE, "line": 1, "text": LINE}]

    row, = report["alerts"]
    assert (row["path"], row["line"], row["test_id"]) == (CASE, 1, "B108")
    assert (row["status"], row["label"], row["rationale"], row["evidence"]) == (
        "classified", label, rationale, [SPAN])
    remediation = row["remediation"]
    assert remediation["status"] == disposition
    checks_event, = [e for e in events if e.get("node") == "remediation"]
    assert checks_event["checks"] == remediation["checks"]
    if label == 1:
        tools = {t["name"] for t in requests[2]["tools"]}
        assert "propose_edit" in tools and "set_alert" not in tools
        assert remediation["checks"] == {
            "applies": True, "touches_flagged_line": True, "clean_rescan": disposition == "accepted"}
        # Independently replay the recorded patch on a separate copy of the pristine fixture.
        verify = tmp_path / "verify"
        pristine = verify / CASE
        pristine.parent.mkdir(parents=True)
        pristine.write_bytes(LINE.encode())
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"],
                       cwd=verify, input=remediation["diff"].encode(), check=True)
        assert pristine.read_bytes() == LINE.replace(proposal["old"], replacement).encode()
        hits = [(f["test_id"], f["line"]) for f in scan_file(verify, CASE)]
        assert hits == ([] if disposition == "accepted" else [("B108", 1)])
    else:
        assert remediation["diff"] == "" and all(v is None for v in remediation["checks"].values())
    read_events = [e for e in events if e.get("tool") == "read_file"]
    assert [(e["kind"], e["via"]) for e in read_events] == [("tool_request", "mcp"), ("tool_result", "mcp")]
    assert read_events[0]["args"] == SPAN and read_events[1]["ok"]
    route, = [e for e in events if e.get("decision") in {"skip_remediation", "remediate"}]
    assert (route["decision"], route["alert_id"], route["by"]) == (
        "remediate" if label else "skip_remediation", row["alert_id"], "runtime")
    if label:
        calls = [e for e in events if e["kind"] == "model_call"]
        assert [call["role"] for call in calls[:2]] == ["classifier", "classifier"]
        assert calls[2]["role"] != "classifier"
        assert "propose_edit" in requests[2]["instructions"]
        assert requests[2]["instructions"] != requests[1]["instructions"]
        edit, result = [e for e in events if e.get("tool") == "propose_edit"]
        assert route["step"] < calls[2]["step"] < edit["step"] < result["step"] < checks_event["step"]
        assert edit["args"] == proposal and result["ok"]
    assert events[-1]["status"] == report["terminal_status"] == "completed"
    assert events[-1]["usage_total"] == {"input": 17 * len(requests), "output": 3 * len(requests)}
    assert report["budget"]["used_tokens"] == 20 * len(requests)


def test_cli_zero_budget_settles_discovered_alert_without_a_call(run_cli):
    provider = Mock(side_effect=AssertionError("zero budget reached the provider"))
    report, events = run_cli(provider, 0)
    provider.assert_not_called()
    row, = report["alerts"]
    assert (row["test_id"], row["status"], row["label"]) == ("B108", "budget_exhausted", None)
    assert row["remediation"]["status"] == "skipped"
    assert report["budget"] == {"max_tokens": 0, "used_tokens": 0, "exhausted": True}
    assert events[-1]["status"] == "budget_exhausted"


def test_cli_budget_cutoff_preserves_positive_classification_before_proposal(run_cli):
    rationale = "The cited fixture line contains the temporary path."
    answer = {"label": 1, "rationale": rationale, "evidence": [SPAN]}
    read = {"type": "function_call", "name": "read_file", "call_id": "read-1",
            "arguments": json.dumps(SPAN)}
    classification = {"type": "message", "role": "assistant",
                      "content": [{"type": "output_text", "text": json.dumps(answer)}]}
    provider = Mock(side_effect=[
        {"status": "completed", "output": [item], "usage": {"input_tokens": 49997, "output_tokens": 3}}
        for item in (read, classification)
    ])

    report, events = run_cli(provider, 100000)
    assert provider.call_count == 2
    row, = report["alerts"]
    assert (row["status"], row["label"], row["rationale"], row["evidence"]) == (
        "classified", 1, rationale, [SPAN])
    remediation = row["remediation"]
    assert remediation["status"] == "skipped" and remediation["diff"] == ""
    assert all(value is None for value in remediation["checks"].values())
    assert not any(e.get("tool") == "propose_edit" for e in events)
    route, = [e for e in events if e.get("decision") == "remediate"]
    stop, = [e for e in events if e.get("decision") == "stop: budget_exhausted"]
    outcome, = [e for e in events if e.get("node") == "remediation"]
    assert route["step"] < stop["step"] < outcome["step"]
    assert stop["remaining_tokens"] == 0
    assert report["budget"] == {"max_tokens": 100000, "used_tokens": 100000, "exhausted": True}
    assert events[-1]["status"] == report["terminal_status"] == "budget_exhausted"
