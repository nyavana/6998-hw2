import json
from pathlib import Path
import tomllib

import pytest

from hw2_artifacts import Artifacts, check_artifacts, check_saved_run, run_summary
from hw2_host import route_remediation


EXAMPLE = Path(__file__).resolve().parents[1] / "results" / "synthetic-mcp"
DIFF = ('--- a/testcode/BenchmarkTest00011.py\n+++ b/testcode/BenchmarkTest00011.py\n'
        "@@ -1,2 +1,2 @@\n-DISPLAY_EXAMPLE = '/tmp/example-only'\n"
        "+DISPLAY_EXAMPLE = 'example-only'\n print(DISPLAY_EXAMPLE)\n")


def test_budget_cutoff_after_positive_classification(tmp_path):
    config = tomllib.loads((EXAMPLE / "config.toml").read_text())
    config["budget"]["max_tokens"] = 20
    artifacts = Artifacts(tmp_path, {"input": "/synthetic", "commit": "a" * 40}, config)
    finding = dict(alert_id="a", path="example.py", line=1, test_id="B108",
                   severity="MEDIUM", confidence="MEDIUM", message="Synthetic finding")
    artifacts.findings = [finding]
    artifacts.discovery_complete = True
    artifacts.charge("a", config["model"]["name"], {"input": 17, "output": 3})
    evidence = [{"path": "example.py", "start_line": 1, "end_line": 1}]
    artifacts.settle(finding, "classified", label=1, rationale="Synthetic rationale", evidence=evidence)
    assert route_remediation(artifacts.rows["a"], artifacts.emit)

    artifacts.finish("budget_exhausted")
    report, events = check_artifacts(tmp_path)
    row, = report["alerts"]
    outcome = row["remediation"]
    assert (row["label"], row["rationale"], row["evidence"]) == (1, "Synthetic rationale", evidence)
    assert outcome["status"] == "skipped" and "budget" in outcome["reason"]
    assert report["budget"] == {"max_tokens": 20, "used_tokens": 20, "exhausted": True}
    assert events[-1]["status"] == "budget_exhausted"


@pytest.mark.parametrize("status,diff,rescan,route,terminal,valid", [
    ("accepted", DIFF, True, "remediate", "completed", True),
    ("rejected", DIFF.replace("+DISPLAY_EXAMPLE = 'example-only'", "+DISPLAY_EXAMPLE = '/tmp/other'"),
     False, "remediate", "completed", True),
    ("rejected", DIFF, True, "remediate", "completed", False),
    ("rejected", "", False, "remediate", "completed", False),
    ("accepted", DIFF, True, "skip_remediation", "completed", False),
    ("skipped", "", None, "remediate", "completed", False),
    ("skipped", "", None, "remediate", "error", False),
])
def test_positive_disposition_in_matched_artifacts(tmp_path, status, diff, rescan, route, terminal, valid):
    # Vary a report and its matching events together to test cross-artifact rules.
    report = json.loads((EXAMPLE / "report.json").read_text())
    events = [json.loads(line) for line in (EXAMPLE / "trace.jsonl").read_text().splitlines()]
    events[-1]["status"] = report["terminal_status"] = terminal
    row, = report["alerts"]
    checks = {"applies": True, "touches_flagged_line": True, "clean_rescan": rescan}
    if status == "skipped":
        checks = dict.fromkeys(checks)
    row.update(label=1, remediation={"status": status, "diff": diff, "checks": checks})
    for event in events:
        if event.get("node") == "settle":
            event["label"] = 1
        elif event.get("decision") == "skip_remediation":
            event["decision"] = route
        elif event.get("node") == "remediation":
            event["checks"] = checks
    (tmp_path / "report.json").write_text(json.dumps(report))
    (tmp_path / "trace.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    if valid:
        check_artifacts(tmp_path)
    else:
        with pytest.raises(AssertionError):
            check_artifacts(tmp_path)


@pytest.mark.parametrize("change, error", [
    ("missing discovery", "before discovery"),
    ("late discovery", "before discovery"),
    ("duplicate discovery", "duplicate MCP discovery"),
    ("mixed run", "multiple run IDs"),
    ("wrong result ID", "call ID differs"),
    ("other agent", "tool route differs"),
])
def test_saved_run_rejects_inconsistent_trace(tmp_path, change, error):
    config = (EXAMPLE / "config.toml").read_text()
    events = [json.loads(line) for line in (EXAMPLE / "trace.jsonl").read_text().splitlines()]
    if change == "missing discovery":
        events.pop(0)
    elif change == "late discovery":
        events.insert(3, events.pop(0))
    elif change == "duplicate discovery":
        events.insert(1, events[0].copy())
    elif change == "mixed run":
        events[-1]["run_id"] += "-other"
    elif change == "wrong result ID":
        next(e for e in events if e["kind"] == "tool_result" and "call_id" in e)["call_id"] = "other"
    else:
        config = config.replace('kind = "mcp"', 'kind = "codeact"')
    for step, event in enumerate(events, 1):
        event["step"] = step
    (tmp_path / "config.toml").write_text(config)
    (tmp_path / "report.json").write_bytes((EXAMPLE / "report.json").read_bytes())
    (tmp_path / "trace.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    with pytest.raises(AssertionError, match=error):
        check_saved_run(tmp_path)


def test_saved_mcp_run_stopped_before_tool_discovery(tmp_path):
    config_text = (EXAMPLE / "config.toml").read_text()
    config = tomllib.loads(config_text)
    (tmp_path / "config.toml").write_text(config_text)
    artifacts = Artifacts(tmp_path, {"input": "/synthetic", "commit": "a" * 40}, config)
    artifacts.finish("error", "could not discover tools")
    report, events = check_saved_run(tmp_path)
    assert report["terminal_status"] == "error"
    assert run_summary(report, events)["model_by_role"] == {}


def test_summary_splits_host_selection_from_model_requests():
    report, events = check_saved_run(EXAMPLE)
    summary = run_summary(report, events)
    assert summary["model_by_role"] == {"classifier": {"turns": 3, "input_tokens": 1652, "output_tokens": 129}}
    assert summary["tool_requests_by_group"] == {
        "host_control": {"set_alert": 1}, "analysis": {"locate": 1}, "text": {"read_file": 1}}
    assert summary["labels"] == {"0": 1} and summary["patches"] == {"skipped": 1}
