import json
from pathlib import Path
import subprocess
import sys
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


def test_trace_preserves_unicode_line_separators_in_source(tmp_path):
    report, events = check_artifacts(EXAMPLE)
    result = next(e for e in events if e["kind"] == "tool_result" and e["tool"] == "read_file")
    source = "display = 'a\u0085b\u2028c\u2029d'\n"
    result["result"]["lines"][0]["text"] = source
    (tmp_path / "report.json").write_text(json.dumps(report))
    with (tmp_path / "trace.jsonl").open("w", encoding="utf-8") as trace:
        for event in events:
            trace.write(json.dumps(event, ensure_ascii=False) + "\n")

    _, restored = check_artifacts(tmp_path)
    assert restored == events


def test_saved_mcp_run_stopped_before_tool_discovery(tmp_path):
    config_text = (EXAMPLE / "config.toml").read_text()
    config = tomllib.loads(config_text)
    (tmp_path / "config.toml").write_text(config_text)
    artifacts = Artifacts(tmp_path, {"input": "/synthetic", "commit": "a" * 40}, config)
    artifacts.finish("error", "could not discover tools")
    report, events = check_saved_run(tmp_path)
    assert report["terminal_status"] == "error"
    assert run_summary(report, events)["model_by_role"] == {}


def test_saved_run_rejects_swapped_report_with_matching_counts_and_usage(tmp_path):
    config_text = (EXAMPLE / "config.toml").read_text()
    config = tomllib.loads(config_text)
    first, second = tmp_path / "a", tmp_path / "b"
    for directory in (first, second):
        directory.mkdir()
        (directory / "config.toml").write_text(config_text)
        target = {"input": str(directory), "commit": directory.name * 40}
        artifacts = Artifacts(directory, target, config)
        artifacts.finish("error", "could not discover tools")
        report, events = check_saved_run(directory)
        assert report["run_id"] == events[-1]["run_id"]

    (first / "report.json").write_bytes((second / "report.json").read_bytes())
    with pytest.raises(AssertionError, match="report and trace run IDs differ"):
        check_saved_run(first)


def test_summary_splits_host_selection_from_model_requests():
    report, events = check_saved_run(EXAMPLE)
    summary = run_summary(report, events)
    assert summary["model_by_role"] == {"classifier": {"turns": 3, "input_tokens": 1652, "output_tokens": 129}}
    assert summary["tool_requests_by_group"] == {
        "host_control": {"set_alert": 1}, "analysis": {"locate": 1}, "text": {"read_file": 1}}
    assert summary["labels"] == {"0": 1} and summary["patches"] == {"skipped": 1}


@pytest.mark.parametrize("via, expected", [
    ("codeact", {"python_execution": {"python": 1}, "text": {"read_lines": 1}}),
    ("mcp", {"other": {"python": 1, "read_lines": 1}}),
])
def test_summary_groups_codeact_requests_by_route(via, expected):
    report, events = check_saved_run(EXAMPLE)
    requests = [{"kind": "tool_request", "tool": name, "via": via}
                for name in ("python", "read_lines")]
    assert run_summary(report, [*requests, events[-1]])["tool_requests_by_group"] == expected


@pytest.mark.parametrize("change, error", [
    ("none", None), ("incomplete", "complete discovery"), ("commit", "target commit"),
    ("exclude", "configuration differs at exclude"), ("empty", "alert count"),
    ("confidence", "differs at confidence"), ("message", "differs at message"),
    ("missing message", "differs at message"),
])
def test_discovery_comparison_against_zero_budget_run(tmp_path, change, error):
    reference = json.loads((EXAMPLE / "report.json").read_text())
    config_text = (EXAMPLE / "config.toml").read_text().replace("1000000", "0")
    config_text = config_text.replace('kind = "mcp"', 'kind = "codeact"')
    if change == "exclude":
        scan_text = (EXAMPLE.parents[1] / "configs" / "mcp-radicale.toml").read_text().split("[model]")[0]
        config_text = scan_text + "[model]" + config_text.split("[model]", 1)[1]
    (tmp_path / "config.toml").write_text(config_text)
    commit = "a" * 40 if change == "commit" else reference["target"]["commit"]
    artifacts = Artifacts(tmp_path, {"input": "/other", "commit": commit}, tomllib.loads(config_text))
    row, = reference["alerts"]
    finding = {key: row[key] for key in ("alert_id", "path", "line", "test_id", "severity", "confidence", "message")}
    if change == "confidence":
        finding["confidence"] = "HIGH"
    elif change == "message":
        finding["message"] += " Changed"
    elif change == "missing message":
        del finding["message"]
    artifacts.findings = [] if change == "empty" else [finding]
    artifacts.discovery_complete = change != "incomplete"
    artifacts.finish("budget_exhausted")

    command = [sys.executable, str(EXAMPLE.parents[1] / "hw2_artifacts.py"),
               str(EXAMPLE), "--compare-discovery", str(tmp_path), "--summary"]
    result = subprocess.run(command, capture_output=True, text=True)
    if error:
        assert result.returncode != 0 and error in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        summary = json.loads(result.stdout)
        assert summary["discovery_match"] is True and summary["labels"] == {"0": 1}
