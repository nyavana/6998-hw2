"""Write HW2 run artifacts and check saved runs offline."""

import argparse
from collections import Counter
import json
from pathlib import Path
import time
import tomllib
import uuid

import jsonschema

from hw2_host import route_remediation


ROOT = Path(__file__).resolve().parent


def strict_loads(text):
    """Reject non-finite constants and numeric overflow accepted by json.loads."""
    value = json.loads(text)
    json.dumps(value, allow_nan=False)
    return value


def validate(value, name):
    jsonschema.Draft202012Validator(json.loads((ROOT / name).read_text())).validate(value)


class Artifacts:
    def __init__(self, output, target, config):
        self.output = Path(output)
        self.target = target
        self.config = config
        self.trace = (self.output / "trace.jsonl").open("x", encoding="utf-8")
        self.run_id = uuid.uuid4().hex
        self.step = 0
        self.terminal = None
        self.findings = []
        self.rows = {}
        self.usage = {"input": 0, "output": 0}
        self.accounting_complete = True
        self.discovery_complete = False

    def emit(self, kind, alert_id=None, **fields):
        if self.terminal is not None:
            raise RuntimeError("trace already terminated")
        event = dict(step=self.step + 1, ts=time.time(), run_id=self.run_id,
                     alert_id=alert_id, kind=kind, **fields)
        validate(event, "trace.schema.json")
        self.trace.write(json.dumps(event, ensure_ascii=False, allow_nan=False) + "\n")
        self.trace.flush()
        self.step += 1

    def charge(self, alert_id, model, usage, *, role="classifier", **fields):
        self.emit("model_call", alert_id, role=role, model=model, usage=usage, **fields)
        for key, value in usage.items():
            self.usage[key] = self.usage.get(key, 0) + value

    @property
    def used(self):
        return self.usage["input"] + self.usage["output"]

    def settle(self, finding, status, label=None, rationale="", evidence=None):
        alert_id = finding["alert_id"]
        if alert_id in self.rows:
            raise RuntimeError("alert already settled")
        row = dict(finding, status=status, label=label, rationale=rationale,
                   evidence=evidence or [])
        self.emit("state_change", alert_id, node="settle", alert_status=status, label=label)
        self.rows[alert_id] = row

    def finish(self, status, reason=""):
        unresolved_status = "budget_exhausted" if status == "budget_exhausted" else "error"
        for finding in self.findings:
            alert_id = finding["alert_id"]
            row = self.rows.get(alert_id)
            if row is None:
                self.settle(finding, unresolved_status,
                            rationale="" if status == "budget_exhausted" else reason[:1000])
                route_remediation(self.rows[alert_id], self.emit)
            elif status != "completed" and row["label"] == 1 and "remediation" not in row:
                skip_reason = reason or f"Run stopped before remediation finished ({status})"
                checks = dict(applies=None, touches_flagged_line=None, clean_rescan=None)
                row["remediation"] = {"status": "skipped", "diff": "", "checks": checks, "reason": skip_reason}
                self.emit("state_change", alert_id, node="remediation", checks=checks, error=skip_reason)
        report = {"run_id": self.run_id, "target": self.target,
                  "scan": dict(bandit_version=self.config["scan"]["bandit_version"],
                               min_severity="MEDIUM", alert_count=len(self.findings)),
                  "budget": dict(max_tokens=self.config["budget"]["max_tokens"],
                                 used_tokens=self.used, exhausted=status == "budget_exhausted"),
                  "alerts": [self.rows[f["alert_id"]] for f in self.findings],
                  "discovery_complete": self.discovery_complete,
                  "accounting_complete": self.accounting_complete,
                  "model": self.config["model"], "terminal_status": status}
        validate(report, "report.schema.json")
        (self.output / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        self.emit("terminal", status=status, usage_total=self.usage)
        self.terminal = status
        self.trace.close()
        return report


def check_artifacts(directory):
    """Shared offline checker: schemas, all six invariants, and row ordering."""
    if not __debug__:
        raise RuntimeError("artifact checks require Python assertions to be enabled")
    directory = Path(directory)
    report = strict_loads((directory / "report.json").read_text())
    with (directory / "trace.jsonl").open(encoding="utf-8") as trace:
        events = [strict_loads(line) for line in trace]
    validate(report, "report.schema.json")
    for event in events:
        validate(event, "trace.schema.json")
    assert [e["step"] for e in events] == list(range(1, len(events) + 1))
    assert [i for i, e in enumerate(events) if e["kind"] == "terminal"] == [len(events) - 1]
    assert len({e["run_id"] for e in events}) == 1, "trace contains multiple run IDs"
    if "run_id" in report:
        assert report["run_id"] == events[-1]["run_id"], "report and trace run IDs differ"
    discovery = [e["step"] for e in events if e["kind"] == "discovery"]
    assert len(discovery) <= 1, "duplicate MCP discovery"
    totals = {"input": 0, "output": 0}
    for event in events:
        if event["kind"] == "model_call":
            for key, value in event["usage"].items():
                totals[key] = totals.get(key, 0) + value
    assert totals == events[-1]["usage_total"]
    assert report["budget"]["used_tokens"] == totals["input"] + totals["output"]
    settlements = [e for e in events if e["kind"] == "state_change" and "alert_status" in e]
    assert len(settlements) == len(report["alerts"]) == report["scan"]["alert_count"]
    assert len({r["alert_id"] for r in report["alerts"]}) == len(report["alerts"])
    routes = [e for e in events if e["kind"] == "routing" and e["decision"] in {"remediate", "skip_remediation"}]
    outcomes = [e for e in events if e["kind"] == "state_change" and e.get("node") == "remediation"]
    assert len(routes) == len(outcomes) == len(settlements)
    terminal = events[-1]["status"]
    if "terminal_status" in report:
        assert report["terminal_status"] == terminal
    for row in report["alerts"]:
        matches = [e for e in settlements if e["alert_id"] == row["alert_id"]]
        assert len(matches) == 1
        assert (matches[0]["alert_status"], matches[0]["label"]) == (row["status"], row["label"])
        route, = [e for e in routes if e["alert_id"] == row["alert_id"]]
        outcome, = [e for e in outcomes if e["alert_id"] == row["alert_id"]]
        assert matches[0]["step"] < route["step"] < outcome["step"]
        assert route["by"] == "runtime"
        assert route["decision"] == ("remediate" if row["label"] == 1 else "skip_remediation")
        remediation = row["remediation"]
        assert outcome["checks"] == remediation["checks"]
        assert "alert_status" not in outcome and "label" not in outcome
        if row["label"] != 1:
            assert remediation["status"] == "skipped"
        if remediation["status"] == "skipped":
            assert remediation["diff"] == "" and all(value is None for value in outcome["checks"].values())
            if row["label"] == 1:
                assert terminal != "completed"
                reason = remediation.get("reason")
                assert isinstance(reason, str) and reason.strip() and outcome.get("error") == reason
        else:
            assert remediation["diff"].strip()
            if remediation["status"] == "rejected":
                assert False in outcome["checks"].values()
    for i, event in enumerate(events):
        if event["kind"] == "tool_request":
            if event.get("via") == "mcp":
                assert discovery and discovery[0] < event["step"], "MCP request before discovery"
            result = events[i + 1]
            assert result["kind"] == "tool_result"
            assert result["tool"] == event["tool"] and result["alert_id"] == event["alert_id"]
            assert event["via"] == result["via"]
            assert result.get("call_id") == event.get("call_id"), "tool result call ID differs from request"
        elif event["kind"] == "tool_result":
            assert i > 0 and events[i - 1]["kind"] == "tool_request"
    keys = [(r["path"], r["line"], r["test_id"]) for r in report["alerts"]]
    assert keys == sorted(keys)
    assert report["budget"]["exhausted"] == (events[-1]["status"] == "budget_exhausted")
    return report, events


def _read_checked_run(directory):
    directory = Path(directory)
    with (directory / "config.toml").open("rb") as source:
        config = tomllib.load(source)
    validate(config, "config.schema.json")
    report, events = check_artifacts(directory)
    assert report["budget"]["max_tokens"] == config["budget"]["max_tokens"], "config budget mismatch"
    for field in ("bandit_version", "min_severity"):
        assert report["scan"][field] == config["scan"][field], f"config scan mismatch: {field}"
    if "model" in report:
        assert report["model"] == config["model"], "config model mismatch"
    kind = config["agent"]["kind"]
    for event in events:
        if event["kind"] == "model_call":
            assert event["model"] == config["model"]["name"], "trace model differs from config"
        elif event["kind"] in ("tool_request", "tool_result"):
            assert event.get("via") == kind, "trace tool route differs from config"
    if kind == "mcp" and events[-1]["status"] == "completed":
        assert any(e["kind"] == "discovery" for e in events), "completed MCP run lacks discovery"
    return config, report, events


def check_saved_run(directory):
    """Check a run's saved config together with its report and trace."""
    _, report, events = _read_checked_run(directory)
    return report, events


def compare_discovery(config, report, other_directory):
    """Compare scanner inputs and ordered findings with another validated run."""
    other_config, other, _ = _read_checked_run(other_directory)
    for name, saved in (("primary run", report), (str(other_directory), other)):
        if saved.get("discovery_complete") is not True:
            raise ValueError(f"{name} lacks a complete discovery")
    if report["target"]["commit"] != other["target"]["commit"]:
        raise ValueError("target commit differs")
    scan, other_scan = config["scan"], other_config["scan"]
    for key in sorted(scan.keys() | other_scan.keys()):
        if key not in scan or key not in other_scan or scan[key] != other_scan[key]:
            raise ValueError(f"scan configuration differs at {key}")
    rows, other_rows = report["alerts"], other["alerts"]
    if len(rows) != len(other_rows):
        raise ValueError(f"alert count differs ({len(rows)} vs {len(other_rows)})")
    fields = ("alert_id", "path", "line", "test_id", "severity", "confidence", "message")
    for index, (row, other_row) in enumerate(zip(rows, other_rows), 1):
        for field in fields:
            if (field in row) != (field in other_row) or row.get(field) != other_row.get(field):
                raise ValueError(f"alert {index} ({row['alert_id']}) differs at {field}")


def run_summary(report, events):
    """Summarize a checked run using provider usage and dispatched requests."""
    roles = {}
    tools = {}
    refusals = []
    groups = {"locate": "analysis", "inspect_dependencies": "analysis",
              "read_file": "text", "inspect_excerpt": "text_and_analysis",
              "propose_edit": "write_and_rescan", "rescan": "write_and_rescan"}
    codeact_groups = {**groups, "python": "python_execution", "read_lines": "text"}
    for event in events:
        if event["kind"] == "model_call":
            role = roles.setdefault(event["role"], {"turns": 0, "input_tokens": 0, "output_tokens": 0})
            role["turns"] += 1
            role["input_tokens"] += event["usage"]["input"]
            role["output_tokens"] += event["usage"]["output"]
        elif event["kind"] == "tool_request":
            name = event["tool"]
            if name == "set_alert" and event["via"] == "mcp" and "call_id" not in event:
                group = "host_control"
            else:
                tool_groups = codeact_groups if event.get("via") == "codeact" else groups
                group = tool_groups.get(name, "other")
            tools.setdefault(group, Counter())[name] += 1
        elif event["kind"] == "tool_result" and not event["ok"] and "refused_by" in event:
            refusals.append({key: event[key] for key in ("step", "alert_id", "tool", "refused_by")})
    rows = report["alerts"]
    return {
        "target": report["target"], "terminal_status": events[-1]["status"],
        "accounting_complete": report.get("accounting_complete"),
        "alerts": len(rows), "model_by_role": roles, "usage": events[-1]["usage_total"],
        "charged_tokens": report["budget"]["used_tokens"], "tool_requests_by_group": tools,
        "refusals": refusals,
        "labels": Counter("unclassified" if r["label"] is None else str(r["label"]) for r in rows),
        "patches": Counter(r["remediation"]["status"] for r in rows),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validate a saved HW2 run offline.")
    parser.add_argument("directory", type=Path, help="directory containing config.toml, report.json and trace.jsonl")
    parser.add_argument("--summary", action="store_true", help="print turn, token, tool, label and patch counts as JSON")
    parser.add_argument("--compare-discovery", metavar="OTHER_RUN", type=Path,
                        help="require matching complete scanner inventories in both saved runs")
    args = parser.parse_args()
    config, report, events = _read_checked_run(args.directory)
    if args.compare_discovery:
        try:
            compare_discovery(config, report, args.compare_discovery)
        except ValueError as exc:
            parser.exit(1, f"discovery comparison failed: {exc}\n")
    if args.summary:
        summary = run_summary(report, events)
        if args.compare_discovery:
            summary["discovery_match"] = True
        print(json.dumps(summary, indent=2))
    else:
        print(f"status={events[-1]['status']} alerts={len(report['alerts'])} events={len(events)} "
              f"tokens={report['budget']['used_tokens']}" + (" discovery=match" if args.compare_discovery else ""))
