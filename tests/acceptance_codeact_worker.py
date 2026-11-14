"""Explicit stock-launcher acceptance check using two inert arithmetic findings."""

import json
import os
from pathlib import Path
import re
import runpy
import sys
from unittest.mock import Mock

import pytest

import hw2_cli
import hw2_runtime
from hw2_artifacts import check_saved_run
from hw2_provider import CODEACT_PROMPT
from hw2_staging import OWASP_COMMIT
from test_codeact_discovery import benchmark
from test_codeact_worker_lifecycle import check_arithmetic_state


def test_stock_worker_retains_assignment_after_an_ordinary_error(benchmark, tmp_path, monkeypatch):
    check_arithmetic_state(benchmark, tmp_path, monkeypatch, fixed_worker=False)


def test_stock_worker_reuses_cldk_and_resets_between_findings(tmp_path, monkeypatch):
    checkout = Path(__file__).resolve().parents[1]
    source, stage, output = (tmp_path / part for part in ("source", "stage", "output"))
    (source / "testcode").mkdir(parents=True)
    (source / "helpers").mkdir()
    (source / "app.py").touch()
    pin = tmp_path / "target-commit"
    pin.write_text(OWASP_COMMIT)
    monkeypatch.setattr(hw2_cli, "TARGET_COMMIT_FILE", pin)
    monkeypatch.setattr(hw2_cli, "PACKAGED_TARGET", source)
    monkeypatch.setattr(hw2_cli, "CODEACT_WORKSPACE", stage)
    monkeypatch.setenv("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    initialize = re.findall(r"^```python\n(.*?)\n```$", CODEACT_PROMPT.read_text(), re.M | re.S)[0]
    flagged = '    display = "/tmp/arithmetic-example"\n'
    cases = [("first_handler", "total", ["total", "value"]), ("second_handler", "0", ["value"])]
    paths, replies = [], []
    for number, (handler, returned, _) in enumerate(cases, 11):
        path = f"testcode/BenchmarkTest{number:05d}.py"
        paths.append(path)
        (source / path).write_text(f"def {handler}(value):\n{flagged}    total = value + 1\n    return {returned}\n")
        # This fresh query uses the analysis and site created by the prompt's first cell.
        query = (
            "import json, os\n"
            "assert 'previous_handler' not in globals()\n"
            "previous_handler = site.callable.name\n"
            f"assert previous_handler == {handler!r}\n"
            "edges = analysis.get_ddg(site.callable.signature, page_size=32).edges\n"
            "print(json.dumps([os.getpid(), sorted({edge.var for edge in edges if edge.var})]))"
        )
        for suffix, tool, args in [
            ("init", "python", {"code": initialize}),
            ("query", "python", {"code": query}),
            ("read", "read_lines", {"start_line": 2, "end_line": 2}),
        ]:
            replies.append({"type": "function_call", "name": tool, "call_id": f"{handler}-{suffix}",
                            "arguments": json.dumps(args)})
        answer = {"label": 0, "rationale": "The string is used only for display.",
                  "evidence": [{"path": path, "start_line": 2, "end_line": 2}]}
        replies.append({"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": json.dumps(answer)}]})

    provider = Mock(side_effect=[{"status": "completed", "output": [item],
                                  "usage": {"input_tokens": 10, "output_tokens": 5}} for item in replies])
    monkeypatch.setattr(hw2_runtime, "OpenAIProvider", lambda: provider)
    entry = checkout / "hw2-agent"
    monkeypatch.setattr(sys, "argv", [str(entry), "--input", str(stage), "--output", str(output),
                                      "--config", str(checkout / "configs/codeact.toml")])
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(entry), run_name="__main__")

    report, events = check_saved_run(output)
    assert [row["path"] for row in report["alerts"]] == paths
    assert exited.value.code == 0, report["alerts"][0]["rationale"]
    assert report["terminal_status"] == "completed" and provider.call_count == len(replies)
    assert report["budget"]["used_tokens"] == 15 * len(replies)
    worker_pids = set()
    for index, ((handler, _, expected_vars), row) in enumerate(zip(cases, report["alerts"], strict=True)):
        path = paths[index]
        assert (row["line"], row["test_id"], row["label"]) == (2, "B108", 0)
        assert row["evidence"] == [{"path": path, "start_line": 2, "end_line": 2}]
        call_ids = [f"{handler}-{suffix}" for suffix in ("init", "query", "read")]
        paired = [(e["kind"], e["call_id"]) for e in events
                  if e.get("alert_id") == row["alert_id"] and "call_id" in e]
        assert paired == [(kind, cid) for cid in call_ids for kind in ("tool_request", "tool_result")]
        history = provider.call_args_list[index * 4 + 3].args[0]["input"]
        outputs = [item for item in history if item.get("type") == "function_call_output"]
        assert [item["call_id"] for item in outputs] == call_ids
        feedback = [json.loads(item["output"]) for item in outputs]
        assert all(item["ok"] for item in feedback), feedback
        init, query, read = [item.get("result", item) for item in feedback]
        assert init["stdout"].strip() == path[:-3].replace("/", ".") + "." + handler
        child_pid, variables = json.loads(query["stdout"])
        assert child_pid != os.getpid() and variables == expected_vars
        worker_pids.add(child_pid)
        assert read["lines"] == [{"path": path, "line": 2, "text": flagged}]
    assert len(worker_pids) == len(cases)
