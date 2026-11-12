from contextlib import asynccontextmanager, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import re
import sys
import tomllib
from unittest.mock import Mock

import pytest

import hw2_cli
from hw2_artifacts import check_saved_run
from hw2_example import ExampleWorkspace
from hw2_staging import OWASP_COMMIT
from hw2_provider import estimated_input, function_call_output, request
from hw2_runtime import codeact_case


def test_prompt_analyzes_only_the_selected_case(tmp_path, monkeypatch):
    monkeypatch.setenv("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    checkout = Path(__file__).resolve().parents[1]
    config = tomllib.loads((checkout / "configs/codeact.toml").read_text())
    saved = (checkout / "prompts/codeact.md").read_text()
    monkeypatch.chdir(tmp_path)
    payload = request(config, [], [])
    prompt = payload["instructions"]
    assert prompt.startswith("Current stage: Classification.") and prompt.endswith(saved)
    assert estimated_input(payload) >= len(saved.encode("utf-8"))
    remediation = request(config, [], [], remediation=True)["instructions"]
    assert remediation.startswith("Current stage: Remediation.") and remediation.endswith(saved)
    initialize, query = re.findall(r"^```python\n(.*?)\n```$", prompt, re.MULTILINE | re.DOTALL)

    root = tmp_path / "target"
    cases = root / "testcode"
    cases.mkdir(parents=True)
    (cases / "unrelated.json").write_text('{"other_case_setting": true}\n')
    examples = [
        ("testcode/BenchmarkTest00011.py", "first_handler", "total", {"value", "total"}),
        ("testcode/BenchmarkTest00012.py", "second_handler", "0", {"value"}),
    ]
    for path, name, returned, _ in examples:
        (root / path).write_text(f"def {name}(value):\n    total = value + 1\n    return {returned}\n")

    before = {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    for path, name, _, expected_dependencies in examples:
        finding = {"path": path, "line": 2}
        with codeact_case(root, finding) as (kernel, messages):
            case_dir = kernel["case_dir"]
            assert list(case_dir.iterdir()) == []
            assert len(messages) == 1 and json.loads(messages[0]["content"]) == finding
            first_input = request(config, messages, [])["input"]
            # Simulate the first provider call using the fixed, reviewed initialization block.
            call = {"type": "function_call", "name": "python", "call_id": "init",
                    "arguments": json.dumps({"code": initialize})}
            with redirect_stdout(StringIO()) as stdout:
                exec(initialize, kernel)
            printed = stdout.getvalue()
            print(printed, end="")
            messages.extend([call, function_call_output(call["call_id"], {"ok": True, "stdout": printed})])
            next_input = request(config, messages, [])["input"]
            assert next_input[-2] == call
            reply = next_input[-1]
            assert reply["type"] == "function_call_output" and reply["call_id"] == call["call_id"]
            assert json.loads(reply["output"]) == {"ok": True, "stdout": kernel["site"].callable.signature + "\n"}
            assert kernel["site"].module.path == path
            assert kernel["site"].callable.name == name
            analysis = kernel["analysis"]
            assert "page" not in kernel
            exec(query, kernel)
            assert kernel["analysis"] is analysis
            view = analysis.get_application_view()
            assert set(view.symbol_table) == {path}
            assert not any(p.endswith("unrelated.json") for p in view.artifacts)
            assert kernel["page"].next_cursor is None
            assert {edge.var for edge in kernel["page"].edges} == expected_dependencies
        assert not case_dir.exists() and not kernel and not messages
        assert len(first_input) == 1 and len(next_input) == 3

    assert {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()} == before
    assert {p.name for p in root.iterdir()} == {"testcode"}


def test_codeact_case_releases_state_when_an_action_fails(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    with pytest.raises(RuntimeError, match="fixture failure"):
        with codeact_case(root, {"path": "arithmetic.py", "line": 1}) as (bindings, messages):
            scratch = bindings["case_dir"]
            (scratch / "partial").write_text("partial result")
            bindings["case_dir"] = root
            raise RuntimeError("fixture failure")
    assert root.is_dir()
    assert not scratch.exists() and not bindings and not messages


def test_replay_reviewed_arithmetic_calls_through_cli(tmp_path, monkeypatch):
    from cldk import CLDK
    from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig

    monkeypatch.setenv("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    tests = Path(__file__).resolve().parent
    config = tests.parent / "configs/codeact.toml"
    root = tmp_path / "target"
    (root / "testcode").mkdir(parents=True)
    (root / "helpers").mkdir()
    (root / "app.py").touch()
    pin = tmp_path / "target-commit"
    pin.write_text(OWASP_COMMIT)
    monkeypatch.setattr(hw2_cli, "TARGET_COMMIT_FILE", pin)
    monkeypatch.setattr(hw2_cli, "CODEACT_WORKSPACE", root)

    actions = (
        "analysis = CLDK.python(project_path=str(project), target_files=[str(project / path)], "
        "analysis_level='program_dependency_graph', backend=PyCodeAnalyzerConfig(cache_dir=cache))\n"
        "site = analysis.locate(path, line)\n"
        "print(site.callable.signature)",
        "edges = analysis.get_ddg(site.callable.signature, page_size=32).edges\n"
        "print(sorted({edge.var for edge in edges}))",
    )
    cases = [
        ("testcode/BenchmarkTest00011.py", "first_handler", "total", ["total", "value"]),
        ("testcode/BenchmarkTest00012.py", "second_handler", "0", ["value"]),
    ]
    replies = []
    for path, handler, returned, _ in cases:
        (root / path).write_text(
            f"def {handler}(value):\n"
            '    display = "/tmp/arithmetic-example"\n'
            "    total = value + 1\n"
            f"    return {returned}\n"
        )
        span = {"path": path, "start_line": 2, "end_line": 2}
        calls = [(f"{handler}-locate", "python", {"code": actions[0]}),
                 (f"{handler}-dependencies", "python", {"code": actions[1]}),
                 (f"{handler}-excerpt", "inspect_excerpt", {})]
        items = [{"type": "function_call", "call_id": call_id, "name": name,
                  "arguments": json.dumps(args)} for call_id, name, args in calls]
        answer = {"label": 0, "rationale": "The path is only display text.", "evidence": [span]}
        items.append({"type": "message", "role": "assistant",
                      "content": [{"type": "output_text", "text": json.dumps(answer)}]})
        replies.extend({"status": "completed", "output": [item],
                        "usage": {"input_tokens": 10, "output_tokens": 5}} for item in items)

    states = []

    @asynccontextmanager
    async def open_case(bindings, finding, conversation):
        path = finding["path"]
        scratch = bindings["case_dir"]
        states.append((scratch, bindings, conversation))
        assert "analysis" not in bindings and len(conversation) == 1
        reviewed = iter(actions)

        class ArithmeticReplay(ExampleWorkspace):
            tools = [*ExampleWorkspace.tools, {"name": "python", "type": "function", "strict": True,
                     "description": "Run the scripted arithmetic checks.",
                     "parameters": {"type": "object", "properties": {"code": {"type": "string"}},
                                    "required": ["code"], "additionalProperties": False}}]

            async def dispatch(self, name, args, offered):
                if name != "python":
                    return await super().dispatch(name, args, offered)
                action = next(reviewed)
                assert self.tools[-1] in offered and args == {"code": action}
                with redirect_stdout(StringIO()) as stdout:
                    exec(action, bindings)  # Execute the fixed test script.
                return {"ok": True, "stdout": stdout.getvalue()}

        workspace = ArithmeticReplay(scratch, finding, (root / path).read_text())
        bindings.update(CLDK=CLDK, PyCodeAnalyzerConfig=PyCodeAnalyzerConfig,
                        project=workspace._project, cache=workspace._cache)
        yield workspace
        assert scratch.is_dir() and bindings["analysis"] and conversation

    provider = Mock(side_effect=replies)
    output = tmp_path / "run"
    code = hw2_cli.main(["--input", str(root), "--output", str(output), "--config", str(config)],
                        provider=provider, open_case=open_case)
    report, events = check_saved_run(output)
    assert code == 0 and report["terminal_status"] == "completed"
    assert provider.call_count == len(replies) == 8
    assert report["budget"]["used_tokens"] == 8 * (10 + 5)
    assert len(states) == 2 and all(not scratch.exists() and not b and not c for scratch, b, c in states)
    for index, (row, (path, handler, _, dependencies)) in enumerate(zip(report["alerts"], cases, strict=True)):
        assert (row["path"], row["line"], row["test_id"], row["label"]) == (path, 2, "B108", 0)
        assert row["evidence"] == [{"path": path, "start_line": 2, "end_line": 2}]
        history = provider.call_args_list[index * 4 + 3].args[0]["input"]
        results = [item for item in history if item.get("type") == "function_call_output"]
        assert [r["call_id"] for r in results] == [f"{handler}-{step}" for step in ("locate", "dependencies", "excerpt")]
        expected_signature = path[:-3].replace("/", ".") + "." + handler
        assert json.loads(results[0]["output"]) == {"ok": True, "stdout": expected_signature + "\n"}
        assert json.loads(results[1]["output"]) == {"ok": True, "stdout": f"{dependencies}\n"}
        excerpt = json.loads(results[2]["output"])["result"]["lines"]
        assert {line["path"] for line in excerpt} == {path}
        assert [(e["kind"], e["call_id"]) for e in events
                if e.get("alert_id") == row["alert_id"] and "call_id" in e] == [
            (kind, r["call_id"]) for r in results for kind in ("tool_request", "tool_result")]
