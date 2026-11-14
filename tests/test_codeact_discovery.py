from contextlib import asynccontextmanager
import asyncio
from hashlib import sha256
import os
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import hw2_cli
from hw2_artifacts import check_saved_run
from hw2_host import CodeActSource, dispatch_case_action
from hw2_staging import OWASP_COMMIT, staged_source_manifest


CONFIG = Path(__file__).resolve().parents[1] / "configs/codeact.toml"
CASE = "testcode/BenchmarkTest00011.py"
SOURCE = 'first = "/tmp/example-first"\nsecond = "/tmp/example-second"\n'


def test_case_dispatch_invokes_only_registered_and_offered_actions():
    from unittest.mock import AsyncMock

    handler = AsyncMock(return_value={"ok": True, "result": 5})
    handlers = {"add_one": handler}
    offered = [{"name": "add_one", "parameters": {"type": "object", "properties": {"value": {"type": "integer"}},
                "required": ["value"], "additionalProperties": False}}]

    async def check():
        for args, declarations, registered in [({"value": 4}, [], handlers), ({"value": 4}, offered, {}),
                                              ({"value": "4"}, offered, handlers), ([], offered, handlers)]:
            result = await dispatch_case_action("add_one", args, declarations, registered)
            assert result["refused_by"] == "dispatcher" and result["ok"] is False
        handler.assert_not_called()
        assert await dispatch_case_action("add_one", {"value": 4}, offered, handlers) == {"ok": True, "result": 5}
        handler.assert_awaited_once_with(value=4)

    asyncio.run(check())


@pytest.fixture
def benchmark(tmp_path, monkeypatch):
    packaged = tmp_path / "packaged"
    workspace = tmp_path / "workspace"
    pin = tmp_path / "target-commit"
    (packaged / "testcode").mkdir(parents=True)
    (packaged / CASE).write_text(SOURCE)
    (packaged / "helpers").mkdir()
    (packaged / "app.py").write_text("raise AssertionError('target code executed')\n")
    (packaged / "expectedresults.csv").write_text("withheld\n")
    pin.write_text(OWASP_COMMIT + "\n")
    monkeypatch.setattr(hw2_cli, "PACKAGED_TARGET", packaged)
    monkeypatch.setattr(hw2_cli, "CODEACT_WORKSPACE", workspace)
    monkeypatch.setattr(hw2_cli, "TARGET_COMMIT_FILE", pin)
    monkeypatch.setattr(hw2_cli, "Client", lambda *a, **kw: pytest.fail("unexpected MCP client"))
    return packaged, workspace, pin


def run_cli(workspace, output, config_text):
    config = output.with_suffix(".toml")
    config.write_text(config_text)
    provider = Mock(side_effect=AssertionError("unexpected provider call"))
    code = hw2_cli.main(["--input", str(workspace), "--config", str(config),
                         "--output", str(output)], provider=provider)
    provider.assert_not_called()
    return code


def test_first_finding_launcher_limits_actions_and_credits_returned_lines(tmp_path, monkeypatch):
    from scripts import run_first_codeact_finding as pilot

    root = tmp_path / "stage"
    pin = tmp_path / "pin"
    for tree in (root, pin):
        (tree / "testcode").mkdir(parents=True)
        (tree / CASE).write_bytes(b"first = 1\r\nsecond = 2\n")
    monkeypatch.setattr(pilot, "PACKAGED_TARGET", pin)
    monkeypatch.setattr(pilot, "SOURCE_DIGEST", sha256((pin / CASE).read_bytes()).hexdigest())
    finding = {"path": CASE, "line": 47, "test_id": "B608"}
    case = pilot.FirstFinding({"root": root, "case_dir": tmp_path}, finding)
    for code in ("print(42)", "print(42)\nread_lines(1, 2)"):
        refusal = asyncio.run(case.dispatch("python", {"code": code}, case.tools))
        assert refusal["refused_by"] == "dispatcher" and case.observed_line_count == 0
    result = asyncio.run(case.dispatch("python", {"code": "read_lines(1, 1)"}, case.tools))
    assert result["result"]["lines"] == [{"path": CASE, "line": 1, "text": "first = 1\r\n"}]
    with pytest.raises(ValueError, match="fully observed"):
        case.evidence([{"path": CASE, "start_line": 1, "end_line": 2}])
    (root / CASE).write_bytes(b"changed = 1\n")
    with pytest.raises(ValueError, match="differs from its clean OWASP pin"):
        pilot.FirstFinding({"root": root}, finding)


def test_scan_stages_only_approved_files_and_reuses_prepared_workspace(benchmark, tmp_path):
    packaged, workspace, _ = benchmark
    original = {p.relative_to(packaged): p.read_bytes() for p in packaged.rglob("*") if p.is_file()}
    output = tmp_path / "zero"
    zero = CONFIG.read_text().replace("max_tokens = 1000000", "max_tokens = 0")
    assert not workspace.exists()
    assert run_cli(workspace, output, zero) == 0
    report, events = check_saved_run(output)
    assert {p.name for p in workspace.iterdir()} == {"app.py", "helpers", "testcode"}
    assert (workspace / CASE).read_bytes() == original[Path(CASE)]
    assert (workspace / "app.py").read_bytes() == original[Path("app.py")]
    assert report["target"]["commit"] == OWASP_COMMIT and report["discovery_complete"]
    assert report["terminal_status"] == "budget_exhausted"
    assert report["budget"] == {"max_tokens": 0, "used_tokens": 0, "exhausted": True}
    assert [(r["alert_id"], r["path"], r["line"], r["test_id"], r["status"], r["label"])
            for r in report["alerts"]] == [
        (f"alert-{i:06d}", CASE, i, "B108", "budget_exhausted", None) for i in (1, 2)
    ]
    assert all(e["kind"] not in {"model_call", "tool_request", "tool_result", "discovery"} for e in events)

    (workspace / CASE).write_text('first = "example"\n')
    empty = tmp_path / "empty"
    assert run_cli(workspace, empty, CONFIG.read_text()) == 0
    report, events = check_saved_run(empty)
    assert report["terminal_status"] == "completed" and report["alerts"] == []
    assert report["discovery_complete"] and report["budget"]["used_tokens"] == 0
    assert {p.relative_to(packaged): p.read_bytes() for p in packaged.rglob("*") if p.is_file()} == original


def test_funded_findings_report_unavailable_dispatcher(benchmark, tmp_path):
    _, workspace, _ = benchmark
    output = tmp_path / "funded"
    unavailable = Mock(return_value=None)
    provider = Mock()
    assert hw2_cli.main(["--input", str(workspace), "--config", str(CONFIG), "--output", str(output)],
                        provider=provider, open_case=unavailable) == 1
    unavailable.assert_called_once()
    provider.assert_not_called()
    report, events = check_saved_run(output)
    assert report["terminal_status"] == "error" and len(report["alerts"]) == 2
    assert all(r["status"] == "error" and "benchmark action dispatcher" in r["rationale"].lower()
               for r in report["alerts"])
    assert all(e["kind"] not in {"model_call", "tool_request", "tool_result"} for e in events)


def test_case_factory_cannot_rewrite_scanner_records(benchmark, tmp_path):
    _, workspace, _ = benchmark
    output = tmp_path / "output"
    opened = []

    def open_case(bindings, finding, conversation):
        opened.append(finding["alert_id"])
        finding.update(alert_id="alert-000002", path="factory-local.py", local_note=True)
        return None

    provider = Mock(side_effect=AssertionError("unexpected provider call"))
    code = hw2_cli.main(["--input", str(workspace), "--output", str(output), "--config", str(CONFIG)],
                        provider=provider, open_case=open_case)
    assert code == 1 and opened == ["alert-000001"]
    provider.assert_not_called()
    report, _ = check_saved_run(output)
    assert [(row["alert_id"], row["path"], row["line"]) for row in report["alerts"]] == [
        ("alert-000001", CASE, 1), ("alert-000002", CASE, 2)
    ]


def test_manifest_detects_replacements_without_following_links_or_opening_special_files(tmp_path):
    root = tmp_path / "stage"
    root.mkdir()
    for name in ("removed.py", "link.py", "pipe.py", "modified.py"):
        (root / name).write_bytes(b"before")
    baseline = staged_source_manifest(root)
    for name in ("removed.py", "link.py", "pipe.py"):
        (root / name).unlink()
    (root / "link.py").symlink_to(tmp_path, target_is_directory=True)
    os.mkfifo(root / "pipe.py")
    (root / "modified.py").write_bytes(b"change")
    (root / "new").mkdir()
    (root / "new" / "nested").touch()
    current = staged_source_manifest(root, baseline)
    assert current["link.py"] == current["pipe.py"] == "unsafe"
    assert current["new"] == "added" and "new/nested" not in current
    assert current["modified.py"] != baseline["modified.py"] and "removed.py" not in current


@pytest.mark.parametrize("change_after", [1, 2], ids=["before-next-finding", "after-last-finding"])
def test_workspace_change_during_case_cleanup_stops_run(benchmark, tmp_path, change_after):
    packaged, workspace, _ = benchmark
    original = (packaged / "app.py").read_bytes()
    output = tmp_path / "changed"
    opened = []

    @asynccontextmanager
    async def open_case(bindings, finding, conversation):
        opened.append(finding["alert_id"])
        source = CodeActSource(CASE, (bindings["root"] / CASE).read_bytes())
        excerpt = source.read_lines(1, 2)
        conversation.append({"role": "user", "content": json.dumps(excerpt)})
        yield SimpleNamespace(tools=[], proposal_tools=[], observed_line_count=source.observed_line_count,
                              evidence=source.evidence)
        if len(opened) == change_after:
            (bindings["root"] / "app.py").write_text("# changed during cleanup\n")

    answer = {"label": 0, "rationale": "The strings are only assigned to variables.",
              "evidence": [{"path": CASE, "start_line": 1, "end_line": 2}]}
    provider = Mock(return_value={"status": "completed", "usage": {"input_tokens": 5, "output_tokens": 3},
                                  "output": [{"type": "message", "role": "assistant", "content": [
                                      {"type": "output_text", "text": json.dumps(answer)}]}]})
    code = hw2_cli.main(["--input", str(workspace), "--output", str(output), "--config", str(CONFIG)],
                        provider=provider, open_case=open_case)

    report, events = check_saved_run(output)
    assert code == 1 and report["terminal_status"] == "error"
    assert opened == [row["alert_id"] for row in report["alerts"][:change_after]]
    assert provider.call_count == change_after and report["accounting_complete"]
    assert report["budget"]["used_tokens"] == 8 * change_after
    change, = [event for event in events if "changed_paths" in event]
    assert change["alert_id"] == opened[-1] and change["changed_paths"] == ["app.py"]
    assert all(row["status"] == "error" for row in report["alerts"][change_after:])
    assert (packaged / "app.py").read_bytes() == original


@pytest.mark.parametrize("managed", [False, True], ids=["direct-session", "context-manager"])
def test_cancelled_dispatch_pairs_batch_and_closes_case(benchmark, tmp_path, managed):
    _, workspace, _ = benchmark
    scratch = []
    executed = []
    closed = []

    async def dispatch(name, args, offered):
        executed.append(name)
        asyncio.current_task().cancel()
        await asyncio.sleep(0)

    @asynccontextmanager
    async def manage(session):
        try:
            yield session
        finally:
            await session.close()

    def open_case(bindings, finding, conversation):
        scratch.append(bindings["case_dir"])

        async def close():
            assert bindings["case_dir"].is_dir()
            closed.append(finding["alert_id"])

        session = SimpleNamespace(tools=[], proposal_tools=[], observed_line_count=0,
                                  dispatch=dispatch, close=close)
        return manage(session) if managed else session

    calls = [{"type": "function_call", "name": "inert", "call_id": call_id, "arguments": "{}"}
             for call_id in ("first", "second")]
    provider = Mock(return_value={"status": "completed", "output": calls,
                                  "usage": {"input_tokens": 5, "output_tokens": 3}})
    output = tmp_path / "output"
    code = hw2_cli.main(["--input", str(workspace), "--output", str(output), "--config", str(CONFIG)],
                        provider=provider, open_case=open_case)
    assert code == 1 and executed == ["inert"] and not scratch[0].exists()
    assert closed == ["alert-000001"]
    report, events = check_saved_run(output)
    assert report["terminal_status"] == "error" and report["accounting_complete"]
    assert report["budget"]["used_tokens"] == 8 and len(report["alerts"]) == 2
    results = [event for event in events if event["kind"] == "tool_result"]
    assert [(event["call_id"], event["ok"]) for event in results] == [("first", False), ("second", False)]
    assert "CancelledError" in results[0]["error"] and "cancelled" in results[1]["error"]


@pytest.mark.parametrize("exit_mode", ["cutoff", "provider-error", "suppressed-error"])
def test_case_closes_before_scratch_cleanup_on_early_exit(benchmark, tmp_path, exit_mode):
    _, workspace, _ = benchmark
    closed = []

    @asynccontextmanager
    async def open_case(bindings, finding, conversation):
        scratch = bindings["case_dir"]
        try:
            yield SimpleNamespace(tools=[], proposal_tools=[], observed_line_count=0)
        except RuntimeError:
            if exit_mode != "suppressed-error":
                raise
        finally:
            assert scratch.is_dir() and bindings["path"] == finding["path"] and conversation
            closed.append(scratch)

    if exit_mode == "cutoff":
        provider = Mock(return_value={"status": "completed", "output": [],
                                     "usage": {"input_tokens": 999999, "output_tokens": 1}})
    else:
        provider = Mock(side_effect=RuntimeError("synthetic provider error"))
    output = tmp_path / "output"
    code = hw2_cli.main(["--input", str(workspace), "--output", str(output), "--config", str(CONFIG)],
                        provider=provider, open_case=open_case)
    report, events = check_saved_run(output)
    expected = (0, "budget_exhausted") if exit_mode == "cutoff" else (1, "error")
    assert (code, report["terminal_status"]) == expected
    provider.assert_called_once()
    scratch, = closed
    assert not scratch.exists()
    assert events[-1]["kind"] == "terminal" and len(report["alerts"]) == 2


def test_scan_failure_records_incomplete_discovery_and_exact_config(benchmark, tmp_path):
    packaged, workspace, _ = benchmark
    (packaged / CASE).write_text("def broken(:\n")
    output = tmp_path / "failed"
    config = CONFIG.read_text().replace("\n", "\r\n")
    assert run_cli(workspace, output, config) == 1
    report, events = check_saved_run(output)
    assert (output / "config.toml").read_bytes() == config.encode()
    assert report["terminal_status"] == "error" and report["alerts"] == []
    assert not report["discovery_complete"] and report["accounting_complete"]
    assert report["budget"]["used_tokens"] == 0 and not report["budget"]["exhausted"]
    assert any("Bandit reported scan errors" in e.get("error", "") for e in events)


@pytest.mark.parametrize("mismatch", ["scan", "pin"])
def test_preflight_rejects_unapproved_scan_or_revision(benchmark, tmp_path, mismatch):
    _, workspace, pin = benchmark
    config = CONFIG.read_text()
    if mismatch == "scan":
        config = config.replace("testcode/BenchmarkTest000*.py", "testcode/*.py")
    else:
        pin.write_text("0" * 40 + "\n")
    output = tmp_path / "rejected"
    assert run_cli(workspace, output, config) == 2
    assert not workspace.exists() and not output.exists()
