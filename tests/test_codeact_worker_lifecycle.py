"""Exercise the runtime's per-finding subprocess lifetime with fixed arithmetic commands."""

import asyncio
from contextlib import asynccontextmanager
import json
import os
import runpy
import sys
from unittest.mock import Mock

import pytest

import hw2_case
import hw2_runtime
from hw2_artifacts import check_saved_run
from hw2_worker import worker_process
from test_codeact_cli import response, tool_call
from test_codeact_discovery import CASE, CONFIG, benchmark


ARITHMETIC_PROGRAMS = {
    "assign": "n = 7",
    "increment": 'n += 1\nraise ValueError("demo")',
    "read": "print(n)",
    "fresh": 'print("fresh" if "n" not in globals() else "occupied")',
}


ARITHMETIC_CHILD = """
import json
import os
import sys

assert "OPENAI_API_KEY" not in os.environ
for line in sys.stdin:
    command = line.strip()
    try:
        if command == "assign":
            n = 7
            output = ""
        elif command == "increment":
            n += 1
            raise ValueError("demo")
        elif command == "read":
            output = str(n) + "\\n"
        elif command == "fresh":
            output = ("fresh" if "n" not in globals() else "occupied") + "\\n"
        else:
            raise AssertionError("unknown arithmetic fixture command")
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}))
    else:
        print(json.dumps({"ok": True, "result": {"stdout": output, "stderr": "",
                                                "stdout_truncated": False, "stderr_truncated": False}}))
"""


def test_arithmetic_state_lasts_one_finding(benchmark, tmp_path, monkeypatch):
    check_arithmetic_state(benchmark, tmp_path, monkeypatch, fixed_worker=True)


def check_arithmetic_state(benchmark, tmp_path, monkeypatch, *, fixed_worker):
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-parent-only")
    _, stage, _ = benchmark
    workers = []
    commands_by_code = {code: command for command, code in ARITHMETIC_PROGRAMS.items()}

    @asynccontextmanager
    async def open_worker(bindings):
        # A numbered read has already finished before the host starts this worker.
        last_read = provider.call_args.args[0]["input"][-1]
        assert last_read["type"] == "function_call_output" and last_read["call_id"] == f"case-{bindings['line']}-read"
        if workers:
            previous, previous_scratch = workers[-1]
            assert previous.returncode is not None and not previous_scratch.exists()
        scratch = bindings["case_dir"]
        async with worker_process(sys.executable, "-I", "-S", "-u", "-c", ARITHMETIC_CHILD, cwd=scratch) as proc:
            workers.append((proc, scratch))

            async def run(code, *, proposal_file=None):
                assert proposal_file is None
                async with asyncio.timeout(5):
                    proc.stdin.write((commands_by_code[code] + "\n").encode("ascii"))
                    await proc.stdin.drain()
                    reply = await proc.stdout.readline()
                return json.loads(reply)

            yield run
        assert scratch.is_dir()
        with pytest.raises(ChildProcessError):
            os.waitpid(proc.pid, os.WNOHANG)

    replies = []
    for line, batches in enumerate(([("assign", "increment"), ("read",)], [("fresh",)]), 1):
        replies.append(tool_call("read_lines", f"case-{line}-read", start_line=line, end_line=line))
        for batch in batches:
            calls = [tool_call("python", command, code=ARITHMETIC_PROGRAMS[command]) for command in batch]
            turn = calls[0]
            for call in calls[1:]:
                turn["output"].extend(call["output"])
            replies.append(turn)
        answer = {"label": 0, "rationale": "The string is only assigned to a variable.",
                  "evidence": [{"path": CASE, "start_line": line, "end_line": line}]}
        replies.append(response({"type": "message", "role": "assistant", "content": [
            {"type": "output_text", "text": json.dumps(answer)}]}))

    provider = Mock(side_effect=replies)
    output = tmp_path / "output"
    if fixed_worker:
        monkeypatch.setattr(hw2_case, "open_action_worker", open_worker)
    monkeypatch.setattr(hw2_runtime, "OpenAIProvider", lambda: provider)
    entry = CONFIG.parents[1] / "hw2-agent"
    monkeypatch.setattr(sys, "argv", [str(entry), "--input", str(stage), "--output", str(output),
                                      "--config", str(CONFIG)])
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(entry), run_name="__main__")
    report, events = check_saved_run(output)
    assert exited.value.code == 0 and report["terminal_status"] == "completed", report["alerts"][0]["rationale"]
    assert provider.call_count == len(replies)
    if fixed_worker:
        assert len({proc.pid for proc, _ in workers}) == 2
        assert all(not scratch.exists() for _, scratch in workers)
    actions = [e for e in events if e["kind"] == "tool_result" and e["tool"] == "python"]
    assert [e["call_id"] for e in actions] == ["assign", "increment", "read", "fresh"]
    assigned, failed, read, fresh = actions
    for action, expected in ((assigned, ""), (read, "8\n"), (fresh, "fresh\n")):
        assert action["ok"] and action["result"] == {
            "stdout": expected, "stderr": "", "stdout_truncated": False, "stderr_truncated": False,
        }
    assert not failed["ok"] and "demo" in failed["error"]
    prior = provider.call_args_list[2].args[0]["input"]
    error_output, = [item for item in prior if item.get("type") == "function_call_output"
                     and item.get("call_id") == "increment"]
    assert json.loads(error_output["output"])["error"] == failed["error"]


def test_cancelling_action_reaps_worker(tmp_path):
    async def check():
        started = asyncio.get_running_loop().create_future()

        async def run():
            async with worker_process(sys.executable, "-I", "-c", "input()", cwd=tmp_path) as process:
                started.set_result(process)
                await asyncio.Event().wait()

        task = asyncio.create_task(run())
        async with asyncio.timeout(5):
            process = await started
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert process.returncode is not None
        with pytest.raises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)

    asyncio.run(check())


def test_host_worker_feedback_preserves_only_bounded_output():
    result = hw2_case._feedback({"ok": True, "result": {
        "stdout": "x" * 8191 + "é", "stderr": "", "stdout_truncated": False, "stderr_truncated": True,
        "lines": [{"line": 7}], "applies": True,
    }})
    assert result == {"ok": True, "result": {"stdout": "x" * 8191, "stderr": "",
                                             "stdout_truncated": True, "stderr_truncated": True}}
    error = hw2_case._feedback({"ok": False, "error": "é" * 5000, "refused_by": "kernel"})
    assert error == {"ok": False, "error": "é" * 4096}
    with pytest.raises(ValueError, match="invalid worker output"):
        hw2_case._feedback({"ok": True, "result": {"stdout": ""}})


def test_profile_replies_progress_while_worker_writes_large_diagnostics(tmp_path):
    from hw2_worker import OUTPUT_LIMIT, capture_worker_stream
    from scripts.profile_codeact_worker import read_reply

    child = """
import sys
for number in (7, 8):
    sys.stderr.buffer.write(b'x' * (1024 * 1024))
    sys.stderr.flush()
    print(number, flush=True)
sys.stdout.close()
"""

    async def check():
        async with asyncio.timeout(5):
            async with worker_process(sys.executable, "-I", "-c", child, cwd=tmp_path) as proc:
                async with capture_worker_stream(proc.stderr) as diagnostics:
                    assert await read_reply(proc, diagnostics) == 7
                    assert await read_reply(proc, diagnostics) == 8
                    with pytest.raises(RuntimeError, match="worker closed its reply stream") as failure:
                        await read_reply(proc, diagnostics)
                    assert diagnostics.truncated and diagnostics.text() == "x" * OUTPUT_LIMIT
                    assert str(failure.value).endswith(diagnostics.text())
                    assert await proc.wait() == 0

    asyncio.run(check())
