"""Exercise loss of a real worker's reply pipe in an inert, scripted run."""

import asyncio
from contextlib import asynccontextmanager
import os
import runpy
import sys
from unittest.mock import Mock

import pytest

import hw2_case
import hw2_runtime
from hw2_artifacts import check_saved_run
from hw2_worker import worker_process
from test_codeact_discovery import CASE, CONFIG, benchmark


def test_worker_eof_after_charged_call_settles_run_and_reaps_child(benchmark, tmp_path, monkeypatch):
    _, stage, _ = benchmark
    output = tmp_path / "output"
    call = {"type": "function_call", "call_id": "ping-1", "name": "python", "arguments": '{"code":"ping"}'}
    provider = Mock(return_value={"status": "completed", "output": [call],
                                  "usage": {"input_tokens": 5, "output_tokens": 3}})
    cleanup = []

    @asynccontextmanager
    async def open_worker(bindings):
        scratch = bindings["case_dir"]
        # The child drops its reply pipe but stays alive until the parent closes stdin or terminates it.
        child = "import os, sys\nassert input() == 'ping'\nos.write(1, b'P')\nos.close(1)\nsys.stdin.buffer.read()"
        try:
            async with worker_process(sys.executable, "-I", "-c", child, cwd=scratch) as proc:
                async def run(code, *, proposal_file=None):
                    assert code == "ping" and proposal_file is None
                    proc.stdin.write(b"ping\n")
                    await proc.stdin.drain()
                    try:
                        await asyncio.wait_for(proc.stdout.readexactly(2), timeout=5)
                    except asyncio.IncompleteReadError as exc:
                        assert exc.partial == b"P"
                        raise
                    pytest.fail("inert worker unexpectedly returned a complete reply")

                yield run
        finally:
            cleanup.append((bindings["path"], bindings["line"], scratch, scratch.is_dir(), proc.returncode, proc.pid))

    monkeypatch.setattr(hw2_case, "open_action_worker", open_worker)
    monkeypatch.setattr(hw2_runtime, "OpenAIProvider", lambda: provider)
    entry = CONFIG.parents[1] / "hw2-agent"
    monkeypatch.setattr(sys, "argv", [str(entry), "--input", str(stage), "--output", str(output),
                                      "--config", str(CONFIG)])
    with pytest.raises(SystemExit) as exited:
        runpy.run_path(str(entry), run_name="__main__")
    report, trace = check_saved_run(output)
    assert exited.value.code == 1 and report["terminal_status"] == "error"
    provider.assert_called_once()
    assert report["accounting_complete"] and report["budget"]["used_tokens"] == 8
    assert [(row["line"], row["status"], row["label"]) for row in report["alerts"]] == [
        (1, "error", None), (2, "error", None),
    ]
    request, result = [event for event in trace if event["kind"] in {"tool_request", "tool_result"}]
    assert [event["kind"] for event in (request, result)] == ["tool_request", "tool_result"]
    for event in (request, result):
        assert (event["alert_id"], event["tool"], event["call_id"]) == ("alert-000001", "python", "ping-1")
    assert result["ok"] is False and "IncompleteReadError" in result["error"]
    (path, line, scratch, existed_when_reaped, returncode, pid), = cleanup
    assert (path, line) == (CASE, 1) and existed_when_reaped and returncode is not None
    assert not scratch.exists()
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)


def test_denied_group_signal_closes_pipes_held_by_descendant(tmp_path, monkeypatch):
    def deny_group_signal(pgid, sig):
        raise PermissionError("simulated guest policy")

    monkeypatch.setattr(os, "killpg", deny_group_signal)
    # The descendant exits when its stderr reader closes, with an independent seven-second failsafe.
    child = """
import os
from pathlib import Path
import select

if os.fork():
    os._exit(0)
os.write(1, b"ready\\n")
poll = select.poll()
poll.register(2, select.POLLERR)
if poll.poll(7000):
    Path("reader-closed").touch()
"""

    async def check():
        with pytest.raises(RuntimeError, match="group signal denied and output pipes remained open"):
            async with worker_process(sys.executable, "-I", "-c", child, cwd=tmp_path) as proc:
                async with asyncio.timeout(5):
                    assert await proc.stdout.readline() == b"ready\n"
                    while proc.returncode is None:
                        await asyncio.sleep(0.01)
        assert proc.returncode == 0
        with pytest.raises(ChildProcessError):
            os.waitpid(proc.pid, os.WNOHANG)
        async with asyncio.timeout(1):
            assert await proc.stdout.read(1) == await proc.stderr.read(1) == b""
            while not (tmp_path / "reader-closed").exists():
                await asyncio.sleep(0.01)

    asyncio.run(check())
