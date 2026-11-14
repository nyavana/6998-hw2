"""Exercise the real action child and its request/reply channel.

The two stock acceptance tests drive the child through the benchmark host. These
cases cover what the rest of the suite leaves out: bounded capture with both
truncation flags, session hygiene across actions, bounded diagnostics, the
proposal binding and a verified proposal, a killed child during a charged run,
child reaping, descriptor inheritance, a surviving descendant, and reply
framing. All fixtures are inert; no provider or target code runs.
"""

import asyncio
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import time
from unittest.mock import Mock

import pytest

import hw2_runtime
from hw2_action_child import JOIN_SECONDS
from hw2_action_worker import (_read_frame, _reply, ReplyEof, ReplyMalformed, ReplyMismatch,
                               ReplyTimeout, action_worker)
from hw2_artifacts import check_saved_run
from hw2_cli import main
from hw2_staging import OWASP_COMMIT, TARGETS, stage_approved_files
from hw2_worker import worker_process
from test_codeact_cli import NOTE_SOURCE, SPAN, classification, tool_call
from test_codeact_discovery import CASE, CONFIG, benchmark
from test_codeact_worker_proposal import NEW, OLD


SOURCE = b"def demo(value):\n    return value\n"
SLEEP = [sys.executable, "-I", "-c", "import time; time.sleep(30)"]


def case_bindings(tmp_path, *, line=2):
    """Build the bindings the runtime passes to the factory, with a real file."""
    root, case_dir = tmp_path / "target", tmp_path / "case"
    (root / "testcode").mkdir(parents=True)
    (root / CASE).write_bytes(SOURCE)
    case_dir.mkdir()
    return {"root": root, "path": CASE, "line": line, "case_dir": case_dir}


def test_action_output_is_bounded_with_independent_flags(tmp_path):
    bindings = case_bindings(tmp_path)

    async def check():
        async with action_worker(bindings) as run:
            flooded = await run("import os\nos.write(1, b'x' * 9000)\nos.write(2, b'y' * 9000)\n")
            assert flooded["ok"] is True
            assert flooded["result"]["stdout"] == "x" * 8192
            assert flooded["result"]["stderr"] == "y" * 8192
            assert flooded["result"]["stdout_truncated"] is True
            assert flooded["result"]["stderr_truncated"] is True
            # A split multi-byte character is dropped and reported, not corrupted.
            split = await run("import os\nos.write(1, '\\u65e5\\u672c'.encode()[:4])\n")
            assert split["result"]["stdout"] == "\u65e5" and split["result"]["stdout_truncated"] is True
            quiet = await run("print(2)")
            assert quiet == {"ok": True, "result": {
                "stdout": "2\n", "stderr": "", "stdout_truncated": False, "stderr_truncated": False}}

    asyncio.run(check())


def test_actions_share_one_namespace_and_restore_the_session(tmp_path):
    bindings = case_bindings(tmp_path)

    async def check():
        async with action_worker(bindings) as run:
            assert (await run("n = 7"))["result"]["stdout"] == ""
            failed = await run('n += 1\nraise ValueError("demo")')
            assert failed == {"ok": False, "error": "ValueError: demo"}
            # The increment that raised before the exception persists.
            assert (await run("print(n)"))["result"]["stdout"] == "8\n"
            assert (await run("print(proposal_file)"))["result"]["stdout"] == "None\n"
            # fd 0 is not the request pipe, so a program cannot consume the next call.
            assert (await run("input()"))["error"].startswith("EOFError")
            rebound = await run('import os, sys\nsys.stdout = open(os.devnull, "w")')
            assert rebound["result"]["stdout"] == ""
            assert (await run('print("after")'))["result"]["stdout"] == "after\n"
            # Closing or detaching a wrapper must not poison the rest of the finding.
            closed = await run('import sys\nprint("before")\nsys.stdout.close()')
            assert closed["result"]["stdout"] == "before\n"
            assert (await run('print("after-close")'))["result"]["stdout"] == "after-close\n"
            assert (await run("import sys\nsys.stderr.detach()"))["result"]["stdout"] == ""
            assert (await run('import sys\nprint("x", file=sys.stderr)\nprint("stderr-alive")'))[
                "result"]["stdout"] == "stderr-alive\n"

    asyncio.run(check())


def test_long_or_unprintable_diagnostics_stay_ordinary_errors(tmp_path):
    bindings = case_bindings(tmp_path)

    async def check():
        async with action_worker(bindings) as run:
            long = await run('raise ValueError("x" * 300000)')
            assert long["ok"] is False and long["error"].startswith("ValueError: ")
            assert len(long["error"].encode()) <= 8400 and "diagnostic truncated" in long["error"]
            unprintable = await run("\n".join([
                "class Boom(Exception):",
                "    def __str__(self):",
                '        raise RuntimeError("no")',
                "raise Boom()",
            ]))
            assert unprintable["ok"] is False and "Boom" in unprintable["error"]
            assert (await run("print('still here')"))["result"]["stdout"] == "still here\n"

    asyncio.run(check())


def test_proposal_file_is_bound_only_when_the_host_supplies_it(tmp_path):
    bindings = case_bindings(tmp_path)
    proposal = bindings["case_dir"] / "proposal" / Path(CASE).name
    proposal.parent.mkdir()
    proposal.write_bytes(SOURCE)

    async def check():
        async with action_worker(bindings) as run:
            reply = await run("print(proposal_file.read_text().startswith('def demo'))",
                              proposal_file=proposal)
            assert reply["result"]["stdout"] == "True\n"
            assert proposal.is_relative_to(bindings["case_dir"])

    asyncio.run(check())


def test_real_child_retries_invalid_syntax_and_replays_verified_proposal(benchmark, tmp_path):
    packaged, stage, _ = benchmark
    pin = packaged / CASE
    pinned = NOTE_SOURCE.read_bytes() + b"\n" * 5
    pin.write_bytes(pinned)
    stage_approved_files(packaged, stage, TARGETS[OWASP_COMMIT][1])
    # Keep the staged-only marker outside the diff context for the flagged line.
    staged = pinned + b"# staged note\n"
    (stage / CASE).write_bytes(staged)
    edit = (f"data = proposal_file.read_bytes()\n"
            f"assert {OLD!r} in data\n"
            f"proposal_file.write_bytes(data.replace({OLD!r}, {NEW!r}))\n")
    provider = Mock(side_effect=[
        tool_call("read_lines", "source-note", start_line=1, end_line=3),
        classification(1, "The demo writes to a predictable temporary path."),
        tool_call("propose_edit", "invalid-note", code="proposal_file.write_text('if True:\\npass\\n')"),
        tool_call("propose_edit", "edit-note", code=edit),
    ])
    output = tmp_path / "output"
    assert main(["--input", str(stage), "--output", str(output), "--config", str(CONFIG)],
                provider=provider) == 0
    report, events = check_saved_run(output)
    invalid, corrected = [e for e in events if e["kind"] == "tool_result" and e["tool"] == "propose_edit"]
    assert invalid["call_id"] == "invalid-note" and not invalid["ok"] and "syntax" in invalid["error"]
    assert corrected["call_id"] == "edit-note" and corrected["ok"]
    row, = report["alerts"]
    assert (row["path"], row["line"], row["test_id"], row["label"]) == (CASE, 2, "B108", 1)
    assert row["evidence"] == [SPAN]
    outcome = row["remediation"]
    assert outcome["status"] == "accepted"
    assert outcome["checks"] == {"applies": True, "touches_flagged_line": True, "clean_rescan": True}
    replay = tmp_path / "replay"
    target = replay / CASE
    target.parent.mkdir(parents=True)
    target.write_bytes(pinned)
    subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1"], cwd=replay,
                   input=outcome["diff"].encode(outcome["diff_encoding"]), check=True, timeout=10)
    assert target.read_bytes() == pinned.replace(OLD, NEW)
    assert pin.read_bytes() == pinned and (stage / CASE).read_bytes() == staged


def test_factory_reaps_the_child_and_leaves_the_scratch_dir_present(tmp_path):
    bindings = case_bindings(tmp_path)
    descriptors = len(os.listdir("/proc/self/fd"))
    pid = None

    async def check():
        nonlocal pid
        async with action_worker(bindings) as run:
            first = await run("import os\nprint(os.getpid())")
            pid = int(first["result"]["stdout"])
            second = await run("print('same child')")
            assert second["result"]["stdout"] == "same child\n"

    asyncio.run(check())
    assert pid != os.getpid()
    with pytest.raises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    # The runtime removes the scratch tree only after the group is reaped.
    assert bindings["case_dir"].is_dir()
    assert len(os.listdir("/proc/self/fd")) == descriptors


def test_worker_process_inherits_a_passed_descriptor(tmp_path):
    local, remote = socket.socketpair()
    child = "import os, sys\nos.write(int(sys.argv[1]), b'ready\\n')"

    async def check():
        try:
            async with worker_process(sys.executable, "-I", "-c", child, str(remote.fileno()),
                                      cwd=tmp_path, pass_fds=(remote.fileno(),)) as process:
                reader, _ = await asyncio.open_connection(sock=local)
                async with asyncio.timeout(10):
                    assert await reader.readline() == b"ready\n"
                assert await process.wait() == 0
        finally:
            local.close()
            remote.close()

    asyncio.run(check())


def test_a_descendant_cannot_keep_the_reply_channel_open(tmp_path):
    bindings = case_bindings(tmp_path)
    code = "\n".join(["import os, subprocess", f"subprocess.Popen({SLEEP!r}, close_fds=False)",
                      "os._exit(0)"])

    async def check():
        async with action_worker(bindings) as run:
            async with asyncio.timeout(10):
                with pytest.raises(ReplyEof):
                    await run(code)

    asyncio.run(check())


def test_a_surviving_descendant_does_not_stall_the_next_action(tmp_path):
    bindings = case_bindings(tmp_path)
    code = "\n".join(["import subprocess, sys", f"subprocess.Popen({SLEEP!r}, close_fds=False)",
                      'print("quick")'])

    async def check():
        async with action_worker(bindings) as run:
            started = time.monotonic()
            reply = await run(code)
            elapsed = time.monotonic() - started
            # The retained text is complete, but a live drainer means lost bytes.
            assert reply["result"]["stdout"] == "quick\n"
            assert reply["result"]["stdout_truncated"] is True
            assert elapsed < JOIN_SECONDS + 3
            started = time.monotonic()
            assert (await run("print('next')"))["result"]["stdout"] == "next\n"
            assert time.monotonic() - started < JOIN_SECONDS

    asyncio.run(check())


def test_killed_child_settles_the_run_and_keeps_charged_usage(benchmark, tmp_path, monkeypatch):
    _, stage, _ = benchmark
    output = tmp_path / "output"
    call = {"type": "function_call", "call_id": "kill-1", "name": "python",
            "arguments": json.dumps({"code": "import os\nos._exit(9)"})}
    provider = Mock(return_value={"status": "completed", "output": [call],
                                  "usage": {"input_tokens": 5, "output_tokens": 3}})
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
        (1, "error", None), (2, "error", None)]
    request, result = [event for event in trace if event["kind"] in {"tool_request", "tool_result"}]
    assert [event["kind"] for event in (request, result)] == ["tool_request", "tool_result"]
    for event in (request, result):
        assert (event["alert_id"], event["tool"], event["call_id"]) == ("alert-000001", "python", "kill-1")
    assert result["ok"] is False and "ReplyEof" in result["error"]
    # The runtime removed every per-finding scratch tree after reaping its child.
    assert not list(Path(stage).parent.glob("hw2-cldk-*"))


async def _pipe_reader(payload, *, keep_open=False):
    read_fd, write_fd = os.pipe()
    os.write(write_fd, payload)
    if not keep_open:
        os.close(write_fd)
    reader = asyncio.StreamReader(limit=64)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), os.fdopen(read_fd, "rb", 0))
    return reader, transport, (None if not keep_open else write_fd)


def test_reply_frames_reject_eof_overrun_silence_and_bad_json():
    async def check():
        reader, transport, _ = await _pipe_reader(b"")
        with pytest.raises(ReplyEof):
            await _read_frame(reader)
        transport.close()

        reader, transport, _ = await _pipe_reader(b"x" * 200)
        with pytest.raises(ReplyMalformed, match="frame limit"):
            await _read_frame(reader)
        transport.close()

        reader, transport, write_fd = await _pipe_reader(b"", keep_open=True)
        with pytest.raises(ReplyTimeout):
            await _read_frame(reader, timeout=0.05)
        os.close(write_fd)
        transport.close()

        reader, transport, _ = await _pipe_reader(b"not json\n")
        with pytest.raises(ReplyMalformed, match="not JSON"):
            await _read_frame(reader)
        transport.close()

        reader, transport, _ = await _pipe_reader(b'{"id": 2, "ok": true, "result": {}}\n')
        frame = await _read_frame(reader)
        with pytest.raises(ReplyMismatch):
            _reply(frame, 1)
        transport.close()

    asyncio.run(check())


def test_reply_validation_requires_the_whole_documented_shape():
    output = {"stdout": "", "stderr": "", "stdout_truncated": False, "stderr_truncated": False}
    assert _reply({"id": 1, "ok": True, "result": output}, 1) == {"ok": True, "result": output}
    assert _reply({"id": 4, "ok": False, "error": "ValueError: demo"}, 4) == {
        "ok": False, "error": "ValueError: demo"}
    for frame in ({"id": 1, "ok": True, "result": {"stdout": ""}},
                  {"id": 1, "ok": True, "result": dict(output, extra=1)},
                  {"id": 1, "ok": True, "result": dict(output, stdout_truncated="yes")},
                  {"id": 1, "ok": True, "result": output, "error": "x"},
                  {"id": 1, "ok": False, "error": ""},
                  {"id": 1, "ok": False},
                  {"id": 1, "ok": "yes"},
                  {"id": True, "ok": True, "result": output},
                  [], None):
        with pytest.raises(ReplyMalformed):
            _reply(frame, 1)
