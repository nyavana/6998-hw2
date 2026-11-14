"""Run one finding's newly composed programs in the action child.

The host case asks this factory for an async context manager that yields
`run(code, *, proposal_file=None)`. `BenchmarkCase._run` enters it lazily, on the
first action of a finding, and keeps the child for the rest of that finding.
Each action sends one request line and reads exactly one reply from the control
pipe. A missing, malformed or mismatched reply raises, because replaying an
action could duplicate a state change; the runtime then finalizes the run with
the usage already charged.
"""

import asyncio
from contextlib import asynccontextmanager, suppress
import itertools
import json
import os
from pathlib import Path
import sys

from hw2_worker import worker_process


CHILD = Path(__file__).resolve().with_name("hw2_action_child.py")
# The subprocess protocol's 64 KiB limit covers only descriptors 0-2, so this
# reader carries its own frame limit.
FRAME_LIMIT = 1 << 20


class ReplyEof(RuntimeError):
    """The child closed its reply channel."""


class ReplyMalformed(RuntimeError):
    """The child's reply was not a well-formed frame."""


class ReplyMismatch(RuntimeError):
    """The child answered a request other than the outstanding one."""


class ReplyTimeout(RuntimeError):
    """A caller-supplied frame deadline expired before the reply arrived."""


class WorkerWriteFailed(RuntimeError):
    """The child's request pipe closed before the request was written."""


async def _read_frame(reader, timeout=None):
    """Read one reply line, mapping transport problems to session failures.

    The host owns the 120-second action deadline, so `run` passes no timeout.
    The parameter exists for a caller that reads a frame outside the host; the
    protocol tests use it to prove a silent channel raises rather than waits.
    """
    try:
        if timeout is None:
            line = await reader.readline()
        else:
            async with asyncio.timeout(timeout):
                line = await reader.readline()
    except TimeoutError as exc:
        raise ReplyTimeout("worker did not answer within the action deadline") from exc
    except (ValueError, asyncio.LimitOverrunError) as exc:
        raise ReplyMalformed("worker reply exceeded the frame limit") from exc
    if not line:
        raise ReplyEof("worker closed its reply channel")
    try:
        return json.loads(line)
    except ValueError as exc:
        raise ReplyMalformed("worker reply is not JSON") from exc


def _reply(reply, request_id):
    """Validate one reply's shape and id, and return the host-facing result."""
    if not isinstance(reply, dict):
        raise ReplyMalformed("worker reply is not an object")
    if type(reply.get("id")) is not int:
        raise ReplyMalformed("worker reply needs an integer request id")
    if reply["id"] != request_id:
        raise ReplyMismatch(f"worker answered request {reply['id']!r}, expected {request_id}")
    if reply.get("ok") is True:
        if set(reply) != {"id", "ok", "result"} or not isinstance(reply["result"], dict):
            raise ReplyMalformed("worker success has an unexpected shape")
        result = reply["result"]
        if set(result) != {"stdout", "stderr", "stdout_truncated", "stderr_truncated"}:
            raise ReplyMalformed("worker output has unexpected fields")
        if not all(isinstance(result[name], str) for name in ("stdout", "stderr")):
            raise ReplyMalformed("worker output needs captured text")
        if not all(type(result[name]) is bool for name in ("stdout_truncated", "stderr_truncated")):
            raise ReplyMalformed("worker output needs independent truncation flags")
        return {"ok": True, "result": result}
    if reply.get("ok") is False:
        if set(reply) != {"id", "ok", "error"}:
            raise ReplyMalformed("worker error has an unexpected shape")
        if not isinstance(reply["error"], str) or not reply["error"].strip():
            raise ReplyMalformed("worker error is missing its diagnostic")
        return {"ok": False, "error": reply["error"]}
    raise ReplyMalformed("worker reply has no boolean outcome")


def _runner(process, reader):
    """Bind one child to the host's per-action call signature."""
    sequence = itertools.count(1)

    async def run(code, *, proposal_file=None):
        request_id = next(sequence)
        request = {"id": request_id, "code": code,
                   "proposal_file": None if proposal_file is None else str(proposal_file)}
        try:
            process.stdin.write((json.dumps(request) + "\n").encode("utf-8"))
            await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise WorkerWriteFailed("worker request pipe closed") from exc
        return _reply(await _read_frame(reader), request_id)

    return run


@asynccontextmanager
async def action_worker(bindings):
    """Yield one finding's `run` function, owning its child and control pipe."""
    spec = {"root": str(bindings["root"]), "path": bindings["path"], "line": bindings["line"],
            "case_dir": str(bindings["case_dir"]), "control_fd": None}
    read_fd, write_fd = os.pipe()
    spec["control_fd"] = write_fd
    control = os.fdopen(read_fd, "rb", 0)
    try:
        async with worker_process(sys.executable, "-u", str(CHILD), json.dumps(spec),
                                  cwd=str(bindings["case_dir"]), pass_fds=(write_fd,)) as process:
            # Only the child holds the write end from here, so its death is an EOF.
            os.close(write_fd)
            write_fd = None
            reader = asyncio.StreamReader(limit=FRAME_LIMIT)
            transport, _ = await asyncio.get_running_loop().connect_read_pipe(
                lambda: asyncio.StreamReaderProtocol(reader), control)
            # The transport owns the reader end from here and closes it.
            control = None
            try:
                yield _runner(process, reader)
            finally:
                transport.close()
    finally:
        if write_fd is not None:
            with suppress(OSError):
                os.close(write_fd)
        if control is not None:
            control.close()
