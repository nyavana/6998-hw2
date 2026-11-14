"""Host-side actions and evidence for a directory-backed CodeAct finding."""

import asyncio
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
import errno
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory

from hw2_action_worker import action_worker
from hw2_example import BoundedWorkspace
from hw2_host import CodeActSource, dispatch_case_action
from hw2_patch import verify_candidate
from hw2_scan import SourceSyntaxError
from hw2_worker import bounded_text


# The student worker supplies an async context manager yielding run(code, *, proposal_file=None).
open_action_worker = action_worker


def _tool(name, description, **fields):
    return {"type": "function", "name": name, "strict": True, "description": description,
            "parameters": {"type": "object", "properties": {k: {"type": v} for k, v in fields.items()},
                           "required": list(fields), "additionalProperties": False}}


def _regular_bytes(directory_fd, name):
    entry = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1:
        raise ValueError("expected a singly linked regular file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        info = os.fstat(fd)
        if not os.path.samestat(entry, info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("file changed before capture")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _snapshot(root, relative):
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != relative or path.suffix != ".py":
        raise ValueError("expected a relative Python source path")
    with ExitStack() as handles:
        directory = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(root, directory)
        handles.callback(os.close, fd)
        for part in path.parts[:-1]:
            fd = os.open(part, directory, dir_fd=fd)
            handles.callback(os.close, fd)
        return _regular_bytes(fd, path.name)


def _feedback(reply):
    """Only the parent can attach evidence, verifier checks or a refusal layer."""
    if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
        raise ValueError("malformed worker reply")
    if not reply["ok"]:
        message = reply.get("error")
        if not isinstance(message, str) or not message.strip():
            raise ValueError("worker error is missing its diagnostic")
        diagnostic, _ = bounded_text(message)
        return {"ok": False, "error": diagnostic}
    output = reply.get("result")
    if not isinstance(output, dict):
        raise ValueError("worker success is missing captured output")
    result = {}
    for stream in ("stdout", "stderr"):
        value = output.get(stream)
        truncated = output.get(stream + "_truncated")
        if not isinstance(value, str) or type(truncated) is not bool:
            raise ValueError("invalid worker output")
        result[stream], clipped = bounded_text(value)
        result[stream + "_truncated"] = truncated or clipped
    return {"ok": True, "result": result}


class BenchmarkCase(CodeActSource):
    tools = [
        _tool("python", "Analyze the selected file in this finding's persistent session. "
              "Use read_lines for citable source.", code="string"),
        _tool("read_lines", "Read complete numbered source lines from the selected file. "
              "Both endpoints are inclusive, up to 200 lines.", start_line="integer", end_line="integer"),
    ]
    proposal_tools = [*tools, _tool("propose_edit", "Submit this call alone. Edit the private proposal_file "
                                    "for the selected finding. The host verifies the resulting diff.", code="string")]

    def __init__(self, bindings, finding, pin_root, stack, worker_factory):
        path = finding["path"]
        super().__init__(path, _snapshot(bindings["root"], path))
        self._pinned = _snapshot(pin_root, path)
        self._bindings = bindings
        self._finding = finding
        self._stack = stack
        self._worker_factory = worker_factory
        self._worker = None

    async def _run(self, code, *, proposal_file=None):
        async with asyncio.timeout(120):
            if self._worker is None:
                self._worker = await self._stack.enter_async_context(self._worker_factory(dict(self._bindings)))
            return _feedback(await self._worker(code, proposal_file=proposal_file))

    def _read(self, start_line, end_line):
        try:
            return {"ok": True, "result": self.read_lines(start_line, end_line)}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    async def _propose(self, code):
        scratch = self._bindings["case_dir"]
        with TemporaryDirectory(dir=scratch) as temporary, ExitStack() as handles:
            directory = Path(temporary)
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            handles.callback(os.close, fd)
            proposal_file = directory / Path(self._path).name
            source_fd = os.open(proposal_file.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                                0o600, dir_fd=fd)
            with os.fdopen(source_fd, "wb") as target:
                target.write(self._staged)
            reply = await self._run(code, proposal_file=proposal_file)
            if not reply["ok"]:
                return reply
            try:
                edited = _regular_bytes(fd, proposal_file.name)
            except (FileNotFoundError, IsADirectoryError, ValueError):
                return {"ok": False, "error": "proposal must be a singly linked regular file"}
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    raise
                return {"ok": False, "error": "proposal must be a singly linked regular file"}
        if edited == self._staged:
            return {"ok": False, "error": "proposal left the selected file unchanged"}
        try:
            proposal = verify_candidate(self._bindings["root"].parent, self._path, self._finding,
                                        staged=self._staged, edited=edited, pinned=self._pinned)
        except SourceSyntaxError:
            return {"ok": False, "error": "proposal contains invalid Python syntax; correct it and retry"}
        return {"ok": True, "result": proposal}

    async def dispatch(self, name, args, offered):
        return await dispatch_case_action(name, args, offered, {
            "python": self._run, "read_lines": self._read, "propose_edit": self._propose,
        })


@asynccontextmanager
async def open_benchmark_case(bindings, finding, conversation, *, pin_root):
    factory = open_action_worker
    if factory is None:
        # A caller-supplied factory may be None; admission then records the missing dispatcher.
        yield None
        return
    async with AsyncExitStack() as stack:
        yield BenchmarkCase(bindings, finding, pin_root, stack, factory)


def open_bounded_case(bindings, finding, conversation, *, pin_root):
    path = finding["path"]
    staged = _snapshot(bindings["root"], path)
    pinned = _snapshot(pin_root, path)
    return BoundedWorkspace(bindings["case_dir"], finding, staged, pinned=pinned)
