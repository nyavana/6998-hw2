"""Own the lifetime of a finding's subprocess inside the Linux workspace."""

import asyncio
from contextlib import asynccontextmanager, suppress
import os
import signal


OUTPUT_LIMIT = 8192


def bounded_text(value):
    """Return a UTF-8 prefix and report whether any characters were omitted."""
    encoded = value[:OUTPUT_LIMIT].encode("utf-8", errors="replace")
    return (encoded[:OUTPUT_LIMIT].decode("utf-8", errors="ignore"),
            len(value) > OUTPUT_LIMIT or len(encoded) > OUTPUT_LIMIT)


class CapturedStream:
    """Drain one pipe while retaining a bounded prefix for diagnostics."""

    def __init__(self):
        self.data = bytearray()
        self.truncated = False

    async def drain(self, stream):
        while chunk := await stream.read(65536):
            remaining = OUTPUT_LIMIT - len(self.data)
            self.data.extend(chunk[:remaining])
            if len(chunk) > remaining:
                self.truncated = True

    def text(self):
        return bounded_text(self.data.decode("utf-8", errors="replace"))[0]


@asynccontextmanager
async def capture_worker_stream(stream):
    capture = CapturedStream()
    reader = asyncio.create_task(capture.drain(stream))
    try:
        yield capture
    finally:
        reader.cancel()
        with suppress(asyncio.CancelledError):
            await reader


async def _discard(stream):
    while await stream.read(65536):
        pass


async def _reap(process, transport):
    process.stdin.close()
    # A CLDK subprocess may still hold a pipe after the worker itself exits.
    try:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.kill()
            try:
                async with asyncio.timeout(2):
                    await asyncio.gather(_discard(process.stdout), _discard(process.stderr))
            except TimeoutError as exc:
                raise RuntimeError("worker group signal denied and output pipes remained open") from exc
    finally:
        # Disconnect the parent's pipe transports even if a descendant kept a write end.
        for fd in (0, 1, 2):
            transport.get_pipe_transport(fd).close()
        try:
            async with asyncio.timeout(5):
                await process.wait()
        finally:
            transport.close()


@asynccontextmanager
async def worker_process(*argv, cwd, pass_fds=()):
    """Launch a local child and finish reaping it before the caller removes cwd."""
    env = {name: os.environ[name] for name in
           ("PATH", "HOME", "LANG", "LC_ALL", "SYSTEM_PYTHON", "TMPDIR") if name in os.environ}
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.subprocess_exec(
        lambda: asyncio.subprocess.SubprocessStreamProtocol(limit=65536, loop=loop),
        *argv, cwd=cwd, env=env, start_new_session=True, pass_fds=tuple(pass_fds))
    process = asyncio.subprocess.Process(transport, protocol, loop)
    try:
        yield process
    finally:
        cleanup = asyncio.create_task(_reap(process, transport))
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            await cleanup
            raise
