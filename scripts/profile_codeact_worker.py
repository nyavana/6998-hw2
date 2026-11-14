"""Measure a fresh CLDK initialization and a warm query on two inert functions."""

import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hw2_worker import capture_worker_stream, worker_process


def arithmetic_child():
    # Keep CLDK diagnostics separate from the two measured replies.
    with redirect_stdout(sys.stderr):
        from cldk import CLDK
        from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig

        project = Path.cwd() / "source"
        cache = Path.cwd() / "cache"
        cache.mkdir()
        analysis = CLDK.python(
            project_path=str(project), target_files=[str(project / "arithmetic.py")],
            analysis_level="program_dependency_graph", backend=PyCodeAnalyzerConfig(cache_dir=cache),
        )
        site = analysis.locate("arithmetic.py", 2)
    print(json.dumps(site.callable.name), flush=True)
    if sys.stdin.readline() != "dependencies\n":
        raise ValueError("expected the fixed dependency query")
    with redirect_stdout(sys.stderr):
        page = analysis.get_ddg(site.callable.signature, page_size=32)
    print(json.dumps(sorted({edge.var for edge in page.edges})), flush=True)
    sys.stdin.read()  # Keep the child alive until the case closes.


async def read_reply(proc, diagnostics):
    async with asyncio.timeout(120):
        reply = await proc.stdout.readline()
        if not reply:
            detail = diagnostics.text().strip()
            raise RuntimeError(f"worker closed its reply stream: {detail}" if detail else "worker closed its reply stream")
        return json.loads(reply)


async def profile():
    os.environ.setdefault("SYSTEM_PYTHON", str(Path(sys.executable).resolve()))
    cases = [("first", "total", ["total", "value"]), ("second", "0", ["value"])]
    for name, returned, dependencies in cases:
        with TemporaryDirectory() as scratch:
            source = Path(scratch) / "source"
            source.mkdir()
            (source / "arithmetic.py").write_text(
                f"def {name}(value):\n    total = value + 1\n    return {returned}\n"
            )
            start = perf_counter()
            async with worker_process(sys.executable, "-u", str(Path(__file__).resolve()), "--child",
                                      cwd=scratch) as proc:
                async with capture_worker_stream(proc.stderr) as diagnostics:
                    handler = await read_reply(proc, diagnostics)
                    located = perf_counter()
                    proc.stdin.write(b"dependencies\n")
                    await proc.stdin.drain()
                    observed = await read_reply(proc, diagnostics)
                    queried = perf_counter()
            closed = perf_counter()
            if (handler, observed) != (name, dependencies):
                raise RuntimeError(f"unexpected result for {name}: {(handler, observed)!r}")
            print(json.dumps(dict(case=name, pid=proc.pid, returncode=proc.returncode,
                                  cold_seconds=located - start, warm_seconds=queried - located,
                                  cleanup_seconds=closed - queried)), flush=True)
            if proc.returncode not in (0, -signal.SIGKILL):
                raise RuntimeError(f"unexpected worker exit status {proc.returncode}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        arithmetic_child()
    elif len(sys.argv) == 1:
        asyncio.run(profile())
    else:
        raise SystemExit("usage: profile_codeact_worker.py")
