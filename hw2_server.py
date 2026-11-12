"""Stdio entry point for the HW2 analysis server."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import errno
from io import BytesIO
import os
from pathlib import Path
import re
import shutil
import stat
from tempfile import TemporaryDirectory
import tomllib
from typing import Annotated, TypedDict

from anyio import to_thread
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.tools import Tool
from pydantic import Field

from hw2_patch import replace_once, scan_candidate, verify_staged_edit
from hw2_scan import scan_workspace
from hw2_source import ReadResult, read_source_lines
from hw2_staging import TARGETS, stage_approved_files


class AccessRefused(ToolError):
    def __init__(self, reason: str):
        super().__init__(f"refused: {reason}")


class SourceMissing(AccessRefused):
    pass


class Located(TypedDict):
    module: str
    name: str | None
    signature: str | None


class RescanFinding(TypedDict):
    path: str
    line: int
    test_id: str


class DraftProposal(TypedDict):
    diff: str
    diff_encoding: str
    applies: bool
    touches_flagged_line: bool
    clean_rescan: bool
    remaining: list[RescanFinding]


LineNumber = Annotated[int, Field(strict=True, ge=1)]


def closed_tool(fn, description):
    """Use the same closed argument model for MCP discovery and raw calls."""
    tool = Tool.from_function(fn, description=description)
    arguments = tool.fn_metadata.arg_model
    arguments.model_config["extra"] = "forbid"
    arguments.model_rebuild(force=True)
    tool.parameters = arguments.model_json_schema(by_alias=True)
    return tool


class AnalysisServer(MCPServer):
    def __init__(self, findings=(), *, discover=None, workspace=None, pinned_source=None, entries=(), owasp=False):
        tools = [closed_tool(self.set_alert, "Host control: select the open alert.")]
        if workspace is not None:
            tools.append(closed_tool(self.locate, "Locate the Python callable or module at a one-based source line."))
            tools.append(closed_tool(self.read_file, "Read at most 200 complete source lines per call. "
                                     "Line numbers start at one and both endpoints count."))
            tools.append(closed_tool(self.rescan, "Run Bandit on the selected alert's current file. Return remaining rules and lines."))
            tools.append(closed_tool(self.propose_edit, "Replace one exact match in the selected file with the complete fix. "
                                     "The diff must apply to the pinned file, change the original flagged line, "
                                     "and clear the flagged Bandit rule at its mapped location on rescan. "
                                     "Returns the diff, the three checks and remaining findings."))
        super().__init__("analysis", tools=tools)
        self.selected_findings: tuple[dict, ...] = ()
        self.findings = list(findings)
        self._selectors = self._index(self.findings)
        self._discover = discover
        self._selection_lock = asyncio.Lock()
        self.workspace = workspace
        self.pinned_source = pinned_source
        self.entries = tuple(Path(entry) for entry in entries)
        self.owasp = owasp
        self._analysis_files = ExitStack()
        self._analysis = None
        self._version = None

    @staticmethod
    def _index(findings):
        selectors = {}
        for finding in findings:
            path = finding["path"]
            selectors[finding["alert_id"]] = [finding]
            case = re.fullmatch(r"testcode/(BenchmarkTest[0-9]{5})\.py", path)
            if case:
                selectors.setdefault(case[1], []).append(finding)
        return {name: tuple(rows) for name, rows in selectors.items()}

    @property
    def active_path(self):
        # A bare OWASP case selects one file, which can contain multiple findings.
        return self.selected_findings[0]["path"] if self.selected_findings else None

    async def _ensure_scan(self):
        # Both callers hold the selection lock while publishing the initial scan.
        if self._discover is not None:
            findings = await asyncio.to_thread(self._discover)
            self._selectors = self._index(findings)
            self.findings = findings
            self._discover = None

    async def set_alert(self, alert_id: str) -> str:
        await self._ensure_scan()
        self.selected_findings = self._selectors.get(alert_id, ())
        if not self.selected_findings:
            raise AccessRefused("unknown alert identifier")
        return self.selected_findings[0]["path"]

    async def scan_findings(self):
        async with self._selection_lock:
            await self._ensure_scan()
            return self.findings

    @contextmanager
    def _open_source(self, path, *, root=None):
        rel = Path(path)
        if self.active_path is None:
            raise AccessRefused("no alert selected")
        if rel.is_absolute() or ".." in rel.parts or "\x00" in path or path != rel.as_posix():
            raise AccessRefused("expected a repository-relative path")
        if any(part == ".git" or Path(part).match("expectedresults*.csv") for part in rel.parts):
            raise AccessRefused("withheld path")
        if self.owasp and path != self.active_path:
            raise AccessRefused("outside the open OWASP case")
        if rel.suffix != ".py" or not any(rel.is_relative_to(entry) for entry in self.entries):
            raise AccessRefused("outside approved Python source")

        # Traverse each directory by descriptor. /target permits descent into grants but not listing.
        directory = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            with ExitStack() as handles:
                fd = os.open(self.workspace if root is None else root, directory)
                handles.callback(os.close, fd)
                for part in rel.parts[:-1]:
                    fd = os.open(part, directory, dir_fd=fd)
                    handles.callback(os.close, fd)
                source = os.open(rel.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                handles.callback(os.close, source)
                info = os.fstat(source)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise AccessRefused("expected a singly linked regular file")
                with os.fdopen(source, "rb", closefd=False) as stream:
                    yield stream
        except FileNotFoundError:
            raise SourceMissing("source path unavailable") from None
        except OSError as error:
            if error.errno in (errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG):
                raise AccessRefused("source path unavailable") from None
            raise

    def close_analysis(self):
        self._analysis = self._version = None
        self._analysis_files.close()

    def _locate(self, path, line):
        with self._open_source(path) as stream:
            data = stream.read()
        try:
            selected = read_source_lines(BytesIO(data), path, line, line)
        except ValueError as error:
            raise AccessRefused(str(error)) from None
        if not selected["lines"] and not selected["truncated"]:
            raise AccessRefused("line exceeds file length")
        if self._version != (path, data):
            # Keep CLDK off the startup path. Its artifact discovery sees only this snapshot.
            from cldk import CLDK
            from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig

            self.close_analysis()
            with ExitStack() as building:
                temp = Path(building.enter_context(TemporaryDirectory(dir=self.workspace.parent)))
                project = temp / "source"
                snapshot = project / path
                snapshot.parent.mkdir(parents=True)
                snapshot.write_bytes(data)
                self._analysis = CLDK.python(project_path=str(project), target_files=[str(snapshot)],
                                             analysis_level="program_dependency_graph",
                                             backend=PyCodeAnalyzerConfig(cache_dir=temp))
                self._analysis_files = building.pop_all()
                self._version = (path, data)
        site = self._analysis.locate(path, line)
        if site.module.path != path or site.module.module_name is None:
            raise AccessRefused("source module unavailable")
        enclosing = site.callable
        return {"module": site.module.module_name, "name": enclosing.name if enclosing else None,
                "signature": enclosing.signature if enclosing else None}

    async def locate(self, path: str, line: LineNumber) -> Located:
        async with self._selection_lock:
            return await to_thread.run_sync(self._locate, path, line)

    def _read_file(self, path, start_line, end_line):
        with self._open_source(path) as stream:
            try:
                return read_source_lines(stream, path, start_line, end_line)
            except ValueError as error:
                raise AccessRefused(str(error)) from None

    async def read_file(self, path: str, start_line: LineNumber, end_line: LineNumber) -> ReadResult:
        async with self._selection_lock:
            return await to_thread.run_sync(self._read_file, path, start_line, end_line)

    @contextmanager
    def _candidate_workspace(self, path, *, replacement=None):
        """Yield a disposable workspace containing only the selected file. Caller holds the selection lock."""
        if path != self.active_path:
            raise AccessRefused("operation requires the selected alert's file")
        with TemporaryDirectory(dir=self.workspace.parent) as temp:
            root = Path(temp) / "b"
            with self._open_source(path) as source:
                snapshot = root / path
                snapshot.parent.mkdir(parents=True, exist_ok=True)
                with snapshot.open("xb") as target:
                    if replacement is None:
                        shutil.copyfileobj(source, target)
                    else:
                        # Retain the exact pre-edit bytes outside Bandit's candidate tree.
                        original = Path(temp) / "a" / path
                        original.parent.mkdir(parents=True)
                        with original.open("xb+") as baseline:
                            shutil.copyfileobj(source, baseline)
                            baseline.seek(0)
                            try:
                                edited = replace_once(baseline, *replacement)
                            except (ValueError, SyntaxError) as error:
                                raise AccessRefused(str(error)) from None
                            target.write(edited)
            yield root

    def _rescan(self, path):
        with self._candidate_workspace(path) as root:
            return scan_candidate(root, path)

    async def rescan(self, path: str) -> list[RescanFinding]:
        async with self._selection_lock:
            return await to_thread.run_sync(self._rescan, path)

    def _propose_edit(self, path, old, new):
        if len(self.selected_findings) != 1:
            raise AccessRefused("select one report alert before proposing an edit")
        with self._candidate_workspace(path, replacement=(old, new)) as root, ExitStack() as handles:
            if self.pinned_source is None:
                raise RuntimeError("pinned source was not configured")
            try:
                pinned = handles.enter_context(self._open_source(path, root=self.pinned_source))
            except SourceMissing:
                pinned = None
            finding, = self.selected_findings
            return verify_staged_edit(root.parent, path, finding, pinned)

    async def propose_edit(self, path: str, old: str, new: str) -> DraftProposal:
        async with self._selection_lock:
            return await to_thread.run_sync(self._propose_edit, path, old, new)

    async def call_tool(self, name, arguments, context=None):
        try:
            if name == "set_alert":
                async with self._selection_lock:
                    # Validation may fail before set_alert runs. Revoke the previous selection first.
                    self.selected_findings = ()
                    self.close_analysis()
                    return await super().call_tool(name, arguments, context)
            return await super().call_tool(name, arguments, context)
        except ToolError as error:
            # MCP wraps backend exceptions. Preserve the layer that denied the call.
            if isinstance(error.__cause__, AccessRefused):
                raise error.__cause__ from None
            if isinstance(error.__cause__, PermissionError) and error.__cause__.errno in (errno.EACCES, errno.EPERM):
                raise AccessRefused("kernel: permission denied") from None
            raise


def serve(source: Path, workspace: Path, commit: str):
    config_name, entries = TARGETS[commit]
    config = Path(__file__).resolve().parent / "configs" / config_name
    with config.open("rb") as stream:
        scan = tomllib.load(stream)["scan"]
    with ThreadPoolExecutor(max_workers=1) as worker:
        staged = worker.submit(stage_approved_files, source, workspace, entries)

        def discover():
            return scan_workspace(staged.result(), scan)

        server = AnalysisServer(discover=discover, workspace=workspace, pinned_source=source, entries=entries,
                                owasp=config_name == "mcp.toml")

        @server.resource("hw2://scan/manifest", mime_type="application/json")
        async def scan_manifest():
            return {"commit": commit, "scan": scan, "findings": await server.scan_findings()}

        try:
            server.run()
        finally:
            server.close_analysis()


def main():
    serve(Path("/target"), Path(os.environ["HW2_WORKSPACE"]), Path("/app/target-commit").read_text().strip())


if __name__ == "__main__":
    main()
