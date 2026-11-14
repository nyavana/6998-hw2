"""Fixed CLDK actions over one host-selected Python source file."""

import hashlib
from io import BytesIO
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile

from hw2_artifacts import ROOT
from hw2_host import CodeActSource, dispatch_case_action
from hw2_patch import verify_exact_edit
from hw2_runtime import run_codeact
from hw2_source import read_source_lines


EXAMPLE_ARCHIVES = {
    "86270f385b05bdc735a62a489e544ba7aac60161dea48d415418492f3470d934": 279,  # display
    "41689a90437929d9ad1727d15a766c3acce07e303867f8ef82bb1a78cdb9d8d5": 308,  # note
}


def load_example(source, scan):
    """Recognize a shipped one-file example before creating a run directory."""
    if not source.is_file():
        raise ValueError("expected the CodeAct workspace directory or a packaged example archive")
    with source.open("rb") as stream:
        archive = stream.read(max(EXAMPLE_ARCHIVES.values()) + 1)
    if hashlib.sha256(archive).hexdigest() not in EXAMPLE_ARCHIVES:
        raise ValueError("expected a packaged CodeAct example archive")
    with (ROOT / "configs/codeact.toml").open("rb") as template:
        if scan != tomllib.load(template)["scan"]:
            raise ValueError("the example requires the OWASP scan block")
    with ZipFile(BytesIO(archive)) as snapshot:
        filename, = snapshot.namelist()
        return snapshot.comment.decode("ascii"), filename, snapshot.read(filename)


class ExampleWorkspace(CodeActSource):
    tools = [
        {"type": "function", "name": name, "description": description, "strict": True,
         "parameters": {"type": "object", "properties": {}, "required": [], "additionalProperties": False}}
        for name, description in (
            ("inspect_excerpt", "Read numbered lines around the selected finding and its enclosing callable signature."),
            ("inspect_dependencies", "List CLDK data-dependence variables in the selected finding's enclosing callable."),
        )
    ]

    proposal_tools = [*tools, {
        "type": "function", "name": "propose_edit", "strict": True,
        "description": "Replace one exact occurrence of old with new in a private copy of the selected file. "
                       "Submit a single edit for independent diff, line and Bandit checks.",
        "parameters": {"type": "object", "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                       "required": ["old", "new"], "additionalProperties": False},
    }]

    def __init__(self, case_dir, finding, source_text, *, pinned=None):
        self._finding = finding
        staged = source_text.encode("utf-8") if isinstance(source_text, str) else source_text
        super().__init__(finding["path"], staged)
        relative = PurePosixPath(self._path)
        if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".py":
            raise ValueError("expected a case-relative Python file")
        self._line = finding["line"]
        self._pinned = staged if pinned is None else pinned
        selected = read_source_lines(BytesIO(staged), self._path, self._line, self._line)
        if not selected["lines"] and not selected["truncated"]:
            raise ValueError("flagged line is outside the selected file")
        self._project = case_dir / "source"
        self._project.mkdir()
        self._snapshot = self._project / relative
        self._snapshot.parent.mkdir(parents=True, exist_ok=True)
        self._snapshot.write_bytes(staged)
        self._cache = case_dir / "cache"
        self._cache.mkdir()
        self._analysis = None

    def _locate(self):
        if self._analysis is None:
            from cldk import CLDK
            from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig

            analysis = CLDK.python(project_path=str(self._project), target_files=[str(self._snapshot)],
                                   analysis_level="program_dependency_graph",
                                   backend=PyCodeAnalyzerConfig(cache_dir=self._cache))
            site = analysis.locate(self._path, self._line)
            if site.module.path != self._path:
                raise ValueError("CLDK could not locate the selected file")
            self._signature = site.callable.signature if site.callable else None
            self._analysis = analysis

    def _propose_edit(self, old, new):
        return verify_exact_edit(self._project.parent, self._path, self._finding,
                                 self._staged, self._pinned, old, new)

    def _submit_proposal(self, old, new):
        try:
            proposal = self._propose_edit(old, new)
        except (ValueError, SyntaxError) as exc:
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "result": proposal}

    def _inspect_excerpt(self):
        self._locate()
        first = max(1, self._line - 8)
        excerpt = self.read_lines(first, self._line + 8)
        result = {"lines": excerpt["lines"], "signature": self._signature}
        if excerpt["truncated"]:
            result["truncated"] = True
        return {"ok": True, "result": result}

    def _inspect_dependencies(self):
        self._locate()
        variables = set()
        if self._signature is not None:
            page = self._analysis.get_ddg(self._signature, page_size=32)
            while True:
                variables.update(edge.var for edge in page.edges if edge.var)
                if page.next_cursor is None:
                    break
                page = self._analysis.get_ddg(self._signature, page_size=32, cursor=page.next_cursor)
        return {"ok": True, "result": {"variables": sorted(variables)}}

    async def dispatch(self, name, args, offered):
        handlers = {"inspect_excerpt": self._inspect_excerpt, "inspect_dependencies": self._inspect_dependencies,
                    "propose_edit": self._submit_proposal}
        return await dispatch_case_action(name, args, offered, handlers)


class BoundedWorkspace(ExampleWorkspace):
    read_tool = {
        "type": "function", "name": "read_lines", "strict": True,
        "description": "Read complete numbered lines from the selected file, up to 200 inclusive.",
        "parameters": {"type": "object",
                       "properties": {"start_line": {"type": "integer"}, "end_line": {"type": "integer"}},
                       "required": ["start_line", "end_line"], "additionalProperties": False},
    }
    tools = [*ExampleWorkspace.tools, read_tool]
    proposal_tools = [*ExampleWorkspace.proposal_tools, read_tool]

    def _read(self, start_line, end_line):
        try:
            return {"ok": True, "result": self.read_lines(start_line, end_line)}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

    async def dispatch(self, name, args, offered):
        if name == "read_lines":
            return await dispatch_case_action(name, args, offered, {"read_lines": self._read})
        return await super().dispatch(name, args, offered)


async def run_example(source, output, config, config_text, example, provider):
    commit, path, source_text = example
    with TemporaryDirectory(prefix="hw2-example-") as temporary:
        root = Path(temporary) / "target"
        selected = root / path
        selected.parent.mkdir(parents=True)
        selected.write_bytes(source_text.encode("utf-8") if isinstance(source_text, str) else source_text)

        def open_case(bindings, selected_finding, conversation):
            if bounded:
                return BoundedWorkspace(bindings["case_dir"], selected_finding, source_text)
            conversation.append({"role": "user", "content":
                "For this fixed-action example use inspect_excerpt to read numbered lines and locate the callable. "
                "Use inspect_dependencies to query its data flow as needed, then return the classification JSON."})
            return ExampleWorkspace(bindings["case_dir"], selected_finding, source_text)

        bounded = config["agent"].get("mode") == "bounded_cldk"
        target = {"input": str(source), "commit": commit, "exercise": "bounded_cldk" if bounded else "fixed_actions"}
        return await run_codeact(root, output, config, config_text, target, provider, open_case=open_case)
